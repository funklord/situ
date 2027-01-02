"""The suggestion catalog and its cost model (project.md section 18.2).

Section 18 calls the advisor the differentiator, and the reason is the cost
column rather than the suggestions: "move your variable-length fields to the
end" is folklore anyone can repeat, and "moving `opts` after `recs` costs 0
bytes and returns 4 members to absolute addressing" is advice. Every row here
therefore carries what it costs and what it buys, both computed from the
resolved schema rather than asserted.

Typical and worst case are reported separately because they diverge and because
an embedded designer sizes a static buffer off the worst one (18.2). Where a
suggestion is free -- reordering usually is -- that is a fact worth printing,
not a reason to leave the column blank.

Like the propagation table this is data: a row is a trigger and a costing, and
`suggest` is the only interpreter. Adding a suggestion means adding a row and a
test.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

from situc import ast
from situc.capability import Axis
from situc.diagnostics import Span
from situc.layout import BITS_PER_BYTE, Placement, regions_covered_by
from situc.propagate import Resolved
from situc.traverse import bit_run, directly_under, own_entries
from situc.resolve import ResolvedSchema, ResolvedStruct


@dataclass(frozen=True)
class Cost:
	"""What a change costs on the wire, in bytes.

	Negative is a saving. `unknown` is for a change whose cost depends on a
	number the schema does not state -- pinning an unbounded region cannot be
	priced until somebody picks the bound -- and is reported as such rather
	than as zero, which would be a lie in the cheapest possible direction.
	"""

	typical: int = 0
	worst: int   = 0
	unknown: bool = False
	basis: str   = ""

	def render(self) -> str:
		"""The number, and what it is a number *of*.

		Every rule in the catalogue supplies a `basis` and none of them was
		ever printed, so eight different changes all read "cost: nothing" or
		"cost: N bytes" with no way to tell what was being counted. The basis
		is the half that keeps the number honest: it says what the number
		counts, and where the number cannot see a cost, it names it.

		**The number counts bytes on the wire and nothing else**, so a
		reordering is "nothing" however many peers it breaks. That is the one
		place the basis has to do more than label the count, and the joining
		word is what does it: "no bytes move, *but* a peer already speaking
		this format reads the old order". It read "and" until 26.162, which
		puts a caveat in the grammatical position of a second reason, and
		after the word "nothing" a reader takes it as reassurance -- the
		opposite of what it says.
		"""
		if self.unknown:
			body = "depends on the bound chosen"
		elif self.typical == self.worst:
			body = _bytes(self.typical)
		else:
			body = (f"{_bytes(self.typical)} typical, "
			        f"{_bytes(self.worst)} worst case")

		return f"cost: {body}" if not self.basis else f"cost: {body} ({self.basis})"


def _bytes(count: int) -> str:
	if count == 0:
		return "nothing"
	if count < 0:
		return f"{_count(-count, 'byte')} saved"
	return _count(count, "byte")


def _count(many: int, noun: str) -> str:
	"""`1 byte`, `2 bytes`. The advisor is read by a person deciding whether to
	change a schema, and "1 bytes saved" is the register of a program that was
	not read after it was written."""
	return f"{many} {noun}" if many == 1 else f"{many} {noun}s"


def _verb(many: int, singular: str, plural: str) -> str:
	"""The word that has to agree with what `_count` just spelled.

	`_count` got the noun right and every verb beside it was written once, in
	the plural, so a count of one read "1 member behind it are Dynamic" and
	"1 member return to AbsoluteStatic, and their accessors" -- the register
	`_count` exists to keep the advisor out of. A schema with one member
	behind a dynamic one is the common case, not the corner.
	"""
	return singular if many == 1 else plural


@dataclass(frozen=True)
class Suggestion:
	rule: str
	subject: str
	span: Span
	summary: str
	detail: str
	cost: Cost
	yields: str
	# Lower sorts first. The catalog's own order, which section 18.2 gives by
	# yield: the reordering row is called the highest-yield single change.
	rank: int = 0
	# How much the change recovers, for ranking within a rule.
	weight: int = 0

	def render(self) -> list[str]:
		return [
			f"{self.subject}: {self.summary}",
			f"    {self.detail}",
			f"    {self.cost.render()}",
			f"    yields: {self.yields}",
		]


@dataclass(frozen=True)
class Rule:
	name: str
	rank: int
	find: Callable[[ResolvedSchema], list[Suggestion]]


def suggest(resolved: ResolvedSchema) -> list[Suggestion]:
	"""Run the catalog and rank what it finds.

	Ranked by the catalog's order first and by how much each instance recovers
	second, so the highest-yield change in the highest-yield class is the one a
	reader sees at the top. Not the highest-yield change in the schema: see
	`render`, whose heading claimed that until it was measured.
	"""
	found: list[Suggestion] = []
	for rule in CATALOG:
		found.extend(rule.find(resolved))

	return sorted(found, key=lambda item: (item.rank, -item.weight, item.subject))


def render(suggestions: list[Suggestion]) -> str:
	"""The list, under a heading that says what its order is.

	The heading read "highest yield first", which is a claim about the whole
	list and one the sort does not make: `rank` is a fixed position in the
	catalog, so every instance of a class outranks every instance of the one
	below it however little it recovers. A varint whose replacement returns
	no member at all sorts above an equalization that returns five, and
	`fill-alignment-holes` -- free, measured -- sorts below
	`equalize-variant-arms`, which costs padding. Neither reading of "highest
	yield" survives its own catalog.

	Naming the class is the whole repair. Within a class the order is by what
	the instance recovers and the claim holds; across classes it is 18.2's
	judgement of which kind of change is worth most, which is a different
	thing and now says so.
	"""
	if not suggestions:
		return ("No suggestions: every construct in this schema is already at "
		        "the strongest form the advisor knows how to reach.\n")

	lines = [f"{len(suggestions)} suggestion(s), highest-yield class first.", ""]
	for index, suggestion in enumerate(suggestions):
		if index:
			lines.append("")
		lines.extend(suggestion.render())

	return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# Shared reading of the resolved schema
# ---------------------------------------------------------------------------


def _members(struct: ResolvedStruct) -> list[Resolved]:
	"""A struct's own members, in layout order.

	The same partition the C backend uses: nested paths belong to their own
	struct, an element entry describes a whole array at once, and an
	`authenticated` region names bytes its members already account for.
	"""
	return own_entries(struct)


def _is_dynamic_size(placement: Placement) -> bool:
	return placement.size_max_bits != placement.size_bits


def _is_padding(struct: ResolvedStruct, placement: Placement) -> bool:
	"""Whether a member is bytes nobody declared a value for: a `pad_to`, or
	the variant of pads that `[align = N]` on an arm is read as (26.889).

	Its length follows from where it sits, so there is nothing to move, pin
	or equalize, and the second is not in the author's schema at all:
	radiotap was told to edit `tsft_field_align`.
	"""
	if placement.kind != "variant":
		return placement.kind == "pad" or placement.pad_to is not None
	arms = {arm.member for arm in placement.arm_cases if arm.member is not None}
	held = [entry.placement for entry in struct.entries
	        if entry.placement.path in arms]
	return bool(held) and all(_is_padding(struct, one) for one in held)


def _worst_bytes(placement: Placement) -> int | None:
	if placement.size_max_bits is None:
		return None
	return placement.size_max_bits // BITS_PER_BYTE


# ---------------------------------------------------------------------------
# The catalog
# ---------------------------------------------------------------------------


def _find_tail_reordering(resolved: ResolvedSchema) -> list[Suggestion]:
	"""A variable-length member with fixed members behind it.

	The highest-yield single change in the catalog, and the cheapest: moving a
	member changes no byte count at all, and everything that was behind it
	returns to absolute addressing. What it does cost is wire compatibility,
	which is why that is said rather than left implied.
	"""
	found = []

	for struct in resolved.structs.values():
		members = _members(struct)

		for index, entry in enumerate(members):
			if not _is_dynamic_size(entry.placement) \
					or _is_padding(struct, entry.placement):
				continue

			# A varint begun in the low bits of the byte before it cannot
			# leave: what is behind it would start inside that byte, and the
			# compiler refuses that. git's `entry.size` is one.
			if index and _shares_a_byte(members[index - 1].placement,
			                            entry.placement):
				continue

			# A tag is not a candidate for moving forward: it authenticates
			# what precedes it, so it has to follow. Suggesting otherwise
			# would be advice that cannot be taken.
			#
			# Nor is a versioned member. `[since]` is append-only (19.4), so
			# moving this member past one would be refused by the compiler --
			# and if it were not, it would move bytes for every deployed peer
			# that speaks the earlier version. The advisor said "cost:
			# nothing" for exactly that.
			# And this member cannot be moved past one either, whatever else
			# follows it: a versioned member is append-only, so it is already
			# at the end and nothing may go after it.
			if any(later.placement.since is not None
			       for later in members[index + 1:]):
				continue

			behind, destination = _reordering_gain(resolved, struct, index)
			# A place for a constant is nothing gained: the zero behind a
			# string is what ends it, and nobody reads it (26.2121).
			if all(_is_a_constant(later.placement) for later in behind):
				continue

			now    = " or ".join(sorted({later.vector.get(Axis.OFFSET).base
			                             for later in behind}))
			listed = ", ".join(f"`{later.placement.name}`" for later in behind[:4])
			if len(behind) > 4:
				listed += f", and {len(behind) - 4} more"

			found.append(Suggestion(
				rule    = "move-dynamic-to-tail",
				subject = entry.placement.path,
				span    = entry.placement.span,
				summary = (f"move this variable-length member {destination}"),
				detail  = (f"its extent is not fixed, so "
				           f"{_count(len(behind), 'member')} behind it "
				           f"{_verb(len(behind), 'is', 'are')} "
				           f"{now}: {listed}"),
				cost    = Cost(basis="no bytes move, but a peer already "
				               "speaking this format reads the old order"),
				yields  = (f"{_count(len(behind), 'member')} "
				           f"{_verb(len(behind), 'returns', 'return')} to "
				           f"AbsoluteStatic, and "
				           f"{_verb(len(behind), 'its accessor', 'their accessors')}"
				           f" to base + K"),
				rank    = 0,
				weight  = len(behind),
			))

	return found


def _shares_a_byte(before: Placement, placement: Placement) -> bool:
	if before.peek or before.offset_bits is None \
			or placement.offset_bits is None:
		return False
	return before.offset_bits + before.size_bits > placement.offset_bits


def _is_moved(entry: Resolved) -> bool:
	"""Whether the data decides where a member starts: by a length, or by
	where a delimiter was found."""
	return entry.vector.get(Axis.OFFSET).base in ("Dynamic", "Scanned")


def _is_a_constant(placement: Placement) -> bool:
	return any(attr.name == "must_eq"
	           and isinstance(attr.value, (ast.IntLiteral, ast.StringLiteral))
	           for attr in placement.attrs)


def _reordering_gain(resolved: ResolvedSchema, struct: ResolvedStruct,
		index: int) -> tuple[list[Resolved], str]:
	"""Which members actually gain from moving this one back, and how far.

	Both halves were wrong, and in the same direction: the rule counted
	*every* dynamic member behind it and told the author to move it to the
	end.

	It cannot always go to the end. A `[remaining]` member has to be last
	(8.5) and a tag has to follow what it authenticates, so the destination is
	before whichever of those comes first -- and taken literally, the old
	advice produced a schema the compiler refuses, which is the same defect
	26.36 found for `[since]` and did not generalise.

	Nor past a member that reads it, which is most of what a varint is for:
	a length moved behind the bytes it counts is not in scope there. Nor
	past anything that ends with the frame, however that is written -- a
	variant over `remaining`, a struct whose last member is the rest
	(26.1743), a variant of no stated size with an arm that is either, or
	`opaque` (26.2111).

	Nor past a second variable-length one, where it is a run of bits or has
	one in an arm: that starts at a stated bit or not at all (26.1837).

	And moving it does not make everything behind it static. Only the members
	up to and including the *next* variable-length one gain: whatever follows
	that one is placed after a variable extent either way. `example/message`
	is the case -- the advisor promised two and delivered one.
	"""
	# Two separate questions, and answering them in one pass conflated them:
	# how far this member may go, and which members gain when it does.
	members = _members(struct)
	moved   = members[index].placement.name
	path    = members[index].placement.path
	by_bits = any(bit_run(entry.placement) for entry in struct.entries
	              if f"{entry.placement.path}.".startswith(f"{path}."))

	def ends_the_frame(later: Placement) -> bool:
		held = resolved.structs.get(later.type_name)
		if later.kind == "variant":
			return later.size_expr is None and (
				any(arm.opaque for arm in later.arm_cases)
				or any(ends_the_frame(arm)
				       for arm in directly_under(struct, later)))
		return (later.sized_by == "remaining"
		        or (held is not None
		            and held.layout.closes_the_frame is not None))

	def stops(later: Placement) -> bool:
		reads = struct.layout.member_reads.get(later.name, frozenset())
		return (ends_the_frame(later)
		        or later.kind in ("tag", "checksum")
		        or (by_bits and _is_dynamic_size(later))
		        or not reads.isdisjoint((moved, "remaining")))

	stopper = next((later for later in members[index + 1:]
	                if stops(later.placement)), None)

	gainers = _gainers_behind(struct, index, stopper)

	if stopper is None:
		return gainers, "after the fixed ones"
	return gainers, f"after the fixed ones, before `{stopper.placement.name}`"


def _gainers_behind(struct: ResolvedStruct, index: int,
		stopper: Resolved | None = None) -> list[Resolved]:
	"""Which members regain a static offset when this one's extent is pinned.

	Not the count of everything behind it. Only the members up to and
	including the *next* variable-length one gain: whatever follows that is
	placed after a variable extent either way.

	`move-dynamic-to-tail` learned this and the lesson stopped at that rule.
	Both other rules that pin an extent printed the raw count, and both
	overclaimed by exactly the members past the next variable one -- a variant
	followed by a length-prefixed region promised three and delivered two.

	And none at all where this member's own offset is already Dynamic: what
	moves it moves everything behind it too, so pinning this one returns
	nothing until that one is dealt with. Every member of `radiotap` past the
	first promised one, and over half the promises made for the corpus were
	this (26.1743).

	A pad after this member is no gain and no obstacle: with the extent
	before it known, how much it pads is known too.
	"""
	members = _members(struct)
	if _is_moved(members[index]):
		return []

	gainers: list[Resolved] = []
	for later in members[index + 1:]:
		if later is stopper:
			break
		if _is_padding(struct, later.placement):
			continue
		if later.placement.skip:
			break		# it starts past whitespace, which is scanned for
		if _is_moved(later):
			gainers.append(later)
		if _is_dynamic_size(later.placement):
			break		# whatever follows this one is dynamic either way
	return gainers


def _find_varint_replacement(resolved: ResolvedSchema) -> list[Suggestion]:
	"""A varint whose range is bounded tightly enough to be worth pinning.

	Costed across the varint's range rather than at one end of it. Most of a
	bounded field's values need the widest encoding the bound allows -- three
	quarters of a 16-bit range need three leb128 bytes -- so a fixed width is
	typically cheap, and the frames that pay are the ones carrying a small
	value.

	Both numbers named the widest encoding, which made `worst` the extra a
	frame pays when it was *already* paying the most: the smallest cost in
	the range, reported under the name of the largest. A `u16` against a
	one-to-two byte varint priced at "nothing" -- and a frame carrying a
	small value pays a byte for it. `Cost` justifies its own `unknown` on
	exactly that ground: reporting zero "would be a lie in the cheapest
	possible direction".
	"""
	found = []

	for struct in resolved.structs.values():
		for entry in _members(struct):
			placement = entry.placement
			if placement.varint is None:
				continue

			widest    = _worst_bytes(placement)
			narrowest = placement.size_bits // BITS_PER_BYTE
			if widest is None:
				continue

			fixed            = _fixed_width_for(widest)
			usual            = widest
			if widest > 10:
				# A byte to each 255 of it (`lacing`): its bits say the
				# width, and nobody writes the longest.
				fixed = _fixed_width_for((placement.varint_bits + 7) // 8)
				usual = narrowest
			behind, encloses = _behind(struct, placement)
			found.append(Suggestion(
				rule    = "varint-to-fixed",
				subject = placement.path,
				span    = placement.span,
				summary = f"replace the varint with a fixed `u{fixed * 8}`",
				detail  = (f"the encoding spends {narrowest} to {widest} bytes, "
				           f"and a u{fixed * 8} spends {fixed} always"),
				# Typical at the widest encoding, worst at the narrowest --
				# the frame that was spending least is the one that pays most.
				cost    = Cost(typical=fixed - usual, worst=fixed - narrowest,
				               basis="fixed width across the varint's range"),
				yields  = _pinned_yield(struct, behind, encloses, "the varint"),
				rank    = 1,
				weight  = usual,
			))

	return found


def _fixed_width_for(worst_bytes: int) -> int:
	for width in (1, 2, 4, 8):
		if worst_bytes <= width:
			return width
	return 8


def _find_unbounded_regions(resolved: ResolvedSchema) -> list[Suggestion]:
	"""Nothing bounds this, so nothing can allocate for it."""
	found = []

	for struct in resolved.structs.values():
		for entry in _members(struct):
			placement = entry.placement
			if placement.size_max_bits is not None:
				continue

			# The remedy has to be something the compiler implements, which
			# `[size = N]` is not: it is in the parser's closed vocabulary and
			# read by nothing, so a reader who took this advice got a schema
			# that compiled, changed nothing, and produced the same suggestion
			# again on the next run. 26.36 is the same defect and was fixed
			# there for one construct rather than as a rule.
			#
			# What reaches this branch with no driver is an unbounded scan,
			# and what bounds a scan is `max N` -- the cap in the `until`
			# clause that `example/smtp` has been carrying since it was
			# written.
			driver = placement.sized_by
			if driver == "remaining":
				where = ("bound the enclosing frame, or size this from a length "
				         "field instead of `remaining`")
			elif driver:
				where = f"give `{driver}` a `[max = N]`"
			elif placement.delimiters:
				where = ("cap the scan with `max N` after the `until` clause, "
				         "so a frame that never terminates stops somewhere")
			elif placement.type_name in resolved.structs:
				# The `else` below was the same defect the comment above
				# describes, reached by a different route: told to "give this
				# member a bound", a reader writes `[max = N]` on a
				# struct-typed member, and it parsed, resolved, moved no axis
				# and drew this very suggestion again. The compiler refuses
				# that attribute now, so the advice has to name the thing that
				# does bound it, which is inside the type.
				where = (f"bound the region inside `{placement.type_name}`, "
				         f"which is what leaves this member unbounded")
			elif placement.kind == "variant":
				where = _unbounded_arms(struct, placement)
			elif placement.kind in ("coded", "sealed"):
				where = "bound what the region holds"
			elif placement.size_expr:
				where = (f"its length is `{placement.size_shown}`, which "
				         f"nothing bounds; size it from a field with a "
				         f"`[max = N]`")
			elif placement.kind == "tlv":
				where = ("hold it in a struct whose frame a length field with "
				         "a `[max = N]` decides, instead of to the end of this "
				         "one")
			else:
				where = "give this member a bound the compiler can read"

			# The struct is allocatable when the LAST of these is bounded, so
			# each of several promising it is a promise only one can keep.
			others = [f"`{held.placement.name}`" for held in _members(struct)
			          if held.placement.size_max_bits is None
			          and held is not entry]
			yields = "a worst-case extent, so the struct becomes statically " \
			         "allocatable"
			if others:
				yields = (f"a worst-case extent for this member; the struct is "
				          f"statically allocatable once {' and '.join(others)} "
				          f"{_verb(len(others), 'has', 'have')} one too")

			found.append(Suggestion(
				rule    = "bound-unbounded",
				subject = placement.path,
				span    = placement.span,
				summary = "put an upper bound on this region",
				detail  = (f"its size is Unbounded, so no caller can size a buffer "
				           f"for the struct that holds it; {where}"),
				cost    = Cost(unknown=True,
				               basis="the bound is the cost, and it is unchosen"),
				yields  = yields,
				rank    = 2,
				weight  = 1,
			))

	return found


def _unbounded_arms(struct: ResolvedStruct, placement: Placement) -> str:
	"""Which arms leave a variant with no largest size. The variant itself
	takes no `[max]`, so an author told to bound it had nowhere to write one."""
	by_path = {entry.placement.path: entry.placement
	           for entry in struct.entries}
	named   = []
	for arm in placement.arm_cases:
		if arm.opaque:
			named.append("`default: opaque`")
			continue
		held = None if arm.member is None else by_path.get(arm.member)
		if held is not None and held.size_max_bits is None:
			named.append(f"`{held.name}`")
	return (f"bound {' and '.join(named) or 'its arms'}, or state the "
	        f"variant's own size, `variant {placement.name}[length] switch "
	        f"...`, from a field with a `[max = N]`")


def _find_variant_equalization(resolved: ResolvedSchema) -> list[Suggestion]:
	"""Pad the arms to the largest and the members behind stop moving.

	Offered only where `[equalize]` does that. It needs a largest arm, so a
	variant with an unbounded one is refused it; and a variant that states
	its own size (26.1040) is as long as that says whatever its arms are
	padded to.

	Priced from the least each arm takes, not from the most: a frame pays
	from what it holds, and the arms of `example/fat`'s table differ by three
	bytes at their largest while an empty one pays four gigabytes (26.1743).
	"""
	found = []

	for struct in resolved.structs.values():
		for entry in _members(struct):
			placement = entry.placement
			sizes     = placement.arm_sizes
			least     = placement.arm_minimums
			if len({*least, *(size for _, size in sizes)}) <= 1:
				continue
			if placement.size_max_bits is None or placement.size_expr \
					or _is_padding(struct, placement):
				continue
			# A variant the frame's length selects (26.1125) is told apart
			# BY its arms' sizes: padding them equal would leave nothing to
			# select on, and the layout refuses it.
			if placement.discriminant == "remaining":
				continue

			largest = max(size for _, size in sizes)
			worst   = (largest - min(least)) // BITS_PER_BYTE
			average = (sum(2 * largest - size - low
			               for (_, size), low in zip(sizes, least))
			           // (2 * len(sizes) * BITS_PER_BYTE))

			behind, encloses = _behind(struct, placement)

			found.append(Suggestion(
				rule    = "equalize-variant-arms",
				subject = placement.path,
				span    = placement.span,
				summary = "pad every arm to the size of the largest",
				detail  = ("the arms differ, so the extent depends on the "
				           f"discriminant: {_arms(sizes, least)}"),
				cost    = Cost(typical=average, worst=worst,
				               basis="padding to the largest arm, from the "
				                     "middle of each arm's range and from the "
				                     "smallest"),
				yields  = _pinned_yield(struct, behind, encloses,
				                        "the variant"),
				rank    = 4,
				# What it buys, not what it costs. `weight` orders the
				# catalogue and this rule handed it the padding, so the most
				# expensive equalization in a schema sorted above the
				# cheapest -- and `example/netlink`, whose `default: opaque`
				# arm prices at four gigabytes, sorted above every genuinely
				# useful suggestion in the file.
				weight  = behind + (1 if encloses else 0),
			))

	return found


def _arms(sizes: tuple[tuple[str, int], ...], least: tuple[int, ...]) -> str:
	return ", ".join(
		f"`{name}` {size // BITS_PER_BYTE}" if low == size
		else f"`{name}` {low // BITS_PER_BYTE} to {size // BITS_PER_BYTE}"
		for (name, size), low in zip(sizes, least)) + " bytes"


def _behind(struct: ResolvedStruct,
		placement: Placement) -> tuple[int, bool]:
	"""How many of the struct's own members gain from pinning this one's
	extent, and whether pinning it pins the whole struct's.

	The second is not implied by the first. A variant that is the last member
	has nothing behind it and equalizing it still buys something -- it is what
	makes `example/dnsname`'s `label` a fixed 64 bytes -- but only when every
	other member of the struct is already fixed. Measured rather than promised.

	The first is measured too, and was not: it counted every member that
	followed. See `_gainers_behind` for what that cost.
	"""
	members = own_entries(struct)
	index   = next((i for i, held in enumerate(members)
	                if held.placement.path == placement.path), None)
	if index is None:
		return 0, False

	others   = [held.placement for i, held in enumerate(members) if i != index]
	# A run or a struct a version brings is absent from an older message, so
	# no pinning makes the struct one size (26.1792).
	encloses = all(held.size_max_bits == held.size_bits
	               and held.size_bits is not None for held in others) \
		and not any(held.placement.since is not None
		            and (held.placement.scalar is None
		                 or held.placement.array_count is not None
		                 or not held.placement.is_fixed_size)
		            for held in members)
	return len(_gainers_behind(struct, index)), encloses


def _pinned_yield(struct: ResolvedStruct, behind: int, encloses: bool,
		noun: str) -> str:
	"""What pinning an extent actually returns, in the order it is worth
	having.

	Shared by the two rules that pin one, because the answer does not depend
	on which construct was pinned -- only on what sits behind it. The varint
	rule had its own answer, "every member behind it keeps its static offset",
	which named no number, degraded to nothing when there was no member behind
	it, and went unmeasured because it named nothing a test could count.
	"""
	gains = []
	if behind:
		gains.append(f"{_count(behind, 'member')} after {noun} "
		             f"{_verb(behind, 'keeps', 'keep')} absolute offsets")
	if encloses:
		gains.append(f"`{struct.name}` itself becomes a fixed size")
	if not gains:
		return f"a fixed extent for {noun}, and nothing else in this struct"

	return "a fixed extent, so " + ", and ".join(gains)


def _find_alignment_holes(resolved: ResolvedSchema) -> list[Suggestion]:
	"""An unaligned member with padding already in the struct.

	Free when it is possible at all: the bytes are already being spent, and
	reordering only decides which member sits on the boundary.
	"""
	found = []

	for struct in resolved.structs.values():
		members = _members(struct)
		padding = sum(entry.placement.size_bits for entry in members
		              if entry.placement.kind == "reserved") // BITS_PER_BYTE
		if not padding:
			continue

		for entry in members:
			placement = entry.placement
			scalar    = placement.scalar
			# Triggered off the weakening the lattice already recorded rather
			# than by recomputing the alignment: `Aligned(1)` is a weakened
			# align axis even though its base is not `Unaligned`, and the rule
			# that noticed is the one that knows.
			misaligned = any(weakening.rule.name == "unaligned-multi-byte-scalar"
			                 for weakening in entry.weakenings)
			if scalar is None or scalar.is_bit_packed or not misaligned:
				continue
			if placement.kind != "field" or placement.offset_bits is None:
				continue

			# ...and the padding has to be enough to reach the boundary. The
			# rule fired on "some padding exists somewhere", which for a
			# `u32` one byte into a struct with one reserved byte suggests a
			# reordering that lands it at two -- still unaligned, and there
			# is nothing else to move. Invariant 64: this is advice checked
			# by taking it.
			width = scalar.bits // BITS_PER_BYTE
			at    = placement.offset_bits // BITS_PER_BYTE
			if (width - at % width) % width > padding:
				continue

			# What alignment buys depends on whether the value is the
			# memory. A `ValueConverted` field -- a big-endian scalar read on
			# a little-endian host, say -- cannot be pointed at, and every
			# access is a read-swap-write whichever boundary it sits on, so
			# the offset decides much less than it appears to. Saying so is
			# the same fix as the recomputation price above: the suggestion
			# is not wrong, its condition was invisible, and a reader who
			# does not know it pays reserved bytes for a gain the repr column
			# already ruled out (suggestion/fuzznet.md).
			#
			# `repr` alone cannot say it: an unaligned scalar is
			# ValueConverted *because* it is unaligned, so keying on that
			# would attach the caveat to every finding this rule makes,
			# including the little-endian ones where the reorder does buy
			# the access. Measured before the fix -- it fired on both. What
			# distinguishes the case is the declared byte order.
			swapped = (scalar.bits > BITS_PER_BYTE
			           and placement.endian is ast.Endian.BIG)
			bought = ("an aligned access, which faults on some targets and "
			          "is split on others when it is not")
			if swapped:
				bought += (" -- though on a little-endian host this "
				           "big-endian field is read through a swap whatever "
				           "the offset, so the value is never the memory and "
				           "alignment buys much less than it appears to; "
				           "check the `repr` column before spending bytes "
				           "on it")

			found.append(Suggestion(
				rule    = "fill-alignment-holes",
				subject = placement.path,
				span    = placement.span,
				summary = "reorder to put this on its natural boundary",
				detail  = (f"it is a {scalar.bits}-bit scalar at an unaligned "
				           f"offset, and the struct already spends "
				           f"{_bytes(padding)} on reserved padding"),
				cost    = Cost(basis="the padding bytes are already spent, but "
				               "a peer already speaking this format reads the "
				               "old order"),
				yields  = bought,
				rank    = 6,
				weight  = scalar.bits // BITS_PER_BYTE,
			))

	return found


def _find_scattered_coverage(resolved: ResolvedSchema) -> list[Suggestion]:
	"""Regions under one tag that are not contiguous.

	Section 14 pays for coverage per range. Two ranges under one tag mean the
	algorithm runs twice, and the generated code cannot even hand out a single
	covered span for it.
	"""
	found = []

	for struct in resolved.structs.values():
		# Region placements, which `_members` leaves out: an `authenticated`
		# block names bytes its members already account for, so it is not part
		# of the layout partition -- but it is exactly what coverage names.
		regions = [entry for entry in struct.entries
		           if entry.placement.kind in ("authenticated", "sealed")]

		for entry in _members(struct):
			placement = entry.placement
			if placement.kind not in ("tag", "checksum") or len(placement.tag_covers) < 2:
				continue

			# `regions_covered_by`, not a fourth hand-rolled scope
			# check. `tag_covers` holds bare names, and a struct that
			# declares `authenticated a` and `b` while also holding two
			# members whose type declares its own `a` and `b` has six
			# placements answering to two names.
			#
			# Here the cost was a FALSE SUGGESTION rather than a wrong
			# number: the six are spread across three structs and so are
			# never contiguous, so the tag was told to group regions
			# that were already adjacent -- advice that would have the
			# reader restructure a correct schema (26.526, 26.534).
			wanted  = {held.path for held
			           in regions_covered_by(
			               (entry.placement for entry in struct.entries),
			               placement)}
			covered = [held for held in regions
			           if held.placement.path in wanted]
			if len(covered) < 2 or _is_contiguous(covered):
				continue

			found.append(Suggestion(
				rule    = "group-covered-regions",
				subject = placement.path,
				span    = placement.span,
				summary = "make the regions this covers contiguous",
				detail  = (f"it covers {len(placement.tag_covers)} regions with "
				           "other members between them, so the coverage is not "
				           "one range"),
				cost    = Cost(basis="moving members, not adding them"),
				yields  = "one range to authenticate instead of several, and a "
				          "covered-span accessor the backend can emit",
				rank    = 7,
				weight  = len(placement.tag_covers),
			))

	return found


#: Below this a tag or a nonce is worth a sentence. Eight bytes is the tag
#: OSCORE truncates to and the nonce DTLS carries, both considered choices, so
#: neither is told to grow. Under it the arithmetic starts to reach a real
#: attacker or a real session, whatever the primitive behind it.
SHORT_BYTES = 8


def _powers(bytes_wide: int) -> str:
	"""A count of values, where 2^8 reads better as 256."""
	bits = bytes_wide * BITS_PER_BYTE
	return f"{1 << bits}" if bits <= 16 else f"2^{bits}"


def _find_short_tags(resolved: ResolvedSchema) -> list[Suggestion]:
	"""A tag short enough to guess, said by nobody to be short on purpose.

	A codec that names the width has decided it, and `[truncated]` is how a
	schema says a narrow tag is meant (0038), so what is left is the tag that
	nothing speaks for. `tag u8[1]` passes one forgery in 256, and the catalogue
	used to call that the strongest form it knew (26.878).
	"""
	found = []

	for struct in resolved.structs.values():
		for entry in _members(struct):
			placement = entry.placement
			wide = _worst_bytes(placement)
			if (placement.kind != "tag" or wide is None
					or wide >= SHORT_BYTES or placement.tag_codec
					or any(attr.name == "truncated"
					       for attr in placement.attrs)
					or any(region.sealed_tag_bytes is not None
					       for region in regions_covered_by(
					           (held.placement for held in struct.entries),
					           placement))):
				continue

			found.append(Suggestion(
				rule    = "widen-a-short-tag",
				subject = placement.path,
				span    = placement.span,
				summary = f"widen this {wide}-byte tag to {SHORT_BYTES} bytes, "
				          "or mark it `[truncated]`",
				detail  = (f"a guessed tag passes once in {_powers(wide)} tries, "
				           "and no codec size or `[truncated]` says that is meant"),
				cost    = Cost(typical=SHORT_BYTES - wide,
				               worst=SHORT_BYTES - wide,
				               basis="on every message, and the codec has to "
				                     "produce that many"),
				yields  = f"a guessed tag passes once in {_powers(SHORT_BYTES)} tries",
				rank    = 11,
				weight  = SHORT_BYTES - wide,
			))

	return found


def _find_short_nonces(resolved: ResolvedSchema) -> list[Suggestion]:
	"""A nonce that runs out, under a codec that states no width of its own.

	A codec's `nonce_bytes` decides the width and `check_codec_sizes` holds the
	field to it, so this speaks only where nothing else does. Reuse is the
	failure, and the number of messages before it is arithmetic on the field.
	"""
	found = []

	for struct in resolved.structs.values():
		for entry in struct.entries:
			sealed = entry.placement
			if (sealed.kind != "sealed" or sealed.sealed_nonce is None
					or sealed.sealed_nonce_bytes is not None):
				continue
			held = resolved.find(f"{struct.name}.{sealed.sealed_nonce}")
			material = next((one for one in struct.layout.material
			                 if one.name == sealed.sealed_nonce), None)
			wide: int | None
			if material is not None:
				wide, carried = material.size_bytes, False
				subject, span = material.path, sealed.span
			elif held is not None:
				wide, carried = (_worst_bytes(held.placement),
				                 not held.placement.parameter)
				subject, span = held.placement.path, held.placement.span
			else:
				continue
			if wide is None or wide >= SHORT_BYTES:
				continue

			grows = SHORT_BYTES - wide if carried else 0
			found.append(Suggestion(
				rule    = "widen-a-short-nonce",
				subject = subject,
				span    = span,
				summary = f"widen this {wide}-byte nonce to {SHORT_BYTES} bytes",
				detail  = (f"`{sealed.path}` repeats a nonce after "
				           f"{_powers(wide)} messages under one key, and no codec "
				           "size says that is enough"),
				cost    = Cost(typical=grows, worst=grows,
				               basis="on every message" if carried
				                     else "a `parameter` is not on the wire"),
				yields  = f"{_powers(SHORT_BYTES)} messages under one key "
				          "before a nonce repeats",
				rank    = 12,
				weight  = SHORT_BYTES - wide,
			))

	return found


#: The year a time field must reach to be left alone, as seconds since
#: 1970. Fixed rather than "a century from now", so the advice a schema
#: gets does not depend on the day it is asked; 2200 clears every 64-bit
#: count and no 32-bit count of seconds or finer.
TIME_HORIZON = 7258118400

#: Seconds from 1970 to each named epoch, on the POSIX count; `caller`
#: is absent, its clock having no date to run out at.
EPOCH_SECONDS = {"unix": 0, "ntp": -2208988800, "gps": 315964800,
                 "tai": -378691200}


def _find_expiring_times(resolved: ResolvedSchema) -> list[Suggestion]:
	"""An instant whose field runs out before `TIME_HORIZON` (26.1165).

	`[time = s, epoch = unix]` on an `i32` is the year 2038, and on NTP's
	`u32` it is 2036; both are arithmetic on the field and the unit, which
	is what a schema stating its time now gives. A clock the caller keeps
	has no date and may wrap on purpose, a duration is a span rather than
	a date, and a unit the message chooses is not known here, so all three
	are left alone.
	"""
	from datetime import datetime, timezone
	from situc.timespec import spec_of
	found = []
	env = resolved.layout.env
	for struct in resolved.structs.values():
		for entry in own_entries(struct):
			placement = entry.placement
			scalar    = placement.scalar
			if placement.kind != "field" or scalar is None \
					or scalar.is_bit_packed or scalar.is_fixed_point \
					or placement.radix is not None \
					or placement.array_count is not None \
					or scalar.bits >= 64:
				continue
			try:
				spec = spec_of(placement.attrs, env)
			except Exception:
				continue
			if spec is None or spec.kind != "time" or spec.scale \
					or spec.calendar or spec.epoch == "caller":
				continue
			if spec.epoch in EPOCH_SECONDS:
				start = EPOCH_SECONDS[spec.epoch or ""]
			else:
				start = int(datetime.strptime(spec.epoch or "",
				                              "%Y-%m-%dT%H:%M:%SZ")
				            .replace(tzinfo=timezone.utc).timestamp())
			def last_of(bits: int) -> int:
				most = (1 << (bits - 1)) - 1 if scalar.signed \
					else (1 << bits) - 1
				return start + most * spec.numerator // spec.denominator
			last = last_of(scalar.bits)
			if last >= TIME_HORIZON:
				continue
			# The narrowest whole-number width that clears the horizon:
			# `u16` days need `u32`, not 64 bits.
			bits  = next(one for one in (16, 32, 64)
			             if one > scalar.bits
			             and (last_of(one) >= TIME_HORIZON or one == 64))
			wide  = scalar.bits // BITS_PER_BYTE
			grows = 0 if placement.parameter \
				else (bits - scalar.bits) // BITS_PER_BYTE
			when  = datetime.fromtimestamp(last, timezone.utc) \
				.strftime("%Y-%m-%dT%H:%M:%SZ")
			kind  = f"{'i' if scalar.signed else 'u'}{bits}"
			found.append(Suggestion(
				rule    = "widen-a-time-that-runs-out",
				subject = placement.path,
				span    = placement.span,
				summary = f"widen this {wide}-byte time to {kind}",
				detail  = (f"`{placement.path}` counts {spec.unit()} from "
				           f"{spec.epoch} in {scalar.bits} "
				           f"{'signed ' if scalar.signed else ''}bits, and "
				           f"its last instant is {when}"),
				cost    = Cost(typical=grows, worst=grows,
				               basis="on every message" if grows
				                     else "a `parameter` is not on the wire"),
				yields  = f"{spec.unit()} from {spec.epoch} in {kind}, past "
				          "the year 2200",
				rank    = 14,
				weight  = TIME_HORIZON - last,
			))
	return found


def _find_unnamed_nonces(resolved: ResolvedSchema) -> list[Suggestion]:
	"""A codec that takes a nonce, over a region that names none.

	An omission and an out-of-band nonce are the same text here, and nothing
	checks a nonce nobody named: not its width, not that it is read before the
	region. Not refused, because a nonce derived by the caller is real -- TLS
	1.3 builds its own -- and a twelve-byte one has no other spelling (26.470).
	"""
	found = []

	for struct in resolved.structs.values():
		for entry in struct.entries:
			sealed = entry.placement
			wide   = sealed.sealed_nonce_bytes
			if sealed.kind != "sealed" or wide is None \
					or sealed.sealed_nonce is not None:
				continue

			found.append(Suggestion(
				rule    = "name-the-nonce",
				subject = sealed.path,
				span    = sealed.span,
				summary = "name this region's nonce",
				detail  = (f"its codec takes a {wide}-byte nonce and "
				           "`nonce =` names none, so an omission and a nonce "
				           "the caller derives are the same text"),
				cost    = Cost(typical=wide, worst=wide,
				               basis="if the message carries it; none if the "
				                     "caller supplies a `parameter`, which stops "
				                     "at 8 bytes"),
				yields  = "the width held to the codec, the ordering checked, and "
				          "the nonce in the wire signature",
				rank    = 13,
				weight  = wide,
			))

	return found


def _is_contiguous(entries: list[Resolved]) -> bool:
	ordered = sorted(entries, key=lambda entry: entry.placement.offset_bits or 0)
	for earlier, later in zip(ordered, ordered[1:]):
		if (earlier.placement.offset_bits is None
				or later.placement.offset_bits is None):
			return False
		if earlier.placement.offset_bits + earlier.placement.size_bits \
				!= later.placement.offset_bits:
			return False
	return True


def _find_mutable_under_coverage(resolved: ResolvedSchema) -> list[Suggestion]:
	"""Fields that would be freely writable if a tag did not cover them.

	Section 14.2's design pressure, stated as advice: a hop counter under a tag
	costs an authentication per hop, and moving it out costs nothing but the
	ordering.

	One suggestion per tag rather than one per field, because the trigger
	section 18.2 gives is *frequent* mutation and the schema does not say which
	fields those are. What the compiler can supply is the price -- how many
	bytes each write re-authenticates, and which fields would be candidates --
	and leave the choice of which are hot to the person who knows.

	A field inside a sealed region is not a candidate: moving it out means
	taking it out of the seal, which is a different decision entirely.
	"""
	found = []

	for struct in resolved.structs.values():
		for tag in _members(struct):
			if tag.placement.kind not in ("tag", "checksum"):
				continue

			candidates = [entry for entry in struct.entries
			              if tag.placement.path[len(struct.name) + 1:]
			                  in entry.placement.covered_by
			              and entry.placement.kind == "field"
			              and entry.placement.scalar is not None
			              and entry.placement.sealed_by is None
			              and entry.vector.get(Axis.MUTATE).base == "InPlaceFixed"]
			if not candidates:
				continue

			extent = _covered_bytes(struct, tag.placement)
			listed = ", ".join(f"`{entry.placement.name}`" for entry in candidates[:5])
			if len(candidates) > 5:
				listed += f", and {len(candidates) - 5} more"

			found.append(Suggestion(
				rule    = "uncover-mutable-field",
				subject = tag.placement.path,
				span    = tag.placement.span,
				summary = "move the fields you rewrite often out of this coverage",
				# The cost is per *write*, which assumes the frame is
				# mutated after it is built. A frame assembled once and sent
				# writes every covered field before the tag exists and pays
				# one recomputation between them, not one each -- so this
				# suggestion is conditional, and the condition was invisible
				# until a consumer read it as unconditional and said so
				# (suggestion/fuzznet.md). A ranked, costed suggestion whose
				# cost model does not match the usage is the shape of a gate
				# that cannot model what it checks: the reader who knows
				# enough ignores it, and the reader who does not obeys it.
				detail  = (f"{_count(len(candidates), 'covered field')} "
				           f"{_verb(len(candidates), 'is', 'are')} writable in "
				           f"place -- {listed} -- and each write costs a "
				           f"recomputation over {extent} bytes, where the "
				           f"frame is rewritten after it is built. A frame "
				           f"built once and sent pays one recomputation "
				           f"between them, and this suggestion is worth "
				           f"little to it"),
				cost    = Cost(basis="moving a member, not adding one"),
				yields  = ("writes that invalidate no tag, which is why real "
				           "protocols keep routing and hop fields outside "
				           "coverage"),
				rank    = 8,
				weight  = extent * len(candidates),
			))

	return found


def _covered_bytes(struct: ResolvedStruct, tag: Placement) -> int:
	"""Worst-case extent a tag authenticates, which is what a write recomputes.

	Scoped to the tag's OWNER, because `tag_covers` holds bare region
	names and a bare name is not unique. A struct holding two members
	that each carry an `authenticated body` has two placements called
	`body`, so summing every match credited each tag with its sibling's
	region as well and the number grew with the number of siblings
	(26.526).

	This is the `(owner, region name)` key `layout` adopted at 26.519 and
	`pack._region_owners` at 26.525, and the interesting part is where
	the gap was: the candidate list ten lines above already asks
	`covered_by`, which those passes qualified. The extent in the same
	function still asked by name.
	"""
	return sum(
		(held.size_max_bits or held.size_bits) // BITS_PER_BYTE
		for held in regions_covered_by(
		    (entry.placement for entry in struct.entries), tag))


def _find_tlv_to_positional(resolved: ResolvedSchema) -> list[Suggestion]:
	"""A TLV region: O(n) lookup, and no addressing at all."""
	found = []

	for struct in resolved.structs.values():
		for entry in _members(struct):
			placement = entry.placement
			if placement.kind != "tlv":
				continue

			found.append(Suggestion(
				rule    = "tlv-to-positional",
				subject = placement.path,
				span    = placement.span,
				summary = "lift the tags you always send into positional fields",
				detail  = ("every item is found by walking from the start, so "
				           "lookup is O(n) and nothing inside has an address"),
				cost    = Cost(basis="the bytes of the fields lifted out, which "
				               "the region was spending on tags and lengths "
				               "anyway"),
				yields  = "O(1) access and static offsets for the tags that are "
				          "always present; the rest can stay in the region",
				rank    = 9,
				weight  = 1,
			))

	return found


def _find_driven_lengths(resolved: ResolvedSchema) -> list[Suggestion]:
	"""A member whose length a field earlier in the same frame decides.

	The propagation table's `bounded-size` row already states the remedy --
	pin the length with `[must_eq = N]` -- and this is that remedy costed.

	It is the complement of `move-dynamic-to-tail` rather than a second
	spelling of it, which is why both firing on one member is right. Moving
	the member is free and changes the order on the wire; pinning it costs
	padding and keeps the order. A format already deployed can take only the
	second, and it is the one the reader with no choice about the layout
	needs.

	**Two branches, because half the population has no number to pin to.**
	Where the driving field carries a declared `[max = N]`, N is a number
	somebody chose and pinning at it is priced exactly: a frame already
	carrying the maximum pays nothing and the shortest frame pays the whole
	difference, which is how `varint-to-fixed` prices over a stated range.
	Where it does not, the member's worst case is the driver's entire type
	range -- 29 of the corpus's 50 driven members, and `sqlite`'s
	`table_leaf_cell.payload` prices at 18 exabytes -- so the first change
	is a bound on the driver and the pin comes after. Naming `[must_eq =
	2147483647]` for a PNG chunk was 26.163's defect in its other form:
	a rule that hands over a number the compiler accepts and nobody can use.

	Only where the driver is a FIELD of the same frame. `sized_by` also names
	a `parameter`, whose value is the caller's and which `[must_eq]` cannot
	reach, and the word `remaining`, which is the frame's own length and not
	a member at all -- 6 of the corpus's 56 driven members are one of those
	two, and advising `must_eq` on either would be advice nobody can take.
	"""
	found = []

	for struct in resolved.structs.values():
		by_path = {entry.placement.path: entry.placement
		           for entry in struct.entries}
		for entry in _members(struct):
			placement = entry.placement
			if placement.sized_by is None:
				continue
			if placement.size_max_bits is None:
				continue		# bound-unbounded's, not this rule's
			if placement.size_max_bits == placement.size_bits:
				continue

			# `sized_by` is spelled relative to the struct, and a driver in a
			# nested member is spelled with the dots -- `hdr.length`.
			driver = by_path.get(f"{struct.name}.{placement.sized_by}")
			if driver is None or driver.parameter or driver.kind != "field":
				continue

			slack            = ((placement.size_max_bits - placement.size_bits)
			                    // BITS_PER_BYTE)
			longest          = _worst_bytes(placement)
			declared         = any(attr.name == "max" for attr in driver.attrs)
			behind, encloses = _behind(struct, placement)

			# Whether anything follows it AT ALL, which is not `behind`:
			# that counts the members a pin would return to absolute
			# offsets, and stops at the next variable-length one. "Writing a
			# different length moves every member after this one" was said
			# unconditionally and is false where this member is last -- the
			# third clause in this file written while looking at the case
			# that motivated it and asserted of the class (26.828). What a
			# different length moves then is the struct's own extent.
			members = _members(struct)
			index   = next((i for i, held in enumerate(members)
			                if held.placement.path == placement.path), None)
			follow  = 0 if index is None else len(members) - index - 1

			shared  = (f"the extent is whatever `{placement.sized_by}` says, "
			           f"so it is a range and not a number, and writing a "
			           + (f"different length moves the "
			              f"{_count(follow, 'member')} after it"
			              if follow else
			              f"different length changes `{struct.name}`'s own "
			              f"extent, nothing following it here"))

			if declared:
				summary = (f"pin `{placement.sized_by}` with "
				           f"`[must_eq = {longest}]`")
				detail  = shared
				cost    = Cost(typical=0, worst=slack,
				               basis="padding every frame out to the pinned "
				                     "length; a frame already carrying the "
				                     "maximum pays nothing")
			else:
				summary = (f"bound `{placement.sized_by}` with `[max = N]`, "
				           f"then pin it")
				# "a number no caller can allocate" was the first wording
				# and it is false at 255, which a `u8` length gives: the
				# clause was written looking at sqlite's 2^64 and ipv4's
				# 2^32 and read as true because nothing smaller was in
				# front of it. What holds at every width is where the
				# number CAME FROM, which is also the argument.
				detail  = (f"{shared}. Nothing bounds `{placement.sized_by}` "
				           f"but its own width, so the worst case this member "
				           f"reports is {_count(slack, 'byte')} -- the range "
				           f"of the length field's type rather than a number "
				           f"anybody chose")
				cost    = Cost(unknown=True,
				               basis="the bound chosen for "
				                     f"`{placement.sized_by}`, and then the "
				                     "padding out to it")

			found.append(Suggestion(
				rule    = "pin-a-driven-length",
				subject = placement.path,
				span    = placement.span,
				summary = summary,
				detail  = detail,
				cost    = cost,
				yields  = _pinned_yield(struct, behind, encloses,
				                        f"`{placement.name}`"),
				rank    = 3,
				# A declared bound outranks an unchosen one at equal reach:
				# the first is advice somebody can take today.
				weight  = behind * 4 + (2 if encloses else 0) + (1 if declared else 0),
			))

	return found


def _find_uncounted_runs(resolved: ResolvedSchema) -> list[Suggestion]:
	"""A `while` run of fixed-size elements, which a count would address.

	How many elements there are is in neither the schema nor the data: it is
	whichever one first fails the condition, so element N is reached by
	reading the N-1 before it. A count field ahead of the run says the number
	outright, and where every element is the same width that is enough to
	multiply -- `access` returns to `Random`.

	**Only where the element is fixed-size, and that is the whole rule.**
	26.822 priced this row off three `caused by:` clauses and counted all
	three as the population; re-measured here over the corpus there are eight
	`while` runs and only two have a fixed-size element. For the other six a
	count says how many elements there are and still nothing about where any
	of them is, because each element's own length decides where the next
	begins -- so the access axis does not move and the suggestion would be
	advice that buys nothing it claims. `while (...) max N`, which the
	propagation row names first, is what those have, and an uncapped one is
	already `bound-unbounded`'s.

	The count's width comes from the declared cap. Without one there is no
	bound on the number of elements and so none on the field that would
	carry it, which is `Cost.unknown`'s own case: a cost that depends on a
	number the schema does not state.
	"""
	found = []

	for struct in resolved.structs.values():
		for entry in _members(struct):
			placement = entry.placement
			if placement.repeat_while is None:
				continue

			# The stride, and it is the only guard. A second one asking the
			# element struct's `is_fixed_size` was redundant -- measured over
			# the corpus, `element_bits` is set for no variable-length
			# element -- and a sabotage that removed it left every test
			# green, which is the tell that two predicates were answering
			# one question. It also excluded a run over a SCALAR element,
			# which has no struct to ask and a stride all the same.
			stride = placement.element_bits
			if stride is None:
				continue

			cap    = placement.repeat_cap
			width  = None if cap is None else (1 if cap <= 0xFF else 2)
			spelt  = "u8" if width == 1 else "u16"
			behind, encloses = _behind(struct, placement)
			found.append(Suggestion(
				rule    = "count-a-while-run",
				subject = placement.path,
				span    = placement.span,
				summary = ("state the element count ahead of the run"
				           if width is None else
				           f"state the element count ahead of the run, in a "
				           f"`{spelt}`"),
				detail  = (f"the run ends after the element failing "
				           f"`{placement.repeat_while}`, so element N is "
				           f"reached by reading the N-1 before it; every "
				           f"element is {stride // BITS_PER_BYTE} bytes, so a "
				           f"count is all that is missing"),
				cost    = (Cost(unknown=True,
				                basis="a count field, whose width needs a "
				                      "bound on the element count that the "
				                      "run does not declare")
				           if width is None else
				           Cost(typical=width, worst=width,
				                basis="a count field ahead of the run")),
				yields  = (f"`Random` access -- element N at "
				           f"{stride // BITS_PER_BYTE} bytes times N from the "
				           f"run's base, read without walking"),
				rank    = 5,
				weight  = cap or 1,
			))

	return found


def _find_packed_bit_runs(resolved: ResolvedSchema) -> list[Suggestion]:
	"""Bit-packed fields sharing a byte, any one of which a byte would free.

	Writing a bit-packed field is a read-modify-write of the byte it lives
	in, and reading it is a shift and a mask; a field with a whole byte to
	itself is written atomically, has a byte address, and is the memory
	rather than a value decoded out of it.

	One suggestion per packed run rather than one per field, which is the
	judgement 18.2 already made for `uncover-mutable-field` and the same
	one: the fields in a run share a resource, so the costs do not add --
	lifting one out of a byte of eight flags costs a byte, and lifting all
	eight costs seven, not eight -- and the schema does not say which of
	them is written on a hot path. So the compiler prices the lift and lists
	the candidates, and whoever knows which field is hot chooses.

	`typical` and `worst` bracket that choice rather than two frames: the
	change costs the same in every frame, and what varies is which field is
	lifted. The cheapest is sometimes free -- lifting a field that is itself
	a whole byte wide but not on a byte boundary leaves the rest of the run
	one byte shorter, so the run gives back exactly what the field takes.

	A `reserved` run of bits is not a candidate. Nothing writes it, so an
	atomic write to it is not worth a byte.

	Nor is a register reached by transactions wider than a byte. What a
	byte of its own buys is a byte the bus can write alone, and a register
	whose `access_width` is 32 offers no such write: the field, whole byte
	or not, is still written by a read-modify-write of the word, and the
	"atomic write, a byte address" this promised was false. Every one of
	the 465 suggestions on an imported STM32F103 said it (26.1267); the
	remedy that holds is the one the `in_place` blame gives, a narrower
	`access_width` where the bus allows one.
	"""
	found = []

	for struct in resolved.structs.values():
		register = struct.layout.register
		if register is not None and register.access_width > 8:
			continue
		for run in _packed_runs(_members(struct)):
			# A run of them is no one field to lift, though its bits are in
			# the bytes the others share (26.1837).
			candidates = [held for held in run if held.kind == "field"
			              and not bit_run(held)]
			if not candidates:
				continue

			total  = sum(held.size_bits for held in run)
			footprint = _whole_bytes(total)
			# `_whole_bytes` of the field too, not one byte: a `u12` lifted
			# out needs two bytes of its own, and pricing every lift at one
			# understated the wide fields -- which are exactly the ones worth
			# lifting. Found by taking the advice on `u4 a; u12 b; u4 c`,
			# where the rewrite costs nothing and the rule said it saved a
			# byte.
			lifts  = sorted(_whole_bytes(total - held.size_bits)
			                + _whole_bytes(held.size_bits) - footprint
			                for held in candidates)
			spare  = total - sum(held.size_bits for held in candidates)
			all_of = (sum(_whole_bytes(held.size_bits) for held in candidates)
			          + _whole_bytes(spare) - footprint)

			listed = ", ".join(f"`{held.name}`" for held in candidates[:5])
			if len(candidates) > 5:
				listed += f", and {len(candidates) - 5} more"
			# Every one of them, not the first. `u4 a; u12 b; u12 c; u4 d`
			# straddles twice -- `b` across byte 1 and `c` across byte 3 --
			# and naming one left a true sentence that undersold the run.
			# No corpus schema has two today, which is why reading the
			# message found it and no test could have.
			crossing = [held.name for held in candidates
			            if held.bit_position is not None
			            and held.bit_position.straddles]
			crossed  = ", ".join(f"`{name}`" for name in crossing)

			found.append(Suggestion(
				rule    = "widen-bit-field",
				# The first CANDIDATE, not the first member of the run. A run
				# that opens with `reserved u3` named the reserved bits as the
				# subject of advice about the three fields beside them, and
				# nothing writes reserved bits.
				subject = candidates[0].path,
				span    = candidates[0].span,
				# The propagation row's own words -- "widen the field to a
				# whole number of bytes" -- because a `u12` does not widen to
				# a byte and the catalog must not say a thing the blame chain
				# beside it contradicts.
				summary = ("widen the field you write often to a whole "
				           "number of bytes"),
				detail  = (f"{_count(len(candidates), 'field')} "
				           f"{_verb(len(candidates), 'shares', 'share')} "
				           f"{_count(footprint, 'byte')} -- {listed} -- and "
				           f"every write is a read-modify-write of the byte "
				           f"{_verb(len(candidates), 'it sits', 'they sit')} "
				           f"in"
				           + (f"; {crossed} "
				              f"{_verb(len(crossing), 'crosses', 'cross')} a "
				              f"byte boundary, so "
				              f"{_verb(len(crossing), 'its write touches', 'their writes touch')}"
				              f" two"
				              if crossing else "")
				           + f". Lifting all {len(candidates)} costs "
				           + _bytes(all_of)),
				# The two numbers bracket which field is lifted rather than
				# two frames: the change costs the same in every frame, and a
				# field whose width is already a whole number of bytes gives
				# the run back exactly what it takes.
				cost    = Cost(typical=lifts[0], worst=lifts[-1],
				               basis="whole bytes for the field lifted out of "
				                     "the packed run, cheapest for a field "
				                     "already a whole number of bytes wide"),
				yields  = ("an atomic write, a byte address, and a value read "
				           "without a shift and a mask, for the field lifted"),
				rank    = 10,
				weight  = footprint * len(candidates),
			))

	return found


def _packed_runs(members: list[Resolved]) -> list[list[Placement]]:
	"""The struct's bit-packed members, grouped into the runs that share bytes.

	A run is a maximal stretch of consecutive bit-packed members, which is
	the grouping and not an approximation of it: a packed run starts on a
	byte boundary, so anything that is not bit-packed between two of them
	ends the first and begins the second. A run the message counts is whole
	bytes and shares none (26.1837).
	"""
	runs: list[list[Placement]] = []
	current: list[Placement]    = []

	for entry in members:
		placement = entry.placement
		if placement.scalar is not None and placement.scalar.is_bit_packed \
				and not (bit_run(placement) and placement.array_count is None):
			current.append(placement)
			continue
		if current:
			runs.append(current)
			current = []

	if current:
		runs.append(current)
	return runs


def _whole_bytes(bits: int) -> int:
	"""Bits rounded up to the bytes they occupy."""
	return (bits + BITS_PER_BYTE - 1) // BITS_PER_BYTE

# Ordered by yield, which is what 18.2's table is ordered by and what `rank`
# carries. The three rows added at 26.824 are interleaved rather than
# appended: `pin-a-driven-length` pins an extent exactly as the two rows above
# it do and fires on fifty corpus members where the varint rule fires on ten,
# so putting it last would have said the opposite of what it is worth.
#: Write-to-act modes, and the two that act on a written zero.
_ACTIONS  = (ast.AccessMode.W1C, ast.AccessMode.W0C, ast.AccessMode.W1S,
             ast.AccessMode.W0S)
_ON_ZEROS = (ast.AccessMode.W0C, ast.AccessMode.W0S)


def _find_flags_beside_settings(resolved: ResolvedSchema) -> list[Suggestion]:
	"""A register that cannot be read freely, holding a flag and a field
	the flag's clear or set must keep (26.1284, 26.1290).

	A clear, set or trigger writes the whole word, and a field it must
	keep -- `rw`, `reserved [preserve]` -- keeps its value only if the
	word carries it back from a read. Where reading is not free, under
	`no_rmw` or beside a field whose read does something, every such
	action writes the kept fields 0 (26.1270), and the generated
	function says so. Moving the flags into a register of their own is
	the register-design rule that removes it: SystemRDL's and every
	vendor's status-and-control split."""
	from situc.codegen import register_action

	found = []
	for struct in resolved.structs.values():
		if struct.layout.register is None \
				or register_action.reads_freely(struct):
			continue
		# Flags, not triggers (26.1290). A trigger beside its parameters is
		# a command register's go bit -- openmlx4's `flash_cmd.busy`, which
		# its own sequence writes in one word with the command -- and
		# moving it out would cost the one transaction that issues the
		# command. A flag is cleared or set on its own.
		acting = [entry.placement for entry in struct.entries
		          if entry.placement.kind == "field"
		          and entry.placement.access_mode in _ACTIONS
		          and entry.placement.on_write is ast.SideEffect.NONE]
		if not acting:
			continue
		first = acting[0]
		ones  = first.access_mode in (ast.AccessMode.W1C, ast.AccessMode.W1S)
		lost  = register_action.action(struct, first.name, ones).overwritten
		if not lost:
			continue
		flags = ", ".join(f"`{held.name}`" for held in acting)
		kept  = ", ".join(_kept_name(struct, path) for path in lost)
		found.append(Suggestion(
			rule    = "split-flags-from-settings",
			subject = struct.name,
			span    = struct.layout.span or first.span,
			summary = f"move {flags} into a register of their own",
			detail  = (f"reading `{struct.name}` is not free, so every write "
			           f"that acts on {flags} writes {kept} as 0"),
			cost    = Cost(basis="no bytes on the wire: a register-map "
			                     "change, so every driver of the device"),
			yields  = "an action that leaves every setting as it is",
			rank    = 15,
			weight  = len(lost),
		))
	return found


def _kept_name(struct: ResolvedStruct, path: str) -> str:
	"""A field by its name, a reserved run by its bits."""
	for entry in struct.entries:
		held = entry.placement
		if held.path != path:
			continue
		if held.kind == "reserved" and held.offset_bits is not None:
			low = held.offset_bits
			return (f"reserved bit {low}" if held.size_bits == 1 else
			        f"reserved bits {low}..{low + held.size_bits - 1}")
		return f"`{held.name}`"
	return f"`{path}`"


def _find_act_on_zero(resolved: ResolvedSchema) -> list[Suggestion]:
	"""A field that acts on a written zero (26.1284).

	A whole word composed from 0 -- the obvious start, and what a register
	that cannot be read freely is told to write -- clears every `w0c`
	flag and sets every `w0s` one in it. The generated `QUIET` word
	(26.1282) is the start that does not, but each caller has to know to
	use it; acting on a written one makes 0 the word that does nothing."""
	found = []
	for struct in resolved.structs.values():
		if struct.layout.register is None:
			continue
		for entry in struct.entries:
			placement = entry.placement
			mode = placement.access_mode
			if placement.kind != "field" or mode not in _ON_ZEROS:
				continue
			better = ("w1c" if mode is ast.AccessMode.W0C else "w1s")
			found.append(Suggestion(
				rule    = "act-on-a-one",
				subject = placement.path,
				span    = placement.span,
				summary = f"make this `{mode.value}` field `{better}`",
				detail  = ("a whole word composed from 0 writes it a 0, and a "
				           f"`{mode.value}` field acts on that"),
				cost    = Cost(basis="no bytes on the wire: a register-map "
				                     "change, so every driver of the device"),
				yields  = "0 is the word that does nothing to it",
				rank    = 16,
				weight  = 1,
			))
	return found


CATALOG: tuple[Rule, ...] = (
	Rule("move-dynamic-to-tail",	0,  _find_tail_reordering),
	Rule("varint-to-fixed",		1,  _find_varint_replacement),
	Rule("bound-unbounded",		2,  _find_unbounded_regions),
	Rule("pin-a-driven-length",	3,  _find_driven_lengths),
	Rule("equalize-variant-arms",	4,  _find_variant_equalization),
	Rule("count-a-while-run",	5,  _find_uncounted_runs),
	Rule("fill-alignment-holes",	6,  _find_alignment_holes),
	Rule("group-covered-regions",	7,  _find_scattered_coverage),
	Rule("uncover-mutable-field",	8,  _find_mutable_under_coverage),
	Rule("tlv-to-positional",	9,  _find_tlv_to_positional),
	Rule("widen-bit-field",		10, _find_packed_bit_runs),
	Rule("widen-a-short-tag",	11, _find_short_tags),
	Rule("widen-a-short-nonce",	12, _find_short_nonces),
	Rule("name-the-nonce",		13, _find_unnamed_nonces),
	Rule("widen-a-time-that-runs-out",	14, _find_expiring_times),
	Rule("split-flags-from-settings",	15, _find_flags_beside_settings),
	Rule("act-on-a-one",		16, _find_act_on_zero),
)


def to_dict(suggestion: Suggestion) -> dict[str, object]:
	"""Machine-readable form, so CI can gate on the catalog."""
	return {
		"rule":    suggestion.rule,
		"subject": suggestion.subject,
		"summary": suggestion.summary,
		"detail":  suggestion.detail,
		"yields":  suggestion.yields,
		"cost": {
			"typical": None if suggestion.cost.unknown else suggestion.cost.typical,
			"worst":   None if suggestion.cost.unknown else suggestion.cost.worst,
			"basis":   suggestion.cost.basis,
		},
		"line": suggestion.span.line,
	}
