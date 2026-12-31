"""Validation in one pass over a recursive struct (26.1196).

After 26.1175 a cycle's `check` probed once, but every level still measured
its children by walking their subtrees: `member` asks `held`'s extent to
place `sep`, `members` asks each `member`'s extent to step its run, and
`value` asks its arm's extent to see that it fits. Each walk is the whole
subtree, so a document `d` levels deep is walked about `d` times over --
65% of a nested JSON validate (run 28).

A *fast* check per struct of the cycle, `situ_<s>_check_fast`, walks once.
It measures its members front to back, as the cursor extent does
(26.909), and measures each recursing member by calling that member's own
fast check, which checks it on the way and hands back where it ended. Then
it runs the struct's ordinary checks -- `check_below`'s lines, derived
rather than written again -- with every accessor that would have walked
replaced by what the measuring pass found.

It only ever ACCEPTS. Any refusal anywhere, and anything the fast pass is
not sure of (a member that would leave the frame, a run that did not end
by its own rule), answers "not OK", and the public `check` then runs
`check_below` as before for the verdict and `*which`. So the obligation is
one-sided -- fast OK implies check_below OK -- and a refused message costs
what it always did, plus the fast pass that gave up.

A cycle this cannot derive for keeps today's form whole: `derive` answers
None, and nothing is emitted. What it cannot derive is decided by reading
the lines it produced, not by listing constructs: a fast body that still
calls an accessor behind the recursion -- one that would measure the
subtree again -- is refused, so the speed is checked rather than hoped for.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from situc import traverse
from situc.codegen.c.names import c_name, ident, macro
from situc.layout import Placement

if TYPE_CHECKING:
	from situc.codegen.c.emit import Emitter
	from situc.resolve import ResolvedStruct

#: What a C function definition in the generated header looks like at its
#: first line; the body ends at the first `}` in column zero.
_DEFINITION = re.compile(r"^static inline [\w ]+?\**\b(situ\w*|\w+)\(")


def functions(text: str) -> dict[str, list[str]]:
	"""Every function the header defines, by name, as its lines."""
	found: dict[str, list[str]] = {}
	lines = text.split("\n")
	at = 0
	while at < len(lines):
		head = _DEFINITION.match(lines[at])
		if head is None or lines[at].rstrip().endswith(";"):
			at += 1
			continue
		end = at
		while end < len(lines) and lines[end] != "}":
			if lines[end].rstrip().endswith(";") and end == at:
				break
			end += 1
		if end < len(lines) and lines[end] == "}":
			found[head.group(1)] = lines[at:end + 1]
		at = end + 1
	return found


#: Marks the one slow measure a fast check may make: of an element its fast
#: check has already refused, to learn whether the run ends there or the
#: element is malformed (26.1226). Runs on a refusal only, so nothing is
#: measured twice, and `_unread` reads past it.
ON_REFUSAL = " /* only once refused: does it end the run? */"


class Refused(Exception):
	"""This struct's fast check cannot be derived; the cycle keeps its form."""


@dataclass
class _Fast:
	"""What one struct's fast check is made of while it is being built."""
	name: str
	helpers: list[str] = field(default_factory=list)
	#: A flat struct's `check` tries it first (26.1206); one that is
	#: only a parent's callee does not.
	worth: bool = True
	prototypes: list[str] = field(default_factory=list)
	body: list[str] = field(default_factory=list)


class OnePass:
	"""The fast checks of one recursion cycle, or None for the whole cycle."""

	def __init__(self, emitter: Emitter, header: str) -> None:
		self.emitter = emitter
		self.prefix  = emitter.prefix
		self.structs = emitter.resolved.structs
		self.header  = functions(header)
		self.refused = ""
		self.flat    = False
		self.ended_tail: str | None = None
		self.descended: set[str] = set()
		#: Getters made here rather than by the emitter, each by name,
		#: defined once ahead of the fast checks that call it (26.1226).
		self.made: dict[str, list[str]] = {}
		#: Structs of the flat set (26.1206) a cycle's leaf arm may be
		#: checked by, and the ones it was (26.1228).
		self.leaves: set[str] = set()
		self.leaves_used: set[str] = set()

	# -- names -----------------------------------------------------------

	def fast(self, name: str) -> str:
		return ident(self.prefix, name, "check_fast")

	def _marks(self, name: str) -> int:
		return len(self.emitter._reads(self.structs[name]))

	def call(self, name: str, view: str, span: str, depth: str,
			indent: str, into: str = "ok") -> list[str]:
		"""Lines that run `name`'s fast check over `view` into `into`."""
		count = self._marks(name)
		if count:
			return [f"{indent}{{", f"{indent}\tuint32_t inner[{count}];", "",
			        f"{indent}\t{into} = {self.fast(name)}({view}, NULL,"
			        f" 1, {span}, inner, {depth});", f"{indent}}}"]
		return [f"{indent}{into} = {self.fast(name)}({view}, NULL, 1,"
		        f" {span}, {depth});"]

	def signature(self, name: str) -> str:
		marks = ", uint32_t *marks" if self._marks(name) else ""
		return (f"static situ_err_t {self.fast(name)}(situ_view_t view,"
		        f" uint32_t *which, int narrow, uint32_t *span{marks},"
		        " uint32_t depth)")

	def deeper(self, struct: ResolvedStruct, child: str) -> str:
		"""The depth a child is checked at: one more where it is a level of
		the cycle, as `nesting` counts (26.1175)."""
		return "depth + 1u" if self.emitter._descends(struct, child) \
			else "depth"

	# -- the cycle -------------------------------------------------------

	def derive(self, cycle: list[str], below: dict[str, list[str]],
			flat: bool = False) -> dict[str, _Fast] | None:
		"""Every struct's fast check, or None if any one cannot be had.

		`flat` is a set of structs none of which recurses (26.1206): what
		a member descends into is then a struct of the set rather than one
		of a cycle, and there is no depth to keep.
		"""
		self.cycle = set(cycle)
		self.flat = flat
		built: dict[str, _Fast] = {}
		try:
			for name in cycle:
				if name not in below:
					raise Refused(f"{name} has no check_below")
				built[name] = self._struct(self.structs[name], below[name])
		except Refused as refused:
			#: Why, for a test or a reader asking why a cycle kept its form.
			self.refused = str(refused)
			return None
		return built

	def _placed_after_a_struct(self, struct: ResolvedStruct,
			own: list[Placement]) -> bool:
		"""Whether a member is placed behind one holding a struct of no one
		size, whose offset is then a measure of that struct."""
		behind_one = False
		for member in own:
			if behind_one and member.offset_bits is None:
				return True
			held = [member.type_name,
			        *(arm.type_name for _, arm in
			          traverse.arm_members(struct, member) if arm is not None)]
			behind_one = behind_one or any(
				one in self.structs
				and not self.structs[one].layout.is_fixed_size for one in held)
		return False

	def _recurses(self, struct: ResolvedStruct, member: Placement) -> bool:
		"""Whether a member is measured by a fast check of the set."""
		if not self.flat:
			return traverse.member_recurses(self.structs, struct, member)
		if member.kind == "variant":
			return any(arm is not None and arm.type_name in self.cycle
			           for _, arm in traverse.arm_members(struct, member))
		return member.type_name in self.cycle

	# -- one struct ------------------------------------------------------

	def _struct(self, struct: ResolvedStruct, below: list[str]) -> _Fast:
		emitter = self.emitter
		#: Arms outside the set the walk checked on the way (26.1223).
		self.leaf_checked: list[tuple[str, int, str]] = []
		if emitter._argument_tail(struct):
			raise Refused("a struct that takes arguments")
		own = traverse.own_members(struct)
		first = next((at for at, member in enumerate(own)
		              if self._recurses(struct, member)),
		             None)
		if self.flat:
			# What a flat walk gains is every member placed after one of no
			# one size: from there on each is read at the offset the walk
			# found rather than by measuring what is in front of it again.
			placed = next((at for at, member in enumerate(own)
			               if member.offset_bits is None
			               or not traverse.spans_a_constant(struct, member)),
			              None)
			first = min((at for at in (first, placed) if at is not None),
			            default=None)
		if first is None:
			raise Refused("nothing recurses")
		behind = own[first:]
		reads = emitter._reads(struct)
		marked = {member.path for member in behind} \
			| {member.path for member in reads}
		steps = traverse._steps_over(struct, own, marked, aligns=self.flat)
		if steps is None:
			raise Refused("no cursor walk")
		# A flat struct may end in its frame: its walk measures the rest of
		# the view, as `check` reads it. A cycle's child may not, its frame
		# being its parent's.
		if traverse.versioned_tail(self.structs, struct) is not None \
				or (traverse.ends_in_the_frame(self.structs, struct,
				                               always=True)
				    and not self.flat):
			raise Refused("a length that is the frame's or the version's")

		built = _Fast(struct.name)
		local = {member.path: c_name(emitter._local(struct, member))
		         for member in own}
		walked: list[str] = []
		used_term = False
		advanced = 0
		chosen: dict[str, dict[str, int]] = {}
		descended: set[str] = set()
		#: A flat struct's plain members the walk measured, whose span the
		#: checks below may read rather than measure again.
		measured: set[str] = set()
		for step in steps:
			if step.kind == "advance":
				advanced += step.size
				walked.extend([
					f"\tif ({step.size}u > situ_remaining_u32(view.limit, at)) {{",
					"\t\treturn SITU_ERR_BOUNDS;",
					"\t}",
					f"\tat = at + {step.size}u;"])
				continue
			member = step.member
			assert member is not None
			name = local[member.path]
			if step.kind == "align":
				# As the offset chain aligns it, to the same expression.
				unit = self.emitter._alignment(struct, member)
				if unit is None:
					raise Refused(f"{member.path} aligns by nothing")
				walked.append(f"\tat = situ_align_up_u32(at, {unit}, view.limit);")
				continue
			if step.kind == "read":
				where = "at"
				if member.skip:
					lead = ident(self.prefix, struct.name, name, "lead_from")
					where = f"situ_advance_u32(at, {lead}(view, at), view.limit)"
				walked.append(f"\to_{name} = {where};")
				if member in reads:
					walked.append(f"\tmarks[{reads.index(member)}] = o_{name};")
				continue
			if step.kind != "term":
				raise Refused(f"a {step.kind} step")
			if not self.emitter._has_length(struct, member):
				# A coded or opaque member a flat set reaches and a cycle
				# never did, plain or as a variant's arm: openmlx4's `mfa`
				# and the suite's `edges` crashed `situc build` (26.1206).
				raise Refused(f"{member.path} has no closed length")
			used_term = True
			if self._recurses(struct, member):
				descended.add(member.path)
				walked.extend(self._recursing(struct, member, name, built,
				                              chosen))
			else:
				walked.extend(self._plain(struct, member))
				if self.flat and member in behind:
					measured.add(member.path)
					walked.append(f"\te_{name} = term;")
			walked.extend([
				"\tif (term > situ_remaining_u32(view.limit, at)) {",
				"\t\treturn SITU_ERR_BOUNDS;",
				"\t}",
				"\tat = at + term;"])

		# The checks below drop every child's `check_below`, which is sound
		# only for a child this walk descended into. A variant whose arm is
		# placed elsewhere takes no bytes of its own and is no step at all,
		# so a located chain's links went unchecked (26.1196).
		# Whether `check` gains by trying this first, rather than only a
		# parent's walk by calling it: a run of the set's structs, which
		# the slow check walks for its fit, its span, its end and its
		# elements, or a member placed behind a struct that would be
		# measured again to find it. Otherwise the walk is a second scan in
		# front of the first -- SMTP's command, two delimited runs, ran at
		# 0.39 -- and one struct descended saves one walk at most, which
		# the walk's own cost ate: HPACK's `field`, a variant, ran at 0.84.
		runs = [member for member in own if member.path in descended
		        and self._is_run(struct, local[member.path])]
		built.worth = bool(runs) or self._placed_after_a_struct(struct, own)
		# Or a leaf placing many members by measure, whose check finds each
		# one's offset again: QUIC's initial packet, seven, checked 2.18
		# times faster, PES 1.8, the git pack index 1.15. Tried everywhere,
		# a leaf with three or fewer lost up to 0.40 -- CoAP, ogg's page,
		# SMTP's command -- its walk a second pass over cheap checks
		# (26.1222, Python's 26.1213 measured its own way).
		if self.flat and sum(1 for member in own
		                     if member.offset_bits is None) >= 5:
			built.worth = True
		skipped = [member.path for member in own
		           if self._recurses(struct, member)
		           and member.path not in descended]
		if skipped:
			raise Refused(f"a recursing member the walk does not reach: "
			              f"{skipped[0]}")
		fixed = sum(traverse.fixed_span_bits(member) for member in own
		            if member.located is None
		            and traverse.spans_a_constant(struct, member))
		if fixed % 8 or any(member.located is not None for member in own):
			raise Refused("bits or placed members")
		tail = fixed // 8 - advanced
		if tail < 0:
			raise Refused("the fixed bytes do not add up")
		if tail:
			walked.extend([
				f"\tif ({tail}u > situ_remaining_u32(view.limit, at)) {{",
				"\t\treturn SITU_ERR_BOUNDS;",
				"\t}",
				f"\tat = at + {tail}u;"])

		self.descended = {local[path] for path in descended}
		checks = self._checks(struct, below, behind, local, chosen, measured,
		                      built)
		head = [self.signature(struct.name), "{", "\tuint32_t at = 0u;"]
		# Written first, so that a walk reading it after a refusal reads a
		# length that stops it rather than an indeterminate one.
		opening = ["\t*span = 0u;"]
		head.extend(f"\tuint32_t o_{local[member.path]} = 0u;"
		            for member in own if member.path in marked)
		head.extend(f"\tuint32_t e_{local[member.path]} = 0u;"
		            for member in behind
		            if self._recurses(struct, member)
		            or member.path in measured)
		head.extend(f"\tuint32_t sel_{variant} = 0xFFFFFFFFu;"
		            for variant in chosen)
		if used_term:
			head.append("\tuint32_t term;")
		if any("ok = " in line for line in walked):
			head.append("\tsitu_err_t ok;")
		head.append("")
		# The probe's bound, kept by the walk that descends: a level past it
		# is one `nesting` would have counted (26.1175).
		bounds = [int(found) for line in emitter._depth_checks(struct)
		          for found in re.findall(r"_nesting\(view\) > (\d+)u", line)]
		if bounds:
			opening.extend([f"\tif (depth > {min(bounds)}u) {{",
			                "\t\treturn SITU_ERR_CONSTRAINT;", "\t}"])
		elif not self.flat:
			raise Refused("no bound to keep")
		# Before a byte is read, as `check` and the extent guard theirs: a
		# walk hands this whatever is left of the frame, nothing included,
		# and a discriminant read from an empty view is read past it.
		if struct.layout.size_bytes and struct.layout.register is None:
			opening.extend([
				f"\tif (view.limit < {macro(self.prefix, struct.name, 'SIZE_MIN')}) {{",
				"\t\treturn SITU_ERR_BOUNDS;", "\t}"])
		head.extend(opening)
		head.extend(f"\tmarks[{index}] = view.limit;"
		            for index in range(len(reads)))
		# Ending in its frame, it spans the view and not what its last run
		# reached: narrowed to that, what the frame cut was outside the
		# struct, and a parent's fast check accepted it (26.1376).
		if traverse.ends_in_the_frame(self.structs, struct, always=True):
			walked.append("\tat = view.limit;")
		body = [*head, *walked,
		        "\t*span = at;",
		        "\tif (narrow) {",
		        "\t\t(void)situ_view_sub(view, 0u, at, &view);",
		        "\t}",
		        *checks]
		if not any(re.search(r"\bdepth\b", line) for line in body[2:]
		           if not line.lstrip().startswith(("/*", "*"))):
			# A flat struct keeps no depth; the parameter is the signature
			# its callers share with a cycle's.
			body.insert(2, "\t(void)depth;")
		built.body = self._used(body)
		self._called(built)
		self._unread(struct, [*built.helpers, *built.body], behind, local)
		built.prototypes.insert(0, self.signature(struct.name) + ";")
		return built

	@staticmethod
	def _used(body: list[str]) -> list[str]:
		"""Without the locals nothing reads: a member behind the recursion
		that no check asks about is still placed, and `-Wall` refuses a
		variable that is only ever written."""
		for line in list(body):
			declared = re.fullmatch(r"\tuint32_t ((?:o|e)_\w+) = 0u;", line)
			if declared is None:
				continue
			name = declared.group(1)
			written = re.compile(rf"\t{name} = [^;]*;")
			if any(re.search(rf"\b{name}\b", one) for one in body
			       if one != line and not written.fullmatch(one)):
				continue
			body = [one for one in body
			        if one != line and not written.fullmatch(one)]
		return body

	def _plain(self, struct: ResolvedStruct, member: Placement) -> list[str]:
		"""A member that does not recurse, measured as the cursor does."""
		emitter = self.emitter
		if member.kind == "variant" and any(
				arm is not None and arm.delimiters
				for _, arm in traverse.arm_members(struct, member)):
			# A delimited run in an arm is measured by `<arm>_span`, which
			# has no `_from` -- an arm's offset is not the struct's to
			# measure -- and the length from the cursor called one: gzip's
			# optional name behind its variable extras did not compile
			# (26.1330). The ordinary check measures it.
			raise Refused(f"{member.path} has a delimited arm")
		nested = self.structs.get(member.type_name or "")
		if nested is not None and not nested.layout.is_fixed_size \
				and member.kind == "field" and member.array_count is None \
				and member.sized_by is None and not member.delimiters \
				and not emitter._has_extent(nested):
			# A struct of no one size this backend writes no extent for:
			# a recursive one whose own run sits in an arm, which no
			# backend walks. `_has_length` says yes from the layout and the
			# length asserted on the missing function, crashing `situc
			# build` on `struct top { u8 v; chunk main; }` -- where the
			# plain check declines the member (26.1318). `resolve` refuses
			# that shape now (26.1326) and no other is known to reach here;
			# kept, as a refusal is cheaper than the assertion it replaced.
			raise Refused(f"{member.path} has no extent this backend writes")
		length = emitter._reading_marks(struct, emitter._length_expression(
			struct, member, running="at", depth="depth"))
		for one in emitter._measures.get(member.path, ()):
			length = re.sub(rf"\b{one}\(view\b", f"{one}_from(view, at", length)
		if member.offset_bits is None:
			length = length.replace(emitter._base_expression(struct, member),
			                        "at")
		# Measured from a base it is handed where the header has such a
		# form; where it has none the member finds its base itself, which
		# costs a walk of this struct's bytes and nothing below them.
		for found in sorted(set(re.findall(r"\b(\w+_extent)_from\(view, at\)",
		                                   length))):
			if f"{found}_from" not in self.header:
				length = length.replace(f"{found}_from(view, at)",
				                        f"{found}(view)")
		if re.search(r"\bdepth\b", length):
			raise Refused("a plain term that carries the depth")
		return [f"\tterm = {length};"]

	def _recursing(self, struct: ResolvedStruct, member: Placement,
			name: str, built: _Fast,
			chosen: dict[str, dict[str, int]]) -> list[str]:
		"""A member that is the recursion: its children's fast checks."""
		if member.skip or self.emitter._child_args(struct, member,
		                                              index="n"):
			raise Refused("a recursing member with a lead or arguments")
		held = self.structs.get(member.type_name or "")
		arms = self._arms(struct, member)
		if member.array_count is not None or member.sized_by is not None \
				or member.repeat_while is not None \
				or self._is_run(struct, name):
			return self._run(struct, member, name, built)
		if held is not None and held.name in self.cycle:
			lines = ["\t{", "\t\tsitu_view_t rest;", "",
			         "\t\t(void)situ_view_sub(view, at,"
			         " situ_remaining_u32(view.limit, at), &rest);"]
			lines.extend(self.call(held.name, "rest", "&term",
			                       self.deeper(struct, held.name), "\t\t"))
			lines.extend(["\t\tif (ok != SITU_OK) {", "\t\t\treturn ok;",
			              "\t\t}", "\t}", f"\te_{name} = term;"])
			return lines
		if not arms and member.type_name is not None:
			raise Refused(f"recursion through {member.path}")
		return self._variant(struct, member, name, built, chosen)

	def _arms(self, struct: ResolvedStruct,
			member: Placement) -> list[Placement]:
		return traverse.directly_under(struct, member)

	def _is_run(self, struct: ResolvedStruct, name: str) -> bool:
		span = ident(self.prefix, struct.name, name, "span_from_at")
		# A flat struct's run walks with no depth. Missed, HTTP's header
		# fields -- a run to an empty line -- were taken for one field,
		# checked once, and the rest accepted unread.
		return span in self.header or (self.flat and ident(
			self.prefix, struct.name, name, "span_from") in self.header)

	def _variant(self, struct: ResolvedStruct, member: Placement, name: str,
			built: _Fast, chosen: dict[str, dict[str, int]]) -> list[str]:
		"""A variant some of whose arms recurse: the selected arm's fast check,
		through a helper the length's own conditional calls."""
		emitter = self.emitter
		length = emitter._length_expression(struct, member, running="at",
		                                    depth="depth")
		chosen[name] = {}
		# Every arm starts where the variant does, which the walk and the
		# substitutions below both rest on. One placed `at` an offset of its
		# own does not: a located chain's next link (26.1197's neighbour in
		# `test_a_located_chain.py`) was measured from the wrong byte and a
		# chain looping to itself accepted.
		if any(arm.located is not None for arm in self._arms(struct, member)):
			raise Refused(f"{member.path} has an arm placed elsewhere")
		for index, arm in enumerate(self._arms(struct, member)):
			held = self.structs.get(arm.type_name or "")
			if held is not None and held.name not in self.cycle:
				length = self._leaf_arm(struct, member, name, arm, held, index,
				                        length, built, chosen)
				continue
			if held is None:
				continue
			armed = c_name(emitter._local(struct, arm))
			chosen[name][armed] = index
			measured = ident(self.prefix, struct.name, armed, "extent")
			helper = ident(self.prefix, struct.name, armed, "fast")
			# A flat struct's arm is measured with no depth to carry.
			form = rf"\b{measured}(?:_from\(view, at\)|\(view\))" \
				if self.flat else \
				rf"\b{measured}(?:_from)?_at\(view, (?:at, )?depth\)"
			found = re.subn(form,
			                f"{helper}(view, at, &ok, &sel_{name}, depth)",
			                length)
			length = found[0]
			if found[1] != 1:
				raise Refused(f"arm {arm.path} is not measured once in {length}")
			signature = (f"static uint32_t {helper}(situ_view_t view,"
			             " uint32_t at, situ_err_t *ok, uint32_t *selected,"
			             " uint32_t depth)")
			built.prototypes.append(signature + ";")
			lines = [signature, "{", "\tsitu_view_t rest;",
			         "\tuint32_t span = 0u;", "\tsitu_err_t ok_;", "",
			         f"\t*selected = {index}u;",
			         "\t(void)situ_view_sub(view, at,"
			         " situ_remaining_u32(view.limit, at), &rest);"]
			lines.extend(self.call(held.name, "rest", "&span",
			                       self.deeper(struct, held.name), "\t",
			                       "ok_"))
			lines.extend(["\t*ok = ok_;", "\treturn span;", "}", ""])
			built.helpers.extend(lines)
		if not chosen[name]:
			raise Refused(f"{member.path} recurses through no arm")
		# An arm measured from a base it is handed, where the header has no
		# such form: the arm finds the base itself, which costs nothing while
		# nothing in front of the variant recurses -- and `_unread` refuses
		# the call where something does.
		for found in sorted(set(re.findall(r"\b(\w+_extent)_from\(view, at\)",
		                                   length))):
			if f"{found}_from" not in self.header:
				length = length.replace(f"{found}_from(view, at)",
				                        f"{found}(view)")
		if re.search(r"\bdepth\b", re.sub(r"\w+_fast\([^()]*\)", "", length)):
			raise Refused(f"{member.path} still carries the depth")
		return ["\tok = SITU_OK;", f"\tterm = {length};",
		        "\tif (ok != SITU_OK) {", "\t\treturn ok;", "\t}",
		        f"\te_{name} = term;"]

	def _leaf_arm(self, struct: ResolvedStruct, member: Placement, name: str,
			arm: Placement, held: ResolvedStruct, index: int, length: str,
			built: _Fast, chosen: dict[str, dict[str, int]]) -> str:
		"""An arm that is a struct outside the set, measured and validated
		where the walk measures it (26.1223), so the checks need not open its
		view and validate it again: a CBOR byte string under an item's
		`any_bytes` measured itself five times."""
		emitter = self.emitter
		if emitter._child_args(struct, arm, index="n") \
				or arm.located is not None:
			return length
		armed = c_name(emitter._local(struct, arm))
		measured = ident(self.prefix, struct.name, armed, "extent")
		form = rf"\b{measured}(?:_from\(view, at\)|\(view\))"
		helper = ident(self.prefix, struct.name, armed, "fast")
		replaced, found = re.subn(
			form, f"{helper}(view, at, &ok, &sel_{name}, depth)", length)
		extent = ident(self.prefix, held.name, "extent")
		validate = ident(self.prefix, held.name, "validate")
		signature = (f"static uint32_t {helper}(situ_view_t view,"
		             " uint32_t at, situ_err_t *ok, uint32_t *selected,"
		             " uint32_t depth)")
		if found == 1 and not self.flat and held.name in self.leaves:
			# The leaf's own one-pass check measures it and checks it in
			# the one walk, as a run's element is (26.1228): measuring and
			# then validating read a CBOR head three times.
			built.prototypes.append(signature + ";")
			built.helpers.extend([
				signature, "{", "\tsitu_view_t rest;", "\tuint32_t span = 0u;",
				"\tsitu_err_t ok_;", "", "\t(void)depth;",
				f"\t*selected = {index}u;",
				"\t(void)situ_view_sub(view, at,"
				" situ_remaining_u32(view.limit, at), &rest);",
				*self.call(held.name, "rest", "&span", "0u", "\t", "ok_"),
				"\t*ok = ok_;", "\treturn span;", "}", ""])
			chosen[name][armed] = index
			self.leaf_checked.append((name, index, validate))
			self.leaves_used.add(held.name)
			return replaced
		if found != 1 or extent not in self.header:
			return length
		built.prototypes.append(signature + ";")
		built.helpers.extend([
			signature, "{", "\tsitu_view_t rest;", "\tsitu_view_t one;",
			"\tuint32_t span;", "", "\t(void)depth;",
			f"\t*selected = {index}u;",
			"\t(void)situ_view_sub(view, at,"
			" situ_remaining_u32(view.limit, at), &rest);",
			f"\tspan = {extent}(rest);",
			"\tif (situ_view_sub(view, at, span, &one) != SITU_OK) {",
			"\t\t*ok = SITU_ERR_BOUNDS;", "\t\treturn span;", "\t}",
			f"\t*ok = {validate}(one);", "\treturn span;", "}", ""])
		chosen[name][armed] = index
		self.leaf_checked.append((name, index, validate))
		return replaced

	def _run(self, struct: ResolvedStruct, member: Placement, name: str,
			built: _Fast) -> list[str]:
		"""A run of the cycle's structs: its span walk, with each element
		measured by its fast check and the run's own ending asked of the
		exit the walk took."""
		element = self.structs.get(member.type_name or "")
		if element is None or element.name not in self.cycle:
			raise Refused(f"{member.path} is a run of something else")
		span = ident(self.prefix, struct.name, name, "span_from_at")
		if self.flat and span not in self.header:
			# Nothing under a flat struct recurses, so its run's walk takes
			# no depth.
			span = ident(self.prefix, struct.name, name, "span_from")
		text = self.header.get(span)
		if text is None:
			raise Refused(f"no {span}")
		walk = list(text[2:-1])
		measured = [at for at, line in enumerate(walk)
		            if re.fullmatch(r"\t\tsize = \w+\(element(, depth \+ 1u)?"
		                            r"(, read)?\);", line)]
		if len(measured) != 1:
			raise Refused(f"{span} does not measure its element once")
		read = ", read" if walk[measured[0]].endswith(", read);") else ""
		unread = 0
		if self.flat and not read and self._marks(element.name):
			# A plain run's walk measures the element whole and reads none
			# of its marks; the fast check writes them somewhere unread.
			unread = self._marks(element.name)
			read = ", inner"
		elif bool(read) != bool(self._marks(element.name)):
			raise Refused(f"{span} reads what the element does not mark")
		slow_measure = walk[measured[0]]
		walk[measured[0]] = (f"\t\tok = {self.fast(element.name)}(element,"
		                     f" NULL, 1, &size{read},"
		                     f" {self.deeper(struct, element.name)});")
		# After the check that the element fits, which is what decides
		# whether the walk takes it at all: an element that does not fit is
		# not one `check_below` checks either.
		fits = measured[0] + 1
		if walk[fits] != "\t\tif (size == 0u || size > " \
				"situ_remaining_u32(view.limit, at)) {":
			raise Refused(f"{span} does not bound its element")
		close = walk.index("\t\t}", fits)
		walk[close + 1:close + 1] = ["\t\tif (ok != SITU_OK) {",
		                             "\t\t\treturn ok;", "\t\t}"]

		# And no more than its `max N` elements, as `_fits` counts them
		# (26.1802).
		most = traverse.cap_count(self.structs, member)
		loop = next(at for at, line in enumerate(walk)
		            if line.startswith("\twhile ("))
		end = walk.index("\t}", loop)
		counted = re.fullmatch(r"\twhile \((n|sum) < (.+) && at < view\.limit\) \{",
		                       walk[loop])
		framed = counted is None \
			and walk[loop] == "\twhile (at < view.limit) {" \
			and ident(self.prefix, struct.name, name, "ended") not in self.header \
			and ident(self.prefix, struct.name, name, "fits") in self.header
		# `before X | end`: a run that stops at a terminator, at the
		# frame's end, or at an element that does not fit, and whose check
		# asks nothing of which -- the walk's every exit is the run's end,
		# and there is no `_ended` to ask (26.1226).
		open_ended = counted is None and member.delimiter_or_end \
			and bool(member.delimiters) and not member.delimiter_consumed \
			and walk[loop] == "\twhile (at < view.limit) {"
		if counted is not None:
			# Or a sum it has to reach (26.1980).
			asked = "!=" if counted.group(1) == "n" else "<"
			walk[end + 1:end + 1] = [f"\tif ({counted.group(1)} {asked} "
			                         f"{counted.group(2)}) {{",
			                         "\t\treturn SITU_ERR_CONSTRAINT;", "\t}"]
		elif open_ended:
			# Every exit is the run's end, so a break must be one the slow
			# walk takes too: a fast check that refuses says no span, and an
			# element whose extent fits is then refused, not where the run
			# stops -- a streamed Matroska document cut one byte into its
			# last cluster's child was accepted.
			walk[fits:fits] = ["\t\tif (ok != SITU_OK && size == 0u) {",
			                   "\t" + slow_measure + ON_REFUSAL, "\t\t}"]
		elif framed:
			# A `[remaining]` run ends where the frame does, which is what
			# `_fits` asks: a Matroska document's children were fitted, then
			# checked, two walks, and the document stayed out of the set
			# for want of an `_ended` (26.1219, Python's 26.1216).
			walk[end + 1:end + 1] = ["\tif (at < view.limit) {",
			                         "\t\treturn SITU_ERR_CONSTRAINT;", "\t}"]
			if most is not None:
				walk[loop + 1:loop + 1] = [
					f"\t\tif (seen == {most}u) {{",
					"\t\t\treturn SITU_ERR_CONSTRAINT;", "\t\t}",
					"\t\tseen = seen + 1u;"]
		else:
			ended = self._ended(struct, name, walk[loop:end + 1])
			for at in reversed(ended):
				walk[loop + at:loop + at + 1] = [
					walk[loop + at].replace("break;", "ended = 1;"),
					walk[loop + at]]
			end = walk.index("\t}", loop)
			walk[end + 1:end + 1] = [
				*([f"\tif ({self.ended_tail}) {{", "\t\tended = 1;", "\t}"]
				  if self.ended_tail else []),
				"\tif (!ended) {",
				"\t\treturn SITU_ERR_CONSTRAINT;", "\t}"]
		if walk[-1] != "\treturn at - start;":
			raise Refused(f"{span} does not end as a span")
		walk[-1:] = ["\t*span = at - start;", "\treturn SITU_OK;"]
		for at, line in enumerate(walk):
			if "_check_fast(" not in line and re.search(r"\bdepth\b", line):
				raise Refused(f"{span} carries the depth elsewhere: {line}")

		helper = ident(self.prefix, struct.name, name, "check_fast")
		signature = (f"static situ_err_t {helper}(situ_view_t view,"
		             " uint32_t start, uint32_t *span, uint32_t depth)")
		built.prototypes.append(signature + ";")
		declared = ["\tsitu_err_t ok = SITU_OK;"]
		if framed and most is not None:
			declared.append("\tuint32_t seen = 0u;")
		if unread:
			declared.append(f"\tuint32_t inner[{unread}];")
		if counted is None and not framed and not open_ended:
			declared.append("\tint ended = 0;")
		built.helpers.extend([signature, "{", *declared, *walk, "}", ""])
		return [f"\tok = {helper}(view, at, &term, depth);",
		        "\tif (ok != SITU_OK) {", "\t\treturn ok;", "\t}",
		        f"\te_{name} = term;"]

	def _ended(self, struct: ResolvedStruct, name: str,
			loop: list[str]) -> list[int]:
		"""Which of the walk's exits are the run ending by its own rule.

		Read off `_ended`, which is the same walk answering yes or no: its
		exits are the span walk's, one for one, and the ones that say yes
		are the ones that end the run. The two are emitted from one
		prologue, so they line up; where they do not, nothing is assumed.
		"""
		ended = self.header.get(ident(self.prefix, struct.name, name, "ended"))
		if ended is None:
			raise Refused(f"no _ended for {struct.name}.{name}")
		start = next(at for at, line in enumerate(ended)
		             if line.startswith("\twhile ("))
		finish = ended.index("\t}", start)
		answers = [line.strip() for line in ended[start:finish + 1]
		           if line.strip() in ("return 0;", "return 1;")]
		exits = [at for at, line in enumerate(loop) if line.strip() == "break;"]
		tail = ended[finish + 1:]
		self.ended_tail = None
		capped = re.fullmatch(r"\treturn (n >= \d+u);", tail[1]) \
			if len(tail) == 3 else None
		if capped is not None and tail[0] == "\t(void)n;" and tail[2] == "}":
			# A `while` run with a `max`: reaching it ends the run as surely
			# as the rule does, and the walk's loop stops there too.
			self.ended_tail = capped.group(1)
		elif tail != ["\t(void)n;", "\treturn 0;", "}"]:
			raise Refused(f"{struct.name}.{name}'s _ended and span disagree")
		if len(answers) != len(exits):
			raise Refused(f"{struct.name}.{name}'s _ended and span disagree")
		if ended[start] != loop[0] and not re.fullmatch(
				r"\twhile \(at (<|\+ 1u <=) view\.limit\) \{", loop[0]):
			raise Refused(f"{struct.name}.{name}'s loops differ")
		return [at for at, answer in zip(exits, answers)
		        if answer == "return 1;"]

	# -- the checks ------------------------------------------------------

	def _checks(self, struct: ResolvedStruct, below: list[str],
			behind: list[Placement], local: dict[str, str],
			chosen: dict[str, dict[str, int]],
			measured: frozenset[str] | set[str] = frozenset(),
			built: _Fast | None = None) -> list[str]:
		"""`check_below`'s body with what phase one found put in."""
		body = below[2:]
		out = [self._substitute(struct, line, behind, local, chosen, measured)
		       for line in body]
		if self.flat and built is not None:
			out = [self._lift(struct, line, behind, local, chosen, measured,
			                  built) for line in out]
		return self._drop(out)

	def _substitute(self, struct: ResolvedStruct, line: str,
			behind: list[Placement], local: dict[str, str],
			chosen: dict[str, dict[str, int]],
			measured: frozenset[str] | set[str]) -> str:
		"""One line with every accessor phase one answered replaced by
		its answer."""
		# Every one of them is a function of this struct, and carries its name.
		if f"{c_name(struct.name)}_" not in line:
			return line
		for member in behind:
			name = local[member.path]
			stem = ident(self.prefix, struct.name, name)
			line = re.sub(rf"\b{stem}_offset\(view\)", f"o_{name}", line)
			getter = f"{stem}_get_from"
			if re.search(rf"\b{stem}_get\(view\)", line):
				if getter not in self.header:
					self._get_from(stem)
				line = re.sub(rf"\b{stem}_get\(view\)",
				              f"{getter}(view, o_{name})", line)
			if member.path in measured:
				line = self._measured(struct, member, name, stem, line)
			if not self._recurses(struct, member):
				continue
			line = re.sub(rf"\b{stem}_(extent|span)\(view\)", f"e_{name}",
			              line)
			line = re.sub(rf"\b{stem}_(ended|fits)\(view\)", "1", line)
			line = re.sub(rf"\b{stem}_view\(view, (&\w+)\)",
			              rf"situ_view_sub(view, o_{name}, e_{name}, \1)", line)
			# Every arm starts where the variant does.
			for held in self._arms(struct, member):
				starts = ident(self.prefix, struct.name,
				               c_name(self.emitter._local(struct, held)))
				line = re.sub(rf"\b{starts}_offset\(view\)", f"o_{name}",
				              line)
			for armed, index in chosen.get(name, {}).items():
				arm = ident(self.prefix, struct.name, armed)
				line = re.sub(rf"\b{arm}_extent\(view\)", f"e_{name}", line)
				line = re.sub(
					rf"\b{arm}_view\(view, (&\w+)\)",
					rf"(sel_{name} == {index}u ? situ_view_sub(view,"
					rf" o_{name}, e_{name}, \1) : SITU_ERR_VERSION)", line)
		return line

	def _get_from(self, stem: str) -> None:
		"""A getter over again, for a caller that knows where its member
		starts, made from the getter itself where the emitter made none.

		A `peek u8` behind a member of no one size -- Matroska's
		`cluster.width`, behind its element ID -- is read by a getter that
		measures the ID to find it, and kept the cluster out of the set
		(26.1226). Made only where the getter's only question about the
		view is that offset, however often it asks it; anything else it
		asks stays refused.
		"""
		getter = f"{stem}_get_from"
		text = self.header.get(f"{stem}_get")
		offset = f"{stem}_offset(view)"
		if text is None or text[1] != "{" or not text[0].endswith(
				f" {stem}_get(situ_view_t view)"):
			raise Refused(f"no {getter}")
		joined = "\n".join(text[2:])
		rest = joined.replace(offset, "known")
		if offset not in joined or re.search(
				r"\b(?!situ_in_bounds\b|situ_base\b)\w+\(view\b", rest):
			raise Refused(f"no {getter}")
		made = [text[0].replace(f" {stem}_get(situ_view_t view)",
		                        f" {getter}(situ_view_t view, uint32_t known)"),
		        text[1], *rest.split("\n")]
		self.header[getter] = made
		self.made[getter] = made

	def made_for(self, text: str) -> list[str]:
		"""The made getters `text` calls. One made for a struct the set
		then refused, or did not keep, is called by nothing, and clang
		warned of it as an unused function (26.1235)."""
		lines: list[str] = []
		for getter, made in self.made.items():
			if re.search(rf"\b{re.escape(getter)}\(", text):
				lines.extend(["", *made])
		return lines

	def _lift(self, struct: ResolvedStruct, line: str,
			behind: list[Placement], local: dict[str, str],
			chosen: dict[str, dict[str, int]],
			measured: frozenset[str] | set[str],
			built: _Fast) -> str:
		"""A flat struct's plain accessor, still called the slow way,
		rewritten to read what the walk found (26.1206).

		An arm's view asks the discriminant and the arm's offset, each a
		walk of everything in front of it: six arms of a DNS resource
		re-walked its owner name a dozen times. The accessor's own body,
		from the header, with the same replacements the checks get and
		the offsets it then reads passed in.
		"""
		mine = ident(self.prefix, struct.name)
		for found in re.finditer(rf"\b({re.escape(mine)}_\w+)\(view(, &\w+)?\)",
		                         line):
			called = found.group(1)
			text = self.header.get(called)
			if text is None or len(text) < 3 or text[1] != "{":
				continue
			signature = re.fullmatch(
				r"static inline (situ_err_t|uint32_t|uint\d+_t|int) (\w+)"
				r"\(situ_view_t view(, situ_view_t \*out)?\)", text[0])
			if signature is None or bool(signature.group(3)) \
					!= bool(found.group(2)):
				continue
			lines = [self._substitute(struct, one, behind, local, chosen,
			                          measured) for one in text[2:-1]]
			# Only where the walk's answers reach it; a body reading none
			# would be a copy of the accessor under a second name.
			read = sorted(set(re.findall(r"\b([oe]_\w+)\b(?!\()",
			                             "\n".join(lines))))
			if not read:
				continue
			helper = f"{called}_fast"
			taken = "".join(f", uint32_t {one}" for one in read)
			out = ", situ_view_t *out" if signature.group(3) else ""
			head = (f"static {signature.group(1)} {helper}(situ_view_t view"
			        f"{taken}{out})")
			if head + ";" not in built.prototypes:
				built.prototypes.append(head + ";")
				built.helpers.extend([head, "{", *lines, "}", ""])
			given = "".join(f", {one}" for one in read)
			line = line.replace(found.group(0),
			                    f"{helper}(view{given}{found.group(2) or ''})")
		return line

	def _measured(self, struct: ResolvedStruct, member: Placement,
			name: str, stem: str, line: str) -> str:
		"""A flat struct's plain member read at what the walk found: its
		span, its view, and where each arm starts (26.1206)."""
		if member.kind == "variant":
			arms = self._arms(struct, member)
			if any(arm.located is not None for arm in arms) \
					or traverse.arm_alignments(struct, member) is not None:
				return line
			for held in arms:
				starts = ident(self.prefix, struct.name,
				               c_name(self.emitter._local(struct, held)))
				line = re.sub(rf"\b{starts}_offset\(view\)", f"o_{name}", line)
			return line
		line = re.sub(rf"\b{stem}_(extent|span)\(view\)", f"e_{name}", line)
		return re.sub(rf"\b{stem}_view\(view, (&\w+)\)",
		              rf"situ_view_sub(view, o_{name}, e_{name}, \1)", line)

	def _walked_into(self, before: list[str]) -> bool:
		"""Whether the block after these lines checks a member the walk
		descended into, read off the comment naming it."""
		said = next((line for line in reversed(before)
		             if line.startswith("\t/* ")), "")
		named = re.match(r"\t/\* `?(\w+)\.(\w+)", said)
		if named is None or " holds a `" in said:
			return False
		return c_name(named.group(2)) in self.descended

	def _drop(self, lines: list[str]) -> list[str]:
		"""Without the blocks that check a child of the cycle, which phase one
		has done, nor the guards that are true by having got here."""
		called = ("check_below", "check", "validate") if self.flat \
			else ("check_below",)
		children = "|".join(re.escape(ident(self.prefix, name, suffix))
		                    for name in sorted(self.cycle)
		                    for suffix in called)
		out: list[str] = []
		at = 0
		while at < len(lines):
			line = lines[at]
			if line in ("\tif (!1) {", "\tif (!(1)) {"):
				while out and out[-1].lstrip("\t").startswith(("/*", "*")):
					out.pop()
				at = lines.index("\t}", at) + 1
				continue
			if line != "\t{":
				out.append(line)
				at += 1
				continue
			end = lines.index("\t}", at)
			block = lines[at:end + 1]
			text = "\n".join(block)
			if any(f"sel_{name} == {index}u ?" in text
			       and re.search(rf"\b{validate}\(arm\)", text)
			       for name, index, validate in self.leaf_checked):
				# An arm the walk validated where it measured it (26.1223).
				while out and out[-1].lstrip("\t").startswith(("/*", "*")):
					out.pop()
				at = end + 1
				continue
			if not any(re.search(rf"\b(?:{children})\(", one) for one in block):
				out.extend(block)
				at = end + 1
				continue
			if self.flat and not self._walked_into(out):
				# A child of the set is checked here, and the walk did not
				# descend into it to check it: a byte run that `[holds]`
				# one, whose block dropped would leave the content unchecked.
				raise Refused("a child's check the walk did not make")
			for one in block:
				code = one.strip()
				if code.startswith("return ") and code not in (
						"return err;", "return got;"):
					raise Refused(f"a child's block refuses otherwise: {code}")
			while out and out[-1].lstrip("\t").startswith(("/*", "*")):
				out.pop()
			at = end + 1
		return out

	def _cheap(self, name: str, stem: str, behind: list[str]) -> bool:
		"""Whether a header function reads what is in front of the recursion
		only, and so costs nothing to call: a counted run's `_count`, which
		reads its count field."""
		text = self.header.get(name)
		if text is None:
			return False
		for found in re.finditer(rf"\b{re.escape(stem)}_(\w+)\(",
		                         "\n".join(text[1:])):
			if any(found.group(1) == one or found.group(1).startswith(one + "_")
			       for one in behind):
				return False
		return not any(re.search(rf"\b{ident(self.prefix, other, 'extent')}",
		                         line)
		               for other in self.cycle for line in text[1:])

	def _called(self, built: _Fast) -> None:
		"""Leave out a helper nothing calls: one lifted for a block that
		`_drop` then took out, a child's check the walk had made. A `static`
		function nobody calls is an error under `-Werror` (26.1413)."""
		dropped = True
		while dropped:
			dropped = False
			text = "\n".join([*built.helpers, *built.body])
			for prototype in built.prototypes:
				head = prototype.removesuffix(";")
				name = head.partition("(")[0].split()[-1]
				if head not in built.helpers \
						or len(re.findall(rf"\b{name}\(", text)) > 1:
					continue
				at = built.helpers.index(head)
				del built.helpers[at:built.helpers.index("}", at) + 2]
				built.prototypes.remove(prototype)
				dropped = True
				break

	def _unread(self, struct: ResolvedStruct, body: list[str],
			behind: list[Placement], local: dict[str, str]) -> None:
		"""Refuse a fast check that would still measure a subtree: a call to
		an accessor of a member behind the recursion that nothing above
		replaced, or to a child's extent or `check_below`."""
		text = "\n".join(line for line in body
		                 if not line.endswith(ON_REFUSAL))
		first = behind[0]
		leaf_arms = []
		if self._recurses(struct, first):
			leaf_arms = [c_name(self.emitter._local(struct, arm))
			             for arm in self._arms(struct, first)
			             if arm.type_name not in self.cycle]
		# A flat struct's plain member may still be read the slow way: what
		# that costs is a walk of this struct's own bytes, a fixed number of
		# times, where a set member's slow measure is its whole subtree again.
		names = sorted((local[member.path] for member in behind
		                if not self.flat or self._recurses(struct, member)),
		               key=len, reverse=True)
		every = sorted(local.values(), key=len, reverse=True)
		for found in re.finditer(
				rf"\b{re.escape(ident(self.prefix, struct.name))}_(\w+)\(",
				text):
			called = found.group(1)
			# The longest member name the call begins with, of every member:
			# id3's `extended_header` is a flag of its own, not an accessor
			# of the variant `extended`.
			owner = next((name for name in every
			              if called == name or called.startswith(name + "_")),
			             None)
			if owner is None or owner not in names:
				continue
			suffix = called[len(owner):]
			# A `_from` takes the base it is handed, which is what phase one
			# found, and a `_fast` is this module's own.
			if suffix.endswith(("_from", "_fast")):
				continue
			if suffix == "_count" and self._cheap(
					f"{ident(self.prefix, struct.name)}_{called}",
					ident(self.prefix, struct.name), names):
				continue
			if owner == local[first.path] and any(
					called.startswith(arm + "_") or called == arm
					for arm in leaf_arms) and suffix.endswith(
					("_view", "_extent", "_offset", "_fast")):
				continue
			raise Refused(f"{struct.name}'s fast check still calls "
			              f"{ident(self.prefix, struct.name)}_{called}")
		calls = set(re.findall(r"\b(\w+)\(", text))
		for name in self.cycle:
			for suffix in ("extent", "extent_at", "extent_marked_at",
			               "check_below", "validate", "check", "nesting"):
				if ident(self.prefix, name, suffix) in calls:
					raise Refused(f"{struct.name}'s fast check still calls "
					              f"{ident(self.prefix, name, suffix)}")
