# Append-only message building: the write half of rung 2 (26.610).
#
# `--owned` already encodes: `_encode` lays a filled struct back into a
# buffer. It is restricted to a struct whose every member has a fixed-size C
# field, so what it cannot write is exactly what 0032 row 2 names -- "build
# or resize a message whose extent is not fixed". hull asked for that half
# and found nothing emitting it in any backend (suggestion/hull.md, 11).
#
# The restriction here is that the writer must know where it is, and it is
# a property of the LAYOUT rather than a flag:
# `traverse.late_position_refusals` reads it out of the schema, because
# 0032's closing invariant is that no rung invents a fact the schema did
# not state. A caller cannot ask for a forward build of a format whose
# positions are not forward. It was append-only until 26.629, which is a
# stronger condition than the writer needs: a tag covering what follows it
# is a late VALUE at a position the schema fixes, and tags are filled once
# the message is whole whatever their offset.
#
# Two writers of one member is how a pair comes to be self-consistent and
# wrong together, which `owned.py` paid for in BCD. So this file emits no
# representation conversion at all: it writes through the runtime's own
# `situ_put_*`, and REFUSES every member whose value differs from its bits
# by more than byte order -- BCD, a radix, a sub-byte scalar, a varint. The
# conversion then has exactly one implementation per direction, and it is
# not this one.
#
# And the bytes are checked by the view rather than by a second opinion:
# every build ends by validating what it wrote through the generated
# `_validate`, for the reason `owned.py` states -- two checks of one schema
# is how they come to disagree.

from __future__ import annotations

import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass

from situc import ast, invariant, traverse
from situc.codegen.c.names import (UNITS, header_guard, ident,
                                    keyword_safe as bare_name,
                                    is_linked, macro)
from situc.codegen.varint import varint_put_tail, varint_stem
from situc.codegen.c.owned import _ctype, order_suffix, storage_width
from situc.layout import Arm, BITS_PER_BYTE, Material, Placement
from situc.resolve import ResolvedSchema, ResolvedStruct
from situc.types import ScalarKind
from situc.versions import described
from situc import __version__

WORD_WIDTHS = (8, 16, 32, 64)

#: The writer's own locals. Prefixed because a member name is a schema's to
#: choose and these are not: `test/schema/image.situ` has a member called
#: `cap`, which redefined the capacity parameter and was then unused, so one
#: collision produced two compile errors. A member that collides even with
#: these is refused by name rather than mangled -- a parameter list is an
#: interface, and renaming somebody's member in it is the kind of invention
#: 0032 asks a rung not to make.
OUT, CAP, WROTE = "situ_out", "situ_cap", "situ_wrote"
AT, MSG, VIEW, ERR = "situ_at", "situ_msg", "situ_view", "situ_err"
DIGITS, SCRATCH, SCAN = "situ_digits", "situ_scratch", "situ_scan"
NEED, COUNT, TAGV = "situ_need", "situ_count", "situ_tag"
USED, PADLEN, SOLVED = "situ_used", "situ_pad", "situ_solved"
FIXTURES = frozenset({OUT, CAP, WROTE, AT, MSG, VIEW, ERR, DIGITS, SCRATCH,
                      SCAN, NEED, COUNT, TAGV, USED, PADLEN, SOLVED,
                      "situ_fixed", "situ_seal", "situ_seal_ctx",
                      "situ_sealed_at", "situ_sealing"})

# What a member is to the writer. `literal` and `size` take no parameter:
# both are facts the schema states, and asking the caller for either would
# invite a message that disagrees with its own schema.
LITERAL = "literal"	# pinned bytes, written from the schema
SIZE    = "size"	# the length of a run that follows it
SCALAR  = "scalar"	# one whole-byte binary scalar, from the caller
RUN     = "run"		# a byte run of fixed length, from the caller
SPAN    = "span"	# a byte run whose length the caller supplies
ENDED   = "ended"	# a byte run the caller measures, then its delimiter
NESTED  = "nested"	# a whole inner struct the caller built
REPEAT  = "repeat"	# a run of inner structs the caller built
PEEKED  = "peeked"	# a member that reads bytes belonging to what follows
ARMTAG  = "armtag"	# a discriminant the chosen arm decides
BITS    = "bits"	# one field of a byte several members share
TAG     = "tag"		# a checksum, computed once the message is whole
VARINT  = "varint"	# a value whose width is its own bytes'
VARRUN  = "varrun"	# a run of varints, each as wide as its own value
WIDE    = "wide"	# a run whose elements are wider than a byte
PAD     = "pad"		# padding to an alignment, whose length is the cursor's
OPAQUE  = "opaque"	# reserved bytes whose content the schema leaves open
HIDDEN  = "hidden"	# a length-hiding pad, whose length the caller chooses
ARG     = "arg"		# a struct argument: a parameter, and no bytes (0050)
CHOSEN  = "chosen"	# a variant whose arm is a value the caller hands over
LOCATED = "located"	# a trailing byte run where an offset already written
			# puts it, read through the reader (26.1015)
MARKER  = "marker"	# an endian marker: the caller's literal, whose value
			# says the order of every field in its scope (26.1007)
BETWEEN = "between"	# a pad whose length the reader's offset of the member
			# after it says, once what it reads is down (26.1024)
FRAMED  = "framed"	# a trailing pad whose length the struct's own framing
			# computes from what is already written (26.1004)
ROOM    = "room"	# what a run leaves of its `[size = N]`, as zeros: the
			# member after it starts N bytes on however few it fills
			# (0039, 26.1424)
INSIDE  = "inside"	# a located struct the message already holds, a run
			# before it having taken the frame: no value, read by the
			# closing validation (26.1191)
INDEXED = "indexed"	# an offset table the caller states, then each element
			# where its entry puts it (26.1195)
SEALED  = "sealed"	# a sealed region's plaintext, from the caller (26.1192)
SEALTAG = "sealtag"	# its tag: the caller's seal writes it, and encrypts
			# the region in place, once the slot is down

#: The roles a caller supplies a value for, which is one list because three
#: of them had drifted: the signature named five, the uniquifier three and
#: the "nothing to build" check three, so a struct of nested members was
#: reported as entirely literal.
CALLER_SUPPLIED = frozenset({SCALAR, RUN, SPAN, ENDED, NESTED, REPEAT,
                             BITS, WIDE, OPAQUE, HIDDEN, VARINT, VARRUN,
                             ARG, CHOSEN, MARKER, LOCATED, SEALED,
                             INDEXED})

#: And of those, the ones the caller measures, which emit a `_len` beside
#: the pointer. A fixed run does not: the schema counted it. A length-hiding
#: pad is measured and may have no pointer at all, which is why the signature
#: asks `_supplies_bytes` rather than reading this set twice.
MEASURED = frozenset({SPAN, ENDED, NESTED, REPEAT, HIDDEN, LOCATED,
                      SEALED})
ZERO    = "zero"	# reserved bytes, which no caller names


class Shape:
	"""What the writer needs besides the struct, in one argument.

	Every field is read from something this compilation already produced
	rather than derived a second way: the emitted header says which
	structs have a `_required` and which tags have a `_compute`, the
	resolved schema says what a nested type is, and the varint
	declarations say which encoding a varint uses.

	Bundled because each arrived as its own parameter and the fourth
	would have made a sixth positional argument -- which is how a
	signature stops being readable and then stops being read.

	An absent field means the writer knows less and refuses more: without
	the header a nested member is refused rather than guessed at, and
	without the declarations a varint is. That direction is deliberate.
	"""

	def __init__(self, header: str = "", prefix: str = "situ",
			structs: Mapping[str, ResolvedStruct] | None = None,
			varints: Mapping[str, ast.VarintDecl] | None = None,
			codecs: Mapping[str, ast.CodecDecl] | None = None,
			markers: Mapping[str, ast.EndianMarkerDecl] | None = None) -> None:
		self.header  = header
		self.prefix  = prefix
		self.structs = structs
		self.varints = varints
		#: The DERIVED codecs, whose encoders situ generates: a coded
		#: region is writable only through one of those (26.998).
		self.codecs  = codecs
		#: The endian markers by name, whose literals a MARKER part is
		#: checked against and says the order of its scope by (26.1007).
		self.markers = markers
		#: The reader's spelling of what chooses a variant's arm, over a
		#: view by name; each language's `generate` says its own (26.1987).
		self.chooses: Callable[[ResolvedStruct, Placement, str], str] = \
			lambda struct, variant, view: ""


def derived_codecs(schema: ast.Schema) -> dict[str, ast.CodecDecl]:
	"""The codecs bound `derived`, by name: what `Shape.codecs` holds."""
	bound = {impl.codec for impl in schema.impls()
	         if impl.kind is ast.ImplKind.DERIVED}
	return {decl.name: decl for decl in schema.codecs()
	        if decl.name in bound and decl.kernel is not None}


class Each:
	"""A plan that leaves every variant's arm to a value the caller hands over.

	Several variants choose independently, so a builder per combination is
	a product of their arms: 1024 builders and a 9 MB header for ten
	optional members, and every flag-gated member of a format is a variant
	(26.881). An arm is one member and the plan depends on it in two places,
	the discriminant and the variant's own slot, so a choice can be a value
	in that slot: one builder, and one constructor per arm.
	"""


EACH = Each()

#: What one builder chooses: an arm, or the arm of each variant by value.
Choice = Arm | Each


class Part:
	"""One member, and how the writer reaches it."""

	def __init__(self, role: str, placement: Placement, local: str,
			bytes_: int = 0, literal: bytes = b"",
			sizes: Placement | None = None, radix: int = 0,
			minimal: bool = False, delimiter: bytes = b"",
			digits: int = 0, inner: str = "", value: int = 0,
			others: tuple[int, ...] = (), bit_at: int = 0,
			opens: bool = False, closes: bool = False) -> None:
		self.role      = role
		self.placement = placement
		self.local     = local
		self.bytes     = bytes_
		self.literal   = literal
		self.sizes     = sizes		# the run this member's value measures
		self.radix     = radix		# 0 where the value is written as bits
		self.minimal   = minimal	# no leading zeros, so the width varies
		self.delimiter = delimiter	# what ends a minimal run of digits
		self.digits    = digits		# the most digits the schema allows
		self.inner     = inner		# the struct a nested member holds
		self.value     = value		# what an `armtag` writes
		self.inner_count = ""		# a `while` run's own `_count`
		self.solved: invariant.Linear | None = None
					# how a size field the schema states
					# as arithmetic is computed
		self.declared: ast.VarintDecl | None = None
					# a varint's own declaration, which
					# says its encoding and its limits
		#: What a size field holds for an arm that is one number, whose
		#: width no caller hands over (26.1575, 26.1952).
		self.width: int | None = None
		self.length = ""		# where a run's length comes from,
					# where it is not the caller's `_len`
		#: The same as facts, for the other three to spell: the struct
		#: argument that states it, times, plus (26.1391).
		self.argued: tuple[Placement, int, int] | None = None
		self.stated: int | None = None	# a packed tag the arm decides
		self.peeked: Placement | None = None
		#: An arm its variant's stated size frames, which has no
		#: `_required` of its own: its bytes are the arm (26.1491).
		self.framed = False
		# A NESTED arm that ends the message: its extent is the caller's
		# bytes, so they are checked by validating the struct over all of
		# them rather than by its `_required`, which it has none of (26.973).
		self.tail = False
		#: A tail whose struct takes arguments the message supplies --
		#: MQTT's PUBLISH body, handed `qos` from the fixed header's flags:
		#: its content is checked by the whole message's validation, which
		#: derives them as the reader does, and not alone (26.1022).
		self.deferred = False
		#: Whether an element of this run is checked against all of the run,
		#: as Rust's has to be told where a member is placed (26.2005).
		self.placed_in = False
					# the discriminant an arm's first
					# byte answers to
		self.others    = others		# values that would make the message
					# read as something else: another
					# arm, or an older version
		self.bit_at    = bit_at		# where in a packed group this sits
		self.opens     = opens		# first of a packed group
		self.closes    = closes		# last of one
		self.arms: tuple[ArmOf, ...] = ()	# what a CHOSEN part offers
		self.declined: tuple[tuple[str, str], ...] = ()
		#: The stuffing code an ENDED part is written through: a coded
		#: region, whose content the caller hands over (26.998).
		self.code = ""
		#: The run whose size field this one shares, by its local, which
		#: this one's length must equal (26.1006).
		self.twin = ""
		#: An argued arm's length field, by its local: the caller's bytes
		#: must be as long as it says (26.1012).
		self.equals = ""
		#: The bytes a trimmed run's reader strips from either end, which
		#: the writer therefore refuses there (26.1014).
		self.trim: tuple[int, ...] = ()
		#: A span whose length an expression states that cannot be run
		#: backwards: checked against the reader's `_len` once the message
		#: is whole (26.1016).
		self.verify = False
		#: A run of varints whose count no field the writer computes holds --
		#: two of them, `[n & 3]`, an argument: the reader is asked how many
		#: the message has once it is whole, since each is as wide as its
		#: value and no length says it (26.2056).
		#: C's call of it.
		self.recounted = ""
		#: The variant this arm is of, where nothing here writes what
		#: chooses it -- an expression, a number inside a member handed
		#: over whole, the frame's length: the reader is asked whether the
		#: message chose this arm (26.1987). `value` and `others` say
		#: which it is, as they do of a peeked one, in `case`, `claimed`.
		self.chosen_by: Placement | None = None
		self.case: int | None = None
		self.claimed: tuple[int, ...] = ()
		#: An arm whose bytes only the whole message measures -- a tail
		#: handed arguments, a run a parameter or an expression sizes:
		#: the message is held to the extent its reader states once it is
		#: whole, since `_validate` takes trailing bytes it never reads.
		#: HTTP/2's SETTINGS is `length / 6` entries, and `length = 3`
		#: over one byte validated as a frame of nine (26.1189).
		self.held = False
		#: A tag packed into bits -- USB's five-bit CRC -- by its reader's
		#: `_store`: written as zeros with its group, then computed over
		#: the whole message and stored (26.1027).
		self.tagged = ""
		#: The reader's `_recompute` of a length an `invariant` derives,
		#: with what it takes: zeros go down, and it fills them once the
		#: message is whole (26.2125).
		self.rederived = ""
		#: A SEALED region's nonce and key selector, the parts that
		#: write them; and a SEALTAG's region, which it seals (26.1192).
		self.nonce: Part | None = None
		self.key: Part | None = None
		self.region: Part | None = None
		#: A nonce inside a nested member: its view, its pointer, its
		#: bytes (fuzznet's `head.nonce`).
		self.nonce_inside: tuple[str, str, int] | None = None
		#: A SEALED region's nonce or key the caller holds, `parameter u8
		#: iv[12]`: the builder and the unseal take it as an argument and
		#: hand it to the seal as it is (26.1512).
		self.held_nonce: Material | None = None
		self.held_key: Material | None = None
		#: The struct's arguments, where a SEALTAG's reader accessors
		#: take them (26.1193).
		self.passed = ""
		#: Whether the reader states where a SEALED region lies, which an
		#: unseal needs: not where a delimiter ends it, the gate is waived,
		#: or its extent has no closed form (26.1194).
		self.ranged = False
		#: The member a BETWEEN pad runs up to (26.1024, 26.1026).
		self.reaches: Placement | None = None
		#: What a run of an argued struct hands each element, as C values
		#: in the element's parameter order (26.1017).
		self.args: tuple[str, ...] = ()
		#: The argument a run's count is, by the writer's own parameter
		#: name: nothing in the message states it, so the elements the
		#: caller hands over must number exactly that (26.1177).
		self.counted_by = ""
		#: A MARKER's literals for each order (26.1007).
		self.little: tuple[int, ...] = ()
		self.big: tuple[int, ...] = ()
					# the arms it cannot write, and why
		self.chooser: Part | None = None
		#: The CHOSEN part that wrote this one's discriminant, whose tag
		#: this one's value has to agree with (26.889).
		self.agrees: Part | None = None
					# the CHOSEN part that says what this
					# discriminant holds


@dataclass
class ArmOf:
	"""One arm a caller may hand over for a variant.

	The value is built by this arm's constructor, so the discriminant comes
	from the arm and cannot disagree with the body: 26.617's argument, with
	a constructor in the place of a function. `tag` is the default arm's
	discriminant, which is the caller's and must be no named arm's. `part`
	is what the arm writes, and None for an arm of no bytes. `lead` is a pad
	the arm brings with it, from a variant of nothing else on the same
	discriminant (26.889).
	"""

	name: str
	value: int | None
	tag: Part | None
	part: Part | None
	lead: Part | None = None


def every_part(parts: list[Part]) -> list[Part]:
	"""The parts, with what each arm of a CHOSEN part writes in its place."""
	found: list[Part] = []
	for part in parts:
		found.append(part)
		for arm in part.arms:
			found.extend(one for one in (arm.lead, arm.part) if one is not None)
	return found


def _only_pads(part: Part) -> bool:
	"""Whether a variant says nothing but how far to pad: it takes no value."""
	return all(arm.tag is None and arm.part is None for arm in part.arms)


def _fold_pads(parts: list[Part]) -> list[Part]:
	"""Hand a pad's variant to the arms of the variant it stands in front of.

	`variant a switch (f) { case 1: pad_to(8); ... }` directly before
	`variant b switch (f) { case 1: u64 v; ... }` is one choice, and radiotap
	spells every field that way. The caller says it once, with `b`'s arm, and
	the pad is in that arm's hands (26.889).
	"""
	folded: list[Part] = []
	for part in parts:
		ahead = folded[-1] if folded else None
		if (ahead is not None and ahead.role == CHOSEN and part.role == CHOSEN
				and ahead.placement.discriminant == part.placement.discriminant
				and _only_pads(ahead)):
			pads = {arm.value: arm.lead for arm in ahead.arms}
			if all(arm.value in pads for arm in part.arms):
				for arm in part.arms:
					arm.lead = pads[arm.value]
				folded[-1] = part
				continue
		folded.append(part)
	return folded


def _states_its_content(placement: Placement) -> bool:
	"""Whether the schema says what a reserved member's bytes must be.

	`must_be_zero` and `must_be_one` are facts, and a writer puts a fact
	down. `preserve` and `unknown` say the bytes are somebody else's, so
	writing anything there invents content the schema does not state --
	which is 0032's closing invariant reaching the one kind of member that
	has no accessor to read it back.

	`--owned` answers the same question by refusing the struct, and the
	difference is worth naming rather than looking like drift: an owned
	struct holds fields rather than the buffer, so it has nowhere to keep
	those bytes and cannot promise the round trip. A writer has a caller
	who is holding them.
	"""
	return traverse.reserved_policy(placement.attrs) in traverse.RESERVED_STATED


def _settled(parts: list["Part"], placement: Placement,
		struct: ResolvedStruct) -> str:
	"""The parameter a member ENDED UP with, which is not `_local`.

	`_local` computes a name from the member; the pass at the end of
	`plan` then renames whatever collides with one of the writer's own
	locals or with another member's `_len`. A size field names the run it
	measures, and it was recomputing the name rather than reading the
	settled one -- so `u8 situ_at[n]` emitted a parameter `situ_at__len`
	and a size field reading `situ_at_len`, an identifier that does not
	exist. The generated header did not compile, which is the honest half
	of the fault: it cannot ship a wrong message, only no builder at all.
	"""
	for part in parts:
		if part.placement is placement:
			return part.local
	return _local(struct, placement)


def _widths_stated(struct: ResolvedStruct, parts: list["Part"]) -> str:
	"""Settle what a size field holds for an arm of a stated width: one
	number, or as many of them as the schema says.

	The arm's width is the schema's and the caller hands over values, so
	there is no `_len` to compute from: the field holds one number, known
	here, and where its arithmetic states no such width no message has the
	arm. Returns that refusal, or nothing. STUN's `hmac_sha1[20]` was
	computed from a length that no parameter declared (26.2025).
	"""
	numbers = {part.placement.path: part for part in parts
	           if part.role == SCALAR or part.role in (RUN, WIDE)
	           and part.placement.array_count is not None}
	for part in parts:
		arm = numbers.get(part.sizes.path) if part.sizes is not None else None
		if arm is None:
			continue
		value, left = arm.placement.size_bits // BITS_PER_BYTE, 0
		if part.solved is not None:
			value, left = divmod(value - part.solved.offset, part.solved.scale)
		bits = part.value if part.role == VARINT else \
			part.placement.scalar.bits if part.placement.scalar else 0
		if left or value < 0 or value >> bits:
			return f"`{_local(struct, part.placement)}` can state no size " \
			       f"of {arm.placement.size_bits // BITS_PER_BYTE} bytes, " \
			       f"which `{_local(struct, arm.placement)}` is"
		part.solved = None
		if part.role == SIZE:
			part.width = value
		else:
			# Bits, or a varint: written as one the arm decides.
			part.stated, part.sizes = value, None
	return ""


def _length_of(part: "Part") -> str:
	"""The C expression for how many bytes a caller-supplied run holds.

	Usually the `_len` beside its pointer. A run whose length a struct
	ARGUMENT states has no such parameter: the schema says the length, so
	asking for it as well would be two numbers for one fact -- the same
	rule a computed size field follows, one step further out.
	"""
	return part.length or f"{part.local}_len"


def _supplies_bytes(part: "Part") -> bool:
	"""Whether the caller hands over bytes for this member.

	True for every caller-supplied role but one: a length-hiding pad whose
	content the schema states takes a length and no pointer, because the
	bytes are the schema's and only the length is the caller's (0045).
	"""
	if part.role == HIDDEN:
		return not _states_its_content(part.placement)
	return part.role in CALLER_SUPPLIED


def _supplies_a_value(part: "Part") -> bool:
	"""Whether the caller passes anything at all for this member.

	`CALLER_SUPPLIED` answers this by role, which is right for every role
	but one: a packed reserved member is a `BITS` part whether or not it
	needs a caller, and what decides is the content policy rather than the
	role.
	"""
	if part.role == BITS and (part.stated is not None
	                          or part.chooser is not None):
		return False		# the arm being built decides it
	if part.role == VARINT and part.stated is not None:
		return False		# so does this
	if part.role == BITS and part.placement.kind == "reserved":
		return not _states_its_content(part.placement)
	if part.role in (BITS, VARINT) and part.sizes is not None:
		return False		# computed from the run it measures, with or
					# without an expression between them
	return part.role in CALLER_SUPPLIED


def _local(struct: ResolvedStruct, placement: Placement) -> str:
	"""The parameter name for a member.

	A parameter list is the third place a member name is emitted on its own,
	after the owned struct's field and every C++ accessor -- so it is
	`bare_name`'s third caller rather than a new rule, and it mangles for
	0025's reason: the schema keeps its name and the emitter moves. The
	first draft used the path verbatim and `<reserved0>` reached four
	signatures; the second used `c_name` and a member called `short` reached
	one.

	Mangling costs a caller nothing here, which is worth saying because it
	is not true everywhere: C has no named arguments, so a parameter name is
	documentation rather than call syntax. Refusing the struct would cost
	them the builder.
	"""
	return bare_name(traverse.local_name(struct, placement))


def _whole_bytes(placement: Placement) -> int | None:
	"""How many whole bytes this member occupies, or None if it is not
	byte-aligned or not of a fixed size."""
	if placement.size_bits is None or placement.size_bits <= 0:
		return None
	if placement.size_bits % BITS_PER_BYTE:
		return None
	return placement.size_bits // BITS_PER_BYTE


def ends_before_a_byte_it_does_not_own(struct: "ResolvedStruct") -> bool:
	"""Whether this struct's last member is a `before` run.

	Such a struct has a `_required` and it can never answer the length a
	caller passes: with the delimiter absent it reports TRUNCATED, and with
	it present the extent stops short of it, because a `before` run does
	not consume. So the bytes cannot be handed over as a self-measuring
	blob -- the parent owns the byte that ends them.

	Found by building one: `situ_sexpr_build_as_symbol` was accepted at
	plan time and refused every input at run time, which is the
	honest-but-useless state a refusal by name is for.
	"""
	members = traverse.own_members(struct)
	if not members:
		return False
	last = members[-1]
	return bool(last.delimiters) and not last.delimiter_consumed


def with_linked(header: str) -> str:
	"""This unit's header and every `--linked` unit's after it.

	A linked unit's header says which of its structs have a `_required` as
	this unit's says of its own, and its structs are built by its own
	builders, not again here. `generate` and the CLI's list of refusals
	both read it: the list read this unit's alone, and said "no builder
	for `envelope`" of a build header that held one (26.1130).
	"""
	return "".join([header, *(text for _, text in UNITS)])


def struct_ident(prefix: str, name: str) -> str:
	"""A nested struct's name as the unit that frames it spells it (26.1130).

	`ident` takes a linked type's name from its unit only where that unit
	declares the whole identifier, and `ident(prefix, name)` alone is no
	identifier anything declares -- so a builder asked `frames_itself` of a
	struct from a `--linked` unit looked for `_required` under this unit's
	prefix, found none, and refused a member the linked unit frames:
	fuzznet's cause envelope, two linked name records. The struct is named
	through its `_required`, then, and its `_view` and `_validate`, which
	every unit emits for each of its structs, follow from the same name.
	"""
	return ident(prefix, name, "required").removesuffix("_required")


def frames_itself(header: str, name: str) -> bool:
	"""Whether the emitted header declares `<name>_required`.

	A nested struct is written as bytes the caller built, and the writer
	has to know they are exactly ONE of them -- a length three bytes too
	long shifts every member after it, and whether the result then fails
	`_validate` depends on what those three bytes happen to say. The
	struct's own `_required` answers it exactly: situ emits one for every
	struct whose extent its own bytes determine.

	**Read from the artifact rather than predicted.** Whether `_required`
	exists is decided inside `emit.py` by three of its methods, and the
	header says plainly what they decided -- so this asks the file instead
	of deriving the answer a second way, which is how two derivations come
	to disagree. `names.py` scans the runtime header for its function
	names on the same argument.

	Matching the WHOLE declaration is what makes it safe: a struct taking
	arguments (0050) has them in its `_required` signature too, and this
	writer has no way to pass them, so the exact-match refuses it without
	a second rule to maintain.
	"""
	return (f"situ_err_t {name}_required(const uint8_t *data, "
	        "uint32_t have, uint32_t *need)") in header


def _digit_bytes(radix: int) -> frozenset[int]:
	"""The bytes `situ_format_uint` can emit at this radix.

	Upper case only, which is that function's own choice and argued where it
	lives: a lower-case hex digit is a second spelling of one number and is
	refused on the way in rather than tolerated on the way out.
	"""
	alphabet = "0123456789ABCDEF"[:radix]
	return frozenset(ord(digit) for digit in alphabet)


def _minimal_run(placement: Placement) -> bool:
	"""Whether a text number is written as few digits as its value needs,
	then its delimiter: every delimited one. Where the schema takes leading
	zeros a value has many spellings and this writes the shortest, as it
	does a varint's; HTTP's chunk size, which RFC 9112 lets be padded, could
	be read and not written (26.1402). A `[minimal]` one with a width -- `hex u32 b[4]
	[minimal]` -- is written at that width like any other, and a value
	whose digits would need a leading zero is then refused by the validate
	after; this read every `[minimal]` one as delimited, and the builder
	generation of all four backends died on `delimiters[0]`."""
	return bool(placement.delimiters)


def _radix_refusal(placement: Placement) -> str | None:
	"""Why this member's digits cannot be written, or None.

	The runtime writes digits already -- `situ_format_uint`, which is
	`situ_parse_uint` backwards -- at a FIXED width, so the leading zeros
	are mandatory and one value is one byte sequence. What it cannot do is
	`[minimal]`, where the width follows the value; that needs the digit
	count, which is three lines on top of it rather than a second
	implementation of the conversion.
	"""
	scalar = placement.scalar
	assert scalar is not None
	if placement.scaled:
		# Reached here rather than at `_scalar_refusal`'s own `scaled`
		# check, which sits BELOW the radix branch and so never runs for a
		# member that has both. `situ_format_int` would write 1.5 as 1 --
		# the conversion fault `f32 x[2]` had, in a second construct.
		return "is scaled, so its digits carry a point the runtime does " \
		       "not format"
	if _minimal_run(placement):
		if not placement.delimiter_consumed:
			return "does not consume its delimiter, so the " \
			       "byte that ends it belongs to the member after it"
		# The first of several, as a byte run ends at (26.1021).
		ending = placement.delimiters[0]
		if ending[0] in _digit_bytes(placement.radix or 10):
			# Nothing else keeps a `[minimal]` field unambiguous: the digits
			# stop at the first byte that is not one, so a delimiter that IS
			# one cannot be found.
			return f"ends at `{chr(ending[0])}`, which is a digit at radix " \
			       f"{placement.radix}"
	elif placement.is_bytes:
		return "is as many bytes as the message says, which is not computed " \
		       "from its value"
	elif placement.array_count is None:
		return "is written in digits with neither a width nor `[minimal]`"
	return None


def _delimited_refusal(placement: Placement) -> str | None:
	"""Why this run cannot be ended by writing its delimiter, or None.

	The delimiter is what says where the run stops, so writing one means
	guaranteeing it does not occur among the bytes. For a run of DIGITS
	that is a property of the radix and `_radix_refusal` settles it
	statically; for arbitrary bytes nothing can be known in advance, so the
	writer scans what the caller gave it and refuses rather than altering
	it. Scanning is the honest half of the trade: escaping would hand back
	a different message from the one that was asked for.

	Measured over the 45 corpus schemas when this was written: of 31
	delimited members in structs with no builder, 23 are a single consumed
	delimiter with no escape, quote or trim -- so the shapes refused below
	are the tail rather than the body.
	"""
	# `before` first, and the order is the whole diagnosis. Such a run
	# writes NO terminator -- the delimiter belongs to whatever follows --
	# so the number of delimiters it lists does not bear on it at all, and
	# asked the other way round a `before` run with several was told "which
	# byte to write after it is not stated" when no byte is its to write.
	#
	# Reported by hull 2026-10-09, who read this function rather than its
	# output: their `symbol` lists eight. `sexpr.symbol.name` is the corpus
	# instance, and the two tests over it and `http.header_field.value` are
	# what separate these two checks.
	if not placement.delimiter_consumed:
		return "is a `before` run, so nothing it writes ends it: whether " \
		       "the bytes after it begin with a delimiter is a property of " \
		       "what is written next, which composes it rather than being " \
		       "part of it"
	if len(placement.delimiters) > 1 and placement.delimiter_escape is not None:
		return f"ends at any of {len(placement.delimiters)} delimiters and " \
		       "escapes, so which of them an escape protects is not stated"
	if placement.delimiter_quote:
		return "is quoted, so where it ends depends on a quote this " \
		       "writer does not place"
	# Trimmed is writable (26.1014): the writer refuses content that starts
	# or ends with a byte the reader would trim, so what it puts down reads
	# back as given -- SMTP's command argument.
	return None


#: Stuffing codes a builder writes a region through (26.998), and whether
#: the generated encoder puts the region's delimiter down itself. SLIP and
#: PPP's encoders end the frame; SMTP's leaves `CRLF . CRLF` to the framing.
#: A code is here only where its encoder is known never to produce the
#: delimiter inside the body: that is what stuffing is for, but it holds
#: only for the delimiter the code protects, which `coded_refusal` checks.
WRITABLE_CODES: dict[str, bool] = {"slip": True, "ppp_async": True,
                                   "smtp_dot": False, "cobs": True}


def coded_code(shape: "Shape", placement: Placement) -> str | None:
	"""The stuffing code a region is written through, or None."""
	decl = (shape.codecs or {}).get(placement.codec or "")
	kernel = getattr(decl, "kernel", None)
	named = kernel.argument("code") if kernel is not None else None
	name = getattr(named, "name", None)
	return name if name in WRITABLE_CODES else None


def coded_refusal(struct: ResolvedStruct, placement: Placement,
		shape: "Shape") -> str | None:
	"""Why a coded region cannot be written from the caller's content.

	The caller hands over what the region DECODES to, and the writer encodes
	it -- the division `_escaped` already makes for an escape byte, here
	with the codec as the rule (26.998). It needs a derived stuffing code
	whose encoder situ generates, one delimiter that code protects, and an
	interior that is one plain byte run: content with fields in it would be
	a struct the caller builds first, which no builder here composes yet.
	"""
	from situc.codegen.c.derived import ESCAPE_STUFFING

	code = coded_code(shape, placement)
	if code is None:
		return "is a coded region, and only a derived stuffing code " \
		       f"({', '.join(sorted(WRITABLE_CODES))}) is written from " \
		       "the content: the bytes on the wire are the codec's output"
	if len(placement.delimiters) != 1 or not placement.delimiter_consumed:
		return "is a coded region with no single delimiter of its own to " \
		       "write after the encoded bytes"
	ends = placement.delimiters[0]
	if code in ESCAPE_STUFFING:
		if ends != bytes([ESCAPE_STUFFING[code][1]]):
			return f"ends at a delimiter `{code}` does not escape, so an " \
			       "encoded body could contain it"
	elif code == "smtp_dot" and ends != b"\r\n.\r\n":
		return "ends at a delimiter dot-stuffing does not protect"
	elif code == "cobs" and ends != b"\x00":
		return "ends at a delimiter other than the zero COBS keeps out"
	prefix   = placement.path + "."
	interior = [entry.placement for entry in struct.entries
	            if entry.placement.path.startswith(prefix)]
	if len(interior) != 1 or interior[0].element_bits != BITS_PER_BYTE \
			or interior[0].sized_by != "remaining" \
			or interior[0].type_name in (shape.structs or {}):
		return "is a coded region whose interior is not one byte run, so " \
		       "its content is a struct no builder here composes"
	return None


def is_float(placement: Placement) -> bool:
	"""A float the caller hands over as one; `f16` has no type in C and is
	its sixteen bits everywhere (26.1349)."""
	return placement.scalar is not None and placement.radix is None \
		and placement.scalar.kind is ScalarKind.FLOAT \
		and placement.scalar.bits in (32, 64)


def _scalar_refusal(placement: Placement, plain: bool = False) -> str | None:
	"""Why this scalar's value is not its bytes in the runtime's own order.

	`plain` is a member whose value the caller gives as it is, whose float
	goes through the runtime's `_to_bits` (26.1389).

	Each of these has a conversion somewhere else in the tree, and a second
	copy here is the fault `owned.py` records against its own BCD: the two
	were self-consistent and wrong together, so a round trip returned
	SITU_OK about a date the bytes did not spell.
	"""
	scalar = placement.scalar
	assert scalar is not None
	if scalar.kind is ScalarKind.BCD or scalar.is_bcd:
		return "is packed BCD, whose value is not its bytes"
	if scalar.kind is ScalarKind.FLOAT and not plain:
		return "is floating point"
	if scalar.kind in (ScalarKind.SFIXED, ScalarKind.UFIXED):
		return "is fixed point, whose value is scaled"
	if placement.radix is not None:
		return _radix_refusal(placement)
	if placement.scaled:
		return "is scaled, so its value is not its bits"
	if placement.varint:
		return "is a varint, whose width depends on its value"
	if scalar.bits % BITS_PER_BYTE:
		return f"is {scalar.bits} bits wide, so it shares a byte with its " \
		       "neighbours and cannot be appended on its own"
	if scalar.bits not in WORD_WIDTHS \
			and placement.endian is ast.Endian.NATIVE:
		# Whole bytes and written a byte at a time (26.1003), in an order
		# the schema names: the host's is one situc running elsewhere
		# cannot know.
		return f"is {scalar.bits} bits wide, in native order, and only one " \
		       "in a stated order is written a byte at a time -- 8, 16, 32 " \
		       "and 64 bits are words"
	if placement.offset_bits is not None \
			and placement.offset_bits % BITS_PER_BYTE:
		return "does not start on a byte boundary"
	return None


def _member_refusal(placement: Placement,
		inverse: invariant.Linear | None = None,
		declined: str | None = None,
		stated: bool = False) -> str | None:
	"""Why this member is beyond the first writer, by name.

	Everything here is a real construct that a later increment may reach.
	Refusing by name is the point: 0032 asks a rung to be absent rather
	than defaulted where the schema states something it cannot hold to.
	"""
	if placement.kind == "checksum" or placement.tag_covers:
		# Handled in `plan`, which has the header to ask.
		return None
	if placement.kind == "variant":
		return "is a variant, so which arm to write is the caller's choice " \
		       "and not yet expressible"
	if placement.kind not in ("field", "reserved", "preamble"):
		# Four kinds reached here and each got its own kind as the whole
		# reason -- "is a sealed", which is not even a sentence. A refusal
		# is the builder's only interface for what it cannot do, so each
		# says what the construct is and why it is not written.
		return {
			# Written by `plan`, through the caller's seal (26.1192);
			# this is what is left for a region `plan` did not reach.
			"sealed": "is a sealed region, written only where it is the "
			          "struct's own member",
			"coded": "is a coded region, so the bytes on the wire are the "
			         "codec's output and not the ones a caller would hand "
			         "over",
			"tlv": "is a TLV region, and which of its fields are present "
			       "is a choice no parameter here can express -- the same "
			       "gap a variant had before it got one builder per arm",
			"marker": "is a marker, whose value the schema pins: it needs "
			          "no caller and is not written yet because a pinned "
			          "SCALAR takes a different path from a pinned run",
		}.get(placement.kind, f"is a {placement.kind}, which this writer "
		                      "has no case for")
	if placement.codec is not None:
		return "passes through a codec"
	if placement.sealed_by or placement.sealed_nonce or placement.sealed_key:
		return "is sealed, and sealing is rung 3's"
	if placement.index_table is not None:
		return "is an index table"
	if placement.delimiters and placement.radix is None:
		return _delimited_refusal(placement)
	# A `[remaining] max N` run of BYTES is the plain `[remaining]` span: the
	# bound is the view's, and the finished message is validated against
	# the view, so it is held there rather than stated twice (26.1119).
	if placement.remaining_cap and placement.element_bits != BITS_PER_BYTE:
		return "takes whatever is left, so its length is the frame's"
	# An expression over `remaining` carries no tree to invert -- gzip's
	# `max(remaining, 8) - 8`, the deflate stream before the trailer -- and
	# reached the assertion below, the first to get this far (26.1183).
	# `plan` writes it as the caller's bytes, held to the reader.
	if placement.size_expr is not None and placement.size_ast is None \
			and inverse is None and not stated:
		return "takes what the frame leaves, which only the reader can say"
	if placement.size_expr is not None and inverse is None and not stated:
		# `inverse` says the caller has already run the expression
		# backwards, `stated` that a struct argument gives the length so
		# there is nothing to run backwards, and `declined` why neither
		# could -- all three being knowledge `plan` has and a placement
		# does not. Without the first this said "cannot invert" about
		# every expression, including the eight it can (26.630); without
		# the second the assertion below fired on `block + 1`, which is
		# what an assertion is for.
		assert declined is not None, placement.size_expr
		if placement.tally_ast is not None:
			return (f"ends where a sum of its elements does, "
			        f"`{placement.size_shown}`, and no field says how many "
			        "elements that is")
		return (f"is sized by the expression `{placement.size_expr}`, "
		        f"which {declined}")
	return None


def _most_digits(placement: Placement) -> int:
	"""The most bytes a delimited number takes where no `max` says: its
	type's widest value, a sign, and what ends it."""
	assert placement.scalar is not None and placement.radix is not None
	digits, left = 1, (1 << placement.scalar.bits) - 1
	while left >= placement.radix:
		left   //= placement.radix
		digits += 1
	return digits + placement.scalar.signed + len(placement.delimiters[0])


def _value_part(role: str, placement: Placement, local: str,
		sizes: Placement | None = None) -> Part:
	"""One member whose value the writer puts down, in bits or in digits."""
	scalar = placement.scalar
	assert scalar is not None
	if placement.radix is None:
		return Part(role, placement, local,
		            scalar.bits // BITS_PER_BYTE, sizes=sizes)

	# A radix member's WIDTH is its digits, not its value's width: `decimal
	# u32` is a u32 worth of value in up to ten bytes of wire. A minimal one
	# has no fixed width at all, so it carries none.
	run = _minimal_run(placement)
	most = placement.array_count or 0
	if run:
		most = (_most_digits(placement)
		        if placement.size_max_bits is None
		        else placement.size_max_bits // BITS_PER_BYTE)
	return Part(role, placement, local,
	            0 if run else most,
	            sizes=sizes, radix=placement.radix,
	            minimal=run,
	            delimiter=placement.delimiters[0] if run else b"",
	            digits=most)


def _by_length(struct: ResolvedStruct) -> bool:
	"""Whether a variant of `struct` is switched on `remaining` (26.1125)."""
	return any(entry.placement.kind == "variant"
	           and entry.placement.discriminant == "remaining"
	           for entry in struct.entries)


def ident_view(inner: str) -> str:
	"""`<inner>_view`, where `inner` is already prefixed."""
	return f"{inner}_view"


def ident_validate(inner: str) -> str:
	return f"{inner}_validate"


def computes_itself(header: str, name: str) -> bool:
	"""Whether the emitted header can compute this tag's value.

	A tag whose schema names no codec -- a MAC, a signature -- has no
	`_compute`, and situ cannot invent one: of the twelve tags in structs
	refused for one, nine are that, and the three that are not are a CRC
	and two sums. Read from the artifact for `frames_itself`'s reason: the
	header says what was emitted, and deriving it a second way is how two
	answers come to disagree.
	"""
	return (f"situ_err_t {name}_compute(situ_view_t view, "
	        "uint32_t *out)") in header or computes_over_a_prefix(header, name)


def computes_over_a_prefix(header: str, name: str) -> bool:
	"""Whether this tag's `_compute` sums bytes the message does not hold.

	UDP's and TCP's checksums run over a pseudo-header first -- the
	addresses, the protocol and the length, twelve bytes that are nowhere
	in the datagram -- which the schema says with `prefix(...)` (14.2a)
	and the emitted `_compute` and `_check` both take as `prefix` and
	`prefix_len`.

	Asked separately because the writer's refusal for a tag it cannot
	compute said "names no codec", and for these two that was false: they
	name one, and what they need is bytes only a caller has. The arity of
	the emitted function is what distinguishes them, which is why this
	reads the artifact rather than the schema -- the header is what the
	call has to match.
	"""
	return (f"situ_err_t {name}_compute(situ_view_t view, "
	        "const uint8_t *prefix, uint32_t prefix_len, "
	        "uint32_t *out)") in header


def _recomputed(header: str, prefix: str, struct: ResolvedStruct,
		held: Placement) -> str:
	"""The reader's recompute of a field an `invariant` derives, as the
	writer calls it; empty where there is none to call (26.2125). One whose
	value is not its bits keeps its argument."""
	if held.derived_by is None or held.radix is not None or held.scaled \
			or held.scalar is None or held.scalar.is_bcd \
			or held.scalar.is_fixed_point:
		return ""
	name  = ident(prefix, struct.name, _local(struct, held), "recompute")
	given = "".join(f", {traverse.argument_name(one)}"
	                for one in traverse.arguments(struct))
	return f"{name}(&{MSG}, {VIEW}{given})" \
		if f"static inline void {name}(" in header \
		or f"static inline void {name}_given(" in header else ""


def packed(placement: Placement) -> bool:
	"""Whether this member shares a byte rather than owning whole ones.

	Either because it is not a whole number of bytes wide, or because it
	does not start on a byte boundary. `owned.py` splits its writer on the
	same question and this is the same answer, which is why the ORDER
	comes from `traverse.bit_extractor` here too: two derivations of which
	way the bits run is how a little-endian `u24` came to be read one way
	and written the other (26.285).
	"""
	if placement.scalar is None or placement.size_bits is None:
		return False
	if placement.offset_bits is None or placement.peek:
		return False		# a peek writes nothing, so it joins no group
	if traverse.bit_run(placement):
		return False		# several values, which no one of a group's is
	if placement.parameter:
		return False		# nor does an argument, which is no bytes at
					# all: MQTT's `u2 qos` was refused as a group
					# off a byte boundary (26.1022)
	return bool(placement.size_bits % BITS_PER_BYTE
	            or placement.offset_bits % BITS_PER_BYTE)


def _packed_groups(members: list[Placement]
		) -> dict[int, tuple[int, int, int]]:
	"""For each packed member, where it sits in its group and how big that
	group is: `(bit within the group, group bytes, index of the first)`.

	A group is a maximal run of consecutive packed members. It has to start
	on a byte boundary and span whole bytes, because the writer zeroes
	those bytes and then sets bits inside them -- a group that straddled a
	boundary would need the byte before it back, which append-only does not
	have.
	"""
	found: dict[int, tuple[int, int, int]] = {}
	index = 0
	while index < len(members):
		if not packed(members[index]):
			index += 1
			continue
		last = index
		while last + 1 < len(members) and packed(members[last + 1]):
			last += 1
		first_bit = members[index].offset_bits or 0
		end_bit = ((members[last].offset_bits or 0)
		           + (members[last].size_bits or 0))
		# Bits above a number that starts in their byte end part way through
		# it, and the number's own writer keeps them (26.922).
		if first_bit % BITS_PER_BYTE == 0 \
				and ((end_bit - first_bit) % BITS_PER_BYTE == 0
				     or members[last].shares_byte):
			span = -(-(end_bit - first_bit) // BITS_PER_BYTE)
			for at in range(index, last + 1):
				found[at] = ((members[at].offset_bits or 0) - first_bit,
				             span, index)
		index = last + 1
	return found


def wide_peek(part: Part) -> bool:
	"""Whether an arm's peeked discriminant is more than its first byte.

	Matroska's `peek u64 written`: no byte of the arm says it alone, so the
	arm is held to its case through the reader's own getter once the
	message is whole, rather than by a first-byte test (26.1028).

	And an arm that is no struct, which was held to nothing: a run ended by
	its delimiter beginning with another arm's letter was built, and read
	as that arm (26.1531).
	"""
	disc = part.peeked
	return disc is not None and (part.role != NESTED
	                             or disc.size_bits > BITS_PER_BYTE
	                             or bool((disc.offset_bits or 0)
	                                     % BITS_PER_BYTE))


def peeked_byte(local: str, part: Part) -> str:
	"""An arm's first byte, as much of it as its peeked discriminant reads."""
	disc = part.peeked
	if disc is None or disc.size_bits >= BITS_PER_BYTE:
		return f"{local}[0]"
	if disc.bit_order is ast.BitOrder.LSB_FIRST:
		return f"({local}[0] & {(1 << disc.size_bits) - 1})"
	return f"({local}[0] >> {BITS_PER_BYTE - disc.size_bits})"


def _arm_placement(struct: ResolvedStruct, path: str) -> Placement | None:
	"""The placement an arm selects, which is an entry under the variant."""
	for entry in struct.entries:
		if entry.placement.path == path:
			return entry.placement
	return None


def hands_over(header: str, name: str, prefix: str,
		structs: Mapping[str, ResolvedStruct] | None) -> bool:
	"""Whether a `name` can be passed as bytes the writer verifies.

	Two conditions, and the second needs the schema rather than the
	header: it must have a `_required`, and it must not end `before` a
	byte it does not own.
	"""
	if not frames_itself(header, struct_ident(prefix, name)):
		return False
	inner = structs.get(name) if structs is not None else None
	return inner is None or not ends_before_a_byte_it_does_not_own(inner)


def run_arguments(struct: ResolvedStruct, held: Placement,
		parts: list[Part], header: str, prefix: str,
		structs: Mapping[str, ResolvedStruct] | None) -> tuple[str, ...] | None:
	"""What a run of an argued struct hands each element, or None (26.1017).

	pcap's `record(order = magic) packets[remaining]` and TIFF's
	`ifd_entry(order = order) entries[count]`: the element frames itself,
	but its `_required` takes the argument as well, which `frames_itself`'s
	exact match refuses. The writer can pass it wherever the value is one
	the caller has already handed over -- an endian marker this struct
	wrote earlier, which the reader passes as its literal and the caller
	passed as the same literal, or one of this struct's own arguments.
	Anything computed is left refused.
	"""
	inner = (structs or {}).get(held.type_name or "")
	if not held.arguments or inner is None \
			or ends_before_a_byte_it_does_not_own(inner):
		return None
	name = ident(prefix, held.type_name or "")
	if (f"situ_err_t {name}_required(const uint8_t *data, uint32_t have, "
	    "uint32_t *need, ") not in header:
		return None
	given = dict(held.arguments)
	order = [one.name for one in traverse.arguments(inner)]
	if sorted(order) != sorted(given):
		return None
	own = {one.name: traverse.argument_name(one)
	       for one in traverse.arguments(struct)}
	markers = {part.placement.name: part.local for part in parts
	           if part.role == MARKER}
	values: list[str] = []
	for param in order:
		expr = given[param]
		if expr in markers:
			values.append(markers[expr])
		elif expr in own:
			values.append(own[expr])
		else:
			return None
	return tuple(values)


def _arm_refusal(placement: Placement, header: str, prefix: str,
		structs: Mapping[str, ResolvedStruct] | None) -> str | None:
	"""Why this arm's content cannot be written.

	An arm holds one member, so what can be written is what can be written
	anywhere: a whole-byte scalar, or a struct whose own bytes state its
	extent. The second is `frames_itself`'s question again, asked of the
	arm rather than of a nested field.
	"""
	if _arm_rows(placement, structs) \
			or _arm_records(placement, structs) is not None:
		return None
	if placement.array_count is not None \
			and placement.type_name in (structs or {}):
		return f"holds {placement.array_count} `{placement.type_name}`, " \
		       "and no one length is theirs to hold the bytes to"
	if placement.type_name and hands_over(header, placement.type_name,
	                                      prefix, structs):
		return None

	# A scalar arm, counted or not. Seven of these said "holds a `u8`,
	# which cannot be handed over as bytes" -- a message about structs,
	# for a byte run. An arm's content is one member and it is whatever
	# that member is.
	if placement.scalar is not None \
			and placement.type_name not in (structs or {}):
		if placement.array_count is not None and placement.radix is None:
			# A fixed run of BYTES is placed the way one is anywhere.
			if placement.element_bits == BITS_PER_BYTE:
				return None
			# Wider ones are a member's wide run, element by element in
			# their order: TIFF's `u16 shorts[2]` (26.1531).
			# Of those a word holds, as a member's are: `u24 x[2]` had a
			# writer that called a function nobody wrote.
			if placement.element_bits not in WORD_WIDTHS:
				return f"is a run of {placement.element_bits}-bit elements, " \
				       "not of bytes"
			why = _scalar_refusal(placement, plain=True)
			return None if why is None else f"is a run whose element {why}"
		if _arm_ended(placement):
			return _delimited_refusal(placement)
		if placement.radix is None and placement.element_bits \
				!= BITS_PER_BYTE and (placement.sized_by
				                      or placement.size_expr) \
				and not _arm_wide(placement):
			# Written as ONE element until 26.1189, which the closing
			# validation refused for every length but one.
			return f"holds a run of {placement.scalar.bits}-bit " \
			       f"elements as long as `{placement.size_expr or placement.sized_by}`, and an " \
			       "arm places a run of bytes but not of wider elements"
		# A float by its bits, as a plain member's is (26.2033).
		return _scalar_refusal(placement, plain=True)

	inner = (structs or {}).get(placement.type_name or "")
	if inner is not None:
		# Which of the two it is, rather than "either or": the header says
		# whether a `_required` was emitted and the schema says whether it
		# ends `before` a byte it does not own, and both are in hand here.
		# Measured over the corpus when this was written: fifteen were the
		# first and two the second, and the message named neither.
		if not frames_itself(header, struct_ident(prefix, placement.type_name)):
			return f"holds a `{placement.type_name}`, whose own bytes do " \
			       "not state its extent -- situ emits no `_required` for " \
			       "it -- so the writer cannot tell one from a longer blob"
		return f"holds a `{placement.type_name}`, which ends `before` a " \
		       "byte it does not own, so its own `_required` can never " \
		       "answer the length a caller passes"
	if placement.type_name:
		return f"holds a `{placement.type_name}`, which is neither a " \
		       "scalar nor a struct of this schema"
	return "holds something this writer cannot place"


def _arm_part(struct: ResolvedStruct, placement: Placement, header: str,
		prefix: str,
		structs: Mapping[str, ResolvedStruct] | None) -> Part:
	"""The arm's content: bytes the caller built, or one scalar."""
	# The arm's own name through `bare_name`, not a fragment chopped out of
	# the local: splitting `body_write_register` on underscores gave
	# `register`, which is a C keyword, and modbus would not compile. Fourth
	# instance today of one class -- a name that reaches a parameter has to
	# go through `bare_name`, and every instance came from COMPUTING a
	# fragment instead of asking for the name.
	local = bare_name(placement.name or "body")
	if _arm_rows(placement, structs):
		return Part(SPAN, placement, local)
	records = _arm_records(placement, structs)
	if records is not None:
		return Part(RUN, placement, local, records)
	if placement.type_name and hands_over(header, placement.type_name,
	                                      prefix, structs):
		return Part(NESTED, placement, local,
		            inner=ident(prefix, placement.type_name))
	# A number in digits counts its digits there, and is one number.
	if placement.array_count is not None and placement.radix is None:
		if placement.element_bits != BITS_PER_BYTE:
			return Part(WIDE, placement, local, placement.array_count,
			            bit_at=(placement.element_bits or 0) // BITS_PER_BYTE)
		return Part(RUN, placement, local, placement.array_count)
	if _arm_wide(placement):
		return Part(WIDE, placement, local,
		            bit_at=(placement.element_bits or 0) // BITS_PER_BYTE)
	# A run to the end of the arm is bytes and a length, not one scalar:
	# `u8 raw[remaining]` carries a u8 and no count, and as the arm of a
	# variant that states its size it was written as one byte while the
	# size field asked for a `raw_len` nothing declared -- a builder header
	# that did not compile (26.1096's `opaque_arm_section`).
	if placement.sized_by == "remaining" and placement.radix is None:
		return Part(SPAN, placement, local)
	# And so is one a field, a parameter or an expression sizes: DNS's
	# `u8 text[rest]` took ONE byte, so a label of any other length was
	# refused by the closing validation and the builder could write only
	# one-letter labels (26.1189). Its length is the caller's bytes; the
	# plan computes the field from them where it can and holds the message
	# to its reader's extent where it cannot.
	if _arm_span(placement):
		return Part(SPAN, placement, local)
	# And a run its delimiter ends, as a member's is: `u8 line[] until
	# ","` was ONE byte as well, before the delimiter the reader needs
	# (26.1189). `_arm_refusal` has settled the shape.
	if _arm_ended(placement):
		part = Part(ENDED, placement, local,
		            delimiter=placement.delimiters[0],
		            digits=placement.delimiter_cap or 0)
		part.trim = tuple(placement.trim_set)
		# Several delimiters: where the reader stops depends on the
		# content too, and an arm has no `_len` to ask, so the message is
		# held to its extent instead (below).
		part.held = len(placement.delimiters) > 1
		return part
	return _value_part(SCALAR, placement, local)


def _arm_ended(placement: Placement) -> bool:
	"""Whether an arm is a run of bytes its delimiter ends."""
	return bool(placement.delimiters) and placement.radix is None \
		and placement.array_count is None and placement.scalar is not None \
		and placement.element_bits == BITS_PER_BYTE


def _arm_span(placement: Placement) -> bool:
	"""Whether an arm is a run of bytes as long as something it names."""
	return placement.array_count is None and placement.radix is None \
		and placement.element_bits == BITS_PER_BYTE \
		and placement.scalar is not None \
		and bool(placement.sized_by or placement.size_expr)


def _arm_wide(placement: Placement) -> bool:
	"""Whether an arm is a run of words as long as something it names, which
	the caller hands over as values and a count (26.2033)."""
	return placement.array_count is None and placement.radix is None \
		and placement.element_bits in WORD_WIDTHS[1:] \
		and placement.scalar is not None \
		and bool(placement.sized_by or placement.size_expr) \
		and _scalar_refusal(placement, plain=True) is None


def _by_the_byte(arm: Placement,
		inverse: invariant.Linear) -> invariant.Linear:
	"""A variant's stated size, whose arm the caller may hand over as values:
	the field counts their bytes, and not them as a run's own does."""
	if not _arm_wide(arm):
		return inverse
	return invariant.Linear(inverse.path, inverse.scale, inverse.offset,
	                        (arm.element_bits or 0) // BITS_PER_BYTE)


def _claimed_by(variant: Placement) -> tuple[int, ...]:
	"""The discriminant values a variant's named arms claim."""
	return tuple(sorted({int(case.value) for case in (variant.arm_cases or ())
	                     if case.value is not None}))


def _arm_body(struct: ResolvedStruct, case: Arm, claimed: tuple[int, ...],
		disc: Placement | None, shape: Shape
		) -> tuple[Part | None, str | None]:
	"""What one arm writes, or why it cannot."""
	inner = _arm_placement(struct, str(case.member))
	if inner is None:
		return None, f"`{case.member}` is not a member of this struct"
	if traverse.pad_alignment(inner) is not None:
		# At the cursor, which is the holder's: an arm's pad is measured from
		# the struct the variant is in, as the reader measures it.
		return Part(PAD, inner, bare_name(inner.name or "pad")), None
	# Argued first: an arm whose extent is its argument (26.1012) that also
	# ends the message -- DNS's RDATA -- keeps its length check, which a
	# tail taking arguments would leave to the closing validation alone
	# (26.1022).
	argued = argued_bytes(struct, inner, shape)
	tail = argued is None and _ends_the_message(struct, inner, shape)
	# Handed arguments and not the message's end: pcapng's
	# `enhanced_packet(body_length = ...)` before the trailing length. As a
	# member handed them is, it is the closing validation's, with the
	# message held to its extent (26.1189).
	nested = (shape.structs or {}).get(inner.type_name or "")
	handed = not tail and argued is None and nested is not None \
		and bool(inner.arguments) \
		and not ends_before_a_byte_it_does_not_own(nested)
	# Framed by a variant that states its size, and no `_required` of its
	# own: PNG's PLTE, a `plte_body` that `remaining` ends. The variant's
	# size is computed from the bytes handed over, so they are the whole
	# arm, and its content is the closing validation's (26.1491).
	enclosing = traverse.enclosing_arm(struct, inner)
	framed = not tail and argued is None and not handed \
		and nested is not None and enclosing is not None \
		and enclosing[0].size_expr is not None \
		and not frames_itself(shape.header,
		                      struct_ident(shape.prefix, inner.type_name or "")) \
		and not ends_before_a_byte_it_does_not_own(nested)
	handed = handed or framed
	why = None if tail or argued or handed else _arm_refusal(
		inner, shape.header, shape.prefix, shape.structs)
	if why:
		# The LOCAL name, as every other member-level message uses: this
		# quoted the full dotted path including the struct, so one reader
		# had two shapes to learn.
		return None, f"`{traverse.local_name(struct, inner)}` {why}"
	part = (Part(NESTED, inner, bare_name(inner.name or "body"),
	             inner=ident(shape.prefix, inner.type_name or ""))
	        if tail or argued or handed else
	        _arm_part(struct, inner, shape.header, shape.prefix, shape.structs))
	part.tail = tail
	part.framed = framed
	held = (shape.structs or {}).get(inner.type_name or "")
	part.deferred = handed or (tail and held is not None and bool(
		traverse.arguments(held)))
	# Its content is the closing validation's, which descends with the
	# arguments the reader derives -- and takes bytes past what the arm
	# then reads as trailing. So the whole message is held to its extent
	# as well: SETTINGS handed `length = 3` and one byte reads as nine
	# bytes of frame, the tenth belonging to nothing (26.1189).
	#
	# Not where the variant states its size: that field is computed from
	# the arm's bytes, so the message ends where they do by construction
	# -- MQTT's PUBLISH, whose packet has a `_required` and no `_extent`.
	found = traverse.enclosing_arm(struct, inner)
	sized = found is not None and found[0].size_expr is not None
	part.held = not sized and (part.deferred or part.held or (
		inner.sized_by != "remaining"
		and (part.role == SPAN or part.role == WIDE and _arm_wide(inner))))
	if argued is not None:
		part.equals = _local(struct, argued)
	# Where the discriminant is peeked, nothing was written for it and
	# `_validate` cannot help: bytes beginning with another arm's kind are a
	# VALID message of that other arm, so a caller who asked for this one
	# would be told SITU_OK about something else. The arm's first byte is
	# therefore checked against the case this builder is for -- or, for the
	# default arm, against every case it is not.
	if disc is not None and disc.peek:
		value = case.value
		part.value  = -1 if value is None else int(value)
		part.others = claimed
		part.peeked = disc
	return part, None


def _ends_the_message(struct: ResolvedStruct, inner: Placement,
		shape: Shape) -> bool:
	"""Whether an arm's struct may be handed over without a `_required`.

	It has none because it ends where its view does -- `u8 media[remaining]`
	-- and that is exactly where the MESSAGE ends when the variant is the
	struct's last member: the caller's bytes are then one whole value of
	the arm however long they are, the writer having chosen the extent.
	fuzznet's call frames are this shape, one message a datagram, and the
	alternative was a length field carried only so a builder could be made
	(26.973). Anywhere else the refusal stands: a blob one byte too long
	would swallow what follows.
	"""
	held = (shape.structs or {}).get(inner.type_name or "")
	# A struct the data sizes: a fixed one's extent is its own, and one
	# with no `_required` for some other reason keeps the refusal it had.
	if held is None or held.layout.is_fixed_size \
			or frames_itself(shape.header, struct_ident(shape.prefix, held.name)):
		return False
	if ends_before_a_byte_it_does_not_own(held):
		return False
	found = traverse.enclosing_arm(struct, inner)
	members = traverse.own_members(struct)
	return found is not None and bool(members) \
		and members[-1].path == found[0].path


def argued_bytes(struct: ResolvedStruct, inner: Placement,
		shape: Shape) -> Placement | None:
	"""The length field an arm's struct is sized by, where it is nothing
	but one byte run that long (26.1012).

	`case 1: a_data(size = rdlength) a;` with `a_data { parameter u16 size;
	u8 data[size] [holds = ipv4_address]; }` -- DNS's RDATA, wasm's section
	bodies. The struct states no extent of its own, so it has no
	`_required`; but its extent IS its argument, a field this struct carries
	and the caller passes, so the caller's bytes are one of it exactly when
	they are that long. Their content is checked by the closing `validate`,
	which hands the arm the same argument a reader does.
	"""
	held = (shape.structs or {}).get(inner.type_name or "")
	if held is None or len(inner.arguments) != 1:
		return None
	param, expr = inner.arguments[0]
	members = [entry.placement for entry in held.entries
	           if "." not in entry.placement.path[len(held.name) + 1:]]
	params = [one for one in members if one.parameter]
	body = [one for one in members if not one.parameter]
	if len(params) != 1 or params[0].name != param or len(body) != 1:
		return None
	run = body[0]
	if run.sized_by != param or run.element_bits != BITS_PER_BYTE \
			or run.type_name in (shape.structs or {}):
		return None
	field = next((one for one in traverse.own_members(struct)
	              if one.name == expr
	              and (one.scalar is not None or one.varint is not None)),
	             None)
	return field


def _peek_after(struct: ResolvedStruct, part: Part, prefix: str
		) -> list[str]:
	"""The reader's discriminant against the case this arm is for."""
	assert part.peeked is not None
	getter = ident(prefix, struct.name,
	               traverse.local_name(struct, part.peeked), "get")
	test = (f"(uint64_t){getter}({VIEW}) != {part.value}ull"
	        if part.value >= 0 else
	        " || ".join(f"(uint64_t){getter}({VIEW}) == {v}ull"
	                    for v in part.others) or "0")
	return [
		f"\t/* {part.placement.name}: the discriminant the reader peeks is",
		"\t * not the first byte of a struct to test ahead, so it is asked",
		"\t * of the whole message: bytes saying another arm's case are a",
		"\t * valid message of THAT arm (26.1028). */",
		f"\tif ({test}) {{",
		"\t\treturn SITU_ERR_CONSTRAINT;",
		"\t}",
	]


def reads_another(part: Part, over: Callable[[Placement], str],
		label: Callable[[object], str], both: str, either: str,
		picked: Callable[[int, ArmOf], str]) -> str:
	"""What is true where the message, whole, chooses another arm than the
	one written, or nothing where it cannot (26.1987). `over` spells the
	reader's discriminant, `label` a case, `both` and `either` the two
	operators, and `picked` that a CHOSEN part was handed that arm."""
	if part.chosen_by is None:
		return ""
	got = over(part.chosen_by)

	def another(case: int | None) -> str:
		if case is None:
			return either.join(f"{got} == {label(one)}"
			                   for one in part.claimed)
		# A named arm of `switch (remaining)` is as many bytes as its name.
		return "" if part.chosen_by is not None \
			and part.chosen_by.discriminant == "remaining" \
			else f"{got} != {label(case)}"

	if part.role != CHOSEN:
		return another(part.case)
	return either.join(
		f"({picked(at, one)}{both}{test})" if one.value is not None
		or len(part.claimed) < 2 else f"({picked(at, one)}{both}({test}))"
		for at, one in enumerate(part.arms) if (test := another(one.value)))


def _tail_check(part: Part, local: str, held: Placement) -> list[str]:
	"""A tail arm's bytes are one whole value however long, if they validate.

	Taken as the arm's struct over all of them, which is the reading a
	receiver makes of the datagram's end (26.973) -- except where it takes
	arguments, which only the whole message supplies (26.1022).
	"""
	if part.framed:
		return [
			f"\t/* {local}: one whole `{held.type_name}`, which its",
			"\t * variant's stated size frames: that size is written from",
			"\t * these bytes, so they are the arm, and the closing",
			"\t * validation checks its content (26.1491). */",
			f"\tif ({part.local}_len != 0u && {part.local} == NULL) {{",
			"\t\treturn SITU_ERR_BOUNDS;",
			"\t}",
		]
	if part.deferred:
		return [
			f"\t/* {local}: one whole `{held.type_name}`, which takes",
			"\t * arguments the message supplies, so its content is checked",
			"\t * by the closing validation, and where it does not end the",
			"\t * message its extent by the message's (26.1189). */",
			f"\tif ({part.local}_len != 0u && {part.local} == NULL) {{",
			"\t\treturn SITU_ERR_BOUNDS;",
			"\t}",
		]
	return [
		f"\t/* {local}: one whole `{held.type_name}`, which ends the",
		"\t * message: its extent is the bytes the caller handed over, so",
		"\t * they are taken as one over all of them and validated. */",
		f"\tif ({part.local}_len != 0u && {part.local} == NULL) {{",
		"\t\treturn SITU_ERR_BOUNDS;",
		"\t}",
		"\t{",
		f"\t\tsitu_msg_t  {NEED}_msg;",
		f"\t\tsitu_view_t {NEED}_view;",
		"",
		# Through `uintptr_t`: the message type has no const form, the
		# validation below only reads, and a cast straight to `uint8_t *`
		# discards the qualifier, which -Wcast-qual reports in a
		# consumer's build (26.1252).
		f"\t\tsitu_msg_init(&{NEED}_msg, (uint8_t *)(uintptr_t){part.local},"
		f" {part.local}_len);",
		f"\t\tif ({part.inner}_view(&{NEED}_msg, 0u, {part.local}_len,"
		f" &{NEED}_view) != SITU_OK",
		f"\t\t    || {part.inner}_validate({NEED}_view) != SITU_OK) {{",
		"\t\t\treturn SITU_ERR_CONSTRAINT;",
		"\t\t}",
		"\t}",
	]


def _of_no_bytes(part: Part, structs: Mapping[str, ResolvedStruct] | None
		) -> bool:
	"""Whether an arm holds a struct of no members, which takes no value.

	This is how a schema spells an absent member, and a caller should not
	have to hand over an empty message to say so.
	"""
	inner = (structs or {}).get(part.placement.type_name or "")
	return part.role == NESTED and part.value == 0 and inner is not None \
		and inner.layout.is_fixed_size and inner.layout.size_bits == 0


def _counted_structs(part: Part, prefix: str,
		structs: Mapping[str, ResolvedStruct] | None) -> None:
	"""Have a varint or a bit field that counts structs find how many, as a
	whole-byte one does: `vint n; pair r[n];` takes its pairs as bytes, and
	was written their length (26.1424)."""
	run = part.sizes
	if run is not None and part.solved is None \
			and run.type_name in (structs or {}) \
			and _counted(run):
		part.inner = struct_ident(prefix, run.type_name or "")


def _counted(run: Placement) -> bool:
	"""Whether what sizes this run of structs is how many there are. One
	that takes what is left is measured by its variant's size, in bytes: an
	arm `row rows[remaining]` had its count written there, which the closing
	validation refused for every message (26.1531)."""
	return run.sized_by not in (None, "remaining") or run.size_expr is not None


def _arm_rows(placement: Placement,
		structs: Mapping[str, ResolvedStruct] | None) -> bool:
	"""Whether an arm is structs to the end of it, handed over as bytes.

	It was taken for one struct, so a builder refused two. One counted by a
	field stays one struct handed over: its bytes would be held to the
	message's extent, which such a struct need not state."""
	inner = (structs or {}).get(placement.type_name or "")
	return inner is not None and not placement.arguments \
		and not traverse.arguments(inner) \
		and not placement.delimiters and placement.repeat_while is None \
		and placement.sized_by == "remaining" and not placement.remaining_cap \
		and not ends_before_a_byte_it_does_not_own(inner)


def _arm_records(placement: Placement,
		structs: Mapping[str, ResolvedStruct] | None) -> int | None:
	"""The bytes of an arm that is so many structs of one size, `pair x[2]`.

	It was taken for one struct and a builder refused every two (26.2025).
	"""
	inner = (structs or {}).get(placement.type_name or "")
	if inner is None or placement.array_count is None \
			or not inner.layout.is_fixed_size \
			or not inner.layout.is_byte_sized or traverse.arguments(inner):
		return None
	return placement.array_count * inner.layout.size_bytes


def counts_by_walk(part: Part) -> bool:
	"""Whether this size field's value is what a walk over its run finds."""
	return part.role in (SIZE, VARINT, BITS) and bool(part.inner) \
		and part.sizes is not None


def _tally(part: Part, parts: list[Part], run: str, struct: ResolvedStruct,
		structs: Mapping[str, ResolvedStruct] | None) -> list[str]:
	"""Count the run at the field that states how many. The count is not
	known from a length the caller passed: it is what the walk finds, so the
	walk happens here rather than at the run further down."""
	assert part.sizes is not None
	tally = Part(REPEAT, part.sizes, run, inner=part.inner,
	             delimiter=(part.sizes.delimiters[0]
	                        if part.sizes.delimiters else b""))
	# The run's own part says what an argued element is handed.
	tally.args = next((other.args for other in parts
	                   if other.role == REPEAT
	                   and other.placement is part.sizes), ())
	return _walk(tally, traverse.local_name(struct, part.sizes), True, structs)


def _room_left(part: Part) -> list[Part]:
	"""The part that fills a pinned run to its `[size = N]`, if it is one."""
	room = traverse.pinned_bytes(part.placement)
	if room is None or part.role not in (SPAN, WIDE, REPEAT):
		return []
	return [Part(ROOM, part.placement, f"{part.local}_room", room,
	             bit_at=part.bit_at if part.role == WIDE else 1)]


def room_of(part: Part, parts: list[Part]) -> Part:
	"""The run a ROOM part fills behind."""
	return next(one for one in parts if one is not part
	            and one.placement is part.placement)


def _claimed_tag(struct: ResolvedStruct, disc: Placement,
		claimed: tuple[int, ...]) -> Part:
	"""The default arm's discriminant, which is the caller's to give."""
	part = _value_part(SCALAR, disc, _local(struct, disc))
	part.others = claimed
	return part


def _choosing(variants: list[Placement]) -> list[Placement]:
	"""The variants a builder chooses an arm of.

	Beside another, a variant taking no bytes of the frame is no choice: its
	arms are views placed elsewhere or nothing, and it switches on what the
	others write. TIFF's entry reads its value's four bytes through one
	variant and the bytes they point to through another, and with both
	counted its builders were one taking each arm as a value, which cannot
	hand `shorts`, a run (26.1606). Alone it stays a choice, as FS2's chain
	is: its arms name the builders.
	"""
	if len(variants) < 2:
		return variants
	return [held for held in variants
	        if not (held.is_fixed_size and held.size_bits == 0)]


def arms(struct: ResolvedStruct) -> list[Choice]:
	"""What a builder of this struct may choose, or nothing with no variant.

	One per case of a single variant, the arm being which builder you call.
	Several variants are one builder taking each arm as a value (26.881):
	they choose independently, and a builder per combination is a product
	of their arms.

	`default: error` is no choice: no message has that arm, so its builder
	could only ever refuse (26.883).
	"""
	variants = _choosing([held for held in traverse.own_members(struct)
	                      if held.kind == "variant"])
	if len(variants) > 1:
		return [EACH]
	if not variants:
		return []
	return [case for case in variants[0].arm_cases or ()
	        if case.member is not None or case.opaque]


def arm_name(case: Choice) -> str:
	"""What to call the builder for this arm.

	The arm's own member name, which is what the schema called it, so a
	reader of the header and a reader of the schema see one word. A default
	arm selecting nothing has no member to name it after. Arms handed over
	as values name no builder.
	"""
	if isinstance(case, Each):
		return ""
	member = case.member
	if member:
		return str(member).rsplit(".", 1)[-1]
	return "default"


def _held_to_its_version(struct: ResolvedStruct, parts: list[Part]
		) -> tuple[list[Part], str | None]:
	"""Refuse a version too old for the `[since]` members being written.

	The message carries them all, so at an older version it ends early as
	far as a reader can tell and what follows is another message's bytes.
	`rev = 1` passed `validate`, since the rules on those members are gated
	too. So the version field joins the values a part may not take.
	"""
	newest = max((one.placement.since or 0 for one in every_part(parts)),
	             default=0)
	if not newest:
		return parts, None
	name  = next(one.placement.version_field for one in every_part(parts)
	             if one.placement.since)
	field = next((one for one in parts if one.role == SCALAR
	              and one.placement.name == name), None)
	if field is None:
		return [], f"`{name}` is a version this writer cannot hold to " \
		           f"its `[since = {newest}]` members"
	field.others = (*field.others, *range(newest))
	return parts, None


def _indexed_refusal(struct: ResolvedStruct, table: Placement,
		members: list[Placement], parts: list["Part"], header: str,
		prefix: str) -> str | None:
	"""Why an offset table cannot be written from offsets the caller
	states, by name (26.1195).

	The entries are the offsets of elements after them, so no forward
	writer can compute them; but the caller can state them -- SQLite fills
	a page from its end, in an order the key does not follow -- and the
	writer places each element there and asks the reader afterwards.
	"""
	index = table.index_table
	assert index is not None
	if members.index(table) + 1 != len(members):
		return "is an index table with members after its elements, which " \
		       "land wherever its entries put them"
	if index.element is None or f" {ident(prefix, index.element, 'required')}" \
			"(const uint8_t *data" not in header:
		return "is an index table whose elements have no `_required` to " \
		       "tell one from the next"
	if f" {ident(prefix, index.element, 'required')}(const uint8_t *data, " \
			"uint32_t have, uint32_t *need)" not in header:
		return "is an index table whose elements take arguments, which " \
		       "the table does not hand them"
	if index.count_path is None and index.count_fixed is None \
			or index.count_path is not None and not any(
			one.placement.name == index.count_path and one.role == SIZE
			for one in parts):
		return "is an index table counted by something other than a " \
		       "field before it the writer computes"
	if index.base == "member":
		base = next((one for one in members
		             if one.name == index.base_member), None)
		if base is None or base.offset_bits is None:
			return "is an index table measured from a member at no fixed " \
			       "offset"
	elif index.base != "region":
		return f"is an index table measured from the {index.base}, which " \
		       "a builder of this struct does not hold"
	if table.marker is not None or index.entry_bits not in (8, 16, 32, 64) \
			or (index.entry_bits > 8 and table.endian is ast.Endian.NATIVE):
		return "is an index table whose entries are not words in a stated " \
		       "order"
	return None


def _sealed_refusal(struct: ResolvedStruct, region: Placement,
		members: list[Placement], parts: list["Part"], header: str,
		prefix: str) -> str | None:
	"""Why a sealed region cannot be written and sealed, by name.

	The caller hands the plaintext and a seal -- their AEAD, their key --
	and the writer puts the plaintext down, the tag's slot after it, and
	calls the seal over the bytes the reader says are which (26.1192). So
	the reader has to be able to say: the tag directly after the region,
	the two ending the struct, where `<tag>_covered()` and `_ptr()`
	answer once the message is whole.
	"""
	at = members.index(region)
	after = members[at + 1] if at + 1 < len(members) else None
	name = traverse.local_name(struct, region)
	if sum(one.kind == "sealed" for one in members) > 1:
		return "is a sealed region, one of several, and a builder calls " \
		       "one seal per message"
	if after is None or name not in after.tag_covers:
		return "is a sealed region its tag does not directly follow, so " \
		       "where the ciphertext ends is not where the tag says"
	if at + 2 != len(members):
		return "is a sealed region with members after its tag, which " \
		       "the seal would have to run before they are down"
	if _whole_bytes(after) is None:
		return "is a sealed region under a tag that is not whole bytes"
	tag = ident(prefix, struct.name, traverse.local_name(struct, after))
	if f"{tag}_covered(" not in header or f"{tag}_ptr(" not in header:
		return "is a sealed region under a tag whose reader states no " \
		       "coverage to seal over"
	if region.sealed_nonce and "." in region.sealed_nonce:
		reach = nonce_inside(struct, region, parts, header, prefix)
		return reach if isinstance(reach, str) else None
	for word, field in (("nonce", region.sealed_nonce),
	                    ("key", region.sealed_key)):
		if field is None:
			continue
		held = next((one for one in parts
		             if one.placement.name == field), None)
		if held is None and held_material(struct, field) is not None:
			# The caller holds it: an argument of the builder (26.1512).
			continue
		if held is None:
			return f"is a sealed region whose {word} `{field}` is not a " \
			       "member this struct writes before it"
		if word == "nonce" and (held.role not in (RUN, SPAN)
		                        or held.placement.element_bits
		                        != BITS_PER_BYTE):
			return f"is a sealed region whose nonce `{field}` is not a " \
			       "run of bytes"
		if word == "key" and held.role not in (SCALAR, SIZE):
			return f"is a sealed region whose key `{field}` is not a " \
			       "number"
		accessor = ident(prefix, struct.name, field,
		                 "ptr" if word == "nonce" else "get")
		if f"{accessor}(" not in header:
			return f"is a sealed region whose {word} `{field}` its " \
			       "reader has no accessor for"
	return None


def held_material(struct: ResolvedStruct, name: str | None) -> Material | None:
	"""The bytes the caller holds that `name` is, `parameter u8 iv[12]`
	(26.887), or None where it is not one."""
	return next((one for one in struct.layout.material if one.name == name),
	            None) if name else None


def held_arguments(parts: list[Part]) -> list[str]:
	"""A sealed region's nonce and key the caller holds, as C parameters
	of the builder and the unseal (26.1512), each at the width the schema
	states, which is the width the seal is handed."""
	region = next((one for one in parts if one.role == SEALED), None)
	if region is None:
		return []
	return [f"const uint8_t {bare_name(held.name)}[{held.size_bytes}]"
	        for held in (region.held_nonce, region.held_key)
	        if held is not None]


def nonce_inside(struct: ResolvedStruct, region: Placement,
		parts: list["Part"], header: str,
		prefix: str) -> tuple[str, str, int] | str:
	"""How the seal reaches a nonce inside a nested member, or why not.

	fuzznet's frame: `nonce = head.nonce`, the 24 bytes inside the
	authenticated `fzn_head` the caller builds. The nested member's view,
	then its field's pointer, and the field's whole bytes.
	"""
	field = region.sealed_nonce or ""
	outer, _, inner = field.partition(".")
	held = next((one for one in parts if one.placement.name == outer), None)
	found = next((entry.placement for entry in struct.entries
	              if traverse.local_name(struct, entry.placement) == field),
	             None)
	if held is None or held.role != NESTED or found is None \
			or "." in inner or region.sealed_key:
		return f"is a sealed region whose nonce `{field}` is not a " \
		       "member this struct writes before it"
	size = _whole_bytes(found)
	if found.element_bits != BITS_PER_BYTE or size is None:
		return f"is a sealed region whose nonce `{field}` is not a run " \
		       "of bytes"
	view = ident(prefix, struct.name, outer, "view")
	pointer = ident(prefix, held.placement.type_name or "", inner, "ptr")
	if f"{view}(" not in header or f"{pointer}(" not in header:
		return f"is a sealed region whose nonce `{field}` its reader has " \
		       "no accessor for"
	return view, pointer, size


def _recount(header: str, struct: ResolvedStruct, held: Placement,
		prefix: str) -> str:
	"""The reader's count of a run in the message just written, or nothing
	where the header declares none."""
	name = ident(prefix, struct.name, traverse.local_name(struct, held), "count")
	for called in (f"{name}_given", name):
		if f" {called}(situ_view_t view" in header:
			return f"{called}({VIEW}{_passed(header, called, struct)})"
	return ""


def _passed(header: str, accessor: str, struct: ResolvedStruct) -> str:
	"""The struct's arguments, as a reader's accessor takes them after its
	view and outputs -- read from its declaration, which is the witness to
	what it takes."""
	at = header.find(f" {accessor}(situ_view_t view")
	if at < 0:
		return ""
	declared = header[at:header.find(")", at)]
	return "".join(f", {traverse.argument_name(held)}"
	               for held in traverse.arguments(struct)
	               if traverse.argument_name(held) in declared)


def _takes_the_rest(placement: Placement) -> bool:
	"""Whether a run is as long as what the frame leaves it."""
	return placement.sized_by == "remaining" \
		or any(word == "remaining" for word in
		       (placement.size_expr or "").replace("(", " ").replace(
		           ")", " ").replace(",", " ").split())


def plan(struct: ResolvedStruct, shape: Shape | None = None,
		arm: Choice | None = None) -> tuple[list[Part], str | None]:
	"""What the writer does for each member, or the first reason it cannot.

	The order is the schema's, which is what makes the pass forward-only.

	`arm` is which case of a variant this plan writes. A variant needs one
	function per arm rather than a parameter saying which, because the
	discriminant is then **decided by the function the caller chose** and
	cannot disagree with the body -- the same argument as computing a size
	field rather than asking for it.
	"""
	# A register is a bus transaction rather than bytes in a buffer and gets
	# an entirely different API (15.1), so there is no view to validate
	# through and nothing to append into. A struct that is not a whole
	# number of bytes has no accessors at all. Both are read from the layout
	# where `emit.py` reads them, rather than from the target directive: one
	# witness, and it is the one that decided what was emitted.
	if struct.layout.register is not None:
		return [], "is a register, which is a bus transaction rather than " \
		           "bytes in a buffer"
	if not struct.layout.is_byte_sized:
		return [], f"is {struct.layout.size_bits} bits, not a whole number " \
		           "of bytes, so no accessors exist to read it back"

	shape   = shape or Shape()
	header  = shape.header
	prefix  = shape.prefix
	structs = shape.structs

	# Two of the three things that break append-only are refusals here and
	# the third is not, which needs saying because 26.610 took all three.
	#
	# A tag covering members that follow it cannot be written IN ORDER --
	# its value is not known when the writer reaches it -- and this writer
	# does not write tags in order. It reserves their bytes and fills them
	# once the message is whole, from the reader's own `_ptr`, `_compute`
	# and `_check`; `_tags` never asked where the tag was, so a trailing
	# PNG CRC and an IPv4 header checksum are one code path.
	#
	# What makes that legitimate rather than a back-patch is the argument
	# `late_position_refusals` carries for why building needs no
	# permission above rung 2: no view into the buffer exists while it is
	# being filled, so there is nothing to invalidate. That holds for a byte at
	# offset ten exactly as it holds for the last one. And for all nine of
	# these -- the internet checksums -- a zero field is what the
	# algorithm sums over, so the reserved bytes are not a placeholder but
	# the thing itself.
	refusals = traverse.late_position_refusals(struct)
	if refusals:
		return [], refusals[0]

	# An `opaque` region is written as the run of bytes it is read as.
	members = [traverse.opaque_as_bytes(held)
	           for held in traverse.own_members(struct)]
	if not members:
		return [], "has no members to write"
	# Said of the run, and not of the bit field beside it, whose group it
	# would leave short of a byte (26.1837).
	for held in members:
		if traverse.bit_run(held) and not held.parameter:
			return [], f"`{_local(struct, held)}` is a run of" \
			           f" {held.element_bits}-bit elements, not of bytes"
	# A size field is the writer's to compute, so it must be known before
	# the loop reaches it -- and `sized_by` names it from the run, which is
	# the member that comes later.
	by_name = {held.name: held for held in members}
	measures: dict[str, Placement] = {}
	solved: dict[str, invariant.Linear] = {}
	twins: dict[str, Placement] = {}
	for held in members:
		# A VARIANT THAT STATES ITS SIZE (26.1040) is measured by the arm
		# this builder writes, which the caller hands over as bytes -- so
		# MQTT's remaining length is that arm's `_len`, computed, rather
		# than a second number the caller could get wrong. A builder that
		# chooses among arms, or a size that is arithmetic, is declined.
		if held.kind == "variant" and held.size_expr is not None:
			written_arm = (_arm_placement(struct, str(arm.member))
			          if isinstance(arm, Arm) and arm.member is not None
			          else None)
			inside = (written_arm is not None
			          and written_arm.path.startswith(f"{held.path}."))
			inverse = (invariant.invertible(held.size_ast)
			           if held.size_ast is not None and not held.sized_by
			           else None)
			if written_arm is not None and inside and inverse is not None \
					and inverse.path in by_name \
					and not by_name[inverse.path].parameter \
					and inverse.path not in measures:
				# Stated by arithmetic: an ICMPv6 option's `length * 8 - 2`
				# is run backwards, as a run's size is (26.1952).
				measures[inverse.path] = written_arm
				solved[inverse.path]   = _by_the_byte(written_arm, inverse)
				continue
			if written_arm is None or held.sized_by not in by_name \
					or not inside:
				return [], f"`{held.name}` states its size, which is the " \
				           "arm's length and computed only where one arm " \
				           "is written and a field states it"
			if by_name[held.sized_by].parameter:
				continue	# the caller's to say, and not computed
			measures[str(held.sized_by)] = written_arm
			if _arm_wide(written_arm):
				solved[str(held.sized_by)] = _by_the_byte(
					written_arm, invariant.Linear(str(held.sized_by), 1, 0))
			continue
		if held.kind == "variant" and isinstance(arm, Arm) \
				and arm.member is not None:
			# The arm this builder writes, where it is bytes a field of
			# this struct counts: DNS's `rest`, computed from the label
			# like any other size field rather than a second number the
			# caller could get wrong (26.1189).
			written_arm = _arm_placement(struct, str(arm.member))
			field = by_name.get(written_arm.sized_by or "") \
				if written_arm is not None else None
			if written_arm is not None \
					and (_arm_span(written_arm) or _arm_wide(written_arm)) \
					and written_arm.path.startswith(f"{held.path}.") \
					and field is not None and not field.parameter \
					and field.scalar is not None \
					and field.name not in measures:
				measures[field.name] = written_arm
			continue
		if not held.sized_by or held.sized_by not in by_name:
			# `sized_by` also carries `remaining`, which names no member:
			# the run takes the rest of the frame, and since the builder
			# decides the frame, the length the caller gives IS the rest.
			continue
		if held.sized_by in measures:
			# Two runs measured by one field would make the writer compute
			# one value for two lengths, and the last one to be planned
			# would win silently. Two BYTE runs are writable: the field is
			# computed from the first and the second must be as long --
			# ARP's sender and target hardware addresses (26.1006).
			measured_first = measures[held.sized_by]
			if all(one.element_bits == BITS_PER_BYTE
			       and one.type_name not in (structs or {})
			       and one.array_count is None and not one.delimiters
			       for one in (measured_first, held)) \
					and held.path not in twins:
				twins[held.path] = measured_first
				continue
			return [], f"`{held.sized_by}` is the stated size of both " \
			           f"`{measures[held.sized_by].name}` and " \
			           f"`{held.name}`, so one value cannot say both"
		measures[held.sized_by] = held

	# And a run whose length the schema states as ARITHMETIC over a field
	# is the same relationship one step further: `payload[length - 8]`
	# says what the field holds, so the writer runs it backwards rather
	# than asking a caller for a number the message would then be free to
	# contradict. `invariant.invertible` is where the boundary of "can be
	# run backwards" lives, because it is a question about the schema and
	# a second writer would ask it too.
	#
	# `sized_by` is None for these, which is why it is a second pass and
	# not a wider condition on the first: the link from field to run is
	# the one path the expression names, and the solver does not record it.
	# Every run with such an expression is accounted for here, whether it
	# is wired or not, because the REASON it is not belongs to this pass
	# and nowhere else. `_member_refusal` had been composing one from the
	# expression alone, which cannot see that the field is a struct
	# argument or already measures something -- and answered "does not
	# determine `block`" about an expression that determines it exactly.
	accounted: dict[str, invariant.Linear] = {}
	declined: dict[str, str] = {}
	# How long a run is where a struct ARGUMENT says so, as C. The
	# argument is a parameter, so the length is known at run time and
	# nothing is inverted: `block` is `arg_block` and `block + 1` is the
	# same linear form read forwards.
	stated: dict[str, str] = {}
	argued: dict[str, tuple[Placement, int, int]] = {}
	for held in members:
		named = by_name.get(held.sized_by or "")
		if named is not None and named.parameter:
			stated[held.path] = f"(uint32_t){traverse.argument_name(named)}"
			argued[held.path] = (named, 1, 0)
			continue
		if held.size_ast is None:
			continue
		forward = invariant.invertible(held.size_ast)
		if forward is None:
			continue
		field = by_name.get(forward.path)
		if field is None or not field.parameter:
			continue
		scale = (f"{forward.scale}u * " if forward.scale != 1 else "")
		shift = (f" + {forward.offset}u" if forward.offset > 0
		         else f" - {-forward.offset}u" if forward.offset else "")
		argued[held.path] = (field, forward.scale, forward.offset)
		stated[held.path] = (f"({scale}(uint32_t)"
		                     f"{traverse.argument_name(field)}{shift})")
	for held in members:
		if held.size_ast is None or held.sized_by:
			continue
		if held.path in stated:
			# A struct argument states this length, so there is nothing to
			# invert: the pass below solves for a FIELD the message
			# carries, and `block` is in none of these bytes. Without this
			# the run was declined for the very reason that makes it
			# writable.
			continue
		inverse = invariant.invertible(held.size_ast)
		if inverse is None:
			declined[held.path] = invariant.inversion_refusal(held.size_ast)
			continue
		field = by_name.get(inverse.path)
		if field is None:
			declined[held.path] = f"names `{inverse.path}`, not a member " \
			                      "of this struct"
			continue
		if field.parameter:
			# 0050: the parent passes it, so it is in no byte this writer
			# puts down and solving for it would compute a value nothing
			# stores.
			declined[held.path] = f"determines `{inverse.path}`, which is " \
			                      "a struct argument and in none of these " \
			                      "bytes"
			continue
		if inverse.path in measures:
			declined[held.path] = f"determines `{inverse.path}`, which is " \
			                      "the stated size of " \
			                      f"`{measures[inverse.path].name}` too, " \
			                      "so one value cannot say both"
			continue
		measures[inverse.path] = held
		solved[inverse.path]   = inverse
		# Keyed by the RUN as well, because that is what the loop has in
		# hand when it asks whether this run's length is accounted for.
		# Matching them by re-deriving the inversion was the first cut,
		# and a second derivation of anything is how two answers come to
		# disagree -- this file says so about bit order twice over.
		accounted[held.path]   = inverse

	# Which member the variant switches on, and what the chosen arm says it
	# must hold. A `peek`ed discriminant is not written at all: a peek does
	# not consume, so those bytes belong to the arm that follows and
	# writing them here would write them twice.
	variants = _choosing([held for held in members if held.kind == "variant"])
	chosen: dict[str, Arm] = {}
	if isinstance(arm, Arm):
		chosen = {one.path: arm for one in variants}
	# By discriminant, each with the values its other arms claim.
	tags: dict[str | None, tuple[Arm | None, tuple[int, ...]]] = {}
	for variant in variants:
		tags.setdefault(variant.discriminant,
		                (chosen.get(variant.path), _claimed_by(variant)))

	groups = _packed_groups(members)

	def computed(run: Placement) -> bool:
		"""Whether a field this writes holds how many elements it has."""
		return any(one is run and not by_name[name].parameter
		           for name, one in measures.items() if name in by_name)

	parts: list[Part] = []
	tagged = ""		# the packed tag this member is, if it is one
	for index, held in enumerate(members):
		tagged = ""
		local = _local(struct, held)

		if held.varint is not None:
			# Before the nested branch, which it was falling into: a varint
			# has no `scalar` and a `type_name` that is not a struct, so
			# `mqtt.packet.length` was refused as "a nested
			# `remaining_length`" -- fifteen refusals naming a construct it
			# is not. The fourth misdiagnosis of this family, and the same
			# cause each time: a branch ordered by what a member LACKS.
			declared = (shape.varints or {}).get(held.varint)
			if declared is None:
				return [], f"`{traverse.local_name(struct, held)}` names " \
				           f"the varint type `{held.varint}`, and no " \
				           "declaration for it was supplied"
			# A RUN of them is a different part: the caller hands over
			# values and a count, and the writer chooses each width. Left
			# to fall through, the run became a VARINT part taking one
			# `uint64_t` while the size field that measures it synthesised
			# a walk over `situ_edge_varint_required` -- a struct name
			# taken from the varint TYPE, which nothing defines. The
			# signature came from one branch and the body from another
			# (26.683).
			if traverse.is_varint_run(held):
				parts.append(Part(VARRUN, held, local,
				                  value=declared.max_bits,
				                  minimal=declared.transform
				                  is ast.VarintTransform.ZIGZAG))
				parts[-1].declared = declared
				if not _takes_the_rest(held) and not held.delimiters \
						and not computed(held):
					parts[-1].recounted = _recount(header, struct, held, prefix)
					if not parts[-1].recounted:
						return [], f"`{traverse.local_name(struct, held)}` is " \
						           "a run of varints this schema emits no " \
						           "count for, so there is nothing to hold " \
						           "the values to"
				continue
			parts.append(Part(VARINT, held, local,
			                  value=declared.max_bits,
			                  minimal=declared.transform
			                  is ast.VarintTransform.ZIGZAG))
			parts[-1].declared = declared
			# A number an arm is chosen by, which the arm then states: HPACK's
			# literal name is an index of zero, and a caller's index said
			# another arm (26.922).
			if held.name in tags and arm is not None:
				case, claimed = tags[held.name]
				if case is not None and case.value is None:
					parts[-1].others = claimed
				elif case is not None and case.value is not None:
					parts[-1].stated = int(case.value)
			# A varint can be the size field too, and SQLite's is: a cell
			# is `payload_size`, `rowid`, `payload[payload_size]`, and the
			# caller was passing the size AND the payload's length -- two
			# numbers for one fact, the third branch today found taking a
			# value for a member the schema says the writer computes.
			#
			# The pattern is worth stating where the next branch will be
			# written: ANY branch keyed on what a member IS has to ask
			# whether it is also a size field, because the size-field
			# check comes after all of them and never gets the chance.
			# Unless it also chooses the arm it measures: the case states it,
			# or the caller gives it for the default, and the arm is held to
			# it. Written from the arm's length it chose another (26.1418).
			if held.name in measures and parts[-1].stated is None \
					and not parts[-1].others:
				parts[-1].sizes  = measures[held.name]
				parts[-1].solved = solved.get(held.name)
				_counted_structs(parts[-1], prefix, shape.structs)
			continue

		if held.index_table is not None:
			why = _indexed_refusal(struct, held, members, parts, header,
			                       prefix)
			if why:
				return [], f"`{traverse.local_name(struct, held)}` {why}"
			table = held.index_table
			part = Part(INDEXED, held, local, table.entry_bits // BITS_PER_BYTE)
			part.equals = (f"{local}_count" if table.count_path is not None
			               else str(table.count_fixed or 0))
			part.inner = ident(prefix, table.element or "", "required")
			part.reaches = next((one for one in members
			                     if one.name == table.base_member), None)
			parts.append(part)
			continue
		if held.kind == "sealed":
			why = _sealed_refusal(struct, held, members, parts, header,
			                      prefix)
			if why:
				return [], f"`{traverse.local_name(struct, held)}` {why}"
			part = Part(SEALED, held, local)
			part.nonce = next((one for one in parts
			                   if one.placement.name == held.sealed_nonce),
			                  None)
			part.key = next((one for one in parts
			                 if one.placement.name == held.sealed_key), None)
			part.held_nonce = held_material(struct, held.sealed_nonce)
			part.held_key = held_material(struct, held.sealed_key)
			ranges = ident(prefix, struct.name,
			               traverse.local_name(struct, held), "range")
			part.ranged = f"{ranges}(situ_view_t view" in header
			if held.sealed_nonce and "." in held.sealed_nonce:
				reach = nonce_inside(struct, held, parts, header, prefix)
				assert not isinstance(reach, str)	# refused above
				part.nonce_inside = reach
			parts.append(part)
			continue
		if parts and parts[-1].role == SEALED \
				and parts[-1].placement.name in held.tag_covers:
			# `_sealed_refusal` has checked it is this region's tag, whole
			# bytes and the last member.
			parts.append(Part(SEALTAG, held, local,
			                  _whole_bytes(held) or 0))
			parts[-1].region = parts[-2]
			parts[-1].passed = _passed(
				header, ident(prefix, struct.name,
				              traverse.local_name(struct, held), "covered"),
				struct)
			continue
		if held.kind in ("tag", "checksum") or held.tag_covers:
			local_name = traverse.local_name(struct, held)
			name = ident(prefix, struct.name, local_name)
			if held.tag_after:
				return [], f"`{local_name}` covers what stands behind the " \
				           "struct, which is not written with it (26.2076)"
			if not computes_itself(header, name) \
					and index + 1 == len(members) \
					and _whole_bytes(held) is not None \
					and f"{name}_covered(" in header \
					and f"{name}_ptr(" in header:
				# A MAC or a signature, ending the struct: the caller's
				# seal is handed its coverage and writes it (26.1193).
				parts.append(Part(SEALTAG, held, local,
				                  _whole_bytes(held) or 0))
				parts[-1].passed = _passed(header, f"{name}_covered", struct)
				continue
			if not computes_itself(header, name):
				return [], f"`{local_name}` is a tag whose schema names " \
				           "no codec, so there is nothing to compute it " \
				           "from"
			size = _whole_bytes(held)
			if (size is None or held.size_bits not in (8, 16, 32, 64)) \
					and packed(held) and not computes_over_a_prefix(
						header, name) \
					and f"static inline void {name}_store(situ_view_t " \
					"view" in header:
				# USB's `checksum u5 crc`: bits in a packed group, which
				# the group writes as zeros and the reader's own `_store`
				# fills once the message is whole (26.1027).
				tagged = name
			elif size is None or held.size_bits not in (8, 16, 32, 64):
				return [], f"`{local_name}` is a {held.size_bits}-bit tag, " \
				           "and the runtime stores 8, 16, 32 and 64"
			if not tagged:
				if held.tag_codec_endian is None:
					return [], f"`{local_name}` has no byte order for its " \
					           "codec's output"
				assert size is not None		# refused above otherwise
				part = Part(TAG, held, local, size, inner=name)
				# The pseudo-header is the caller's: it is not in the message,
				# and 14.2a's `prefix(...)` says as much. situ emits a builder
				# for the struct that holds it, so the two compose -- build the
				# pseudo-header, hand it over, and this writer never has to
				# know what an address is.
				part.opens = computes_over_a_prefix(header, name)
				parts.append(part)
				continue

		if packed(held):
			if index not in groups:
				return [], f"`{traverse.local_name(struct, held)}` packs " \
				           "into a group that does not start on a byte " \
				           "boundary or does not span whole bytes"
			bit_at, span, first = groups[index]
			if held.kind not in ("field", "reserved") and not tagged:
				return [], f"`{traverse.local_name(struct, held)}` is a " \
				           f"packed {held.kind}"
			assert held.scalar is not None
			# Packed decimal is written (26.1029): the value is encoded
			# into its digits' nibbles, which is all BCD's bits are.
			if held.radix is not None or held.scaled:
				return [], f"`{traverse.local_name(struct, held)}` is " \
				           "packed and its value is not its bits"
			part = Part(BITS, held, local, span,
			            bit_at=bit_at, opens=index == first,
			            closes=not held.shares_byte
			            and (index + 1 not in groups
			                 or groups[index + 1][2] != first))
			if tagged:
				# Zeros now; the reader's `_store` fills it once the
				# message is whole (26.1027).
				part.stated = 0
				part.tagged = tagged
			if held.name in tags and arm is not None:
				# The arm decides it, or `present = 0` goes out ahead of a
				# body the reader then steps over. The default arm's value
				# is the caller's, as it is for a whole-scalar tag.
				case, claimed = tags[held.name]
				if case is None:
					pass		# the variant's value says, below
				elif case.value is None:
					part.others = claimed
				else:
					part.stated = int(case.value)
			if held.name in measures and part.stated is None \
					and not part.others:
				# `ihl` is four bits AND the length of `options`, which
				# nothing had met before: the packed branch comes first,
				# so the member became a caller's value and the run after
				# it was told nothing stated its length. A size field is
				# the writer's to compute whatever its width.
				#
				# And that was already wrong for the simpler shape beside
				# it. `edges.packed_driver` is `u4 n; u32 d[n]`, and the
				# caller was passing BOTH `n` and the run's count -- two
				# numbers for one fact, with nothing to stop a message
				# saying four elements and carrying five. It builds here
				# from the run, like every other size field.
				part.sizes  = measures[held.name]
				part.solved = solved.get(held.name)
				_counted_structs(part, prefix, shape.structs)
			if part.stated is None and part.sizes is None and not part.others:
				part.rederived = _recomputed(header, prefix, struct, held)
				part.stated    = 0 if part.rederived else None
			parts.append(part)
			continue

		if held.parameter:
			# 0050: the value is not in the message. A reader takes it per
			# accessor -- `situ_negotiated_payload_len(view, arg_block)` --
			# and a writer takes it once, because it puts the whole struct
			# down in one call. It writes nothing, like a peeked member,
			# and it is here rather than refused because the runs whose
			# length it states have no other source: the schema says they
			# are `block` long, so asking a caller for a length as well
			# would be two numbers for one fact.
			if held.scalar is None:
				return [], f"`{traverse.local_name(struct, held)}` is a " \
				           "struct argument that is not a scalar, so there " \
				           "is no value to take"
			parts.append(Part(ARG, held, local))
			if held.name in tags and arm is not None:
				# It chooses the arm, and a builder per arm writes the
				# one it was called for: the caller's argument naming
				# another had the reader read that one -- HTTP/2's
				# `header_block` handed `priority = 0` for its
				# prioritized arm (26.1189). Held to the case here, as a
				# written discriminant is held by writing it.
				# Taking each arm as a value, the arm handed says: held to
				# its tag, as a written discriminant is (`chooser`, below).
				case, claimed = tags[held.name]
				if case is None:
					pass
				elif case.value is None:
					parts[-1].others = claimed
				else:
					parts[-1].stated = int(case.value)
			marked = (shape.markers or {}).get(held.type_name or "")
			if marked is not None:
				# An order handed down as an argument -- TIFF's directory
				# entries take the header's (26.961). The fields in its
				# scope read it, and were written big-endian whatever it
				# said until 26.1007.
				parts[-1].little = tuple(getattr(one, "value", 0)
				                         for one in marked.literals("little"))
			continue

		if held.peek:
			# Reads bytes that belong to what comes after it, so it writes
			# nothing and asks for nothing. The arm carries them -- and
			# therefore carries the check that they say what this arm is:
			# see where the arm part is built.
			# A discriminant wider than the arm's first byte is held to
			# the case through the reader once the message is whole
			# (26.1028), so it no longer refuses here.
			parts.append(Part(PEEKED, held, local))
			continue

		if held.kind == "variant" and held not in variants:
			continue	# takes no bytes, beside one that does (26.1606)
		if held.kind == "variant":
			if arm is None:
				return [], f"`{traverse.local_name(struct, held)}` is a " \
				           "variant, so which arm to write is the caller's " \
				           "choice and is said by calling one of the " \
				           "per-arm builders"
			# The arm of THIS variant. Writing the requested one for each
			# wrote mqtt's CONNECT with `will_present` three times, in
			# place of its user name and password (26.862).
			claimed = _claimed_by(held)
			disc = next((other for other in members
			             if other.name == held.discriminant), None)
			if isinstance(arm, Each):
				part = Part(CHOSEN, held, local)
				offered: list[ArmOf] = []
				refused: list[tuple[str, str]] = []
				for case in held.arm_cases or ():
					if case.member is None:
						continue	# `default: error` has no message
					body, why = _arm_body(struct, case, claimed, disc, shape)
					if body is not None and body.role == WIDE:
						# The arm is a value a caller hands over here, which
						# holds bytes and lengths and no run of numbers.
						why = f"holds a run of {body.bytes or 'some'} " \
						      f"{body.bit_at * 8}-bit elements, which an " \
						      "arm handed as one value does not"
					if why:
						refused.append((arm_name(case), why))
						continue
					tag = None
					if case.value is None and disc is not None \
							and not disc.peek:
						tag = _claimed_tag(struct, disc, claimed)
					padding = body is not None and body.role == PAD
					offered.append(ArmOf(
						arm_name(case),
						None if case.value is None else int(case.value),
						tag,
						None if body is None or padding
						or _of_no_bytes(body, structs) else body,
						body if padding else None))
				if not offered:
					return [], refused[0][1]
				if disc is None:
					part.chosen_by, part.claimed = held, claimed
				part.arms     = tuple(offered)
				part.declined = tuple(refused)
				parts.append(part)
				continue
			case = chosen[held.path]
			if case.member is None:
				# An arm that selects nothing, which is how a schema spells
				# an absent body. Zero bytes, so there is nothing to emit.
				continue
			body, why = _arm_body(struct, case, claimed, disc, shape)
			if why:
				return [], why
			assert body is not None
			if disc is None:
				body.chosen_by = held
				body.case      = None if case.value is None \
					else int(case.value)
				body.claimed   = claimed
			if disc is not None and held.sized_by == disc.name \
					or held.sized_by in by_name \
					and by_name[held.sized_by].parameter:
				# Nothing is: the case is its length, or an argument, and
				# the arm was written at any other (26.2037).
				body.held = True
			elif body.role in (SPAN, WIDE) and any(one is body.placement
			                               for one in measures.values()):
				body.held = False	# its field is computed from it
			parts.append(body)
			continue

		if held.name in tags and held.array_count is not None:
			# A byte-run enum selecting the arm (26.1468): a run, not a
			# value. A named arm writes its case's bytes, the run read first
			# byte most significant being the word the case was folded to;
			# the default arm takes the caller's run and refuses one that
			# spells a named arm, which would read as that arm instead.
			if arm is None:
				return [], "is the discriminant of a variant"
			case, claimed = tags[held.name]
			if case is None:
				return [], (f"`{traverse.local_name(struct, held)}` is a "
				            "byte run another part chooses")
			if case.value is not None:
				parts.append(Part(LITERAL, held, local, held.array_count,
				                  int(case.value).to_bytes(held.array_count,
				                                           "big")))
				continue
			part = Part(RUN, held, local, held.array_count)
			part.others = claimed
			parts.append(part)
			continue
		if held.name in tags:
			if arm is None:
				return [], "is the discriminant of a variant"
			case, claimed = tags[held.name]
			if case is None:
				why = _scalar_refusal(held)
				if why:
					return [], f"`{traverse.local_name(struct, held)}` {why}"
				parts.append(_value_part(ARMTAG, held, local))
				continue
			if case.value is None:
				# The default arm names no value, so the caller supplies one
				# -- and it must not be a value a named arm claims, or the
				# message reads as that arm instead.
				why = _scalar_refusal(held)
				if why:
					return [], f"`{traverse.local_name(struct, held)}` {why}"
				parts.append(_value_part(SCALAR, held, local))
				parts[-1].others = claimed
				continue
			why = _scalar_refusal(held)
			if why:
				return [], f"`{traverse.local_name(struct, held)}` {why}"
			part = _value_part(ARMTAG, held, local)
			part.value = int(case.value)
			parts.append(part)
			continue
		pinned = next((attr.value.value for attr in held.attrs
		               if attr.name == "must_eq"
		               and isinstance(attr.value, ast.IntLiteral)), None)
		if held.marker and held.scalar is not None and pinned is not None:
			# TIFF's `magic [must_eq = 42]`: its bytes depend on the order
			# the marker chose, so no literal run says them, and the value
			# is the schema's rather than a caller's (26.1007).
			why = _scalar_refusal(held)
			if why:
				return [], f"`{traverse.local_name(struct, held)}` {why}"
			part = _value_part(ARMTAG, held, local)
			part.value = int(pinned)
			parts.append(part)
			continue
		runs  = traverse.pinned_runs(held)
		size  = _whole_bytes(held)

		if runs and len(runs) == 1 and size is not None \
				and len(runs[0]) == size:
			parts.append(Part(LITERAL, held, local, size, runs[0]))
			continue

		if held.kind in ("reserved", "preamble"):
			# Reserved bytes have no accessor, so what goes there is the
			# schema's business or the caller's and never a field's. Which
			# of the two is the content policy's answer (8.8), and this
			# branch asks it: the first cut wrote zeros for all four
			# policies, over a comment claiming zero was "what no other
			# policy refuses". `must_be_one` refuses it -- measured, by
			# running a builder whose every call returned CONSTRAINT.
			if size is None:
				align = traverse.pad_alignment(held)
				if align is not None:
					parts.append(Part(PAD, held, local))
					continue
				if held.pad_bounds is not None or held.sized_by:
					# Two spellings of one shape: a pad with declared
					# bounds, and a reserved run whose length an earlier
					# field states. Both leave the length to the caller,
					# because a reserved member has no accessor and so
					# nothing to measure -- and the field that states it
					# is computed from what they pass, exactly as a byte
					# run's size field is.
					parts.append(Part(HIDDEN, held, local))
					continue
				# And the reason comes from the one table that has one.
				# This branch used to answer for every unsized reserved
				# member itself, which put "has no stated length" on four
				# members whose length the schema states three different
				# ways -- the 26.625 misdiagnosis class, in the one place
				# a refusal was all a caller could get.
				if accounted.get(held.path) is not None:
					# A reserved run whose length a field states through
					# arithmetic: the length is the caller's, as it is for
					# every reserved run nobody measures, and the field is
					# computed from it.
					parts.append(Part(HIDDEN, held, local))
					continue
				if held is members[-1] and held.size_ast is not None \
						and traverse.reserved_policy(held.attrs) \
						in (None, "must_be_zero", "ignore") \
						and frames_itself(header, struct_ident(prefix, struct.name)):
					# `align_up(nla_len, 4) - nla_len`: no field to solve
					# for, and none needed. Every byte before it is down
					# when the writer reaches it, so the struct's own
					# `_required` computes its length from them -- the
					# reader's framing, not a second copy of the
					# expression (26.1004). Last only: `_required` measures
					# the whole struct, so its answer is this pad's end
					# only where nothing follows it.
					parts.append(Part(FRAMED, held, local))
					continue
				after = members[members.index(held) + 1] \
					if held is not members[-1] else None
				reached = ident(prefix, struct.name,
				                traverse.local_name(struct, after),
				                "offset") if after is not None else ""
				if after is not None and held.size_ast is not None \
						and traverse.reserved_policy(held.attrs) \
						in (None, "must_be_zero", "ignore") \
						and f"static inline uint32_t {reached}(situ_view_t " \
						"view)" in header:
					# cpio's name padding, `align_up(110 + namesize, 4) -
					# (110 + namesize)`: not last, so `_required` does not
					# answer it, but the reader's offset of the member after
					# it does, and every field it reads is down by now
					# (26.1024). Zeros to there.
					parts.append(Part(BETWEEN, held, local, inner=reached))
					parts[-1].reaches = after
					continue
				why = _member_refusal(held, None,
				                      declined.get(held.path))
				return [], f"`{traverse.local_name(struct, held)}` " + \
				           (why or "is reserved and has no stated length")
			if not _states_its_content(held):
				parts.append(Part(OPAQUE, held, local, size))
				continue
			parts.append(Part(ZERO, held, local, size))
			continue

		# A second reading of bytes the members around it write (26.1600).
		if traverse.rereads(struct, held):
			continue
		if held.located and held.located_handed is not None:
			# Counted from a struct that holds this one (26.1601): its start
			# is outside the bytes a builder of this struct writes, so C's
			# put TIFF's out-of-line value at the holder's offset into its
			# own buffer (26.1606).
			return [], f"`{traverse.local_name(struct, held)}` is counted " \
			           f"from `{held.located_handed}`, which holds this " \
			           "struct, and a builder of this struct alone does " \
			           "not write there"
		if held.located:
			# `late_position_refusals` let it through: the struct's
			# trailing members, each placed by an expression (26.1015).
			if held.element_bits == BITS_PER_BYTE and held.scalar is not None:
				parts.append(Part(LOCATED, held, local))
				continue
			# A struct, or a run of them -- ELF's tables, TIFF's first
			# directory -- whose extent is in its own bytes, so the reader
			# cannot say where it ends before they are down. Placed where
			# the field the caller handed says, and the reader asked
			# afterwards, over what was written, where it finds it and how
			# long it is (26.1190). Only an offset that is one such field.
			# Where a run before it took what the frame leaves -- ZIP's
			# `body[max(remaining, 22) - 22]` -- the message is whole
			# without it, so it can only lie in bytes already written:
			# the central directory, inside the body, at the offset the
			# end record states. Nothing goes down for it, and the
			# closing validation reads it where the reader does
			# (26.1191).
			if held.type_name in (structs or {}) \
					and any(_takes_the_rest(one.placement)
					        for one in parts):
				parts.append(Part(INSIDE, held, local))
				continue
			offset = next((one for one in parts
			               if one.placement.name == held.located
			               and one.role == SCALAR), None)
			if held.type_name not in (structs or {}) or offset is None:
				return [], f"`{traverse.local_name(struct, held)}` is " \
				           "located by an expression that is not a field " \
				           "the caller hands, so where it lands is not " \
				           "known until the reader is asked"
			parts.append(Part(LOCATED, held, local))
			parts[-1].equals = offset.local
			continue

		if held.kind == "marker":
			decl = (shape.markers or {}).get(held.type_name or "")
			width = held.size_bits or 0
			if decl is None or width not in WORD_WIDTHS:
				return [], f"`{traverse.local_name(struct, held)}` is a " \
				           "marker whose declaration this writer was not " \
				           "given"
			part = Part(MARKER, held, local, width // BITS_PER_BYTE)
			part.little = tuple(getattr(one, "value", 0)
			                    for one in decl.literals("little"))
			part.big = tuple(getattr(one, "value", 0)
			                 for one in decl.literals("big"))
			parts.append(part)
			continue

		if held.kind == "coded":
			why = coded_refusal(struct, held, shape)
			if why:
				return [], f"`{traverse.local_name(struct, held)}` {why}"
			part = Part(ENDED, held, local, delimiter=held.delimiters[0])
			part.code = coded_code(shape, held) or ""
			parts.append(part)
			continue

		ends = held.tlv_grammar is not None and held.tlv_grammar.end is not None
		if held.kind == "tlv" and (held is members[-1] or ends) \
				and not held.sized_by and not held.size_expr:
			# A TLV region to the end of the message -- a protobuf message's
			# fields: which items are present is the caller's, so the caller
			# hands the region encoded, and the closing validation walks
			# every item as the reader does. The argument of a tail arm
			# (26.973), for a region (26.1189). And one that names its `end`
			# wherever it sits -- CoAP's options before the payload: the
			# caller's bytes include the end tag where something follows,
			# and the reader's `_len` is what the validation holds them to
			# (26.1261).
			parts.append(Part(SPAN, held, local))
			continue
		why = _member_refusal(held, accounted.get(held.path),
		                      declined.get(held.path),
		                      held.path in stated)
		if why and held.size_expr is not None \
				and (held.path in declined or held.size_ast is None) \
				and held.element_bits == BITS_PER_BYTE \
				and held.scalar is not None and held.since is None \
				and not any(one.name == held.size_expr for one in members):
			# RTP's `padding[padded_flag * last]`: no field to solve for,
			# and none needed -- nor gzip's deflate stream, whose length is
			# what the frame leaves before the trailer (26.1183). The caller's bytes go down and, once the
			# message is whole, the reader's own `_len` says how long it
			# takes them to be -- a disagreement is refused (26.1016).
			parts.append(Part(SPAN, held, local))
			# Where the struct takes arguments its `_len` takes them too,
			# and the check is the message's extent, which C asks with
			# them: HTTP/2's GOAWAY, `debug[max(length, 8) - 8]` (26.1189).
			if traverse.arguments(struct):
				parts[-1].held = True
			else:
				parts[-1].verify = True
			continue
		# A run of structs an expression over the arguments counts goes on
		# to the walk below, which holds it (26.1189).
		if why and not (held.size_expr and held.path in declined
		                and held.type_name in (structs or {})
		                and traverse.arguments(struct)):
			return [], f"`{traverse.local_name(struct, held)}` {why}"

		if held.name in measures:
			if held.scalar is None:
				return [], f"`{local}` sizes " \
				           f"`{measures[held.name].name}` and is not a scalar"
			why = _scalar_refusal(held)
			if why:
				return [], f"`{traverse.local_name(struct, held)}` {why}"
			run = measures[held.name]
			part = _value_part(SIZE, held, local, sizes=run)
			# Keyed on the type being a struct rather than on a width: a
			# FIXED struct's run has one -- TIFF's `ifd_entry` is 96 bits
			# -- and its count field was written as the byte length
			# (26.1017).
			# AN ARM a sized variant selects is one struct, and the field
			# states its bytes, not a count of it: PNG's `length` over
			# `ihdr_body` was written 1 for 13 bytes (26.1479). An arm is
			# no run -- no count, no size of its own -- where a run of
			# structs always carries one, or takes what is left of it,
			# which is bytes again: VPD's `fields[remaining]` was written
			# its count (26.1531).
			arm_struct = run.path.startswith(f"{struct.name}.") \
				and not _counted(run) and run.repeat_while is None \
				and any(one.kind == "variant"
				        and run.path.startswith(f"{one.path}.")
				        for one in members)
			if run.type_name and (not run.element_bits
			                      or run.type_name in (structs or {})) \
					and not traverse.is_varint_run(run) \
					and not arm_struct:
				# ble's `num` and edges' `count` are documented element
				# counts -- "a LITERAL count of elements that have no
				# single size" -- so a struct run's size field is not the
				# byte length a span's is, and writing that would be a
				# message nothing can read.
				#
				# A RUN OF VARINTS is excluded because its `type_name` is
				# the varint type rather than a struct: `inner` sent the
				# size field down the walk branch, which emits the
				# element's `_required`, `_view` and `_validate` -- three
				# functions a varint type does not have. Its count is the
				# one the caller passed, which the branch below uses
				# (26.683).
				part.inner = struct_ident(prefix, run.type_name)
			part.solved = solved.get(held.name)
			parts.append(part)
			continue

		# A delimiter decides a member's extent, so a delimited member is a
		# RUN -- except where its digits make it a value, which is the radix
		# case. `u8 chars[] until " "` carries a u8 scalar and no count,
		# which is exactly the shape this branch would take for a
		# single-byte write; letting it reported four more buildable
		# structs with no delimited part among them, which is what a count
		# says when the thing it counted went somewhere else.
		#
		# Keying on `delimiters` alone is sound because the parser refuses
		# the other reading -- *`length` is a single value, so a delimiter
		# has nothing to bound* -- so there is no delimited scalar for this
		# to mistake a run for.
		ends_at_byte = bool(held.delimiters) and held.radix is None
		if held.scalar is not None and not traverse.data_sized(held) \
				and not ends_at_byte \
				and (held.array_count is None or held.radix is not None):
			# Packed decimal is written for a plain member, through
			# `_value`'s encoder (26.1029); everywhere else it keeps the
			# refusal, its value not being its bytes.
			# And fixed point as its stored integer, which is what every
			# reader's getter and setter take -- the Q8.8 of a trim is
			# -384 for -1.5 -- and what a packed one was already written
			# as (26.1030).
			plain = held.radix is None and held.array_count is None \
				and not held.marker
			why = (None if plain and (held.scalar.is_bcd
			                          or held.scalar.is_fixed_point)
			       else _scalar_refusal(held, plain=held.array_count is None))
			if why:
				return [], f"`{traverse.local_name(struct, held)}` {why}"
			again = _recomputed(header, prefix, struct, held)
			parts.append(Part(ZERO, held, local, (held.size_bits or 0) // 8)
			             if again else _value_part(SCALAR, held, local))
			parts[-1].rederived = again
			continue

		# A byte run: fixed where the schema counted it, caller-measured
		# where another member holds the count. Anything wider than a byte
		# per element would need the element's byte order applied per
		# element, which is a loop this increment does not write.
		element = held.element_bits or 0
		if element in (16, 32, 64) and held.scalar is not None \
				and held.type_name not in (structs or {}):
			# Elements are VALUES, as the reader's `_get(view, index)`
			# gives them, so the caller hands over a typed pointer and the
			# writer applies the byte order per element. Measured first:
			# for `u16 a[n]` the reader computes `a_len` as `n * 2`, so
			# `n` counts ELEMENTS and not bytes -- in `edges` and in
			# `pickle` alike.
			if held.array_count is None and not held.sized_by \
					and accounted.get(held.path) is None:
				return [], f"`{traverse.local_name(struct, held)}` is a " \
				           f"run of {element}-bit elements with no count, " \
				           "and nothing says how many to write"
			# What the element IS, not just how wide it is. Keying on the
			# width alone let `f32 x[2]` through, and the store casts --
			# `(uint32_t)x[i]` converts 1.5 to 1 rather than writing its
			# bits. The same question `_scalar_refusal` answers for a
			# single scalar, asked of the element -- and a float is
			# answered by its bits now, there as here (26.1389).
			why = _scalar_refusal(held, plain=True)
			if why:
				return [], f"`{traverse.local_name(struct, held)}` is a " \
				           f"run whose element {why}"
			parts.append(Part(WIDE, held, local, held.array_count or 0,
			                  bit_at=element // BITS_PER_BYTE))
			if not held.array_count and not _takes_the_rest(held) \
					and not held.delimiters and not computed(held):
				# An argument says how many, and nothing tied the values
				# to it: five words against a count of three were written
				# and read as three and a tail (26.2056).
				parts[-1].recounted = _recount(header, struct, held, prefix)
			continue

		repeats = bool(held.array_count is not None or held.sized_by
		               or held.size_expr or held.delimiters
		               or held.repeat_while is not None
		               or held.remaining_cap)
		# A nested struct ONE BYTE wide answered this question wrong. The
		# guard asked how wide an element is, and a byte-wide element is
		# what a byte run has -- so `flags flags;` went down the byte-run
		# path, found no count there, and was told "has no stated length"
		# about a member whose length is one byte and fixed. Three corpus
		# members, in `message`, `telemetry` and `header`, all of them a
		# nested group of bits that closes a byte exactly.
		#
		# What distinguishes the two is not a width: it is whether the
		# member names a struct of this schema and is one of it.
		alone = (not repeats and held.type_name in (structs or {}))
		if element != BITS_PER_BYTE or alone:
			# A single nested struct is not a run of them, and calling it
			# one was a wrong diagnosis for 8 of the 16 members refused
			# here -- `mqtt_string topic;` and `value held;` are fields.
			# Same class as the `before` misdiagnosis in 26.612: the
			# verdict was right and the reason was about something else.
			args = run_arguments(struct, held, parts, header, prefix,
			                     structs) if repeats else None
			nested = (structs or {}).get(held.type_name or "")
			if not repeats and nested is not None and held.arguments \
					and not ends_before_a_byte_it_does_not_own(nested):
				# Handed arguments, so it has no `_required` the writer can
				# call -- HTTP/2's `header_block(length = max(length - 1 -
				# pad_length, 0), priority = priority)`. Its content is the
				# closing validation's, which hands it what the reader does,
				# and the message is held to the extent its reader states:
				# bytes it reads short of shift everything after it, and
				# the whole comes out another length (26.1189).
				parts.append(Part(NESTED, held, local,
				                  inner=struct_ident(prefix, held.type_name)))
				parts[-1].deferred = True
				parts[-1].held = True
				continue
			if held.type_name and (args is not None or hands_over(
					header, held.type_name, prefix, structs)):
				if not repeats:
					parts.append(Part(NESTED, held, local,
					                  inner=struct_ident(prefix, held.type_name)))
					continue
				# Every struct run reduces to one walk: a fixed count, a
				# count field, the rest of the frame, or a delimiter.
				counts = ident(prefix, struct.name,
				               traverse.local_name(struct, held), "count")
				if held.repeat_while is not None and (
						f"static inline uint32_t {counts}"
						"(situ_view_t view)") not in header:
					return [], f"`{traverse.local_name(struct, held)}` " \
					           "repeats while a condition holds and this " \
					           "schema emits no count for it, so there is " \
					           "nothing to check the writer's walk against"
				# A count an expression over the struct's arguments states
				# -- HTTP/2's `setting entries[length / 6]` -- is walked
				# as the rest of the bytes handed over are, and the
				# message held to its reader's extent (26.1189).
				counted = bool(held.size_expr) and not held.delimiters \
					and held.repeat_while is None \
					and bool(traverse.arguments(struct))
				if ((held.size_expr and not counted)
						or len(held.delimiters) > 1
						or (held.delimiters
						    and not held.delimiter_consumed)):
					return [], f"`{traverse.local_name(struct, held)}` is " \
					           f"a run of `{held.type_name}` whose end " \
					           "this writer cannot state"
				parts.append(Part(REPEAT, held, local,
				                  inner=struct_ident(prefix, held.type_name),
				                  delimiter=(held.delimiters[0]
				                             if held.delimiters else b""),
				                  digits=held.array_count or 0,
				                  value=1 if held.repeat_while is not None
				                  else 0))
				parts[-1].inner_count = counts
				parts[-1].args = args or ()
				parts[-1].held = counted
				# A count that is an ARGUMENT -- `parameter u16 count;
				# entry entries[count];`, ELF's tables -- is written by no
				# member, so nothing ties the elements to it: four
				# builders wrote three program headers under `count = 2`
				# and the reader saw two and a tail (26.1177).
				given = next((one for one in parts if one.role == ARG
				              and one.placement.name == held.sized_by), None)
				if held.sized_by and given is not None:
					parts[-1].counted_by = traverse.argument_name(
						given.placement)
				continue
			if not repeats and held.type_name:
				if not frames_itself(header,
				                     struct_ident(prefix, held.type_name)):
					return [], f"`{traverse.local_name(struct, held)}` " \
					           f"is a nested `{held.type_name}`, whose " \
					           "own bytes do not state its extent -- situ " \
					           "emits no `_required` for it"
				return [], f"`{traverse.local_name(struct, held)}` is a " \
				           f"nested `{held.type_name}`, which ends " \
				           "`before` a byte it does not own, so its own " \
				           "`_required` can never answer the length a " \
				           "caller passes"
			if repeats and held is members[-1] \
					and held.sized_by == "remaining" \
					and not held.remaining_cap \
					and not traverse.arguments(struct) \
					and nested is not None \
					and not ends_before_a_byte_it_does_not_own(nested):
				# Elements to the end of the message, which no `_required`
				# splits -- an MP4 file's boxes, whose last may run to the
				# end: the reader walks them over every byte there is, so
				# the caller's bytes are a run of them exactly when the
				# closing validation, which walks them, takes them. The
				# argument of a tail arm (26.973), for a run (26.1189).
				parts.append(Part(SPAN, held, local))
				continue
			spelt = (f"a run of {element}-bit elements" if element
			         else f"a run of `{held.type_name}`")
			return [], f"`{traverse.local_name(struct, held)}` is {spelt}, " \
			           "not of bytes"
		if held.array_count is not None:
			parts.append(Part(RUN, held, local, held.array_count))
			continue
		if held.path in stated:
			parts.append(Part(SPAN, held, local))
			parts[-1].length = stated[held.path]
			parts[-1].argued = argued[held.path]
			continue
		if held.sized_by or (held.size_ast is not None
		                     and any(part.sizes is held
		                             and part.solved is not None
		                             for part in parts)):
			# The second arm is a run the field above measures through
			# arithmetic. It is a span either way -- the caller gives the
			# bytes and their length -- and what differs is only what the
			# field holds, which is that field's own part's business.
			parts.append(Part(SPAN, held, local))
			if held.path in twins:
				parts[-1].twin = _local(struct, twins[held.path])
			continue
		if held.delimiters:
			# `_delimited_refusal` has already settled the shape; what is
			# left is the length, which the caller gives and `[max]` bounds.
			parts.append(Part(ENDED, held, local,
			                  delimiter=held.delimiters[0],
			                  digits=held.delimiter_cap or 0))
			parts[-1].trim = tuple(held.trim_set)
			# Several delimiters: the writer puts down the FIRST, which is
			# the one a sender is held to -- HTTP's CRLF, RFC 9112 section
			# 2.2, where a bare LF is what a recipient MAY also take. Where
			# the reader then stops depends on the content as well, so the
			# whole message is asked afterwards, as a span its expression
			# sizes is (26.1016): a run that reads back shorter is refused
			# (26.1021).
			parts[-1].verify = len(held.delimiters) > 1
			continue
		return [], f"`{traverse.local_name(struct, held)}` has no stated " \
		           "length, so nothing says when the writer should stop"

	why = _widths_stated(struct, parts)
	if why:
		return [], why

	# One more pass for the same reason, over names that are legal C and
	# still cannot stand where they are: the writer's own locals, and each
	# other -- a `value` span emits a `value_len`, which a member of that
	# name would then redefine. `image.situ` has a member called `cap`, and
	# one collision produced two errors, a redefinition and an unused
	# parameter. Declaration order decides, so the earlier member keeps its
	# spelling.
	taken = set(FIXTURES)
	for part in every_part(parts):
		local = part.local
		while local in taken or f"{local}_len" in taken:
			local += "_"
		part.local = local
		taken.add(local)
		if part.role in MEASURED and not part.length:
			taken.add(f"{local}_len")
		if part.role == WIDE:
			taken.add(f"{local}_count")
		if part.role == TAG and part.opens:
			taken.add(f"{local}_prefix")
			taken.add(f"{local}_prefix_len")

	if any(one.part is not None
	       and traverse.pinned_bytes(one.part.placement) is not None
	       for part in parts if part.role == CHOSEN for one in part.arms):
		return [], "has an arm pinned to a `[size]`, which is written by " \
		           "the builder of that arm alone"
	parts = [one for part in parts for one in (part, *_room_left(part))]

	# Last, for the same names: an arm's value says what its discriminant
	# holds, and a peeked one is written by the arm itself.
	parts = _fold_pads(parts)
	leaders: dict[str | None, Part] = {}
	for part in parts:
		if part.role == CHOSEN:
			held_by = leaders.setdefault(part.placement.discriminant, part)
			if held_by is not part:
				part.agrees = held_by
				continue
			for one in parts:
				if one.role in (ARMTAG, ARG, BITS) and \
						one.placement.name == part.placement.discriminant:
					one.chooser = part

	if not any(_supplies_a_value(part) for part in parts):
		# Every byte is a fact the schema states, so there is nothing for a
		# caller to supply and `_encode` of a constant is not a builder.
		return [], "is entirely literal, so there is nothing to build"
	holding = next((one for one in every_part(parts) if one.held), None)
	if holding is not None and not holds_to_its_extent(
			header, ident(prefix, struct.name), struct):
		return [], f"`{traverse.local_name(struct, holding.placement)}` " \
		           "is measured only by the whole message, and the " \
		           "reader states no extent to hold it to"
	return _held_to_its_version(struct, parts)


def _chooses(part: Part, name: str) -> list[str]:
	"""An argument that chooses the arm this builder writes, held to it."""
	if part.chooser is not None:
		test = (f"(uint64_t){name} != "
		        f"(uint64_t){part.chooser.local}.situ_tag")
	elif part.stated is not None:
		test = f"(uint64_t){name} != {part.stated}u"
	elif part.others:
		test = " || ".join(traverse.is_case(name, v, part.placement,
		                   plain = "(uint64_t){} == {}u") for v in part.others)
	else:
		return []
	return [
		"\t/* It chooses the arm, and this builder writes one: an",
		"\t * argument naming another has the reader read that one",
		"\t * (26.1189). */",
		f"\tif ({test}) {{",
		"\t\treturn SITU_ERR_CONSTRAINT;",
		"\t}",
	]


def holds_to_its_extent(header: str, name: str,
		struct: ResolvedStruct) -> bool:
	"""Whether the header declares the `_extent` a held message is
	checked against, with the struct's arguments (26.1189)."""
	opening = f"static inline uint32_t {name}_extent(situ_view_t view"
	at = header.find(opening)
	if at < 0:
		return False
	declared = header[at + len(opening):header.index(")", at)]
	wanted = [traverse.argument_name(one) for one in traverse.arguments(struct)]
	return [one.split()[-1] for one in declared.split(",")[1:]] == wanted


def buildable(resolved: ResolvedSchema,
		shape: Shape | None = None) -> list[ResolvedStruct]:
	found = []
	for struct in resolved.structs.values():
		cases = arms(struct)
		if cases:
			if any(plan(struct, shape, case)[0] for case in cases):
				found.append(struct)
		elif plan(struct, shape)[0]:
			found.append(struct)
	return found


def refusals(resolved: ResolvedSchema,
		shape: Shape | None = None) -> list[tuple[str, str]]:
	"""Every struct with no builder, and why -- by name, on stderr."""
	found = []
	for name, struct in resolved.structs.items():
		if is_linked(name):
			continue		# its own unit says so (`--linked`)
		cases = arms(struct)
		if not cases:
			parts, why = plan(struct, shape)
			if not parts and why:
				found.append((name, why))
			elif parts:
				found.extend(_left_to_the_caller(struct))
			continue
		# A variant is reported per arm, because the useful answer is which
		# arms can be written rather than whether the struct can.
		for case in cases:
			parts, why = plan(struct, shape, case)
			if not parts and why:
				found.append((f"{name}.{arm_name(case)}".rstrip("."), why))
			found.extend((f"{name}.{arm}", reason) for part in parts
			             for arm, reason in part.declined)
			if parts and isinstance(case, Each):
				found.extend(_left_to_the_caller(struct))
	return found


def _left_to_the_caller(struct: ResolvedStruct) -> list[tuple[str, str]]:
	"""The arms placed by `at` that a builder of several variants leaves out
	(`_choosing`), where they are in this struct's own message: the offsets
	are written and the bytes they name are not, which nothing said
	(26.1933). One counted from a holder is in the holder's bytes."""
	variants = [held for held in traverse.own_members(struct)
	            if held.kind == "variant"]
	kept     = _choosing(variants)
	return [(f"{struct.name}.{arm_name(case)}",
	         f"`{traverse.local_name(struct, member)}` is an arm placed by `at`,"
	         " beside other variants: the builder writes where it is and not"
	         " its bytes")
	        for held in variants if held not in kept
	        for case, member in traverse.arm_members(struct, held)
	        if member is not None and member.located is not None
	        and member.located_handed is None]


def _arguments(struct: ResolvedStruct, parts: list[Part], prefix: str,
		enums: Mapping[str, object]) -> list[str]:
	"""What the caller passes for these parts, as C declarations."""
	args: list[str] = []
	for part in parts:
		if part.role == CHOSEN:
			args.append(f"{_arm_type(struct, part, prefix)} {part.local}")
		elif part.role == VARINT:
			if not _supplies_a_value(part):
				continue	# the run it measures says what it holds
			args.append(f"{'int64_t' if part.minimal else 'uint64_t'} "
			            f"{part.local}")
		elif part.role == BITS:
			if not _supplies_a_value(part):
				continue	# the schema states these bits, so nobody passes them
			args.append(f"{_ctype(part.placement, prefix, enums)} "
			            f"{part.local}")
		elif part.role == SCALAR:
			args.append(f"{_ctype(part.placement, prefix, enums)} "
			            f"{part.local}")
		elif part.role == MARKER:
			args.append(f"uint{storage_width(part.bytes * BITS_PER_BYTE)}_t "
			            f"{part.local}")
		elif part.role in (RUN, OPAQUE):
			args.append(f"const uint8_t *{part.local}")
		elif part.role == WIDE:
			args.append(f"const {_ctype(part.placement, prefix, enums)} "
			            f"*{part.local}")
			if not part.bytes:
				args.append(f"uint32_t {part.local}_count")
		elif part.role == VARRUN:
			# VALUES and a count of them, not bytes and a length: a varint
			# is as wide as its own value, so the caller cannot have
			# encoded them and the writer is what chooses each width
			# (26.683).
			args.append(f"const {'int64_t' if part.minimal else 'uint64_t'} "
			            f"*{part.local}")
			args.append(f"uint32_t {part.local}_count")
		elif part.role == ARG:
			# First, in member order, because that is where the schema
			# declares it and this writer's whole contract is "one member
			# at a time in schema order". The reader puts its arguments
			# last, after the view, for a different reason: its accessors
			# take one view and whichever arguments that member needs.
			args.append(f"{_ctype(part.placement, prefix, enums)} "
			            f"{traverse.argument_name(part.placement)}")
		elif part.role in MEASURED:
			if _supplies_bytes(part):
				args.append(f"const uint8_t *{part.local}")
			if not part.length:
				args.append(f"uint32_t {part.local}_len")
		elif part.role == TAG and part.opens:
			# Not a member's bytes: the pseudo-header this tag's codec
			# sums before the message, which no member holds.
			args.append(f"const uint8_t *{part.local}_prefix")
			args.append(f"uint32_t {part.local}_prefix_len")
		elif part.role == INDEXED:
			# One offset per entry, as many as the count says, and the
			# elements in the table's order, back to back (26.1195).
			args.append(f"const uint64_t *{part.local}_offsets")
			if part.placement.index_table is not None \
					and part.placement.index_table.count_path is not None:
				args.append(f"uint32_t {part.local}_count")
			args.append(f"const uint8_t *{part.local}")
			args.append(f"uint32_t {part.local}_len")
	return args


def _signature(struct: ResolvedStruct, parts: list[Part], prefix: str,
		enums: Mapping[str, object], suffix: str = "") -> list[str]:
	name = ident(prefix, struct.name, "build", suffix)
	# The caller's seal, where a region is sealed (26.1192): their AEAD
	# and their key, behind a context situ never reads.
	seals = ["situ_seal_fn situ_seal", "void *situ_seal_ctx"] \
		if any(part.role == SEALTAG for part in parts) else []
	args = [f"uint8_t *{OUT}", f"uint32_t {CAP}",
	        *_arguments(struct, parts, prefix, enums),
	        *held_arguments(parts), *seals, f"uint32_t *{WROTE}"]

	lines = [f"static inline situ_err_t {name}("]
	for i, arg in enumerate(args):
		lines.append(f"\t\t{arg}" + ("," if i + 1 < len(args) else ")"))
	return lines


def _store(part: Part, value: str) -> list[str]:
	"""`_store_value`, and for a member whose reader skips leading bytes
	(`skip`), a refusal of a value that begins with one: the reader would
	pass over it and take what follows for the member, a message `validate`
	accepts and every reader reads otherwise (26.1430)."""
	lines = _store_value(part, value)
	skip = part.placement.skip
	if not skip or part.role == BITS or part.radix:
		return lines
	test = " || ".join(f"{OUT}[{AT}] == 0x{one:02X}u" for one in skip)
	return [*lines, f"\tif ({test}) {{", "\t\treturn SITU_ERR_CONSTRAINT;",
	        "\t}"]

def _store_value(part: Part, value: str) -> list[str]:
	"""Put one whole-byte scalar at the cursor."""
	scalar = part.placement.scalar
	assert scalar is not None
	width = storage_width(scalar.bits)
	if scalar.bits == BITS_PER_BYTE:
		return [f"\t{OUT}[{AT}] = (uint8_t){value};"]
	# The accessors' own helper, not a second answer: "little or else big"
	# wrote a `native` member big-endian on a little-endian host, so a built
	# netlink header read back byte-swapped through the view beside it
	# (26.857).
	end = order_suffix(part.placement.endian)
	if part.placement.marker and scalar.bits not in WORD_WIDTHS:
		flag = f"situ_little_{part.placement.marker}"
		return [f"\tif ({flag}) {{",
		        *(f"\t{line}" for line in _store_bytes(
			        scalar.bits, "le", value, f"{OUT} + {AT}", scalar.signed)),
		        "\t} else {",
		        *(f"\t{line}" for line in _store_bytes(
			        scalar.bits, "be", value, f"{OUT} + {AT}", scalar.signed)),
		        "\t}"]
	if part.placement.marker:
		# In a marker's scope, whose value chose the order (26.1007).
		flag = f"situ_little_{part.placement.marker}"
		return [f"\tif ({flag}) {{",
		        f"\t\tsitu_put_le{scalar.bits}({OUT} + {AT}, "
		        f"(uint{width}_t){value});",
		        "\t} else {",
		        f"\t\tsitu_put_be{scalar.bits}({OUT} + {AT}, "
		        f"(uint{width}_t){value});",
		        "\t}"]
	if scalar.bits not in WORD_WIDTHS:
		return _store_bytes(scalar.bits, end, value, f"{OUT} + {AT}",
		                    scalar.signed)
	return [f"\tsitu_put_{end}{scalar.bits}({OUT} + {AT},",
	        f"\t              (uint{width}_t){value});"]


def _wide_store(held: Placement, width: int, each: int,
		value: str) -> list[str]:
	"""One element of a run of words, in the run's order: the schema's, or
	the one a marker in this message chose, which a run took for big-endian
	whatever the marker said (26.1389)."""
	at    = f"{OUT} + {AT} + {SCAN} * {each}u"
	value = (f"situ_f{width}_to_bits({value})" if is_float(held)
	         else f"(uint{width}_t){value}")
	if held.marker:
		return [f"\t\t\tif (situ_little_{held.marker}) {{",
		        f"\t\t\t\tsitu_put_le{width}({at}, {value});",
		        "\t\t\t} else {",
		        f"\t\t\t\tsitu_put_be{width}({at}, {value});",
		        "\t\t\t}"]
	return [f"\t\t\tsitu_put_{order_suffix(held.endian)}{width}({at},",
	        f"\t\t\t              {value});"]


def _store_bytes(bits: int, end: str, value: str, at: str,
		signed: bool = False) -> list[str]:
	"""A whole-byte width the runtime has no `put` for -- a TLS handshake's
	or a FLAC block's 24-bit length -- a byte at a time (26.1003).

	Refused rather than truncated where the value is wider than the field:
	the parameter is the next word up, so `0x1000000` would otherwise
	write as zero and the message would say something the caller did not.
	"""
	count = bits // BITS_PER_BYTE
	most  = (1 << bits - 1) - 1 if signed else (1 << bits) - 1
	# A signed one is held to its own two ends, and its bytes are the low
	# ones of the wider word its sign is carried through (26.1389).
	return [(f"\tif (({value}) > {most} || ({value}) < -{most} - 1) {{"
	         if signed else
	         f"\tif ((uint64_t)({value}) > {most:#x}u) {{"),
	        "\t\treturn SITU_ERR_CONSTRAINT;",
	        "\t}",
	        *(f"\t({at})[{i}] = (uint8_t)((uint64_t)({value}) >> "
	          f"{8 * (count - 1 - i) if end == 'be' else 8 * i}u);"
	          for i in range(count))]


def _spelled_arm(part: Part) -> list[str]:
	"""A default arm's byte-run discriminant must not spell a named arm's
	case (26.1468): read as the readers read it, first byte most
	significant, and compared with each case's word."""
	if part.role != RUN or not part.others:
		return []
	test = " || ".join(f"situ_word == {value}u" for value in part.others)
	return [
		f"\t/* {part.local}: another arm's spelling would read as that arm. */",
		"\t{",
		"\t\tuint64_t situ_word = 0u;",
		"",
		f"\t\tfor (uint32_t situ_i = 0u; situ_i < {part.bytes}u; situ_i++) {{",
		f"\t\t\tsitu_word = (situ_word << 8) | {part.local}[situ_i];",
		"\t\t}",
		f"\t\tif ({test}) {{",
		"\t\t\treturn SITU_ERR_CONSTRAINT;",
		"\t\t}",
		"\t}",
	]


def _value(part: Part, value: str, local: str) -> list[str]:
	"""Put one member's value down and advance the cursor.

	Both roles that take a value come through here -- the caller's scalar
	and the size field computed from a run -- because a radix reached by one
	and not the other is how `atom.length`, which is both, would get the
	binary writer.
	"""
	held = part.placement.scalar
	if not part.radix and held is not None and held.is_bcd:
		# Packed decimal, a nibble a digit through the runtime's own
		# encoder -- the one the reader's setter calls -- and refused past
		# what the field holds rather than encoded and cut (26.1029).
		return [f"\tif ((uint64_t)({value}) > {held.decimal_max}u) {{",
		        "\t\treturn SITU_ERR_CONSTRAINT;",
		        "\t}",
		        *_room(f"{part.bytes}u"),
		        *_store(part, f"situ_bcd_encode((uint64_t)({value}), "
		                      f"{held.digits}u)"),
		        f"\t{AT} += {part.bytes}u;"]
	if not part.radix:
		if is_float(part.placement) and part.role == SCALAR:
			assert held is not None
			value = f"situ_f{held.bits}_to_bits({value})"
		return [*_room(f"{part.bytes}u"),
		        *_store(part, value),
		        f"\t{AT} += {part.bytes}u;"]

	scalar = part.placement.scalar
	assert scalar is not None
	signed_digits = bool(part.placement.scalar
	                     and part.placement.scalar.signed)
	formatter = "situ_format_int" if signed_digits else "situ_format_uint"
	widest    = "int64_t" if signed_digits else "uint64_t"
	if not part.minimal:
		return [
			f"\t/* {local}: {part.digits} digit(s) at radix {part.radix}, "
			+ ("no leading zero, so a shorter value is refused. */"
			   if part.placement.radix_rules & 1
			   else "leading zeros and all. */"),
			*_room(f"{part.digits}u"),
			f"\tif ({formatter}({OUT} + {AT}, {part.digits}u, "
			f"{part.radix}u,",
			f"\t                     ({widest}){value}) != 0) {{",
			"\t\treturn SITU_ERR_CONSTRAINT;",
			"\t}",
			*(_lower_case(part.radix or 10, f"{part.digits}u", "\t")
			  if part.placement.radix_rules & 2 else []),
			f"\t{AT} += {part.digits}u;",
		]

	ending = bytes(part.delimiter)
	# A negative value's digits are its MAGNITUDE's, and the sign is a byte
	# of width on top -- counted here rather than in the runtime, because
	# the loop below is what `[minimal]` needs and `situ_format_int` pads
	# to whatever width it is given.
	# Three lines where it is signed, because one is 110 columns of
	# conditional and generated code is read by people chasing a byte.
	magnitude = ([f"\t\tuint64_t {SCRATCH} = ({value}) < 0",
	              f"\t\t    ? (uint64_t)(-((int64_t)({value}) + 1)) + 1u",
	              f"\t\t    : (uint64_t)({value});"] if signed_digits
	             else [f"\t\tuint64_t {SCRATCH} = (uint64_t){value};"])
	return [
		f"\t/* {local}: minimal digits at radix {part.radix}, then the "
		f"{_shown(ending)} that {'ends' if len(ending) == 1 else 'end'} them."
		+ (" A negative\n\t * value spends one of its bytes on the sign. */"
		   if signed_digits else " */"),
		"\t{",
		f"\t\tuint32_t {DIGITS} = 1u;",
		*magnitude,
		"",
		# The count rather than a second formatter: `situ_format_uint` pads
		# to the width it is given, so the only thing missing for `[minimal]`
		# is the width.
		f"\t\twhile ({SCRATCH} >= {part.radix}u) {{",
		f"\t\t\t{SCRATCH} /= {part.radix}u;",
		f"\t\t\t{DIGITS}++;",
		"\t\t}",
		*([f"\t\tif (({value}) < 0) {{",
		   f"\t\t\t{DIGITS}++;",
		   "\t\t}"] if signed_digits else []),
		f"\t\tif ({CAP} - {AT} < {DIGITS} + {len(ending)}u) {{",
		"\t\t\treturn SITU_ERR_BOUNDS;",
		"\t\t}",
		f"\t\tif ({formatter}({OUT} + {AT}, {DIGITS}, {part.radix}u,",
		f"\t\t                     ({widest}){value}) != 0) {{",
		"\t\t\treturn SITU_ERR_CONSTRAINT;",
		"\t\t}",
		*(_lower_case(part.radix or 10, DIGITS, "\t\t")
		  if part.placement.radix_rules & 2 else []),
		f"\t\t{AT} += {DIGITS};",
		*(line for byte in ending for line in (
			f"\t\t{OUT}[{AT}] = 0x{byte:02X}u;",
			f"\t\t{AT} += 1u;")),
		"\t}",
	]


def _shown(ending: bytes) -> str:
	"""A delimiter as a C comment may hold it."""
	if len(ending) == 1 and 0x20 < ending[0] < 0x7F:
		return f"`{chr(ending[0])}`"
	return " ".join(f"0x{byte:02X}" for byte in ending)


def _lower_case(radix: int, count: str, indent: str) -> list[str]:
	"""`[minimal]`'s one spelling is lower case above radix ten, and
	`situ_format_uint` writes upper: the builder wrote `FF`, its own
	validate refused it, and every value with a digit past nine was a
	CONSTRAINT error. Folded after the format, so the fixed-width form
	without `[minimal]`, whose spelling is upper (26.86), is left alone."""
	if radix <= 10:
		return []
	return [
		f"{indent}{{",
		f"{indent}\tuint32_t situ_k;",
		"",
		f"{indent}\tfor (situ_k = 0u; situ_k < {count}; situ_k++) {{",
		f"{indent}\t\t{OUT}[{AT} + situ_k] = "
		f"situ_ascii_fold({OUT}[{AT} + situ_k]);",
		f"{indent}\t}}",
		f"{indent}}}",
	]


def _walk(part: Part, local: str, count: bool,
		structs: Mapping[str, ResolvedStruct] | None = None) -> list[str]:
	"""Step through a run of inner structs the caller built.

	Every shape a struct run takes reduces to this, which is why there is
	one of them rather than four: a fixed count, a count field, a run that
	takes the rest of the frame, and a run ended by a delimiter all need
	the same question answered -- are these bytes a whole number of
	elements -- and the element's own `_required` answers it exactly.

	**What makes the loop terminate is the zero-progress check**, and it is
	not hypothetical: `situ_nothing_required` sets `*need = 0`, so a run of
	a zero-byte struct would spin for ever. A generated loop is somebody
	else's unattended program, so it says what stops it.

	**The delimiter check belongs INSIDE the loop and cannot be a scan.**
	A byte run refuses a delimiter anywhere in it; a struct run must not,
	because a `)` inside a nested element is legitimate and the reader
	walks structurally. What breaks it is a delimiter at an ELEMENT
	BOUNDARY, where the reader would stop early -- so the check is at each
	boundary the walk reaches, which is exactly where the reader looks.
	"""
	# Whether the element's view takes a length, which `emit.py` keys on
	# `is_fixed_size` and so does this.
	inner = (structs or {}).get(part.placement.type_name or "")
	framed = inner is not None and not inner.layout.is_fixed_size
	# An argued element's arguments, after the ones every call takes.
	passed = "".join(f", {value}" for value in part.args)
	lines = [
		f"\t/* {local}: a run of `{part.placement.type_name}` the caller",
		"\t * built. Walked with the element's own `_required`, because",
		"\t * only it can say where one ends -- and the walk is what",
		"\t * establishes these bytes are a whole number of them. */",
		# Before the walk, not with the copy further down: the loop reads
		# `x[scan]` and calls `_required(x + scan, ...)`, so a null pointer
		# with a non-zero length would be dereferenced here first.
		f"\tif ({part.local}_len != 0u && {part.local} == NULL) {{",
		"\t\treturn SITU_ERR_BOUNDS;",
		"\t}",
		"\t{",
		f"\t\tuint32_t {SCAN} = 0u;",
		"",
		# Each walk counts its own run. One counter serves the function,
		# and fuzznet's routing manifest -- `entries[entry_count]` and
		# then `hops[hop_count]` -- was written with hop_count as entries
		# plus hops, so one entry and no hops wrote 1 and the builder's
		# own validate refused what it had just built (inbox
		# 20261121T0130Z). Python and Rust declared a counter per run.
		*([f"\t\t{COUNT} = 0u;", ""] if count else []),
		# One message over the caller's bytes, and a view per element out
		# of it. Hoisted, because re-initialising it per element would
		# advance the generation counter for no reason.
		f"\t\tsitu_msg_init(&{MSG}, (uint8_t *)(uintptr_t){part.local},",
		f"\t\t              {part.local}_len);",
		f"\t\twhile ({SCAN} < {part.local}_len) {{",
		f"\t\t\tuint32_t {NEED} = 0u;",
		# Whether this element was taken because the buffer ENDED rather
		# than because `_required` measured it. The verdict below differs:
		# an element that fails its own checks answers with them, and a
		# blob that is not a whole number of elements is the CALLER's
		# error and says so.
		"\t\t\tint situ_tail = 0;",
		"",
	]
	if part.delimiter:
		wide = len(part.delimiter)
		lines += [
			"\t\t\t/* The delimiter here is where the reader would stop,",
			"\t\t\t * so an element may hold one and may not BEGIN with",
			"\t\t\t * one. With fewer than its length left there is",
			"\t\t\t * nowhere for it to be. */",
			f"\t\t\tif ({SCAN} + {wide}u <= {part.local}_len",
			f"\t\t\t    && {_needle(part.local, SCAN, part.delimiter)}) {{",
			"\t\t\t\treturn SITU_ERR_CONSTRAINT;",
			"\t\t\t}",
		]
	lines += [
		f"\t\t\tif ({part.inner}_required({part.local} + {SCAN},",
		f"\t\t\t                      {part.local}_len - {SCAN},",
		f"\t\t\t                      &{NEED}{passed}) != SITU_OK) {{",
		"\t\t\t\t/* THE CALLER'S BUFFER ENDS HERE, and for an element",
		"\t\t\t\t * that ends `before` a byte it does not own that end",
		"\t\t\t\t * IS the separator. `_required` cannot know that: it",
		"\t\t\t\t * frames a stream, where more bytes may extend the",
		"\t\t\t\t * element, so it answers TRUNCATED and is right to.",
		"\t\t\t\t *",
		"\t\t\t\t * sexpr's `symbol` is the case: `symbol_required`",
		"\t\t\t\t * has always refused a `b` with no separator after",
		"\t\t\t\t * it, while `sexpr_required` accepted one -- a struct",
		"\t\t\t\t * disagreeing with its own arm, which 26.684 fixed by",
		"\t\t\t\t * making the variant ask the arm. This walk relied on",
		"\t\t\t\t * the optimistic answer and refused to build `(a b)`",
		"\t\t\t\t * once it was gone.",
		"\t\t\t\t *",
		"\t\t\t\t * Taking the rest as one element is CONFIRMED rather",
		"\t\t\t\t * than assumed: the validate below is what decides,",
		"\t\t\t\t * and it is the same call every other element gets.",
		"\t\t\t\t * A genuinely short element fails it -- a fixed one",
		"\t\t\t\t * at the view, whose own minimum refuses a short",
		"\t\t\t\t * frame, and a variable one at its constraints. */",
		f"\t\t\t\t{NEED} = {part.local}_len - {SCAN};",
		"\t\t\t\tsitu_tail = 1;",
		"\t\t\t}",
		f"\t\t\tif ({NEED} == 0u) {{",
		"\t\t\t\t/* What stops the loop. A zero-byte element would",
		"\t\t\t\t * otherwise never advance it. */",
		"\t\t\t\treturn SITU_ERR_CONSTRAINT;",
		"\t\t\t}",
		# Measuring an element is not validating it: `_required` answers
		# how long one is, and the whole-message `_validate` at the end
		# does not reach a run's elements -- "an array's elements are
		# validated by the caller that chooses to walk them", and the
		# caller choosing to walk them is this loop. So a list of atoms
		# the schema refuses was being built and reported SITU_OK, with
		# every element's own `_validate` saying CONSTRAINT. Reported by
		# hull as finding 17; their own finding 3 is the same division
		# seen from the reader's side.
		f"\t\t\tif ({ident_view(part.inner)}(&{MSG}, {SCAN}, "
		# The REST of the run, not the element's own measured length: the
		# reader walks elements with what follows still visible, and an
		# element that ends `before` a byte it does not own cannot be read
		# from its own extent alone. A one-byte view of sexpr's `a ` was
		# BOUNDS for exactly that reason.
		+ (f"{part.local}_len - {SCAN}, " if framed else "")
		+ f"&{VIEW}) != SITU_OK) {{",
		"\t\t\t\treturn SITU_ERR_CONSTRAINT;",
		"\t\t\t}",
		f"\t\t\t{ERR} = {ident_validate(part.inner)}({VIEW}{passed});",
		f"\t\t\tif ({ERR} != SITU_OK) {{",
		# The element's own verdict rather than a flat CONSTRAINT: a
		# caller told which of its elements is wrong, and why, can fix
		# it.
		#
		# EXCEPT where the buffer's end is what ended this element. Then
		# the element was never measured -- the rest was taken on
		# approval and the validate is the approval -- so its failure
		# means the blob is not a whole number of elements, which is the
		# caller's error rather than this element's. `ble`'s probe passes
		# one byte short of two reports and wants CONSTRAINT; the
		# element's own answer there is BOUNDS, which describes the frame
		# it was handed rather than the mistake that was made.
		f"\t\t\t\treturn situ_tail ? SITU_ERR_CONSTRAINT : {ERR};",
		"\t\t\t}",
		f"\t\t\t{SCAN} += {NEED};",
		*([f"\t\t\t{COUNT}++;"] if count else []),
		"\t\t}",
		"\t}",
	]
	return lines


def _needle(local: str, at: str, delim: bytes) -> str:
	"""The condition that the delimiter sits at `at` in `local`.

	One emitter for one byte and for several, because the single-byte form
	is this with N = 1: `\r\n` is every line in http and smtp, and a
	second comparison written for it is a second thing to be wrong.
	"""
	return " && ".join(
		f"{local}[{at}{f' + {i}u' if i else ''}] == 0x{byte:02X}u"
		for i, byte in enumerate(delim))


def _encoded(part: Part, local: str) -> list[str]:
	"""Write a coded region from its content, through its codec (26.998).

	Room is the code's worst case, `ceil(len * worst / per) + overhead`,
	in 64 bits so a length near `UINT32_MAX` cannot wrap past the check: a
	body that would fit after encoding can be refused, and none can
	overrun. The builder validates the message before returning, which is
	where a framing the encoder got wrong would show.
	"""
	from situc.kernels import STUFFING_BOUNDS

	worst, per, over = STUFFING_BOUNDS[part.code]
	own  = WRITABLE_CODES[part.code]
	tail = 0 if own else len(part.delimiter)
	fn   = f"situ_{part.placement.codec}_encode"
	return [
		f"\t/* {local}: the caller's content, `{part.placement.codec}`"
		"-encoded,",
		("\t * the encoder writing the delimiter that ends it. */" if own
		 else "\t * then the delimiter that ends it. */"),
		"\t{",
		f"\t\tconst uint64_t {NEED}64 = ((uint64_t){part.local}_len"
		f" * {worst}u + {per - 1}u) / {per}u + {over + tail}u;",
		"",
		f"\t\tif ((uint64_t)({CAP} - {AT}) < {NEED}64) {{",
		"\t\t\treturn SITU_ERR_BOUNDS;",
		"\t\t}",
		f"\t\tif ({part.local}_len != 0u && {part.local} == NULL) {{",
		"\t\t\treturn SITU_ERR_BOUNDS;",
		"\t\t}",
		f"\t\t{AT} += {fn}({part.local}, {part.local}_len, {OUT} + {AT});",
		"\t}",
		*([] if own else _write_needle(part.delimiter, "delimiter")),
	]


def _escaped(part: Part, local: str, escape: int) -> list[str]:
	"""Write a delimited run whose content the schema says to escape.

	The caller hands over CONTENT and the wire form is the schema's, which
	is the same division every other member here follows -- a size field
	is computed, a pad is computed, and these bytes are encoded. What
	makes it not an invention is that the encoding is forced rather than
	chosen: `situ_scan_relaxed` takes the byte after an escape as content
	whatever it is, so exactly two kinds of byte have to carry one.

	  - the delimiter, or a run containing it would read back short;
	  - the escape byte itself, or it would swallow the byte after it --
	    and a content byte ending in one swallows the DELIMITER, leaving
	    the member unterminated. That is the fault `sexpr`'s own comment
	    describes from the reading side.

	Nothing else is escaped. A JSON encoder also escapes control bytes,
	and that is a rule this schema does not state: situ's `[escape]` says
	which byte escapes, and the reader accepts any byte after it.

	`[max = N]` bounds what is ON THE WIRE, so the encoded length is what
	is checked against it -- sixty-four bytes of content with a quote
	among them do not fit a sixty-four byte cap.

	The length is accumulated against the room left rather than summed and
	compared afterwards: a content length near `UINT32_MAX` doubles past
	it, and a wrapped total passes a capacity check it should fail.
	"""
	ends = part.delimiter
	spelt = (chr(ends[0]) if len(ends) == 1 and 32 < ends[0] < 127
	         else " ".join(f"{byte:02X}" for byte in ends))
	# The first byte of the delimiter is the one that carries the escape:
	# with it escaped the reader's scan steps past the position where the
	# sequence would have matched, so the bytes after it are content.
	hit = (f"{part.local}[{SCAN}] == 0x{escape:02X}u"
	       + (f" || ({_needle(part.local, SCAN, ends)})" if len(ends) == 1
	          else f" || ({SCAN} + {len(ends)}u <= {part.local}_len"
	               f" && ({_needle(part.local, SCAN, ends)}))"))
	return [
		f"\t/* {local}: the caller's content, escaped as the schema says,",
		f"\t * then the `{spelt}` that ends it. A byte equal to the",
		f"\t * delimiter or to the escape (0x{escape:02X}) is written with",
		"\t * the escape before it -- forced rather than chosen, because",
		"\t * the reader takes the byte after an escape as content and a",
		"\t * bare one would leave the run short or unterminated. */",
		"\t{",
		f"\t\tuint32_t {SCAN};",
		f"\t\tuint32_t {NEED} = 0u;",
		"",
		# Before either loop reads a byte, and not folded into the loop
		# condition: zero length with a null pointer is a legal empty run,
		# and a length with a null pointer is the caller's mistake rather
		# than this writer's crash.
		f"\t\tif ({part.local}_len != 0u && {part.local} == NULL) {{",
		"\t\t\treturn SITU_ERR_BOUNDS;",
		"\t\t}",
		"",
		f"\t\tfor ({SCAN} = 0u; {SCAN} < {part.local}_len; {SCAN}++) {{",
		f"\t\t\tconst uint32_t {USED} = ({hit})",
		"\t\t\t    ? 2u : 1u;",
		"",
		# Against the room LEFT, which cannot wrap: `situ_need` is at most
		# the capacity by induction, so the subtraction stays positive.
		f"\t\t\tif ({CAP} - {AT} - {NEED} < {USED}) {{",
		"\t\t\t\treturn SITU_ERR_BOUNDS;",
		"\t\t\t}",
		f"\t\t\t{NEED} += {USED};",
		"\t\t}",
		f"\t\tfor ({SCAN} = 0u; {SCAN} < {part.local}_len; {SCAN}++) {{",
		f"\t\t\tif ({hit}) {{",
		f"\t\t\t\t{OUT}[{AT}] = 0x{escape:02X}u;",
		f"\t\t\t\t{AT} += 1u;",
		"\t\t\t}",
		f"\t\t\t{OUT}[{AT}] = {part.local}[{SCAN}];",
		f"\t\t\t{AT} += 1u;",
		"\t\t}",
		"\t}",
	]


def _write_needle(delim: bytes, what: str) -> list[str]:
	"""The statements that put the delimiter down and advance.

	**`[max = N]` is not checked by this writer**, and the note belongs
	here because the three places that did check it all end at this
	function. The reader's scan window is `min(N, remaining)`, so the
	delimiter has to land INSIDE the cap: the rule is "content and
	delimiter together" and every one of those three read it as
	"content". Each therefore accepted exactly one length that
	`_validate` then refused, which is the honest-but-useless state a
	refusal by name exists to avoid -- a builder reporting CONSTRAINT for
	an input it had agreed to.

	They are gone rather than corrected, for this file's own reason: two
	checks of one schema is how they come to disagree, and these had. The
	view states the cap and the builder validates against it before
	returning, which catches every over-cap run by construction -- an
	over-long one is precisely one whose delimiter is not in the window.
	Measured across all three shapes, a delimited run and an escaped run
	and minimal digits, before the checks came out and after.
	"""
	if len(delim) == 1:
		return [f"\t/* and the {what} that ends it. */",
		        *_room("1u"),
		        f"\t{OUT}[{AT}] = 0x{delim[0]:02X}u;",
		        f"\t{AT} += 1u;"]
	spelt = ", ".join(f"0x{byte:02X}u" for byte in delim)
	return [f"\t/* and the {len(delim)}-byte {what} that ends it. */",
	        *_room(f"{len(delim)}u"),
	        "\t{",
	        f"\t\tstatic const uint8_t situ_ends[{len(delim)}] = "
	        f"{{ {spelt} }};",
	        "",
	        f"\t\tmemcpy({OUT} + {AT}, situ_ends, {len(delim)}u);",
	        "\t}",
	        f"\t{AT} += {len(delim)}u;"]


def _counts_elements(sized: Placement) -> bool:
	"""Whether the caller hands this run's size over as a count of elements.

	A run of wider scalars, and a run of varints, which has no stride to
	divide a byte length by: its parameter is `_count`, so a size field
	naming `_len` named nothing. `example/wasm`'s `uleb type_index[count]`
	behind a `uleb count` is the case, a varint measuring varints.
	"""
	# Not a run at all: the arm a sized variant's field measures (26.1040),
	# handed over as bytes, whatever width its own type is.
	if sized.sized_by is None and sized.size_expr is None \
			and sized.array_count is None and sized.repeat_while is None:
		return False
	return (sized.element_bits or 0) in (16, 32, 64) \
		or traverse.is_varint_run(sized)


def _invert(part: Part, run: str, local: str, limit: int) -> list[str]:
	"""Run a size expression backwards into `SOLVED`, or refuse.

	The caller gives a length and this is the only value of the field
	that describes it, so there is nothing to ask for -- asking would let
	a message disagree with its own schema, which is the rule every other
	size field here follows.

	Exact or refused: where the scale does not divide, the length is one
	this format cannot state, and rounding it would write a field that
	says a different length from the bytes that follow.
	"""
	assert part.solved is not None
	scale  = part.solved.scale
	offset = part.solved.offset
	shift   = (f" + {-offset}" if offset < 0
	           else f" - {offset}" if offset else "")
	assert part.sizes is not None
	many = f"{run}_count" if _counts_elements(part.sizes) else f"{run}_len"
	each = f" * {part.solved.each}" if part.solved.each != 1 else ""
	return [
		# An arm's size is its variant's to state, and no part of the arm.
		f"\t/* {local}: what "
		+ (f"`{part.sizes.size_expr}`" if part.sizes.size_expr and not each
		   else "the variant's size") + f" must hold for `{run}`",
		f"\t * to be {many} "
		f"{'element(s)' if many.endswith('_count') else 'bytes'}. */",
		f"\t{SOLVED} = (int64_t){many}{each}{shift};",
		*([f"\tif ({SOLVED} < 0 || {SOLVED} % {scale} != 0) {{"]
		  if scale != 1 else [f"\tif ({SOLVED} < 0) {{"]),
		"\t\treturn SITU_ERR_CONSTRAINT;",
		"\t}",
		*([f"\t{SOLVED} /= {scale};"] if scale != 1 else []),
		# Omitted where it cannot fire: `SOLVED` is an `int64_t`, so a
		# 64-bit varint's ceiling is past what it can hold -- and the
		# constant for it is unsigned, which `-Werror` refuses next to a
		# signed comparison. The same judgement the plain size field makes
		# about `> 4294967295u` on a `uint32_t`.
		*([f"\tif ({SOLVED} > {limit}) {{",
		   "\t\treturn SITU_ERR_CONSTRAINT;",
		   "\t}"] if limit < (1 << 63) - 1 else []),
	]


def _walked(part: Part, parts: list[Part]) -> str:
	"""Where the elements a `while` run was handed are counted until the whole
	message is asked for its own: the walks' one counter, unless a later run
	counts in it too (26.2056)."""
	at = parts.index(part)
	if part.value != 1 or not any(one.role == REPEAT or counts_by_walk(one)
	                              for one in parts[at + 1:]):
		return COUNT
	return f"{COUNT}_{at}"


def _room(size: str) -> list[str]:
	"""The capacity check before a write of `size` bytes.

	`{CAP} - {AT}` rather than `{AT} + size > {CAP}`: the cursor never
	passes the capacity, so the subtraction cannot wrap, while the addition
	can on a length the caller supplied.
	"""
	return [f"\tif ({CAP} - {AT} < {size}) {{",
	        "\t\treturn SITU_ERR_BOUNDS;",
	        "\t}"]


def _tags(parts: list[Part], structs: Mapping[str, ResolvedStruct] | None,
		prefix: str = "situ") -> list[str]:
	"""Fill every reserved tag, now that the message is whole.

	`validate` deliberately does not verify a checksum -- "the coverage
	may run to the end of the message, and a constraint walk that costs a
	file read is not the flat model 0051 settled on. Call it where the
	caller has the whole message." **The writer is that caller**, which is
	26.620's argument arriving at a second construct.

	The store is proved rather than asserted: `_check` recomputes and
	compares, so a wrong byte order refuses the build instead of emitting
	a message whose own reader rejects it. That is why the order is
	compute, store, check rather than compute and store.
	"""
	lines: list[str] = []
	for part in parts:
		if part.role == REPEAT and part.value == 1:
			# A `while` run ends where a PREDICATE stops holding, which
			# the reader tests after each element. Re-emitting that
			# expression here would be a second derivation of the reader's
			# own loop, and this project's answer to that is to ask the
			# artifact: the reader's `_count` says how many elements it
			# sees in these bytes, and the walk says how many the caller
			# handed over. **Two independent measurements that must
			# agree** -- and where they do not, the bytes are ambiguous and
			# refusing is the honest answer.
			#
			# It also needs no knowledge of what the predicate IS, so a
			# schema whose condition this writer could never evaluate is
			# written anyway.
			lines += [
				f"\t/* {part.placement.name}: the reader's own count "
				"against the",
				"\t * walk's. The predicate that ends this run is the",
				"\t * reader's to evaluate, so it is asked rather than",
				"\t * reproduced. */",
				f"\tif ({part.inner_count}({VIEW}) != {_walked(part, parts)}) {{",
				"\t\treturn SITU_ERR_CONSTRAINT;",
				"\t}",
			]
			continue
		if part.tagged:
			# A tag packed into bits: the reader's own `_store` puts the
			# computed value where its accessor reads it, and `_check`
			# proves the store (26.1027).
			bits = part.placement.size_bits or 8
			kind = next(f"uint{w}_t" for w in (8, 16, 32, 64) if bits <= w)
			lines += [
				f"\t/* {part.placement.name}: {bits} bits, computed over what"
				" was",
				"\t * written and stored through the reader, then checked. */",
				"\t{",
				f"\t\tuint32_t {TAGV} = 0u;",
				"",
				f"\t\t{ERR} = {part.tagged}_compute({VIEW}, &{TAGV});",
				f"\t\tif ({ERR} != SITU_OK) {{",
				f"\t\t\treturn {ERR};",
				"\t\t}",
				f"\t\t{part.tagged}_store({VIEW}, ({kind}){TAGV});",
				f"\t\t{ERR} = {part.tagged}_check({VIEW});",
				f"\t\tif ({ERR} != SITU_OK) {{",
				f"\t\t\treturn {ERR};",
				"\t\t}",
				"\t}",
			]
			continue
		if part.role != TAG:
			continue
		end = ("le" if part.placement.tag_codec_endian is ast.Endian.LITTLE
		       else "be")
		width = part.placement.size_bits or 32
		# The pseudo-header, where the codec sums one: the same two
		# arguments the emitted `_compute` and `_check` declare, in the
		# order they declare them, so a mismatch is a compile error rather
		# than a wrong sum.
		over = (f"{part.local}_prefix, {part.local}_prefix_len, "
		        if part.opens else "")
		also = (f", {part.local}_prefix, {part.local}_prefix_len"
		        if part.opens else "")
		inner = (structs or {}).get(part.placement.tag_prefix or "")
		lines += [
			f"\t/* {part.placement.name}: computed over what was written, "
			"stored, and",
			"\t * then checked -- the check is what proves the store rather",
			"\t * than this code asserting it. */",
			*([f"\t/* The pseudo-header is {inner.name}, and its length is"
			   " the one",
			   "\t * thing a caller can get wrong silently: a short prefix"
			   " sums",
			   "\t * to a different number and the message still"
			   " validates. */",
			   f"\tif ({part.local}_prefix == NULL",
			   f"\t\t\t|| {part.local}_prefix_len != "
			   f"{macro(prefix, inner.name, 'SIZE_FIXED')}) {{",
			   "\t\treturn SITU_ERR_BOUNDS;",
			   "\t}"]
			  if part.opens and inner is not None
			  and inner.layout.is_fixed_size else []),
			*([f"\tif ({part.local}_prefix == NULL) {{",
			   "\t\treturn SITU_ERR_BOUNDS;",
			   "\t}"]
			  if part.opens and (inner is None
			                     or not inner.layout.is_fixed_size) else []),
			"\t{",
			f"\t\tuint32_t {TAGV} = 0u;",
			f"\t\tuint8_t *{SCRATCH}_at = {part.inner}_ptr({VIEW});",
			"",
			f"\t\tif ({SCRATCH}_at == NULL) {{",
			"\t\t\treturn SITU_ERR_BOUNDS;",
			"\t\t}",
			*([f"\t\t{ERR} = {part.inner}_compute({VIEW},",
			   f"\t\t                    {part.local}_prefix,",
			   f"\t\t                    {part.local}_prefix_len,",
			   f"\t\t                    &{TAGV});"] if part.opens else
			  [f"\t\t{ERR} = {part.inner}_compute({VIEW}, &{TAGV});"]),
			f"\t\tif ({ERR} != SITU_OK) {{",
			f"\t\t\treturn {ERR};",
			"\t\t}",
			# A byte has no order, and the runtime no `put` for one: FLAC's
			# frame header CRC-8 (26.1005).
			(f"\t\t{SCRATCH}_at[0] = (uint8_t){TAGV};" if width == 8 else
			 f"\t\tsitu_put_{end}{width}({SCRATCH}_at, "
			 f"(uint{width}_t){TAGV});"),
			*([f"\t\t{ERR} = {part.inner}_check({VIEW},",
			   f"\t\t                    {part.local}_prefix,",
			   f"\t\t                    {part.local}_prefix_len);"]
			  if part.opens else
			  [f"\t\t{ERR} = {part.inner}_check({VIEW});"]),
			f"\t\tif ({ERR} != SITU_OK) {{",
			f"\t\t\treturn {ERR};",
			"\t\t}",
			f"\t\t{part.inner}_finalize(&{MSG});",
			"\t}",
		]
	return lines


def _one(struct: ResolvedStruct, shape: Shape,
		enums: Mapping[str, object], arm: Choice | None = None,
		ending: str = "") -> list[str]:
	"""One builder; `ending` is what its name ends in, for its arm."""
	parts, _ = plan(struct, shape, arm)
	prefix   = shape.prefix
	structs  = shape.structs
	written = _written(struct, parts, parts, structs, prefix, enums)
	lines = [
		*(line for part in parts if part.role == CHOSEN
		  for line in _arm_values(struct, part, prefix, enums)),
		f"/** Build a {struct.name} into `{OUT}`, one member at a time in",
		" *  schema order, and validate the result before reporting it.",
		*([f" *",
		   f" *  This one writes the `{arm_name(arm)}` arm. Which arm is",
		   " *  said by which builder you call, so the discriminant is",
		   " *  this function's to write and cannot disagree with the",
		   " *  body."] if isinstance(arm, Arm) and not _by_length(struct)
		  else []),
		# `switch (remaining)` (26.1125): no field to write -- the arm's
		# length is what a reader takes the arm from. fuzznet looked for
		# `<struct>_build` and found only the arms' own structs' builders.
		*([f" *",
		   f" *  This one writes the `{arm_name(arm)}` arm. The frame's",
		   " *  length selects the arm, so nothing is written for it: the",
		   " *  arm's own length is what a reader takes it from."]
		  if isinstance(arm, Arm) and _by_length(struct) else []),
		*([" *",
		   " *  Each variant's arm is a value, made by that arm's",
		   " *  constructor, so the discriminant comes from the arm and",
		   " *  cannot disagree with the body."]
		  if isinstance(arm, Each) else []),
		" *",
		f" * `*{WROTE}` is set only on success. A size field is computed",
		" * from the run it measures rather than supplied, so a message",
		" * cannot disagree with its own schema.",
		" *",
		f" * SITU_OK             built; the first `*{WROTE}` bytes are a",
		f" *                     complete {struct.name}",
		f" * SITU_ERR_BOUNDS     `{CAP}` is short of what the members need",
		" * SITU_ERR_CONSTRAINT a run is longer than its size field can say,",
		" *                     or the result does not satisfy the schema",
		" */",
		*_signature(struct, parts, prefix, enums, ending),
		"{",
		f"\tsitu_msg_t  {MSG};",
		f"\tsitu_view_t {VIEW};",
		f"\tsitu_err_t  {ERR};",
		f"\tuint32_t    {AT} = 0;",
		# Only where something reads it, or `-Wunused-but-set-variable`
		# refuses the file: a run that takes the rest of the frame is
		# walked without being counted.
		*([f"\tuint32_t    {PADLEN};"]
		  if any(part.role == PAD for part in every_part(parts)) else []),
		*(["\tuint32_t    situ_sealed_at = 0;"]
		  if any(part.role == SEALED for part in parts) else []),
		*([f"\tint64_t     {SOLVED};"]
		  if any(part.solved is not None for part in parts) else []),
		# And wherever a count field is found by walking its run: the
		# walk counts whether or not the run's own part names the element,
		# and a run of a FIXED struct names none, so `u8 n; inner y[n];`
		# counted into a variable it never declared.
		# Not where the field is solved from the run's length instead,
		# `u8 n; t x[n + 1];`, which walks nothing: the variable stood
		# unused, and `-Werror` refused the header (26.1459).
		*[f"\tuint32_t    {_walked(part, parts)} = 0u;" for part in parts
		  if part.role == REPEAT and _walked(part, parts) != COUNT],
		*([f"\tuint32_t    {COUNT} = 0u;"]
		  if any(part.role == REPEAT
		         and (part.digits or part.value == 1 or part.counted_by
		              or any(counts_by_walk(other) and other.solved is None
		                     and other.sizes is part.placement
		                     for other in parts))
		         for part in parts)
		  or any(counts_by_walk(part) and part.solved is None
		         and not (part.sizes is not None
		                  and part.sizes.index_table is not None)
		         for part in parts)
		  else []),
		"",
		f"\tif ({OUT} == NULL || {WROTE} == NULL) {{",
		"\t\treturn SITU_ERR_BOUNDS;",
		"\t}",
		"",
		*written,
		*([] if any(CAP in line for line in written)
		  else [f"\t(void){CAP};", ""]),
		"\t/* Constraints are the view's to state and this reuses them",
		"\t * rather than restating them: two checks of one schema is how",
		"\t * they come to disagree. */",
		f"\tsitu_msg_init(&{MSG}, {OUT}, {AT});",
		# A frame's view takes the length the caller has and a fixed
		# struct's does not -- `emit.py` keys that on `is_fixed_size` and so
		# does this. The first draft did not, and it was a compile error
		# rather than a quiet one.
		f"\tif ({ident(prefix, struct.name, 'view')}(&{MSG}, 0, "
		+ ("" if struct.layout.is_fixed_size else f"{AT}, ")
		+ f"&{VIEW}) != SITU_OK) {{",
		"\t\treturn SITU_ERR_BOUNDS;",
		"\t}",
		# Ahead of the tags, which may cover it. One the field cannot say is
		# cut to it, and `validate` refuses the message that contradicts.
		*[f"\t{part.rederived};" for part in parts if part.rederived],
		*_tags(parts, structs, prefix),
		*[line for part in parts if part.role == INDEXED
		  for line in _indexed_back(struct, part, prefix)],
		# An arm whose peeked discriminant is wider than a byte, held to
		# the case it was built for by the reader's getter (26.1028).
		*[line for part in every_part(parts) if wide_peek(part)
		  for line in _peek_after(struct, part, prefix)],
		# An arm chosen by what is worked out, against the reader (26.1987).
		*[line for part in every_part(parts)
		  if (test := reads_another(
			part, lambda one: shape.chooses(struct, one, VIEW),
			traverse.case_label, " && ", " || ",
			lambda at, one: f"{part.local}.situ_arm == {at}u"))
		  for line in (
			f"\t/* {part.placement.path}: what is written chooses the arm,",
			"\t * and a message read as another arm is not this one. */",
			f"\tif ({test}) {{",
			"\t\treturn SITU_ERR_CONSTRAINT;",
			"\t}")],
		# A span its expression sizes, against the reader (26.1016).
		*[line for part in every_part(parts) if part.verify for line in (
			f"\t/* {part.local}: as long as the reader now says, its length",
			"\t * being an expression the writer cannot run backwards. */",
			f"\tif ({ident(prefix, struct.name, part.local, 'len')}({VIEW})"
			f" != {part.local}_len) {{",
			"\t\treturn SITU_ERR_CONSTRAINT;",
			"\t}")],
		# As many varints as the reader counts (26.2056).
		*[line for part in every_part(parts) if part.recounted for line in (
			f"\t/* {part.local}: as many as the reader now counts, which no"
			" field",
			"\t * the writer computes says. */",
			f"\tif ({part.recounted}"
			f" != {part.local}_count) {{",
			"\t\treturn SITU_ERR_CONSTRAINT;",
			"\t}")],
		# The struct's arguments go to `_validate` as well, because that
		# is what the reader's own signature takes: a parameter is not in
		# the message, so every accessor and the validation need it
		# passed. Omitting them was a compile error rather than a quiet
		# one, which is the direction worth having.
		f"\t{ERR} = {ident(prefix, struct.name, 'validate')}({VIEW}"
		+ "".join(f", {traverse.argument_name(held)}"
		          for held in traverse.arguments(struct)) + ");",
		*([f"\tif ({ERR} == SITU_OK && "
		   f"{ident(prefix, struct.name, 'extent')}({VIEW}"
		   + "".join(f", {traverse.argument_name(held)}"
		             for held in traverse.arguments(struct))
		   + f") != {AT}) {{",
		   "\t\t/* Read as ending elsewhere than it was written: an",
		   "\t\t * arm only the whole message measures (26.1189). */",
		   "\t\treturn SITU_ERR_CONSTRAINT;",
		   "\t}"] if any(part.held for part in every_part(parts))
		  else []),
		# The reader's `_len` stops at the bytes there are, so a stated
		# length running PAST a checked span's bytes passes the check
		# above and reaches here as truncation. A writer holds the whole
		# message: what it wrote cannot be cut short, and the caller's
		# length disagreeing with their bytes is what it refuses
		# (26.1016) -- the same answer as the disagreement the other way.
		*([f"\tif ({ERR} == SITU_ERR_BOUNDS) {{",
		   "\t\treturn SITU_ERR_CONSTRAINT;",
		   "\t}"] if any(part.verify or part.held or part.recounted
		                for part in every_part(parts))
		  else []),
		f"\tif ({ERR} != SITU_OK) {{",
		f"\t\treturn {ERR};",
		"\t}",
		"",
		f"\t*{WROTE} = {AT};",
		"\treturn SITU_OK;",
		"}",
		"",
	]
	return lines


def _arm_type(struct: ResolvedStruct, part: Part, prefix: str) -> str:
	"""The value that says which arm of a variant the caller chose."""
	name = traverse.local_name(struct, part.placement)
	return f"{ident(prefix, struct.name, name, 'arm')}_t"


def arm_maker(struct: ResolvedStruct, part: Part, arm: ArmOf,
		prefix: str) -> str:
	"""What makes that value of one arm: `_t` behind the type's stem is the
	type, so an arm named `t` takes a `_` more (26.1989)."""
	made = ident(prefix, struct.name,
	             traverse.local_name(struct, part.placement), "arm", arm.name)
	return f"{made}_" if made == _arm_type(struct, part, prefix) else made


def _arm_fields(struct: ResolvedStruct, arm: ArmOf, prefix: str,
		enums: Mapping[str, object]) -> list[str]:
	"""What a caller gives this arm, as C declarations."""
	return _arguments(struct, [one for one in (arm.tag, arm.part)
	                           if one is not None], prefix, enums)


def _field_name(declaration: str) -> str:
	return declaration.rsplit(" ", 1)[-1].lstrip("*")


def _arm_values(struct: ResolvedStruct, part: Part, prefix: str,
		enums: Mapping[str, object]) -> list[str]:
	"""The type a variant's arm travels in, and one constructor per arm.

	Each constructor fixes which arm this is and what the discriminant
	holds, so a value cannot say one arm and carry another's body.
	"""
	kind   = _arm_type(struct, part, prefix)
	name   = traverse.local_name(struct, part.placement)
	fields = [(at, _arm_fields(struct, arm, prefix, enums))
	          for at, arm in enumerate(part.arms)]
	lines  = [
		f"/** Which arm of `{name}` a {struct.name} carries. Made by the",
		" *  constructors below, which are what keep it honest. */",
		"typedef struct {",
		"\tuint32_t situ_arm;",
		"\tuint64_t situ_tag;",
		*(["\tunion {",
		   *(line for at, held in fields if held for line in (
			   "\t\tstruct {",
			   *(f"\t\t\t{one};" for one in held),
			   f"\t\t}} arm_{at};")),
		   "\t} situ_as;"] if any(held for _, held in fields) else []),
		f"}} {kind};",
		"",
	]
	for (at, held), arm in zip(fields, part.arms):
		maker = arm_maker(struct, part, arm, prefix)
		tag   = (f"(uint64_t){arm.tag.local}" if arm.tag is not None
		         else f"(uint64_t){arm.value or 0}ll")
		lines.extend([
			f"static inline {kind} {maker}(",
			"\t\t" + (", ".join(held) if held else "void") + ")",
			"{",
			f"\t{kind} situ_choice;",
			"",
			"\tmemset(&situ_choice, 0, sizeof situ_choice);",
			f"\tsitu_choice.situ_arm = {at}u;",
			f"\tsitu_choice.situ_tag = {tag};",
			*(f"\tsitu_choice.situ_as.arm_{at}.{_field_name(one)} = "
			  f"{_field_name(one)};" for one in held),
			"\treturn situ_choice;",
			"}",
			"",
		])
	return lines


def _chosen(struct: ResolvedStruct, part: Part, parts: list[Part],
		structs: Mapping[str, ResolvedStruct] | None, prefix: str,
		enums: Mapping[str, object]) -> list[str]:
	"""A variant's slot: whichever arm the caller's value holds.

	The arm's part is written as it is for a builder of that arm alone,
	with what it reads bound to the names it expects.
	"""
	lines = [*([f"\tif ({part.local}.situ_tag != {part.agrees.local}.situ_tag) {{",
	            "\t\treturn SITU_ERR_CONSTRAINT;", "\t}"]
	           if part.agrees is not None else []),
	         f"\tswitch ({part.local}.situ_arm) {{"]
	for at, arm in enumerate(part.arms):
		bound = _arguments(struct, [arm.part], prefix, enums) \
			if arm.part is not None else []
		body  = [f"\t{one} = {part.local}.situ_as.arm_{at}."
		         f"{_field_name(one)};" for one in bound]
		if arm.tag is not None:
			claimed = " || ".join(
				traverse.is_case(f"{part.local}.situ_tag", value,
				                 arm.tag.placement)
				for value in arm.tag.others)
			body += [f"\tif ({claimed}) {{",
			         "\t\treturn SITU_ERR_CONSTRAINT;", "\t}"]
		if arm.lead is not None:
			body += _written(struct, [arm.lead], parts, structs, prefix,
			                 enums)
		if arm.part is not None:
			body += _written(struct, [arm.part], parts, structs, prefix,
			                 enums)
		lines.extend([f"\tcase {at}u: {{",
		              *(f"\t{line}" if line else "" for line in body),
		              "\t\tbreak;", "\t}"])
	lines.extend(["\tdefault:", "\t\treturn SITU_ERR_CONSTRAINT;", "\t}", ""])
	return lines


def _written(struct: ResolvedStruct, writing: list[Part], parts: list[Part],
		structs: Mapping[str, ResolvedStruct] | None, prefix: str,
		enums: Mapping[str, object]) -> list[str]:
	"""Each of `writing`, in order; `parts` is the whole plan it is part of."""
	lines: list[str] = []
	for part in writing:
		held  = part.placement
		local = traverse.local_name(struct, held)
		if part.trim:
			edge = " || ".join(f"{{0}} == 0x{one:02X}u" for one in part.trim)
			lines += [f"\t/* {local}: its reader trims these bytes from either",
			          "\t * end, so content starting or ending with one would",
			          "\t * read back as something else (26.1014). */",
			          f"\tif ({part.local}_len != 0u && {part.local} != NULL && (",
			          f"\t    {edge.format(part.local + '[0]')} ||",
			          f"\t    {edge.format(part.local + '[' + part.local + '_len - 1u]')})) {{",
			          "\t\treturn SITU_ERR_CONSTRAINT;",
			          "\t}"]
		if part.twin:
			lines += [f"\t/* {local}: as long as `{part.twin}`, whose size "
			          "field states both. */",
			          f"\tif ({part.local}_len != {part.twin}_len) {{",
			          "\t\treturn SITU_ERR_CONSTRAINT;",
			          "\t}"]
		if part.role == CHOSEN:
			lines += _chosen(struct, part, parts, structs, prefix, enums)
		elif part.role == SIZE and part.solved is not None:
			# The schema states this field's relationship to the run as
			# arithmetic, so the writer runs it backwards: the caller
			# gives a length and this is the only value of the field that
			# describes it. Asking the caller for the field instead would
			# let a message disagree with its own schema, which is the
			# rule every other size field here follows.
			assert part.sizes is not None
			run   = _settled(parts, part.sizes, struct)
			limit = (1 << (held.scalar.bits if held.scalar else 32)) - 1
			lines += [
				*_invert(part, run, local, limit),
				*_value(part, SOLVED, local),
				"",
			]
		elif part.role == SIZE and part.sizes is not None \
				and part.width is not None:
			# A variant's arm that is one number, sized by the field: its
			# width, which no caller hands over. DHCP's lease time is four
			# bytes, and the builder read a `_count` and a `_len` that no
			# parameter declared (26.1575).
			lines += [
				f"\t/* {local}: the width of `{part.sizes.name}`, "
				f"{part.sizes.array_count or 'one'} `{part.sizes.type_name}`. */",
				*_value(part, f"{part.width}u", local),
				"",
			]
		elif part.role == SIZE and part.sizes is not None \
				and (part.sizes.element_bits or 0) in (16, 32, 64) \
				and part.sizes.scalar is not None:
			# The count, not the byte length: `u16 a[n]` has `n` elements
			# and `n * 2` bytes, and the reader divides. A byte run's size
			# field is its length because an element is a byte there.
			run = _settled(parts, part.sizes, struct)
			lines += [
				f"\t/* {local}: how many `{part.sizes.type_name}` elements "
				f"`{run}` holds. */",
				*_value(part, f"{run}_count", local),
				"",
			]
		elif part.role == SIZE and part.sizes is not None \
				and part.sizes.index_table is not None:
			# How many entries an offset table holds: the count the caller
			# handed with the offsets, one number for one fact (26.1195).
			run = _settled(parts, part.sizes, struct)
			lines += [
				f"\t/* {local}: how many entries `{run}` holds. */",
				*_value(part, f"{run}_count", local),
				"",
			]
		elif part.role == SIZE and part.sizes is not None \
				and traverse.is_varint_run(part.sizes):
			# How many varints, not how many bytes. A varint run's size
			# field counts ELEMENTS -- there is no stride, so a byte
			# length could not be divided back into a count -- and the
			# count is the one the caller handed over with the values
			# (26.683).
			run = _settled(parts, part.sizes, struct)
			lines += [
				f"\t/* {local}: how many `{part.sizes.varint}` elements "
				f"`{run}` holds. */",
				*_value(part, f"{run}_count", local),
				"",
			]
		elif part.role == SIZE and part.inner:
			assert part.sizes is not None and held.scalar is not None
			run  = _settled(parts, part.sizes, struct)
			lines += [
				*_tally(part, parts, run, struct, structs),
				f"\t/* {local}: how many the walk found. */",
				# Refused past what the field holds, as a length is: a
				# 256th element under a u8 count was written as 0, and
				# the bytes then read as another message. Python and
				# Rust refused it already.
				*([f"\tif ({COUNT} > {(1 << held.scalar.bits) - 1}u) {{",
				   "\t\treturn SITU_ERR_CONSTRAINT;",
				   "\t}"] if held.scalar.bits < 32 else []),
				*_value(part, COUNT, local),
				"",
			]
		elif part.role == SIZE:
			assert part.sizes is not None and held.scalar is not None
			run   = _settled(parts, part.sizes, struct)
			limit = (1 << held.scalar.bits) - 1
			# The value's own width, even where it is written in digits: a
			# `decimal u32` holds what a u32 holds, and `[max]` bounds the
			# digits separately in `_value`. Omitted where a `uint32_t`
			# length cannot exceed it, because a check that cannot fire is
			# noise -- `emit.py` declines `length < 0u` for the same
			# reason -- and `> 4294967295u` on a `uint32_t` reads as a
			# fault in the generator.
			lines += [
				f"\t/* {local}: the length of `{run}`, which the schema "
				"states. */",
				*([f"\tif ({run}_len > {limit}u) {{",
				   "\t\treturn SITU_ERR_CONSTRAINT;",
				   "\t}"] if held.scalar.bits < 32 else []),
				*_value(part, f"{run}_len", local),
				"",
			]
		elif part.role == SCALAR:
			lines += [
				# A value a named arm claims would make the message read as
				# that arm instead, so the default builder refuses it. The
				# named builders are where those values are written.
				*([f"\tif ({' || '.join(traverse.is_case(part.local, v, part.placement) for v in part.others)}) {{",
				   "\t\treturn SITU_ERR_CONSTRAINT;",
				   "\t}"] if part.others else []),
				*_value(part, part.local, local),
				"",
			]
		elif part.role == ZERO:
			ones = traverse.reserved_policy(held.attrs) == "must_be_one"
			lines += [
				*([f"\t/* {local}: an invariant says what it is, which is"
				   " filled in",
				   "\t * once the message is whole. */"] if part.rederived else [
				f"\t/* {local}: {part.bytes} reserved byte(s), "
				f"{'0xFF' if ones else 'zero'} because the",
				f"\t * schema says `[{traverse.reserved_policy(held.attrs)}]`"
				" -- a fact, so the",
				"\t * writer puts it down and no caller names it. */"]),
				*_room(f"{part.bytes}u"),
				f"\tmemset({OUT} + {AT}, {'0xFF' if ones else '0'}, "
				f"{part.bytes}u);",
				f"\t{AT} += {part.bytes}u;",
				"",
			]
		elif part.role == PAD:
			align = traverse.pad_alignment(held)
			lines += [
				f"\t/* {local}: zeros to the next {align}-byte boundary,",
				"\t * measured from this struct's own base -- which is where",
				"\t * the cursor is, and is the base 0043's amendment",
				"\t * settled. `situ_pad_to_u32` is the reader's own",
				"\t * arithmetic without the saturation a reader wants: a",
				"\t * clamp here would shorten the pad where this has to",
				"\t * refuse for want of room. */",
				f"\t{PADLEN} = situ_pad_to_u32({AT}, {align}u);",
				*_room(PADLEN),
				f"\tmemset({OUT} + {AT}, 0, {PADLEN});",
				f"\t{AT} += {PADLEN};",
				"",
			]
		elif part.role == HIDDEN:
			stated = _states_its_content(held)
			policy = traverse.reserved_policy(held.attrs)
			# Reserved bytes whose length nothing in the message decides,
			# in its two spellings. The comment says which, because the
			# two carry different arguments for the same parameter.
			if held.pad_bounds is not None:
				low, high = held.pad_bounds
				why = [
					f"\t/* {local}: a pad whose length hides what the",
					f"\t * body's length would say. {low} to {high} bytes,",
					"\t * and which is the caller's choice: 0045 keeps the",
					"\t * choosing outside this compiler, which has no",
					"\t * random source and would be stating a sender's",
					"\t * policy rather than reading a schema's.",
					"\t *",
					"\t * The bounds are NOT checked here. The view states",
					"\t * them and this validates against it at the end, so",
					"\t * a length outside them is refused already --",
					"\t * measured by removing the check and watching both",
					"\t * ends of the range answer CONSTRAINT exactly as",
					"\t * before. Two checks of one schema is how they come",
					"\t * to disagree.",
				]
			elif held.sized_by == "remaining":
				why = [
					f"\t/* {local}: reserved bytes to the end of the",
					"\t * message, so their length is not written anywhere",
					"\t * and is what the caller chooses to append. 0045",
					"\t * names this shape as the one a schema can already",
					"\t * say without `pad_random`, and the writer's side",
					"\t * of it is the same: a length nothing records.",
				]
			else:
				why = [
					f"\t/* {local}: reserved bytes whose length the field",
					f"\t * `{held.sized_by}` states -- and which nobody",
					"\t * measures, a reserved member having no accessor to",
					"\t * measure. So the length is the caller's, and the",
					"\t * field that states it holds what they passed.",
				]
			lines += [
				*why,
				"\t *",
				(f"\t * The bytes are the schema's: `[{policy}]`. */"
				 if stated else
				 f"\t * The bytes are the caller's too, `[{policy}]`"
				 " stating\n\t * none. */"),
				*_room(f"{part.local}_len"),
			]
			if stated:
				fill = "0xFF" if policy == "must_be_one" else "0"
				lines += [
					f"\tmemset({OUT} + {AT}, {fill}, {part.local}_len);",
				]
			else:
				lines += [
					# Unconditional, unlike the other caller-measured
					# runs, which skip the copy at zero length rather
					# than refuse. Nothing here has checked the pad
					# against its floor yet -- `_validate` does, at the
					# end -- so a zero length reaches this point, and
					# `memcpy` from a null source is undefined even for
					# zero bytes.
					f"\tif ({part.local} == NULL) {{",
					"\t\treturn SITU_ERR_BOUNDS;",
					"\t}",
					f"\tsitu_put({OUT} + {AT}, {part.local}, "
					f"{part.local}_len);",
				]
			lines += [
				f"\t{AT} += {part.local}_len;",
				"",
			]
		elif part.role == LITERAL:
			spelt = ", ".join(f"0x{byte:02X}u" for byte in part.literal)
			lines += [
				f"\t/* {local}: {part.bytes} byte(s) the schema spells out. */",
				*_room(f"{part.bytes}u"),
				"\t{",
				f"\t\tstatic const uint8_t situ_fixed[{part.bytes}] = "
				f"{{ {spelt} }};",
				"",
				f"\t\tmemcpy({OUT} + {AT}, situ_fixed, {part.bytes}u);",
				"\t}",
				f"\t{AT} += {part.bytes}u;",
				"",
			]
		elif part.role in (RUN, OPAQUE):
			lines += [
				*([f"\t/* {local}: {part.bytes} reserved byte(s) the schema",
				   "\t * leaves open, so they are the caller's to state."
				   " `--owned`",
				   "\t * refuses such a struct instead, holding fields"
				   " rather than",
				   "\t * the buffer; a writer has a caller who holds them. */"]
				  if part.role == OPAQUE else []),
				f"\tif ({part.local} == NULL) {{",
				"\t\treturn SITU_ERR_BOUNDS;",
				"\t}",
				*_spelled_arm(part),
				*_room(f"{part.bytes}u"),
				f"\tsitu_put({OUT} + {AT}, {part.local}, {part.bytes}u);",
				f"\t{AT} += {part.bytes}u;",
				"",
			]
		elif part.role == BITS:
			assert held.scalar is not None
			order = traverse.bit_extractor(held.scalar, held)
			width = held.size_bits or 0
			lines += [
				*([f"\t/* {part.bytes} byte(s) of packed fields: zeroed,",
				   "\t * then each one set in place. The zeroing is what",
				   "\t * writes a `must_be_zero` reserved group member;",
				   "\t * the other three policies are set below, from the",
				   "\t * schema or from the caller. */",
				   *_room(f"{part.bytes}u"),
				   f"\tmemset({OUT} + {AT}, 0, {part.bytes}u);"]
				  if part.opens else []),
				*([f"\tif ({' || '.join(traverse.is_case(part.local, v, part.placement) for v in part.others)}) {{",
				   "\t\treturn SITU_ERR_CONSTRAINT;",
				   "\t}"] if part.others else []),
			]
			if part.chooser is not None:
				arm_tag = f"{part.chooser.local}.situ_tag"
				lines += [
					*([f"\tif ({arm_tag} > {(1 << width) - 1}u) {{",
					   "\t\treturn SITU_ERR_CONSTRAINT;",
					   "\t}"] if any(one.tag is not None
					                 for one in part.chooser.arms) else []),
					f"\t/* {local}: {width} bits at {part.bit_at}, and the",
					"\t * arm the caller handed over. */",
					f"\tsitu_bits_set_{order}({OUT} + {AT}, "
					f"{part.bit_at}u, {width}u,",
					f"\t                    {arm_tag});",
				]
			elif part.stated is not None:
				lines += [
					f"\t/* {local}: {width} bits at {part.bit_at}, and the",
					"\t * arm this builder writes. */",
					f"\tsitu_bits_set_{order}({OUT} + {AT}, "
					f"{part.bit_at}u, {width}u,",
					f"\t                    {part.stated}u);",
				]
			elif held.kind == "reserved" and _states_its_content(held):
				# The group was zeroed above, which is already the whole of
				# `must_be_zero`. `must_be_one` is the case that was
				# getting zeros and then failing its own `_validate`.
				if traverse.reserved_policy(held.attrs) == "must_be_one":
					lines += [
						f"\t/* {local}: {width} reserved bit(s) at "
						f"{part.bit_at}, all",
						"\t * ones, which is what the schema says they"
						" must be. */",
						f"\tsitu_bits_set_{order}({OUT} + {AT}, "
						f"{part.bit_at}u, {width}u,",
						f"\t                    {(1 << width) - 1}u);",
					]
			elif part.sizes is not None:
				# A size field that shares a byte. Its value comes from
				# the run either way; what differs is whether an
				# expression stands between them.
				run = _settled(parts, part.sizes, struct)
				held_count = _counts_elements(part.sizes)
				value = (SOLVED if part.solved is not None
				         else COUNT if part.inner
				         else f"{run}_count" if held_count
				         else f"{run}_len")
				if part.inner:
					held_count = True
					lines += _tally(part, parts, run, struct, structs)
				lines += [
					*(_invert(part, run, local, (1 << width) - 1)
					  if part.solved is not None else
					  [f"\tif ({value} > {(1 << width) - 1}u) {{",
					   "\t\treturn SITU_ERR_CONSTRAINT;",
					   "\t}"]),
					f"\t/* {local}: {width} bits at {part.bit_at}, and the",
					f"\t * {'count' if held_count else 'length'} of "
					f"`{part.sizes.name}` -- so the writer states it",
					"\t * rather than the caller. */",
					f"\tsitu_bits_set_{order}({OUT} + {AT}, "
					f"{part.bit_at}u, {width}u,",
					f"\t                    (uint64_t){value});",
				]
			elif held.scalar.is_bcd:
				# Packed decimal: the value's digits, a nibble each, which
				# is what the reader's `situ_bcd_decode` undoes. Refused
				# past what the field holds -- all nines, unless the field
				# is narrower than its digits, as an RTC's seconds are
				# (0027) -- rather than encoded and masked (26.1029).
				lines += [
					f"\t/* {local}: {width} bits at {part.bit_at}, packed "
					"decimal. */",
					f"\tif ((uint64_t){part.local} > "
					f"{held.scalar.decimal_max}u) {{",
					"\t\treturn SITU_ERR_CONSTRAINT;",
					"\t}",
					f"\tsitu_bits_set_{order}({OUT} + {AT}, "
					f"{part.bit_at}u, {width}u,",
					f"\t                    situ_bcd_encode((uint64_t)"
					f"{part.local}, {held.scalar.digits}u));",
				]
			else:
				# `situ_bits_set_*` MASKS the value, so a field given more
				# than it can hold would be written truncated -- a valid
				# message saying something else, which `_validate` cannot
				# object to. Refused instead.
				#
				# A reserved member reaches this too, where the schema
				# leaves its content open: the caller passes those bits
				# exactly as they pass a field's, and the masking hazard is
				# the same, so the check is not skipped for them.
				lines += [
					f"\t/* {local}: {width} bits at {part.bit_at}."
					+ (" Reserved, and the schema states no value for"
					   " them." if held.kind == "reserved" else "") + " */",
					f"\tif ((uint64_t){part.local} > {(1 << width) - 1}u) {{",
					"\t\treturn SITU_ERR_CONSTRAINT;",
					"\t}",
					f"\tsitu_bits_set_{order}({OUT} + {AT}, "
					f"{part.bit_at}u, {width}u,",
					f"\t                    (uint64_t){part.local});",
				]
			if part.closes:
				lines += [f"\t{AT} += {part.bytes}u;", ""]
		elif part.role == WIDE:
			assert held.scalar is not None
			each  = part.bit_at
			count = f"{part.bytes}u" if part.bytes \
			        else f"{part.local}_count"
			end   = order_suffix(held.endian)
			width = held.scalar.bits
			lines += [
				f"\t/* {local}: {count} element(s) of {width} bits, each "
				f"written",
				f"\t * {end} as the schema says. The reader hands these "
				"back as",
				"\t * values rather than bytes, so the caller passes values "
				"and",
				"\t * the byte order is the writer's to apply. */",
				# A caller's count of zero is an empty run -- RTP's CSRC
				# list, nearly always -- and the loop below reads
				# nothing then, so a null array is refused only where
				# something would be read from it.
				f"\tif ({part.local} == NULL) {{" if part.bytes else
				f"\tif ({count} != 0u && {part.local} == NULL) {{",
				"\t\treturn SITU_ERR_BOUNDS;",
				"\t}",
				# `count * each` on a caller's count can overflow, so the
				# count is bounded against the room first and the
				# multiplication never leaves the range it was checked in.
				f"\tif (({CAP} - {AT}) / {each}u < {count}) {{",
				"\t\treturn SITU_ERR_BOUNDS;",
				"\t}",
				"\t{",
				f"\t\tuint32_t {SCAN};",
				"",
				f"\t\tfor ({SCAN} = 0u; {SCAN} < {count}; {SCAN}++) {{",
				*_wide_store(held, width, each, f"{part.local}[{SCAN}]"),
				"\t\t}",
				"\t}",
				f"\t{AT} += {count} * {each}u;",
				"",
			]
		elif part.role == VARINT:
			most = (1 << part.value) - 1
			zig  = f"situ_zigzag_encode({part.local})" if part.minimal \
			       else f"(uint64_t){part.local}"
			assert part.declared is not None
			big  = part.declared.encoding is ast.VarintEncoding.BE128
			call = f"situ_{varint_stem(part.declared)}_put"
			if part.stated is not None:
				zig = f"(uint64_t){part.stated}u"
			if part.others:
				lines += [
					f"\tif ({' || '.join(traverse.is_case(part.local, v, part.placement, plain='(uint64_t){} == {}u') for v in part.others)}) {{",
					"\t\treturn SITU_ERR_CONSTRAINT;",
					"\t}",
				]
			if part.sizes is not None:
				# The length it states, in whatever unit the schema
				# counts: elements for a run of wider ones, bytes
				# otherwise, which is the measurement the size field's
				# own branch makes.
				run = _settled(parts, part.sizes, struct)
				if part.inner:
					lines += _tally(part, parts, run, struct, structs)
				zig = (SOLVED if part.solved is not None else
				       COUNT if part.inner else
				       f"{run}_count" if _counts_elements(part.sizes)
				       else f"{run}_len")
				lines += _invert(part, run, local, most) \
					if part.solved is not None else []
				zig = f"(uint64_t){zig}"
			lines += [
				f"\t/* {local}: a varint, so its width is its own bytes'.",
				f"\t * The schema bounds the VALUE at {part.value} bits, and",
				f"\t * `{call}` writes the minimal encoding, which",
				"\t * satisfies a `minimal` declaration by construction.",
				*([f"\t * The limits are the declaration's own: "
				   f"{part.declared.max_bytes} bytes,",
				   f"\t * the last carrying {part.declared.terminal_bits}"
				   " bits, which is what the",
				   "\t * reader's `_get` is passed as well. */"]
				  if big else ["\t */"]),
				*([f"\tif ({zig if part.sizes is not None or part.stated is not None else f'(uint64_t){part.local}'} > {most}u) {{",
				   "\t\treturn SITU_ERR_CONSTRAINT;",
				   "\t}"] if part.value < 64
				   and not (part.sizes is not None and part.value >= 32) else []),
				"\t{",
				f"\t\tconst uint32_t {USED} = {call}({OUT} + {AT},",
				(f"\t\t                        {CAP} - {AT}, {zig},"
				 if big else
				 f"\t\t                        {CAP} - {AT}, {zig}"
				 f"{varint_put_tail(part.declared, 'u')});"),
				*([f"\t\t                        "
				   f"{part.declared.max_bytes}u, "
				   f"{part.declared.terminal_bits}u);"] if big else []),
				"",
				f"\t\tif ({USED} == 0u) {{",
				"\t\t\treturn SITU_ERR_BOUNDS;",
				"\t\t}",
				f"\t\t{AT} += {USED};",
				"\t}",
				"",
			]
		elif part.role == VARRUN:
			most = (1 << part.value) - 1
			assert part.declared is not None
			big  = part.declared.encoding is ast.VarintEncoding.BE128
			call = f"situ_{varint_stem(part.declared)}_put"
			one  = (f"situ_zigzag_encode({part.local}[{SCAN}])"
			        if part.minimal else f"(uint64_t){part.local}[{SCAN}]")
			lines += [
				f"\t/* {local}: a run of `{part.placement.varint}`, each as",
				"\t * wide as its own value. The writer chooses the widths,",
				"\t * so the caller passes values and a count rather than",
				"\t * bytes and a length -- and the size field above holds",
				"\t * that count.",
				"\t *",
				"\t * Written one at a time because there is no stride to",
				f"\t * multiply: `access` of a run of varints is Sequential,",
				"\t * which is what the reader's own `_at` pays for too. */",
				f"\tif ({part.local}_count != 0u && {part.local} == NULL) {{",
				"\t\treturn SITU_ERR_BOUNDS;",
				"\t}",
				"\t{",
				f"\t\tuint32_t {SCAN};",
				"",
				f"\t\tfor ({SCAN} = 0u; {SCAN} < {part.local}_count;"
				f" {SCAN}++) {{",
				f"\t\t\tconst uint32_t {USED} = {call}({OUT} + {AT},",
				(f"\t\t\t                        {CAP} - {AT}, {one},"
				 if big else
				 f"\t\t\t                        {CAP} - {AT}, {one}"
				 f"{varint_put_tail(part.declared, 'u')});"),
				*([f"\t\t\t                        "
				   f"{part.declared.max_bytes}u, "
				   f"{part.declared.terminal_bits}u);"] if big else []),
				"",
				*([f"\t\t\tif ((uint64_t){one} > {most}u) {{",
				   "\t\t\t\treturn SITU_ERR_CONSTRAINT;",
				   "\t\t\t}"] if part.value < 64 else []),
				f"\t\t\tif ({USED} == 0u) {{",
				"\t\t\t\treturn SITU_ERR_BOUNDS;",
				"\t\t\t}",
				f"\t\t\t{AT} += {USED};",
				"\t\t}",
				"\t}",
				"",
			]
		elif part.role == TAG:
			lines += [
				f"\t/* {local}: {part.bytes} bytes reserved. Its value",
				"\t * covers bytes that are not all written yet, so it is",
				"\t * filled once the message is whole -- which is below,",
				"\t * after the view. */",
				*_room(f"{part.bytes}u"),
				f"\tmemset({OUT} + {AT}, 0, {part.bytes}u);",
				f"\t{AT} += {part.bytes}u;",
				"",
			]
		elif part.role == PEEKED:
			lines += [
				f"\t/* {local}: peeked, so it does not consume: the bytes",
				"\t * it reads belong to what follows and are written",
				"\t * there. Nothing to write here. */",
				"",
			]
		elif part.role == ARMTAG and part.chooser is not None:
			lines += [
				f"\t/* {local}: what the arm handed over says. */",
				*_value(part, f"{part.chooser.local}.situ_tag", local),
				"",
			]
		elif part.role == ARMTAG:
			lines += [
				f"\t/* {local}: {part.value}, which is this arm's case. The",
				"\t * arm is chosen by which builder was called, so the",
				"\t * discriminant cannot disagree with the body. */",
				*_value(part, f"{part.value}u" if part.value >= 0
				        else str(part.value), local),
				"",
			]
		elif part.role == REPEAT:
			counted = part.digits > 0 or part.value == 1 \
				or bool(part.counted_by)
			# Its own count field, and not that of another run of the same
			# struct, which left this one neither walked nor counted
			# (26.2056).
			walked  = any(counts_by_walk(other)
			              and other.sizes is part.placement
			              for other in parts)
			lines += [
				# Walked at the count field already, where the answer was
				# needed; walking twice would be two measurements of one
				# thing and they would have to agree.
				*([] if walked else _walk(part, local, counted,
				                          structs)),
				# Only where the schema DECLARED a count. `counted` says
				# the walk keeps one, which a `while` run also needs --
				# for the reader's own count to be compared against at
				# the end -- and conflating the two asserted `count != 0`
				# on every such run and refused them all.
				*([f"\t{_walked(part, parts)} = {COUNT};"]
				  if _walked(part, parts) != COUNT else []),
				*([f"\tif ({COUNT} != {part.digits}u) {{",
				   "\t\treturn SITU_ERR_CONSTRAINT;",
				   "\t}"] if part.digits > 0 else []),
				*([f"\tif ({COUNT} != (uint32_t){part.counted_by}) {{",
				   "\t\treturn SITU_ERR_CONSTRAINT;",
				   "\t}"] if part.counted_by else []),
				*_room(f"{part.local}_len"),
				f"\tif ({part.local}_len != 0u) {{",
				f"\t\tif ({part.local} == NULL) {{",
				"\t\t\treturn SITU_ERR_BOUNDS;",
				"\t\t}",
				f"\t\tsitu_put({OUT} + {AT}, {part.local}, "
				f"{part.local}_len);",
				"\t}",
				f"\t{AT} += {part.local}_len;",
				*([] if not part.delimiter
				  else _write_needle(part.delimiter, "delimiter that ends "
				                     "the run")),
				"",
			]
		elif part.role == NESTED:
			lines += [
				*([] if (not part.others and part.value <= 0)
				  or wide_peek(part) else [
					f"\t/* {local}: its first byte is the peeked",
					"\t * discriminant, so it has to say which arm this",
					"\t * is -- bytes beginning with another arm's kind",
					"\t * are a valid message of THAT arm, which",
					"\t * `_validate` would accept. */",
					f"\tif ({part.local}_len == 0u) {{",
					"\t\treturn SITU_ERR_CONSTRAINT;",
					"\t}",
					*([f"\tif ({peeked_byte(part.local, part)} != {part.value}u) {{"]
					  if part.value >= 0 else
					  [f"\tif ({' || '.join(f'{peeked_byte(part.local, part)} == {v}u' for v in part.others)}) {{"]),
					"\t\treturn SITU_ERR_CONSTRAINT;",
					"\t}",
				]),
				*(_tail_check(part, local, held)
				  if part.tail or part.deferred else [
				f"\t/* {local}: one whole `{held.type_name}`, as long as",
				f"\t * `{part.equals}` says -- its argument, and so its",
				"\t * extent (26.1012). Its content is validated with the",
				"\t * message, which hands it that argument. */",
				f"\tif ((uint64_t){part.local}_len != (uint64_t){part.equals}) {{",
				"\t\treturn SITU_ERR_CONSTRAINT;",
				"\t}",
			] if part.equals else [
				f"\t/* {local}: one whole `{held.type_name}`, which the",
				"\t * caller built. Its extent is its own to state, so the",
				"\t * writer ASKS rather than trusting the length it was",
				"\t * given: three bytes too many shift every member after",
				"\t * it, and whether `_validate` then refuses depends on",
				"\t * what those three bytes happen to say. */",
				f"\tif ({part.local}_len != 0u && {part.local} == NULL) {{",
				"\t\treturn SITU_ERR_BOUNDS;",
				"\t}",
				"\t{",
				f"\t\tuint32_t {NEED} = 0u;",
				"",
				f"\t\tif ({part.inner}_required({part.local}, "
				f"{part.local}_len,",
				f"\t\t                           &{NEED}) != SITU_OK",
				f"\t\t    || {NEED} != {part.local}_len) {{",
				"\t\t\treturn SITU_ERR_CONSTRAINT;",
				"\t\t}",
				"\t}",
			]),
				*_room(f"{part.local}_len"),
				f"\tif ({part.local}_len != 0u) {{",
				f"\t\tif ({part.local} == NULL) {{",
				"\t\t\treturn SITU_ERR_BOUNDS;",
				"\t\t}",
				f"\t\tsitu_put({OUT} + {AT}, {part.local}, "
				f"{part.local}_len);",
				"\t}",
				f"\t{AT} += {part.local}_len;",
				"",
			]
		elif part.role == MARKER:
			bits = part.bytes * BITS_PER_BYTE
			allowed = " || ".join(f"{part.local} == {v:#x}u"
			                      for v in (*part.little, *part.big))
			little = " || ".join(f"{part.local} == {v:#x}u"
			                     for v in part.little)
			lines += [
				f"\t/* {local}: the marker, one of the schema's literals and",
				"\t * written as the table spells it; its value says the",
				"\t * order of every field after it. */",
				f"\tif (!({allowed})) {{",
				"\t\treturn SITU_ERR_CONSTRAINT;",
				"\t}",
				*_room(f"{part.bytes}u"),
				*([f"\t{OUT}[{AT}] = (uint8_t){part.local};"] if bits == 8 else
				  [f"\tsitu_put_be{bits}({OUT} + {AT}, "
				   f"(uint{bits}_t){part.local});"]),
				f"\t{AT} += {part.bytes}u;",
				f"\tconst int situ_little_{held.name} = ({little});",
				# Used, even where nothing in its scope is stored: a TLV
				# region the caller hands encoded reads it in no store.
				f"\t(void)situ_little_{held.name};",
				"",
			]
		elif part.role == INDEXED:
			lines += _indexed(struct, part, prefix)
		elif part.role == SEALED:
			lines += [
				f"\t/* {local}: the plaintext, sealed in place by the",
				"\t * caller's seal once the tag's slot is down (26.1192). */",
				*_room(f"{part.local}_len"),
				f"\tif ({part.local}_len != 0u && {part.local} == NULL) {{",
				"\t\treturn SITU_ERR_BOUNDS;",
				"\t}",
				f"\tsitu_sealed_at = {AT};",
				f"\tif ({part.local}_len != 0u) {{",
				f"\t\tsitu_put({OUT} + {AT}, {part.local}, {part.local}_len);",
				"\t}",
				f"\t{AT} += {part.local}_len;",
				"",
			]
		elif part.role == SEALTAG:
			lines += _seal(struct, part, prefix)
		elif part.role == INSIDE:
			lines += [
				f"\t/* {local}: at `{held.located_shown}`, inside what is already",
				"\t * written; the closing validation reads it where the",
				"\t * reader does (26.1191). */",
				"",
			]
		elif part.role == LOCATED and part.equals:
			struct_view = ident(prefix, struct.name, "view")
			run_view = ident(prefix, struct.name, local, "view")
			lines += [
				f"\t/* {local}: at `{held.located_shown}`, which the caller handed,",
				"\t * and its extent is in its own bytes: they go down there,",
				"\t * zeros before them, and the reader is then asked where it",
				"\t * finds them and how long they are (26.1190). */",
				"\t{",
				f"\t\tconst uint64_t {NEED}_to = (uint64_t){part.equals};",
				f"\t\tsitu_msg_t  {NEED}_msg;",
				f"\t\tsitu_view_t {NEED}_whole;",
				f"\t\tsitu_view_t {NEED}_run;",
				"",
				f"\t\tif ({NEED}_to < {AT}) {{",
				"\t\t\treturn SITU_ERR_CONSTRAINT;",
				"\t\t}",
				f"\t\tif ({NEED}_to > {CAP} || {CAP} - {NEED}_to < {part.local}_len) {{",
				"\t\t\treturn SITU_ERR_BOUNDS;",
				"\t\t}",
				f"\t\tif ({part.local}_len != 0u && {part.local} == NULL) {{",
				"\t\t\treturn SITU_ERR_BOUNDS;",
				"\t\t}",
				f"\t\tmemset({OUT} + {AT}, 0, (uint32_t){NEED}_to - {AT});",
				f"\t\tif ({part.local}_len != 0u) {{",
				f"\t\t\tsitu_put({OUT} + {NEED}_to, {part.local}, {part.local}_len);",
				"\t\t}",
				f"\t\t{AT} = (uint32_t){NEED}_to + {part.local}_len;",
				f"\t\tsitu_msg_init(&{NEED}_msg, {OUT}, {AT});",
				f"\t\tif ({struct_view}(&{NEED}_msg, 0, "
				+ ("" if struct.layout.is_fixed_size else f"{AT}, ")
				+ f"&{NEED}_whole) != SITU_OK",
				f"\t\t    || {run_view}(&{NEED}_msg, {NEED}_whole, &{NEED}_run)"
				" != SITU_OK",
				f"\t\t    || (uint64_t)({NEED}_run.base - {OUT}) != {NEED}_to",
				f"\t\t    || {NEED}_run.limit != {part.local}_len) {{",
				"\t\t\treturn SITU_ERR_CONSTRAINT;",
				"\t\t}",
				"\t}",
				"",
			]
		elif part.role == LOCATED:
			struct_view = ident(prefix, struct.name, "view")
			run_view = ident(prefix, struct.name, local, "view")
			lines += [
				f"\t/* {local}: where the offset already written puts it, as",
				"\t * the reader finds it -- asked over the whole backing, so",
				"\t * a run past it is BOUNDS. Behind the cursor is a message",
				"\t * whose bytes overlap; a gap before it is zeros (26.1015). */",
				"\t{",
				f"\t\tsitu_msg_t  {NEED}_msg;",
				f"\t\tsitu_view_t {NEED}_whole;",
				f"\t\tsitu_view_t {NEED}_run;",
				f"\t\tuint32_t    {NEED}_at;",
				"",
				f"\t\tsitu_msg_init(&{NEED}_msg, {OUT}, {CAP});",
				f"\t\tif ({struct_view}(&{NEED}_msg, 0, "
				+ ("" if struct.layout.is_fixed_size else f"{CAP}, ")
				+ f"&{NEED}_whole) != SITU_OK",
				f"\t\t    || {run_view}(&{NEED}_msg, {NEED}_whole, &{NEED}_run)"
				" != SITU_OK) {",
				"\t\t\treturn SITU_ERR_BOUNDS;",
				"\t\t}",
				f"\t\t{NEED}_at = (uint32_t)({NEED}_run.base - {OUT});",
				f"\t\tif ({NEED}_at < {AT} || {NEED}_run.limit != {part.local}_len) {{",
				"\t\t\treturn SITU_ERR_CONSTRAINT;",
				"\t\t}",
				f"\t\tif ({part.local}_len != 0u && {part.local} == NULL) {{",
				"\t\t\treturn SITU_ERR_BOUNDS;",
				"\t\t}",
				f"\t\tmemset({OUT} + {AT}, 0, {NEED}_at - {AT});",
				f"\t\tif ({part.local}_len != 0u) {{",
				f"\t\t\tsitu_put({OUT} + {NEED}_at, {part.local}, {part.local}_len);",
				"\t\t}",
				f"\t\t{AT} = {NEED}_at + {part.local}_len;",
				"\t}",
				"",
			]
		elif part.role == ROOM:
			ahead = room_of(part, parts)
			taken = (f"{ahead.local}_count * {part.bit_at}u"
			         if ahead.role == WIDE else f"{ahead.local}_len")
			lines += [
				f"\t/* {ahead.local}: zeros for what it leaves of the"
				f" {part.bytes} bytes `[size]`",
				"\t * gives it, which is where the next member starts. */",
				f"\tif ({taken.split()[0]} > {part.bytes // part.bit_at}u) {{",
				"\t\treturn SITU_ERR_CONSTRAINT;",
				"\t}",
				*_room(f"{part.bytes}u - {taken}"),
				f"\tmemset({OUT} + {AT}, 0, {part.bytes}u - {taken});",
				f"\t{AT} += {part.bytes}u - {taken};",
				"",
			]
		elif part.role == BETWEEN:
			whole = ident(prefix, struct.name, "view")
			lines += [
				f"\t/* {local}: zeros to where the reader puts the member",
				"\t * after it -- asked over the whole backing, every field",
				"\t * that offset reads being down already (26.1024). */",
				"\t{",
				f"\t\tsitu_msg_t  {NEED}_msg;",
				f"\t\tsitu_view_t {NEED}_whole;",
				f"\t\tuint32_t    {NEED}_to;",
				"",
				f"\t\tsitu_msg_init(&{NEED}_msg, {OUT}, {CAP});",
				f"\t\tif ({whole}(&{NEED}_msg, 0, "
				+ ("" if struct.layout.is_fixed_size else f"{CAP}, ")
				+ f"&{NEED}_whole) != SITU_OK) {{",
				"\t\t\treturn SITU_ERR_BOUNDS;",
				"\t\t}",
				f"\t\t{NEED}_to = {part.inner}({NEED}_whole);",
				f"\t\tif ({NEED}_to < {AT}) {{",
				"\t\t\treturn SITU_ERR_CONSTRAINT;",
				"\t\t}",
				f"\t\tif ({CAP} - {AT} < {NEED}_to - {AT}) {{",
				"\t\t\treturn SITU_ERR_BOUNDS;",
				"\t\t}",
				f"\t\tmemset({OUT} + {AT}, 0, {NEED}_to - {AT});",
				f"\t\t{AT} = {NEED}_to;",
				"\t}",
				"",
			]
		elif part.role == FRAMED:
			lines += [
				f"\t/* {local}: zeros to where the struct's own framing ends",
				"\t * it, measured over the bytes already written. */",
				"\t{",
				f"\t\tuint32_t {NEED} = 0u;",
				f"\t\tconst situ_err_t {ERR}2 = {ident(prefix, struct.name)}"
				f"_required({OUT}, {AT}, &{NEED});",
				"",
				f"\t\tif (({ERR}2 != SITU_OK && {ERR}2 != SITU_ERR_TRUNCATED)"
				f" || {NEED} < {AT}) {{",
				"\t\t\treturn SITU_ERR_CONSTRAINT;",
				"\t\t}",
				f"\t\tif ({CAP} - {AT} < {NEED} - {AT}) {{",
				"\t\t\treturn SITU_ERR_BOUNDS;",
				"\t\t}",
				f"\t\tmemset({OUT} + {AT}, 0, {NEED} - {AT});",
				f"\t\t{AT} = {NEED};",
				"\t}",
				"",
			]
		elif part.role == ENDED and part.code:
			lines += [*_encoded(part, local), ""]
		elif part.role == ENDED and held.delimiter_escape is not None:
			lines += [
				*_escaped(part, local, held.delimiter_escape),
				*_write_needle(part.delimiter, "delimiter"),
				"",
			]
		elif part.role == ENDED:
			ending = part.delimiter[0]
			lines += [
				f"\t/* {local}: the bytes, then the "
				f"`{chr(ending) if 32 < ending < 127 else hex(ending)}` "
				"that ends them.",
				"\t * The delimiter is what says where the run stops, so a",
				"\t * run containing it would read back shorter than it was",
				"\t * written. Refused rather than escaped, this schema",
				"\t * naming no escape byte: inventing one would write",
				"\t * bytes the caller did not give under a rule the",
				"\t * schema does not state. */",
				"\t{",
				f"\t\tuint32_t {SCAN};",
				"",
				# Bounded so the needle fits: with fewer than its length
				# left there is nowhere for it to be, and the one-byte
				# case is this with N = 1.
				f"\t\tfor ({SCAN} = 0u; {SCAN} + {len(part.delimiter)}u "
				f"<= {part.local}_len; {SCAN}++) {{",
				f"\t\t\tif ({_needle(part.local, SCAN, part.delimiter)}) "
				"{",
				"\t\t\t\treturn SITU_ERR_CONSTRAINT;",
				"\t\t\t}",
				"\t\t}",
				"\t}",
				*_room(f"{part.local}_len"),
				f"\tif ({part.local}_len != 0u) {{",
				f"\t\tif ({part.local} == NULL) {{",
				"\t\t\treturn SITU_ERR_BOUNDS;",
				"\t\t}",
				f"\t\tsitu_put({OUT} + {AT}, {part.local}, "
				f"{part.local}_len);",
				"\t}",
				f"\t{AT} += {part.local}_len;",
				# Two checks rather than one against `_len + 1u`, which can
				# wrap on a length the caller supplied.
				*_write_needle(part.delimiter, "delimiter"),
				"",
			]
		elif part.role == ARG:
			lines += [
				f"\t/* {local}: a struct argument (0050), so it is a",
				"\t * parameter and not a byte. The runs whose length it",
				"\t * states read it below, exactly as the reader's own",
				"\t * accessors take it. */",
				*([f"\tconst int situ_little_{held.name} = ("
				   + " || ".join(f"{traverse.argument_name(held)} == {v:#x}u"
				                 for v in part.little) + ");",
				   f"\t(void)situ_little_{held.name};"]
				  if part.little else []),
				*_chooses(part, traverse.argument_name(held)),
				"",
			]
		else:
			held_len = _length_of(part)
			lines += [
				*([f"\t/* {local}: {held.sized_by or part.placement.size_expr}"
				   " bytes, which a struct",
				   "\t * argument states -- so the caller passes the bytes",
				   "\t * and not their length. */"] if part.length else []),
				*_room(held_len),
				# A zero-length run is a legal message, and `memcpy` with a
				# null source is undefined even for zero bytes.
				f"\tif ({held_len} != 0u) {{",
				f"\t\tif ({part.local} == NULL) {{",
				"\t\t\treturn SITU_ERR_BOUNDS;",
				"\t\t}",
				f"\t\tsitu_put({OUT} + {AT}, {part.local}, {held_len});",
				"\t}",
				f"\t{AT} += {held_len};",
				"",
			]

	return lines


def _indexed(struct: ResolvedStruct, part: Part, prefix: str) -> list[str]:
	"""The offset table as the caller states it, then each element where
	its entry puts it, zeros between; read back once whole (26.1195)."""
	held = part.placement
	local = part.local
	width = part.bytes
	bits = width * BITS_PER_BYTE
	most = (1 << bits) - 1
	order = order_suffix(held.endian)
	base = (f"{part.reaches.offset_bits // BITS_PER_BYTE}u"
	        if part.reaches is not None and part.reaches.offset_bits is not None
	        else "situ_table")
	store = (f"\t\t\t{OUT}[{AT} + situ_i] = (uint8_t){local}_offsets[situ_i];"
	         if width == 1 else
	         f"\t\t\tsitu_put_{order}{bits}({OUT} + {AT} + situ_i * {width}u, "
	         f"(uint{bits}_t){local}_offsets[situ_i]);")
	return [
		f"\t/* {local}: the offset table as the caller states it -- the",
		"\t * entries are the offsets of elements after them, so no forward",
		"\t * writer computes them -- then each element where its entry",
		"\t * puts it, zeros between (26.1195). */",
		"\t{",
		f"\t\tconst uint32_t situ_n = (uint32_t)({part.equals});",
		f"\t\tconst uint32_t situ_table = {AT};",
		"\t\tuint32_t situ_i;",
		"\t\tuint32_t situ_taken = 0u;",
		f"\t\tuint64_t situ_end;",
		"",
		f"\t\tif (situ_n != 0u && {local}_offsets == NULL) {{",
		"\t\t\treturn SITU_ERR_BOUNDS;",
		"\t\t}",
		f"\t\tif ({local}_len != 0u && {local} == NULL) {{",
		"\t\t\treturn SITU_ERR_BOUNDS;",
		"\t\t}",
		f"\t\tif ((uint64_t)situ_n * {width}u > (uint64_t)({CAP} - {AT})) {{",
		"\t\t\treturn SITU_ERR_BOUNDS;",
		"\t\t}",
		"\t\tfor (situ_i = 0u; situ_i < situ_n; situ_i++) {",
		f"\t\t\tif ({local}_offsets[situ_i] > {most:#x}u) {{",
		"\t\t\t\treturn SITU_ERR_CONSTRAINT;",
		"\t\t\t}",
		store,
		"\t\t}",
		f"\t\t{AT} += situ_n * {width}u;",
		f"\t\tsitu_end = {AT};",
		"\t\tfor (situ_i = 0u; situ_i < situ_n; situ_i++) {",
		"\t\t\tuint32_t situ_need = 0u;",
		f"\t\t\tconst uint64_t situ_to = (uint64_t)({base}) + {local}_offsets[situ_i];",
		"",
		f"\t\t\tif ({part.inner}({local} + situ_taken, {local}_len - situ_taken,",
		"\t\t\t                &situ_need) != SITU_OK || situ_need == 0u) {",
		"\t\t\t\treturn SITU_ERR_CONSTRAINT;",
		"\t\t\t}",
		f"\t\t\tif (situ_to < {AT}) {{",
		"\t\t\t\treturn SITU_ERR_CONSTRAINT;	/* on the table */",
		"\t\t\t}",
		f"\t\t\tif (situ_to > {CAP} || {CAP} - situ_to < situ_need) {{",
		"\t\t\t\treturn SITU_ERR_BOUNDS;",
		"\t\t\t}",
		"\t\t\tsitu_taken += situ_need;",
		"\t\t\tif (situ_to + situ_need > situ_end) {",
		"\t\t\t\tsitu_end = situ_to + situ_need;",
		"\t\t\t}",
		"\t\t}",
		f"\t\tif (situ_taken != {local}_len) {{",
		"\t\t\treturn SITU_ERR_CONSTRAINT;	/* more than the count */",
		"\t\t}",
		f"\t\tmemset({OUT} + {AT}, 0, (uint32_t)situ_end - {AT});",
		"\t\tsitu_taken = 0u;",
		"\t\tfor (situ_i = 0u; situ_i < situ_n; situ_i++) {",
		"\t\t\tuint32_t situ_need = 0u;",
		"",
		f"\t\t\t(void){part.inner}({local} + situ_taken, {local}_len - situ_taken,",
		"\t\t\t                &situ_need);",
		f"\t\t\tsitu_put({OUT} + ({base}) + (uint32_t){local}_offsets[situ_i],",
		f"\t\t\t         {local} + situ_taken, situ_need);",
		"\t\t\tsitu_taken += situ_need;",
		"\t\t}",
		f"\t\t{AT} = (uint32_t)situ_end;",
		"\t\t(void)situ_table;",
		"\t}",
		"",
	]


def _indexed_back(struct: ResolvedStruct, part: Part,
		prefix: str) -> list[str]:
	"""Each element, as the reader finds it, against what was handed: two
	elements the caller placed over each other read back as neither."""
	local = part.local
	at = ident(prefix, struct.name, local, "at")
	return [
		f"\t/* {local}: each element where the reader finds it, as handed. */",
		"\t{",
		"\t\tuint32_t situ_i;",
		"\t\tuint32_t situ_taken = 0u;",
		f"\t\tfor (situ_i = 0u; situ_i < (uint32_t)({part.equals}); situ_i++) {{",
		"\t\t\tsitu_view_t situ_one;",
		"\t\t\tuint32_t situ_need = 0u;",
		"",
		f"\t\t\t(void){part.inner}({local} + situ_taken, {local}_len - situ_taken,",
		"\t\t\t                &situ_need);",
		f"\t\t\tif ({at}({VIEW}, situ_i, &situ_one) != SITU_OK",
		"\t\t\t    || situ_one.limit != situ_need",
		f"\t\t\t    || memcmp(situ_base(situ_one), {local} + situ_taken,",
		"\t\t\t              situ_need) != 0) {",
		"\t\t\t\treturn SITU_ERR_CONSTRAINT;",
		"\t\t\t}",
		"\t\t\tsitu_taken += situ_need;",
		"\t\t}",
		"\t}",
	]


def _seal(struct: ResolvedStruct, part: Part, prefix: str) -> list[str]:
	"""The tag's slot, then the caller's seal over the region before it.

	Sealed here rather than after the closing validation, so that no
	refusal leaves plaintext in the caller's buffer: the region and its tag
	end the message, so it is whole once the slot is down, and the reader
	is asked which bytes are which before the seal is (26.1192). Every
	refusal past this point zeroes the region.

	With no region it is a MAC or a signature: the whole coverage is the
	additional data and there is nothing to encrypt (26.1193).
	"""
	region = part.region
	tag = ident(prefix, struct.name, part.local)
	whole = ident(prefix, struct.name, "view")
	nonce = region.nonce if region is not None else None
	key = region.key if region is not None else None
	inside = region.nonce_inside if region is not None else None
	given = _given(region)
	text = f"{region.local}_len" if region is not None else "0u"
	start = "situ_sealed_at" if region is not None \
		else f"({AT} - {part.bytes}u)"
	wipe = [*([f"\t\t\tmemset({OUT} + situ_sealed_at, 0, {text});"]
	          if region is not None else []),
	        f"\t\t\tmemset({OUT} + {start} + {text}, 0, {part.bytes}u);"]
	where = ([f"\t\t    || {NEED}_at > situ_sealed_at",
	          f"\t\t    || {NEED}_at + {NEED}_len != situ_sealed_at + {text}"]
	         if region is not None else
	         [f"\t\t    || {NEED}_at + {NEED}_len > {start}"])
	return [
		f"\t/* {part.local}: {part.bytes} byte(s) the seal writes. */",
		*_room(f"{part.bytes}u"),
		f"\tmemset({OUT} + {AT}, 0, {part.bytes}u);",
		f"\t{AT} += {part.bytes}u;",
		"\t{",
		f"\t\tsitu_msg_t     {NEED}_msg;",
		f"\t\tsitu_view_t    {NEED}_view;",
		*([f"\t\tsitu_view_t    {NEED}_nonce;"] if inside is not None
		  else []),
		"\t\tsitu_sealing_t situ_sealing;",
		f"\t\tuint32_t       {NEED}_at = 0;",
		f"\t\tuint32_t       {NEED}_len = 0;",
		"",
		f"\t\tsitu_msg_init(&{NEED}_msg, {OUT}, {AT});",
		f"\t\tif ({whole}(&{NEED}_msg, 0, "
		+ ("" if struct.layout.is_fixed_size else f"{AT}, ")
		+ f"&{NEED}_view) != SITU_OK",
		f"\t\t    || {tag}_covered({NEED}_view, &{NEED}_at, &{NEED}_len"
		f"{part.passed}) != SITU_OK",
		*where,
		f"\t\t    || {tag}_ptr({NEED}_view{part.passed}) != {OUT} + {start}"
		f" + {text}) {{",
		"\t\t\t/* The reader puts the region or its tag elsewhere than",
		"\t\t\t * they were written: a length the caller stated",
		"\t\t\t * disagrees with the bytes. */",
		*wipe,
		"\t\t\treturn SITU_ERR_CONSTRAINT;",
		"\t\t}",
		*([f"\t\tsitu_sealing.key_id = (uint64_t)"
		   f"{ident(prefix, struct.name, key.placement.name, 'get')}"
		   f"({NEED}_view);",
		   "\t\tsitu_sealing.has_key_id = 1;"] if key is not None else
		  ["\t\tsitu_sealing.key_id = 0u;",
		   "\t\tsitu_sealing.has_key_id = 0;"]),
		*([f"\t\tif ({inside[0]}({NEED}_view, &{NEED}_nonce) != SITU_OK) {{",
		   *wipe,
		   "\t\t\treturn SITU_ERR_CONSTRAINT;",
		   "\t\t}",
		   f"\t\tsitu_sealing.nonce = {inside[1]}({NEED}_nonce);",
		   f"\t\tsitu_sealing.nonce_len = {inside[2]}u;"]
		  if inside is not None else
		  [f"\t\tsitu_sealing.nonce = "
		   f"{ident(prefix, struct.name, nonce.placement.name, 'ptr')}"
		   f"({NEED}_view);",
		   f"\t\tsitu_sealing.nonce_len = "
		   + (f"{nonce.bytes}u;" if nonce.role == RUN
		      else f"{nonce.local}_len;")] if nonce is not None else
		  [f"\t{line}" for line in given.nonce]),
		*(f"\t{line}" for line in given.key),
		f"\t\tsitu_sealing.aad = {OUT} + {NEED}_at;",
		(f"\t\tsitu_sealing.aad_len = situ_sealed_at - {NEED}_at;"
		 if region is not None else
		 f"\t\tsitu_sealing.aad_len = {NEED}_len;"),
		(f"\t\tsitu_sealing.text = {OUT} + situ_sealed_at;"
		 if region is not None else "\t\tsitu_sealing.text = NULL;"),
		f"\t\tsitu_sealing.text_len = {text};",
		f"\t\tsitu_sealing.tag = {OUT} + {start} + {text};",
		f"\t\tsitu_sealing.tag_len = {part.bytes}u;",
		f"\t\tif (situ_seal == NULL{given.missing} || situ_seal(situ_seal_ctx, "
		"&situ_sealing) != 0) {",
		*wipe,
		"\t\t\treturn SITU_ERR_TAG;",
		"\t\t}",
		"\t}",
		"",
	]


class _Given:
	"""How a seal is handed a nonce and a key the caller holds (26.1512):
	the lines that set them, at one tab, and a test refusing a NULL one."""

	def __init__(self, nonce: list[str], key: list[str], missing: str) -> None:
		self.nonce = nonce
		self.key = key
		self.missing = missing


def _given(region: Part | None) -> _Given:
	held_nonce = region.held_nonce if region is not None else None
	held_key = region.held_key if region is not None else None
	nonce = ([f"\tsitu_sealing.nonce = {bare_name(held_nonce.name)};",
	          f"\tsitu_sealing.nonce_len = {held_nonce.size_bytes}u;"]
	         if held_nonce is not None else
	         ["\tsitu_sealing.nonce = NULL;",
	          "\tsitu_sealing.nonce_len = 0u;"])
	key = ([f"\tsitu_sealing.key = {bare_name(held_key.name)};",
	        f"\tsitu_sealing.key_len = {held_key.size_bytes}u;"]
	       if held_key is not None else
	       ["\tsitu_sealing.key = NULL;",
	        "\tsitu_sealing.key_len = 0u;"])
	missing = "".join(f" || {bare_name(held.name)} == NULL"
	                  for held in (held_nonce, held_key) if held is not None)
	return _Given(nonce, key, missing)


def _unseal(struct: ResolvedStruct, shape: Shape,
		arm: Choice | None = None) -> list[str]:
	"""The receiving half of the seal: open the region in place.

	`_open` takes the caller's verdict, so a receiver decrypted first and
	worked out by hand which bytes were the additional data and which the
	nonce -- the split `_seal` gets right on the way out, restated where it
	is easiest to get wrong. This hands the caller's open the same
	`situ_sealing_t`, from the reader's own answers, and the gate only if
	it verified; a refused open zeroes the region, so no unverified
	plaintext is left behind (26.1194).
	"""
	parts, _ = plan(struct, shape, arm)
	region = next((one for one in parts if one.role == SEALED), None)
	sealer = next((one for one in parts if one.role == SEALTAG), None)
	if region is None or sealer is None:
		return []
	prefix = shape.prefix
	local = traverse.local_name(struct, region.placement)
	span = ident(prefix, struct.name, local, "range")
	gate = ident(prefix, struct.name, local, "t")
	opens = ident(prefix, struct.name, local, "open")
	tag = ident(prefix, struct.name, sealer.local)
	if f"{span}(situ_view_t view" not in shape.header \
			or f"{opens}(situ_view_t view, int verified" not in shape.header:
		return []
	passed = sealer.passed
	nonce, key, inside = region.nonce, region.key, region.nonce_inside
	given = _given(region)
	held = "".join(f", {arg}" for arg in held_arguments(parts))
	name = ident(prefix, struct.name, local, "unseal")
	return [
		f"/** Open `{region.placement.name}` in place through the caller's "
		"`open`, and",
		" *  hand out the gate only once it has verified.",
		" *",
		" * `open` gets what the builder's seal got, from the reader: the",
		" * nonce, the tag's coverage before the region as additional data,",
		" * the ciphertext to decrypt where it lies, and the tag to check.",
		" * Zero means verified. Anything else is SITU_ERR_TAG and the region",
		" * is zeroed, so plaintext nobody authenticated is not left behind. */",
		f"static inline situ_err_t {name}(situ_view_t view, situ_seal_fn open,",
		f"\t\tvoid *ctx, {gate} *out{held}"
		f"{passed and ', ' + _arguments_of(struct, shape)})",
		"{",
		"\tsitu_sealing_t situ_sealing;",
		*([f"\tsitu_view_t    {NEED}_nonce;"] if inside is not None else []),
		"\tuint32_t       situ_cover = 0;",
		"\tuint32_t       situ_span = 0;",
		"\tuint32_t       situ_at = 0;",
		"\tuint32_t       situ_len = 0;",
		"",
		f"\tif ({tag}_covered(view, &situ_cover, &situ_span{passed}) != SITU_OK",
		f"\t    || {span}(view, &situ_at, &situ_len{passed}) != SITU_OK",
		"\t    || situ_cover > situ_at",
		"\t    || situ_cover + situ_span != situ_at + situ_len",
		f"\t    || {tag}_ptr(view{passed}) != situ_base(view) + situ_at "
		"+ situ_len) {",
		"\t\treturn SITU_ERR_BOUNDS;",
		"\t}",
		*([f"\tsitu_sealing.key_id = (uint64_t)"
		   f"{ident(prefix, struct.name, key.placement.name, 'get')}(view);",
		   "\tsitu_sealing.has_key_id = 1;"] if key is not None else
		  ["\tsitu_sealing.key_id = 0u;",
		   "\tsitu_sealing.has_key_id = 0;"]),
		*([f"\tif ({inside[0]}(view, &{NEED}_nonce) != SITU_OK) {{",
		   "\t\treturn SITU_ERR_BOUNDS;",
		   "\t}",
		   f"\tsitu_sealing.nonce = {inside[1]}({NEED}_nonce);",
		   f"\tsitu_sealing.nonce_len = {inside[2]}u;"]
		  if inside is not None else
		  [f"\tsitu_sealing.nonce = "
		   f"{ident(prefix, struct.name, nonce.placement.name, 'ptr')}(view);",
		   "\tsitu_sealing.nonce_len = "
		   + (f"{nonce.bytes}u;" if nonce.role == RUN else
		      f"(uint32_t){ident(prefix, struct.name, nonce.placement.name, 'len')}(view);")]
		  if nonce is not None else given.nonce),
		*given.key,
		"\tsitu_sealing.aad = situ_base(view) + situ_cover;",
		"\tsitu_sealing.aad_len = situ_at - situ_cover;",
		"\tsitu_sealing.text = situ_base(view) + situ_at;",
		"\tsitu_sealing.text_len = situ_len;",
		"\tsitu_sealing.tag = situ_base(view) + situ_at + situ_len;",
		f"\tsitu_sealing.tag_len = {sealer.bytes}u;",
		f"\tif (open == NULL{given.missing} || open(ctx, &situ_sealing) != 0) {{",
		"\t\tif (situ_len != 0u) {",
		"\t\t\tmemset(situ_base(view) + situ_at, 0, situ_len);",
		"\t\t}",
		"\t\treturn SITU_ERR_TAG;",
		"\t}",
		f"\treturn {opens}(view, 1, out);",
		"}",
		"",
	]


def _arguments_of(struct: ResolvedStruct, shape: Shape) -> str:
	"""The struct's arguments as trailing parameters, as its reader takes
	them."""
	return ", ".join(
		f"{_ctype(held, shape.prefix, {})} {traverse.argument_name(held)}"
		for held in traverse.arguments(struct))


def generate(schema: ast.Schema, resolved: ResolvedSchema, basename: str,
		prefix: str = "situ", header: str = "") -> dict[str, str]:
	"""The build header, or nothing where no layout qualifies.

	`header` is the ordinary header this compilation emitted, which is the
	artifact that says which structs have a `_required` -- see
	`frames_itself`. Without it a nested member is refused rather than
	guessed at, so a caller who does not pass it gets less rather than
	something wrong.
	"""
	# A `[since]` member of any shape is written as the member it is, which
	# puts the version the caller gives to the newest one (26.1792).
	schema, resolved = described(schema, resolved)
	header  = with_linked(header)
	shape   = Shape(header, prefix, resolved.structs,
	                {decl.name: decl for decl in schema.varints()},
	                derived_codecs(schema),
	                {decl.name: decl for decl in schema.markers()})
	structs = [struct for struct in buildable(resolved, shape)
	           if not is_linked(struct.name)]
	if not structs:
		return {}
	from situc.codegen.c.emit import Emitter
	reader = Emitter(schema, resolved, basename, prefix)
	# The reader measures a `switch (remaining)` from a place it works out
	# over its own view, whatever it is told to call the frame.
	shape.chooses = lambda struct, variant, view: re.sub(
		r"\bview\b", view, reader._disc(struct, variant, view))

	guard = header_guard(prefix, basename, "BUILD_H")
	lines = [
		f"/* Generated by situc {__version__} from {basename}.situ -- do not edit.",
		" *",
		" * Append-only building: the write half of rung 2. Each member goes",
		" * down in schema order into backing you supply, nothing moves once",
		" * written, and no view into the buffer exists while it is being",
		" * filled -- which is why this needs rung 2's permission and",
		" * nothing above it.",
		" *",
		" * A layout that cannot be written forward has no builder here, and",
		" * `situc build` names it. Nothing here allocates. A separate",
		" * header -- a rung adds files rather than changing them (0032).",
		" */",
		"",
		f"#ifndef {guard}",
		f"#define {guard}",
		"",
		"#include <string.h>",
		"",
		"#include \"situ.h\"",
		f"#include \"{basename}.h\"",
		"",
		"#ifdef __cplusplus",
		"extern \"C\" {",
		"#endif",
		"",
		# Bytes the caller hands over may already be where they go: a
		# nested struct or an arm's body built straight into this buffer
		# at its offset, so a message is one buffer and no copy (26.1121).
		# `memmove`, defined for overlap, and nothing at all when they are
		# the same bytes. Guarded, since two build headers in one program
		# each carry it.
		"#ifndef SITU_PUT_DEFINED",
		"#define SITU_PUT_DEFINED",
		"static inline void situ_put(uint8_t *to, const uint8_t *from,"
		" uint32_t n)",
		"{",
		"\tif (to != from && n != 0u) {",
		"\t\tmemmove(to, from, n);",
		"\t}",
		"}",
		"#endif",
		"",
	]

	enums = dict(resolved.layout.env.enums)
	for struct in structs:
		cases = arms(struct)
		if not cases:
			lines.extend(_one(struct, shape, enums))
			lines.extend(_unseal(struct, shape))
			continue
		named: set[str] = set()
		for case in cases:
			if plan(struct, shape, case)[0]:
				# Two arms that select no member, `case 200: opaque` and
				# `default: opaque`, have one name between them: the second
				# takes an underscore, as in the other three (26.2057).
				ending = arm_name(case)
				while ending in named:
					ending += "_"
				named.add(ending)
				lines.extend(_one(struct, shape, enums, case, ending))
		# One unseal for the struct: a reader opens the region whatever
		# arm wrote it, and every arm's region and tag are the same
		# members (26.1194).
		lines.extend(next((made for case in cases
		                   if (made := _unseal(struct, shape, case))), []))

	lines += ["#ifdef __cplusplus", "}", "#endif", "",
	          f"#endif /* {guard} */"]

	return {f"{basename}_build.h": "\n".join(lines) + "\n"}
