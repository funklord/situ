"""One test per reachable row of the propagation table (project.md section 11.3).

Phase 3 acceptance asks for exactly this. The rows that are not reachable in the
static subset are listed at the bottom so the gap is visible rather than
forgotten -- adding a construct means adding a row and moving its name up here.

Section 26 invariant 1: the table is data. These tests read the same data, so a
row added without a test shows up as an untested rule.
"""

from __future__ import annotations

import pytest

from pathlib import Path

from situc import requirements
from situc.capability import DOMAINS, Axis, Value
from situc.cli import analyse
from situc.diagnostics import SituError
from situc.layout import solve
from situc.pack import pack
from situc.parser import parse_text
from situc.propagate import TABLE, Resolved
from situc.resolve import ResolvedSchema, resolve
from walker.image import load
from walker.report import CLEAN, failed_check
from walker.walk import acquire

ROOT = Path(__file__).resolve().parents[2]

PREAMBLE = "endian big;\nbit_order msb_first;\n"


def resolve_text(body: str) -> ResolvedSchema:
	schema = parse_text(PREAMBLE + body)
	return resolve(schema, solve(schema))


def entries(body: str, preamble: str = PREAMBLE) -> dict[str, Resolved]:
	schema   = parse_text(preamble + body)
	resolved = resolve(schema, solve(schema))
	return {
		entry.placement.path: entry
		for struct in resolved.structs.values()
		for entry in struct.entries
	}


def failure(body: str) -> str:
	"""The notes of the one requirement that fails."""
	schema = parse_text(PREAMBLE + body)
	with pytest.raises(SituError) as failed:
		requirements.discharge(schema, resolve(schema, solve(schema)))
	return "\n".join(failed.value.diagnostic.notes)


def axis_of(body: str, path: str, axis: Axis, preamble: str = PREAMBLE) -> Value:
	return entries(body, preamble)[path].vector.get(axis)


def rules_for(body: str, path: str, axis: Axis, preamble: str = PREAMBLE) -> list[str]:
	return [w.rule.name for w in entries(body, preamble)[path].blame(axis)]


# -- the identity row -------------------------------------------------------


def test_identity_row_weakens_nothing() -> None:
	"""A fixed-size, byte-aligned, single-byte scalar is at the strongest value
	on every axis."""
	entry = entries("struct S { u8 a; }")["S.a"]
	for axis in Axis:
		assert entry.vector.get(axis).base == DOMAINS[axis][0], (
			f"{axis.value} was weakened")


# -- row: non-native endian scalar ------------------------------------------


def test_non_native_endian_scalar_converts() -> None:
	assert axis_of("struct S { u16 a; }", "S.a", Axis.REPR) == Value("ValueConverted")
	assert rules_for("struct S { u16 a; }", "S.a", Axis.REPR) == ["non-native-endian-scalar"]


def test_single_byte_scalar_does_not_convert() -> None:
	"""A byte has no byte order, so `u8` and `byte` are the bytes."""
	assert axis_of("struct S { u8 a; }", "S.a", Axis.REPR) == Value("MemoryIdentical")


def test_native_endian_scalar_does_not_convert() -> None:
	body = "struct S [allow_host_dependent, endian = native] { u32 a; }"
	assert axis_of(body, "S.a", Axis.REPR, preamble="") == Value("MemoryIdentical")


# -- row: bit field ---------------------------------------------------------


def test_bit_field_converts_and_is_not_atomic() -> None:
	body = "struct S { u3 a; u5 b; }"
	assert axis_of(body, "S.a", Axis.REPR) == Value("ValueConverted")
	assert axis_of(body, "S.a", Axis.ATOMIC) == Value("NonAtomic")
	assert axis_of(body, "S.a", Axis.ALIGN) == Value("Unaligned")
	assert "bit-field" in rules_for(body, "S.a", Axis.ATOMIC)


def test_bit_field_keeps_in_place_mutation() -> None:
	"""Section 11.3 leaves `mutate` at InPlaceFixed for a bit field; the write
	is a read-modify-write but it does not move anything."""
	assert axis_of("struct S { u3 a; u5 b; }", "S.a", Axis.MUTATE) \
	       == Value("InPlaceFixed")


# -- row: derived field ------------------------------------------------------


def test_a_field_an_invariant_maintains_cannot_be_written() -> None:
	"""An invariant decides its value, so a direct write would make the
	schema's own statement false. The remedy is the one the tag machinery
	already offers: write what it derives from, then recompute."""
	body = ("struct h { u8 v; }\nstruct s { u16 total; h hdr; }\n"
	        "invariant s.total == size(s.hdr);")

	assert axis_of(body, "s.total", Axis.MUTATE) == Value("Immutable")
	assert "derived-field" in rules_for(body, "s.total", Axis.MUTATE)


def test_what_an_invariant_reads_carries_the_obligation() -> None:
	"""Writing it leaves the invariant stale, which is exactly what a covered
	write does to a tag -- so it is the same axis and the same dirty bit."""
	body = ("struct h { u8 v; }\nstruct s { u16 total; h hdr; }\n"
	        "invariant s.total == size(s.hdr);")

	assert axis_of(body, "s.hdr", Axis.AUTH) == Value("Covered", ("invariant total",))


def test_a_field_no_invariant_touches_is_unaffected() -> None:
	body = ("struct h { u8 v; }\nstruct s { u16 total; h hdr; u8 spare; }\n"
	        "invariant s.total == size(s.hdr);")

	assert axis_of(body, "s.spare", Axis.MUTATE) == Value("InPlaceFixed")
	assert axis_of(body, "s.spare", Axis.AUTH) == Value("Uncovered")


# -- row: nul terminated -----------------------------------------------------


def test_a_nul_terminated_field_is_not_canonical() -> None:
	"""The declared size is the capacity, so the bytes past the terminator are
	not part of the value -- and two buffers differing only there mean the same
	thing, which is what NonCanonical says."""
	body = "struct S { u8 name[8] [nul_terminated]; }"

	assert axis_of(body, "S.name", Axis.CANONICAL) == Value("NonCanonical")
	assert "nul-terminated" in rules_for(body, "S.name", Axis.CANONICAL)


def test_a_nul_terminated_field_keeps_its_extent() -> None:
	"""Capacity, not content: the field is eight bytes whatever it holds, so
	nothing after it moves and its own size is still fixed."""
	terminated = "struct S { u8 name[8] [nul_terminated]; u16 after; }"
	plain      = "struct S { u8 name[8]; u16 after; }"

	for axis in (Axis.OFFSET, Axis.SIZE, Axis.ALIGN, Axis.MUTATE):
		assert axis_of(terminated, "S.after", axis) == axis_of(plain, "S.after", axis)
	assert axis_of(terminated, "S.name", Axis.SIZE) == axis_of(plain, "S.name", Axis.SIZE)


# -- row: fixed point --------------------------------------------------------


def test_fixed_point_converts() -> None:
	"""The stored integer is the value scaled by 2^frac, so the number the
	field means is not the number in memory."""
	body = "struct S { q16_16 gain; }"
	assert axis_of(body, "S.gain", Axis.REPR) == Value("ValueConverted")
	assert "fixed-point" in rules_for(body, "S.gain", Axis.REPR)


def test_fixed_point_keeps_its_other_axes() -> None:
	"""It is an integer in memory, so a byte-aligned one addresses, aligns and
	mutates exactly like the integer of the same width. Only `repr` moves."""
	fixed   = "struct S { q16_16 a; }"
	integer = "struct S { i32 a; }"

	for axis in (Axis.OFFSET, Axis.SIZE, Axis.ALIGN, Axis.ATOMIC, Axis.MUTATE):
		assert axis_of(fixed, "S.a", axis) == axis_of(integer, "S.a", axis), axis


def test_a_bit_packed_fixed_point_field_pays_both_costs() -> None:
	"""`q4_4` is a byte; `q3_5` is not, and packs like any other odd width."""
	assert axis_of("struct S { q4_4 a; }", "S.a", Axis.ALIGN) \
	       == axis_of("struct S { u8 a; }", "S.a", Axis.ALIGN)

	packed = "struct S { q2_3 a; u3 b; }"
	assert axis_of(packed, "S.a", Axis.ATOMIC) == Value("NonAtomic")
	assert "bit-field" in rules_for(packed, "S.a", Axis.ATOMIC)


# -- row: BCD ----------------------------------------------------------------


def test_bcd_converts() -> None:
	"""Each nibble is a decimal digit, so the value is decoded, not read."""
	body = "struct S { bcd8 counter; }"
	assert axis_of(body, "S.counter", Axis.REPR) == Value("ValueConverted")
	assert "bcd" in rules_for(body, "S.counter", Axis.REPR)


def test_bcd_is_not_byte_swapped_as_well() -> None:
	"""A BCD field is a digit string, not a multi-byte integer: its bytes are
	in digit order whatever the declared endianness, so the conversion it pays
	for is the decode and not a swap."""
	body = "struct S { bcd8 a; }"
	assert "bcd" in rules_for(body, "S.a", Axis.REPR)


def test_a_single_byte_bcd_field_stays_atomic() -> None:
	"""Two digits are one byte, so nothing about the access is unusual."""
	assert axis_of("struct S { bcd2 a; }", "S.a", Axis.ATOMIC) \
	       == axis_of("struct S { u8 a; }", "S.a", Axis.ATOMIC)


# -- row: straddling bit field ----------------------------------------------


def test_straddling_bit_field_records_its_own_reason() -> None:
	body = "struct S [allow_straddle] { u3 a; u3 b; u3 c; }"
	assert axis_of(body, "S.c", Axis.ATOMIC) == Value("NonAtomic")
	# Both the bit-field row and the straddle row fire: two independent reasons
	# for the same value, and a blame chain wants both.
	assert rules_for(body, "S.c", Axis.ATOMIC) == ["bit-field", "straddling-bit-field"]


def test_non_straddling_bit_field_records_only_one_reason() -> None:
	assert rules_for("struct S { u4 a; u4 b; }", "S.a", Axis.ATOMIC) == ["bit-field"]


# -- row: unaligned multi-byte scalar ---------------------------------------


def test_unaligned_multi_byte_scalar_is_not_atomic() -> None:
	body = "struct S { u8 pad; u32 a; }"
	assert axis_of(body, "S.a", Axis.ATOMIC) == Value("NonAtomic")
	assert rules_for(body, "S.a", Axis.ATOMIC) == ["unaligned-multi-byte-scalar"]


def test_aligned_multi_byte_scalar_stays_atomic() -> None:
	assert axis_of("struct S { u32 a; }", "S.a", Axis.ATOMIC) == Value("AtomicWord")


def test_alignment_is_reported_relative_to_the_message_base() -> None:
	body = "struct S { u32 a; u8 b; u8 c; u16 d; }"
	assert axis_of(body, "S.a", Axis.ALIGN) == Value("Aligned", ("8",))
	assert axis_of(body, "S.b", Axis.ALIGN) == Value("Aligned", ("4",))
	assert axis_of(body, "S.c", Axis.ALIGN) == Value("Aligned", ("1",))
	assert axis_of(body, "S.d", Axis.ALIGN) == Value("Aligned", ("2",))


# -- row: array [N] const ---------------------------------------------------


def test_const_array_preserves_element_offsets() -> None:
	"""Element k is at base + k*size, so nothing about the offset axis weakens."""
	body = "struct S { u8 a; u32 xs[4]; }"
	assert axis_of(body, "S.xs", Axis.OFFSET) == Value("AbsoluteStatic", ("0x01",))
	assert axis_of(body, "S.xs", Axis.SIZE) == Value("Fixed", ("16",))


def test_array_is_not_atomic() -> None:
	assert rules_for("struct S { u32 xs[2]; }", "S.xs", Axis.ATOMIC) \
	       == ["aggregate-or-array"]


# -- row: odd-width scalar --------------------------------------------------


def test_odd_width_scalar_is_not_atomic() -> None:
	assert rules_for("struct S { u24 a; }", "S.a", Axis.ATOMIC) == ["odd-width-scalar"]


@pytest.mark.parametrize("width", [8, 16, 32, 64])
def test_machine_widths_stay_atomic(width: int) -> None:
	assert axis_of(f"struct S {{ u{width} a; }}", "S.a", Axis.ATOMIC) \
	       == Value("AtomicWord")


# -- row: endian native -----------------------------------------------------


def test_endian_native_is_non_canonical() -> None:
	body = "struct S [allow_host_dependent, endian = native] { u32 a; }"
	assert axis_of(body, "S.a", Axis.CANONICAL, preamble="") == Value("NonCanonical")
	assert rules_for(body, "S.a", Axis.CANONICAL, preamble="") == ["endian-native"]


def test_endian_native_requires_the_attribute() -> None:
	"""Host-order encoding has to be reached deliberately, not by accident."""
	with pytest.raises(SituError) as caught:
		entries("struct S [endian = native] { u32 a; }", preamble="")

	report = caught.value.diagnostic.render()
	assert "without `[allow_host_dependent]`" in report
	assert "non-canonical" in report


def test_single_byte_native_field_needs_no_attribute() -> None:
	"""Endianness is irrelevant to a byte, so nothing is host-dependent."""
	assert axis_of("struct S [endian = native] { u8 a; }", "S.a",
	               Axis.CANONICAL, preamble="") == Value("Canonical")


# -- row: reserved [unknown] ------------------------------------------------


def test_reserved_unknown_is_non_canonical() -> None:
	body = "struct S { reserved u8 [unknown]; }"
	assert axis_of(body, "S.<reserved0>", Axis.CANONICAL) == Value("NonCanonical")
	assert rules_for(body, "S.<reserved0>", Axis.CANONICAL) == ["reserved-unknown"]


def test_reserved_must_be_zero_stays_canonical() -> None:
	assert axis_of("struct S { reserved u8 [must_be_zero]; }", "S.<reserved0>",
	               Axis.CANONICAL) == Value("Canonical")


def test_reserved_defaults_to_canonical() -> None:
	"""The default is must_be_zero, so the safe option is the silent one."""
	assert axis_of("struct S { reserved u8; }", "S.<reserved0>",
	               Axis.CANONICAL) == Value("Canonical")


# -- row: data-placed (section 9.8) -----------------------------------------

LOCATED = "struct s { u32 off; u8 body[4] at off; u16 after; }"


def test_a_located_member_is_placed_by_the_data() -> None:
	"""Not `Dynamic`, which is the sum of what precedes it, and not `Scanned`,
	which is a search that can fail. One read and an addition -- but the number
	is the message's, so nothing about the frame says the member is inside
	it."""
	assert axis_of(LOCATED, "s.body", Axis.OFFSET) == Value("DataPlaced")
	assert rules_for(LOCATED, "s.body", Axis.OFFSET) == ["data-placed"]


def test_a_constant_offset_is_not_placed_by_the_data() -> None:
	"""26.888: nothing in the message says where this one is."""
	held = "struct s { u8 a; u8 body[4] at 8; }"
	assert axis_of(held, "s.body", Axis.OFFSET).base == "MessageStatic"
	assert rules_for(held, "s.body", Axis.OFFSET) == ["message-static"]


def test_it_is_still_randomly_accessible() -> None:
	"""The distinction from `Scanned`. Reaching it costs one read, not a walk
	of everything before it."""
	assert axis_of(LOCATED, "s.body", Axis.ACCESS) == Value("Random")
	assert axis_of(LOCATED, "s.body", Axis.ADDRESS) == Value("Unstable")


def test_and_it_does_not_poison_what_follows_it() -> None:
	"""The property that makes the construct worth having. A located member
	joins no offset chain, so the member after it is where it always was --
	unlike a variable-length member, which makes everything after it Dynamic.
	"""
	assert axis_of(LOCATED, "s.after", Axis.OFFSET) \
	       == Value("AbsoluteStatic", ("0x04",))
	assert axis_of(LOCATED, "s.after", Axis.ADDRESS) == Value("Stable")


# -- row: declared non-canonical (section 11.5) -----------------------------

NON_CANONICAL = \
	'struct S { u8 a [non_canonical = "the same name has many spellings"]; }'


def test_a_schema_may_declare_its_own_encoding_non_canonical() -> None:
	"""The escape hatch for a format situ can describe but cannot infer this
	about. DNS name compression is the case: every construct in the schema is
	canonical on its own, and the format still admits many encodings of one
	name, because the redundancy is between a name and bytes elsewhere in the
	message that situ never sees together."""
	assert axis_of(NON_CANONICAL, "S.a", Axis.CANONICAL) == Value("NonCanonical")
	assert rules_for(NON_CANONICAL, "S.a", Axis.CANONICAL) \
	       == ["declared-non-canonical"]


def test_the_declared_reason_reaches_the_blame_chain() -> None:
	"""An assertion nobody can act on is worse than none, and the schema
	author is the only one who knows why -- so their words are carried through
	rather than replaced with a category name."""
	entry = entries(NON_CANONICAL)["S.a"]
	why   = " ".join(w.effect.because for w in entry.blame(Axis.CANONICAL))

	assert "the same name has many spellings" in why


def test_declaring_it_cannot_strengthen_anything() -> None:
	"""Invariant 2, and the reason the attribute is safe to add: an attribute
	that only ever meets can only ever weaken. Asserting it on a field that is
	already non-canonical for a reason of its own must not restore it, and
	must not drop the reason it already had."""
	body = ('struct S [allow_host_dependent, endian = native] '
		'{ u32 a [non_canonical = "and this too"]; }')

	assert axis_of(body, "S.a", Axis.CANONICAL, preamble="") == Value("NonCanonical")
	assert sorted(rules_for(body, "S.a", Axis.CANONICAL, preamble="")) \
	       == ["declared-non-canonical", "endian-native"]


def test_it_touches_no_other_axis() -> None:
	"""One axis, named in the attribute. A blanket "this is weird" would make
	the vector useless for anything else."""
	plain = entries("struct S { u8 a; }")["S.a"].vector
	said  = entries(NON_CANONICAL)["S.a"].vector

	for axis in Axis:
		if axis is not Axis.CANONICAL:
			assert said.get(axis) == plain.get(axis), axis


# -- row: enum default = pass -----------------------------------------------


def test_enum_default_pass_is_non_canonical() -> None:
	body = "enum E : u8 { a = 1, default = pass, } struct S { E kind; }"
	assert axis_of(body, "S.kind", Axis.CANONICAL) == Value("NonCanonical")
	assert rules_for(body, "S.kind", Axis.CANONICAL) == ["enum-default-pass"]


def test_enum_default_error_stays_canonical() -> None:
	body = "enum E : u8 { a = 1, default = error, } struct S { E kind; }"
	assert axis_of(body, "S.kind", Axis.CANONICAL) == Value("Canonical")


# -- row: secret attribute --------------------------------------------------


def test_secret_field_is_marked() -> None:
	body = "struct S { u8 key[16] [secret]; }"
	assert axis_of(body, "S.key", Axis.SECRECY) == Value("Secret")
	assert rules_for(body, "S.key", Axis.SECRECY) == ["secret-field"]


def test_ordinary_field_is_public() -> None:
	assert axis_of("struct S { u8 a; }", "S.a", Axis.SECRECY) == Value("Public")


# -- aggregates -------------------------------------------------------------


def test_struct_field_meets_its_members() -> None:
	"""Section 11.2: a struct's vector is the meet of its members'."""
	converted = "struct Inner { u16 x; } struct S { Inner i; }"
	plain     = "struct Inner { u8 x; u8 y; } struct S { Inner i; }"

	assert axis_of(converted, "S.i", Axis.REPR) == Value("ValueConverted")
	assert axis_of(plain, "S.i", Axis.REPR) == Value("MemoryIdentical")


def test_aggregate_keeps_its_own_offset_and_alignment() -> None:
	"""Members cannot weaken where their container sits."""
	body = "struct Inner { u3 a; u5 b; } struct S { Inner i; }"
	assert axis_of(body, "S.i", Axis.OFFSET) == Value("AbsoluteStatic", ("0x00",))
	assert axis_of(body, "S.i", Axis.ALIGN) == Value("Aligned", ("8",))
	# but the representation is still inherited from the packed members
	assert axis_of(body, "S.i", Axis.REPR) == Value("ValueConverted")


def test_non_canonicity_reaches_the_containing_field() -> None:
	body = ("enum E : u8 { a = 1, default = pass, }"
	        "struct Inner { E kind; }"
	        "struct S { Inner i; }")
	assert axis_of(body, "S.i", Axis.CANONICAL) == Value("NonCanonical")


@pytest.mark.parametrize("run, access", [
	("v xs[a];", "Sequential"), ("v xs[2];", "Sequential"),
	("v xs[remaining];", "Sequential"), ("v xs[] while (n != 0);", "Sequential"),
	('v xs[] until ";";', "Sequential"),
	('v xs[] until ";" | end;', "Sequential"),
	("w xs[a];", "Random"), ('w xs[] until ";";', "Random"),
	('u16 xs[] until ";";', "Random"), ('decimal u16 xs until ";";', "Random"),
])
def test_a_run_of_varying_structs_is_walked_however_it_ends(run: str,
		access: str) -> None:
	"""The one that ends at a delimiter had `Random`, for want of a count
	(26.1975)."""
	body = ("struct v { u8 n; u8 d[n]; } struct w { u8 q; u8 r; } "
	        f"struct S {{ u8 a; {run} }}")
	assert axis_of(body, "S.xs", Axis.ACCESS) == Value(access)


ENDINGS = ["xs[2];", "xs[a];", "xs[remaining];", "xs[] while (n != 0);",
           'xs[] until ";";', 'xs[] until ";" max 9;']


@pytest.mark.parametrize("ending", ENDINGS)
@pytest.mark.parametrize("element", ["u8", "u16", "w", "big16"])
def test_a_run_is_what_its_elements_are_however_it_ends(element: str,
		ending: str) -> None:
	"""`u8 d[n]` was one atomic word where `u8 d[2]` was not, and a run of
	big-endian structs needed no conversion where its element did
	(26.1976)."""
	if element in ("u8", "u16") and "while" in ending:
		pytest.skip("a `while` run repeats a struct")
	body = ("struct w { u8 n; u8 r; } struct big16 { u16 n; } "
	        f"struct S {{ u8 a; {element} {ending} }}")
	assert axis_of(body, "S.xs", Axis.ATOMIC) == Value("NonAtomic")
	assert axis_of(body, "S.xs", Axis.REPR) == Value(
		"ValueConverted" if element in ("u16", "big16") else "MemoryIdentical")


def test_a_variant_is_what_its_arms_are() -> None:
	"""Its line said canonical and unconverted over arms that are neither
	(26.1976)."""
	body = ("enum E : u8 { a = 1, default = pass, } struct Inner { E kind; } "
	        "struct S { u8 a; variant m switch (a) { "
	        "case 1: Inner i; case 2: u16 n; default: error; } }")
	assert axis_of(body, "S.m", Axis.CANONICAL) == Value("NonCanonical")
	assert axis_of(body, "S.m", Axis.REPR) == Value("ValueConverted")


@pytest.mark.parametrize("path, axis, where", [
	("S.held", Axis.CANONICAL, "S.held.k"), ("S.run", Axis.CANONICAL, "S.run[].k"),
	("S.m", Axis.CANONICAL, "S.m.i.k"), ("S.m", Axis.REPR, "S.m.n"),
])
def test_what_a_member_weakened_names_the_member(path: str, axis: Axis,
		where: str) -> None:
	"""`explain` marked the axis weakened and gave no reason, and a failed
	`require` said "nothing upstream weakened it" (26.1976)."""
	body = ("enum E : u8 { a = 1, default = pass, } struct Inner { E k; } "
	        "struct S { u8 a; Inner held; Inner run[a]; variant m switch (a) "
	        "{ case 1: Inner i; case 2: u16 n; default: error; } }")
	entry = entries(body)[path]
	[why] = entry.blame(axis)
	assert f"in `{where}`: " in why.effect.because
	assert not entry.own_blame(axis)

	word = {Axis.CANONICAL: "canonical", Axis.REPR: "memory_identical"}[axis]
	said = failure(body + f" require {word}({path});")
	assert where in said
	assert "nothing upstream" not in said


def test_an_unknown_boundary_is_blamed_on_what_moved_the_field() -> None:
	body = "struct S { u8 n; u8 d[n]; u32 x; }"
	assert "`d` has size Bounded(0, 255)" in failure(
		body + " require aligned(S.x, 4);")


def test_what_may_be_done_to_a_whole_run_is_its_own() -> None:
	"""The editor asks it whether the whole may be replaced, and a run of
	records that each hold a checksum may (26.1976)."""
	_, png, _ = analyse(ROOT / "example/png/png.situ")
	chunks = next(entry for entry in png.structs["png_file"].entries
	              if entry.placement.path == "png_file.chunks")
	assert chunks.vector.get(Axis.MUTATE) == Value("Shifting")
	assert chunks.vector.get(Axis.AUTH) == Value("Uncovered")
	assert chunks.vector.get(Axis.STAGE) == Value("CompileTime")


def test_a_remaining_run_of_varints_has_no_maximum() -> None:
	"""The `varint` row stated `Bounded` flat, and one spelling has no top.

	A varint's own extent is one to five bytes, which is where `Bounded`
	comes from. How many bytes the MEMBER holds is a different question, and
	for `uvar v[remaining]` the frame answers it -- so there is no maximum,
	`_parameterise` had no second number to render, and `situc map` on this
	schema died with a bare `AssertionError` and no diagnostic. Section 17.0
	forbids that twice over: the compiler neither worked nor refused in
	words (26.691).

	Both spellings, because the fix is a branch and a test of one arm would
	pass against a row that answered `Unbounded` always.
	"""
	preamble = PREAMBLE + "varint_type uvar { encoding = leb128; max_bits = 32; }\n"

	body = "struct S { u8 n; uvar v[remaining]; }"

	assert axis_of(body, "S.v", Axis.SIZE, preamble) == Value("Unbounded")

	# `unbounded-size` fires here too and is listed first, which is why the
	# VALUE was never the symptom: the meet reaches `Unbounded` either way.
	# What crashed was rendering the varint row's own `Bounded` before any
	# meet happened, so the row's reason is what has to have changed.
	because = [w.effect.because
	           for w in entries(body, preamble)["S.v"].blame(Axis.SIZE)]
	assert any("the frame decides how many varints are here" in one
	           for one in because), because
	assert "varint" in [w.rule.name
	                    for w in entries(body, preamble)["S.v"].blame(Axis.SIZE)]

	counted = axis_of("struct S { u8 n; uvar v[n]; }", "S.v",
	                  Axis.SIZE, preamble)
	assert counted.base == "Bounded" and counted.params


# -- table hygiene ----------------------------------------------------------


def test_every_rule_explains_itself() -> None:
	"""A rule with no explanation would produce a diagnostic with no root
	cause, which section 26 invariant 3 calls a bug."""
	for row in TABLE:
		assert row.rule.construct, f"{row.rule.name} has no construct description"
		for effect in row.rule.effects:
			assert effect.because, f"{row.rule.name} has an unexplained effect"


def test_rule_names_are_unique() -> None:
	names = [row.rule.name for row in TABLE]
	assert len(names) == len(set(names))


def test_reachable_rows_are_all_tested() -> None:
	"""Guards against a row being added without a test.

	Rows from later phases are listed as they arrive; until then every row in
	the table must be one this file exercises.
	"""
	tested = {
		"non-native-endian-scalar",
		"derived-field",
		"nul-terminated",
		"fixed-point",
		"bcd",
		"bit-field",
		"straddling-bit-field",
		"unaligned-multi-byte-scalar",
		"aggregate-or-array",
		"odd-width-scalar",
		"endian-native",
		"reserved-unknown",
		"enum-default-pass",
		"secret-field",
		"endian-marker-scope",
		"data-placed",
		"message-static",
		"dynamic-predecessor",
		"coded-predecessor",
		"unwalked-arm-predecessor",
		"walked-predecessor",
		"frame-relative",
		"bounded-size",
		"unbounded-size",
		"dynamic-element-type",
		"varint",
		"non-minimal-varint",
		"variant-unequal-arms",
		"opaque",
		"indexed",
		"indexed-outside-the-region",
		"tlv",
		"tlv-unordered-items",
		"tlv-non-minimal-tag",
		"tlv-packed-and-unpacked",
		"tlv-unknown-preserve",
		"tlv-unordered-duplicates",
		"codec-not-invertible",
		"codec-needs-decode",
		"codec-whole-region-rewrite",
		"codec-block-granularity",
		"codec-recoded-in-place",
		"codec-recoded-whole",
		"codec-permuted",
		"codec-blockwise",
		# Phase 8. Exercised in test_crypto.py, which keeps the cryptographic
		# model's rows beside the requirements and diagnostics that read them.
		"codec-not-deterministic",
		"covered-by-tag",
		"verify-gated",
		"allow-unverified-read",
		"tag-field",
		"strictness-lenient",
		# Phase 10. Exercised in test_registers.py, which keeps the MMIO rows
		# beside the diagnostics and the generated API that read them.
		"register-partial-word",
		# In test_a_register_bit_field_is_offered_no_byte.py (26.1288).
		"register-bit-field",
		"register-read-only",
		"register-rmw-unsafe",
		"register-side-effect",
		# Section 8.6.1, delimiter-framed data.
		"declared-non-canonical",
		"repeat-while",
		"delimited-member",
		"unbounded-scan",
		"relaxed-delimiter",
		"scanned-predecessor",
		"text-number",
		"non-minimal-text-number",
		"padded-text-number",
		"sized-number",
		"non-minimal-sized-number",
		"versioned-member",
		"trimmed-value",
		"case-insensitive-token",
		"skipped-lead",
		"unread-bytes",
		# Decision 0047, the `file` target.
		"file-durable-write",
		"file-append",
	}
	assert {row.rule.name for row in TABLE} == tested


# Rows of section 11.3 not yet reachable, with the phase that adds them:
#
#   authenticated, sealed                                           phase 8
#   register no_rmw, register EffectOnRead                          phase 10


# -- row: skipped-lead (section 8.6.8) --------------------------------------


SKIPPED = ("whitespace ' ' | '\\t';"
           "struct S { u8 a; u8 b skip; u8 c; }")


def test_a_lead_makes_the_member_scanned() -> None:
	"""Not `Dynamic`, which is the weaker word: arithmetic over values
	already read cannot fail, and reading a lead is a search that can run to
	the end of the buffer."""
	assert axis_of(SKIPPED, "S.b", Axis.OFFSET) == Value("Scanned")
	assert rules_for(SKIPPED, "S.b", Axis.OFFSET) == ["skipped-lead"]


def test_a_lead_costs_the_read_as_well_as_the_offset() -> None:
	"""Three more axes, and each for its own reason: nothing computes the
	member's address, a pointer to it moves when the whitespace does, and a
	read walks the lead so its cost is in the data."""
	assert axis_of(SKIPPED, "S.b", Axis.ACCESS)  == Value("Sequential")
	assert axis_of(SKIPPED, "S.b", Axis.ADDRESS) == Value("Unstable")
	assert axis_of(SKIPPED, "S.b", Axis.EFFECT)  == Value("EffectOnRead")


def test_a_lead_leaves_the_members_own_size_alone() -> None:
	"""The distinction the whole construct turns on: `u8 b skip` is one byte
	of value wherever it lands, and the whitespace is part of what the
	member OCCUPIES rather than of what it holds."""
	assert axis_of(SKIPPED, "S.b", Axis.SIZE) == Value("Fixed", ("1",))


def test_the_member_before_a_lead_keeps_its_static_offset() -> None:
	"""A lead is at its member's START, so nothing before it moves -- which
	is what separates this row from `scanned-predecessor`, where the scan is
	at an earlier member's end and only what follows is affected."""
	assert axis_of(SKIPPED, "S.a", Axis.OFFSET) == Value("AbsoluteStatic", ("0x00",))
	assert axis_of(SKIPPED, "S.c", Axis.OFFSET) == Value("Scanned")


# -- row: endian = from(marker) ---------------------------------------------


MARKER = (
	"endian_marker bo : u16 { little = 0x4949, big = 0x4D4D, }"
	"struct S [endian = from(bo)] { endian_marker bo; u16 a; u8 b; }"
)


def test_marker_scope_makes_fields_conditionally_converted() -> None:
	assert axis_of(MARKER, "S.a", Axis.REPR) == Value("ConditionallyConverted", ("bo",))
	assert rules_for(MARKER, "S.a", Axis.REPR) == ["endian-marker-scope"]


def test_marker_scope_is_canonical_given_the_marker() -> None:
	"""Not canonical -- two byte sequences encode the same value -- but exactly
	one does once the marker is known."""
	assert axis_of(MARKER, "S.a", Axis.CANONICAL) == Value("CanonicalGiven", ("bo",))


def test_marker_leaves_offset_and_size_alone() -> None:
	"""The saving grace of the construct: endianness never changes extent."""
	assert axis_of(MARKER, "S.a", Axis.OFFSET) == Value("AbsoluteStatic", ("0x02",))
	assert axis_of(MARKER, "S.a", Axis.SIZE) == Value("Fixed", ("2",))
	assert axis_of(MARKER, "S.a", Axis.ALIGN) == Value("Aligned", ("2",))


def test_single_byte_field_is_unaffected_by_a_marker() -> None:
	"""A byte has no byte order, so nothing is conditional about it."""
	assert axis_of(MARKER, "S.b", Axis.REPR) == Value("MemoryIdentical")
	assert axis_of(MARKER, "S.b", Axis.CANONICAL) == Value("Canonical")


def test_the_marker_itself_is_not_converted() -> None:
	"""It is compared as a byte sequence; it cannot depend on its own answer."""
	assert axis_of(MARKER, "S.bo", Axis.REPR) == Value("MemoryIdentical")


# -- row: varint (section 8.1.1) --------------------------------------------


VARINT = "varint_type v { encoding = leb128; max_bits = 64; minimal; }"
LOOSE  = "varint_type w { encoding = leb128; max_bits = 64; }"


def test_varint_size_is_bounded_by_its_max_bits() -> None:
	body = VARINT + "struct S { v a; }"
	assert axis_of(body, "S.a", Axis.SIZE) == Value("Bounded", ("1", "10"))


def test_varint_mutation_is_in_place_when_the_length_matches() -> None:
	"""Section 8.1.1 says InPlaceSlack, not Shifting: a value that re-encodes
	to the same length moves nothing."""
	body = VARINT + "struct S { v a; }"
	assert axis_of(body, "S.a", Axis.MUTATE) == Value("InPlaceSlack")
	assert "varint" in rules_for(body, "S.a", Axis.MUTATE)


def test_a_varint_makes_everything_after_it_dynamic() -> None:
	"""The consequence users reach for the construct without understanding."""
	body = VARINT + "struct S { v a; u32 z; }"
	assert axis_of(body, "S.z", Axis.OFFSET) == Value("Dynamic")
	assert axis_of(body, "S.z", Axis.ADDRESS) == Value("Unstable")


def test_a_varint_is_neither_aligned_nor_atomic() -> None:
	body = VARINT + "struct S { v a; }"
	assert axis_of(body, "S.a", Axis.ALIGN) == Value("Unaligned")
	assert axis_of(body, "S.a", Axis.ATOMIC) == Value("NonAtomic")


def test_a_minimal_varint_stays_canonical() -> None:
	assert axis_of(VARINT + "struct S { v a; }", "S.a", Axis.CANONICAL) \
	       == Value("Canonical")


def test_a_non_minimal_varint_is_not_canonical() -> None:
	body = LOOSE + "struct S { w a; }"
	assert axis_of(body, "S.a", Axis.CANONICAL) == Value("NonCanonical")
	assert rules_for(body, "S.a", Axis.CANONICAL) == ["non-minimal-varint"]


def test_an_array_of_varints_is_sequential() -> None:
	"""Section 8.1.1: never Random. Element k cannot be found without walking
	the ones before it."""
	body = VARINT + "struct S { u8 n; v xs[n]; }"
	assert axis_of(body, "S.xs", Axis.ACCESS) == Value("Sequential")


def test_an_array_of_fixed_scalars_stays_random() -> None:
	body = VARINT + "struct S { u8 n; u16 xs[n]; }"
	assert axis_of(body, "S.xs", Axis.ACCESS) == Value("Random")


def test_the_varint_remedy_names_the_fixed_width_alternative() -> None:
	"""Section 18.2's suggestion, carried on the rule that costs the capability."""
	body   = VARINT + "struct S { v a; }"
	entry  = entries(body)["S.a"]
	remedy = next(w.rule.remedy for w in entry.blame(Axis.MUTATE))
	assert "fixed-width scalar" in remedy
	assert "restores static offsets" in remedy


# -- row: variant with unequal arm sizes ------------------------------------


VARIANT = (
	"enum K : u8 { hello = 1, data = 2, }"
	"struct A { u16 x; }"
	"struct B { u32 y; u32 z; }"
)


def variant_body(attrs: str = "") -> str:
	return (VARIANT + "struct S { K kind; variant body switch (kind)" + attrs
	        + " { case K.hello: A a; case K.data: B b; } u16 tail; }")


def test_unequal_arms_make_the_variant_bounded() -> None:
	assert axis_of(variant_body(), "S.body", Axis.SIZE) == Value("Bounded", ("2", "8"))


def test_unequal_arms_make_following_members_dynamic() -> None:
	assert axis_of(variant_body(), "S.tail", Axis.OFFSET) == Value("Dynamic")


def test_the_variant_rule_costs_the_arms() -> None:
	"""Section 18.2 wants the padding cost of equalizing, not just the news
	that the arms differ."""
	entry  = entries(variant_body())["S.body"]
	reason = next(w.effect.because for w in entry.blame(Axis.SIZE))

	assert "`a` 2, `b` 8 bytes" in reason
	assert "would cost up to 6 bytes of padding" in reason


def test_the_variant_remedy_names_equalize() -> None:
	entry  = entries(variant_body())["S.body"]
	remedy = next(w.rule.remedy for w in entry.blame(Axis.SIZE))
	assert "[equalize]" in remedy


def test_equalize_pays_the_cost_and_restores_static_offsets() -> None:
	"""Section 17.0's explicit resolution: accept the consequence, or pay it."""
	body = variant_body(" [equalize]")
	assert axis_of(body, "S.body", Axis.SIZE) == Value("Fixed", ("8",))
	assert axis_of(body, "S.tail", Axis.OFFSET) == Value("AbsoluteStatic", ("0x09",))


def test_equal_arms_cost_nothing() -> None:
	body = (VARIANT + "struct S { K kind; variant body switch (kind) "
	        "{ case K.hello: A a; case K.data: A b; } u16 tail; }")
	assert axis_of(body, "S.body", Axis.SIZE) == Value("Fixed", ("2",))
	assert axis_of(body, "S.tail", Axis.OFFSET) == Value("AbsoluteStatic", ("0x03",))


def test_arms_overlay_at_the_same_base() -> None:
	"""Exactly one arm is present, so they share a base rather than following
	one another."""
	found = entries(variant_body())
	assert found["S.body.a"].placement.offset_bits == 8
	assert found["S.body.b"].placement.offset_bits == 8


# -- rows: opaque and indexed -----------------------------------------------


OPAQUE  = "struct S { u16 n; opaque payload [n]; }"
INDEXED = (
	"struct R { u32 id; }"
	"struct T { u16 n; indexed(offset_type = u16, count = n) { R entries[]; } }"
)
INDEXED_FROM_MESSAGE = (
	"struct R { u32 id; }"
	"struct T { u16 n; indexed(offset_type = u16, count = n, base = message)"
	" { R entries[]; } }"
)


def test_opaque_has_no_interior_access() -> None:
	"""Section 9.4: deliberately collapses structural capability in exchange
	for flexibility."""
	assert axis_of(OPAQUE, "S.payload", Axis.ACCESS) == Value("Sequential")
	assert rules_for(OPAQUE, "S.payload", Axis.ACCESS) == ["opaque"]


def test_opaque_is_replaced_whole() -> None:
	assert axis_of(OPAQUE, "S.payload", Axis.MUTATE) == Value("RewriteRequired")


def test_indexed_keeps_random_access() -> None:
	"""The offset table is the whole reason to pay for the construct: element N
	is one indirection away however wide the elements are (section 9.3)."""
	assert axis_of(INDEXED, "T.entries", Axis.ACCESS) == Value("Random")


def test_indexed_addresses_hold_only_while_the_table_does() -> None:
	assert axis_of(INDEXED, "T.entries", Axis.ADDRESS) == Value("FrameStable")
	assert "indexed" in rules_for(INDEXED, "T.entries", Axis.ADDRESS)


def test_the_indexed_remedy_says_insertion_is_not_an_operation() -> None:
	entry  = entries(INDEXED)["T.entries"]
	remedy = next(w.rule.remedy for w in entry.blame(Axis.ADDRESS))
	assert "insertion is not an operation here" in remedy
	assert "element mutation stays in place" in remedy


# -- section 13.5: propagation through a transform --------------------------
#
# Every row below reads the property signature and nothing else. That is the
# decidability rule of 13.3, and it is why phase 12's derived codecs will slot
# in without disturbing any of this: a derived codec arrives as a signature.


def coded(properties: str, body: str = "u32 x;", tail: str = "u16 t;") -> str:
	return (f"codec c {{ {properties} }}"
	        f"struct S {{ coded b(c) {{ {body} }} {tail} }}")


CTR   = "length_preserving; seekable = linear; granularity = byte; invertible;"
CBC   = "length_preserving; granularity = block(16); invertible;"
OPAQUE_CODEC = "length_preserving; not seekable; invertible;"
PERM  = "length_preserving; seekable = permuted; granularity = byte; invertible;"


def test_ctr_mode_keeps_in_place_interior_mutation() -> None:
	"""The row the whole transform design exists to reach."""
	assert axis_of(coded(CTR), "S.b.x", Axis.MUTATE) == Value("InPlaceFixed")
	assert axis_of(coded(CTR), "S.b.x", Axis.OFFSET) == Value("AbsoluteStatic", ("0x00",))


def test_block_granularity_gives_slack_not_fixed() -> None:
	body = coded(CBC)
	assert axis_of(body, "S.b.x", Axis.MUTATE) == Value("InPlaceSlack")
	assert "codec-block-granularity" in rules_for(body, "S.b.x", Axis.MUTATE)


def test_a_non_seekable_codec_rewrites_the_whole_region() -> None:
	body = coded(OPAQUE_CODEC)
	assert axis_of(body, "S.b.x", Axis.MUTATE) == Value("RewriteRequired")
	# Offsets survive even though mutation does not.
	assert axis_of(body, "S.b.x", Axis.OFFSET) == Value("AbsoluteStatic", ("0x00",))


def test_a_permuted_codec_hands_out_no_span() -> None:
	body = coded(PERM)
	assert axis_of(body, "S.b.x", Axis.ADDRESS) == Value("Unstable")
	# Random access survives the permutation; only contiguity does not.
	assert axis_of(body, "S.b.x", Axis.ACCESS) == Value("Random")


def test_a_blockwise_codec_hands_out_no_span() -> None:
	"""`blockwise(16)` mapped as CTR until 26.1065: nothing read it, so a
	field whose bytes sit scattered across its block was a span to hand
	out. Random access survives, as under `permuted`; mutation is the
	granularity's to say."""
	body = coded("length_preserving; seekable = blockwise(16); "
	             "granularity = byte; invertible;")
	assert axis_of(body, "S.b.x", Axis.ADDRESS) == Value("Unstable")
	assert "codec-blockwise" in rules_for(body, "S.b.x", Axis.ADDRESS)
	assert axis_of(body, "S.b.x", Axis.ACCESS) == Value("Random")
	assert axis_of(body, "S.b.x", Axis.MUTATE) != Value("RewriteRequired")


def test_a_non_invertible_codec_makes_the_region_read_only() -> None:
	body = coded("length_preserving; seekable = linear; granularity = byte;")
	assert axis_of(body, "S.b.x", Axis.MUTATE) == Value("Immutable")
	assert "codec-not-invertible" in rules_for(body, "S.b.x", Axis.MUTATE)


def test_a_fixed_expansion_keeps_following_members_static() -> None:
	body = coded("expansion = +4; systematic; seekable = linear; invertible;")
	assert axis_of(body, "S.t", Axis.OFFSET) == Value("AbsoluteStatic", ("0x08",))


def test_an_exact_ratio_keeps_following_members_static() -> None:
	"""Manchester at 2:1 is the counterexample to "all ratios are dynamic",
	and section 13.2 says so outright."""
	body = coded("expansion = ratio_exact(2, 1); seekable = linear; "
	             "granularity = symbol(1); invertible;")
	assert axis_of(body, "S.t", Axis.OFFSET) == Value("AbsoluteStatic", ("0x08",))


def test_a_bounded_ratio_does_not() -> None:
	body = coded("expansion = ratio_bounded(2, 1); granularity = stream; invertible;")
	assert axis_of(body, "S.t", Axis.OFFSET) == Value("Dynamic")


def test_a_bounded_ratio_blames_the_codec_and_not_the_length() -> None:
	"""The row that reports it, because the value alone was already right.

	`Dynamic` is "arithmetic over values already read", and the generic
	dynamic-predecessor row said exactly that about a member nothing can
	place without running the decoder -- offering "move the variable-length
	member after this one" as the remedy, which treats a coded region as an
	ordinary variable member (bbq-predictor, 2026-10-25).
	"""
	body = coded("expansion = ratio_bounded(2, 1); granularity = stream; invertible;")
	assert rules_for(body, "S.t", Axis.OFFSET) == ["coded-predecessor"]
	assert "dynamic-predecessor" not in rules_for(body, "S.t", Axis.ADDRESS)

	# The stage axis is what carries the cost, for the same reason
	# `versioned-member` weakens it: whether these bytes are HERE is not
	# something the frame can compute.
	assert axis_of(body, "S.t", Axis.STAGE) == Value("TransformTime")

	blame = entries(body)["S.t"].blame(Axis.OFFSET)[0]
	assert "`c`'s output" in blame.effect.because
	assert "until" in blame.rule.remedy


UNWALKED = """struct piece { u8 len; u8 body[len]; }
struct S {
	u8 kind;
	u8 n;
	variant body switch (kind) {
		case 1:  piece recs[n];
		default: u8    raw;
	}
	u16 after;
}
"""


def test_a_member_after_a_walked_arm_says_that_it_is_walked_to() -> None:
	"""Every backend walks a run in an arm and places `after` (26.1877). The
	map said nothing did, in the words of a row that is now for records
	nobody can measure; and before that `Random`, which 26.689 named as the
	gap a later schema would hit (26.779).

	And only `after`: the variant's own members are where they always were.
	"""
	assert axis_of(UNWALKED, "S.after", Axis.MUTATE) == Value("InPlaceFixed")
	assert axis_of(UNWALKED, "S.after", Axis.ACCESS) == Value("Sequential")
	assert "walked-predecessor" in rules_for(UNWALKED, "S.after", Axis.ACCESS)
	assert not rules_for(UNWALKED, "S.after", Axis.MUTATE)
	assert "walked-predecessor" \
		not in rules_for(UNWALKED, "S.kind", Axis.ACCESS)


@pytest.mark.parametrize("arm", [
	"piece recs[] while (len != 0);",
	"pt    recs[] while (x != 0) max 4;",
	"piece recs[] until \"\\n\";",
	"pt    recs[] until \"\\n\";",
], ids=["while", "while_fixed", "until", "until_fixed"])
def test_an_arm_run_a_condition_or_terminator_ends_is_walked_too(
		arm: str) -> None:
	"""The row asked `is_counted_run` while `offset_unresolvable` -- what
	the backends and the driver ask -- covers these too since 26.785, so the
	map and the accessors disagreed about `after` (26.788).
	"""
	body = UNWALKED.replace("case 1:  piece recs[n];", f"case 1:  {arm}") \
		.replace("struct S {", "struct pt { u8 x; u8 y; }\nstruct S {")
	assert axis_of(body, "S.after", Axis.MUTATE) == Value("InPlaceFixed")
	assert axis_of(body, "S.after", Axis.ACCESS) == Value("Sequential")


def test_a_member_after_records_nobody_measures_has_no_setter_to_claim(
		) -> None:
	"""What is left of the row: a record whose codec states no length says
	nothing of where the next begins, in an arm as anywhere (26.1382)."""
	body = "codec c { expansion = ratio_bounded(2, 1); seekable = none; }\n" \
		+ UNWALKED.replace("struct piece { u8 len; u8 body[len]; }",
		                   "struct piece { u8 len; coded x(c) { u8 d[len]; } }")
	assert axis_of(body, "S.after", Axis.MUTATE) == Value("Immutable")
	assert axis_of(body, "S.after", Axis.ACCESS) == Value("Sequential")
	assert rules_for(body, "S.after", Axis.MUTATE) \
		== ["unwalked-arm-predecessor"]


def test_a_closed_form_expansion_keeps_the_generic_row() -> None:
	"""The control, and it is the one that separates the two rules.

	An exact ratio over a VARIABLE interior leaves the following member at a
	dynamic offset too -- so a predicate keyed on "the cause is a coded
	region" rather than on the expansion would fire here, and this is where
	the generic remedy is the right one: the bytes before the member really
	do vary with a value already read.
	"""
	body = coded("expansion = ratio_exact(2, 1); seekable = linear; "
	             "granularity = symbol(1); invertible;",
	             body="u8 n; u8 d[n];")
	assert axis_of(body, "S.t", Axis.OFFSET) == Value("Dynamic")
	assert rules_for(body, "S.t", Axis.OFFSET) == ["dynamic-predecessor"]
	assert axis_of(body, "S.t", Axis.STAGE) == Value("CompileTime")


def test_a_delimited_region_is_a_scan_for_what_follows() -> None:
	"""Where a delimited MEMBER had always said so.

	A region's extent is the scan rather than the expansion (section 13.6),
	so reaching anything past it is a search that can fail -- which is the
	`Scanned` claim, and `place_coded` was not making it: the offset came
	back `Dynamic` while the generated accessor called the region's own
	`_span` scan (26.689).
	"""
	body = coded("expansion = ratio_bounded(2, 1); granularity = stream; invertible;",
	             body="u8 content[remaining];", tail='u16 t;')
	body = body.replace("coded b(c) {", 'coded b(c) until "\xC0" {')
	assert axis_of(body, "S.t", Axis.OFFSET) == Value("Scanned")
	assert rules_for(body, "S.t", Axis.OFFSET) == ["scanned-predecessor"]


def test_unbounded_expansion_is_fatal_downstream() -> None:
	"""Section 13.3's second prohibition: no attempt to be clever."""
	body = coded("expansion = unbounded; granularity = stream; invertible;")
	assert axis_of(body, "S.b", Axis.SIZE) == Value("Unbounded")
	assert axis_of(body, "S.t", Axis.OFFSET) == Value("Dynamic")


def test_a_systematic_codec_reads_without_decoding() -> None:
	"""The highest-value property in section 13.2: the data is verbatim at
	computable offsets, so a field can be read with no decode at all."""
	body = coded("expansion = +32; systematic; seekable = linear; invertible;")
	assert axis_of(body, "S.b.x", Axis.STAGE) == Value("CompileTime")
	assert "codec-needs-decode" not in rules_for(body, "S.b.x", Axis.STAGE)


def test_a_non_systematic_codec_gates_the_interior_behind_decoding() -> None:
	body = coded("expansion = ratio_exact(3, 1); seekable = linear; invertible;")
	assert axis_of(body, "S.b.x", Axis.STAGE) == Value("TransformTime")
	assert "codec-needs-decode" in rules_for(body, "S.b.x", Axis.STAGE)


@pytest.mark.parametrize("codec, wanted, rule", [
	# Data verbatim and parity after it: the byte is written, and the parity.
	("expansion = +4; systematic; invertible;", "InPlaceSlack",
	 "codec-recoded-in-place"),
	("expansion = ratio_exact(255, 223); granularity = block(223);"
	 " systematic; invertible;", "InPlaceSlack", "codec-recoded-in-place"),
	# Its own symbols, found by its place.
	("expansion = ratio_exact(2, 1); seekable = linear;"
	 " granularity = symbol(1); invertible;", "InPlaceSlack",
	 "codec-recoded-in-place"),
	# A compressor: another byte in is another length out.
	("expansion = unbounded; granularity = stream; invertible;",
	 "RewriteRequired", "codec-recoded-whole"),
	("expansion = ratio_bounded(2, 1); granularity = stream; invertible;",
	 "RewriteRequired", "codec-recoded-whole"),
	# A fixed length that says nothing of where: chained from the start.
	("expansion = +16; invertible;", "RewriteRequired", "codec-recoded-whole"),
])
def test_what_a_codec_makes_longer_is_not_written_as_plain_bytes(
		codec: str, wanted: str, rule: str) -> None:
	"""`require in_place(b.x)` held inside a compressed region, whose bytes
	are not there to write (26.1960)."""
	body = coded(codec)
	assert axis_of(body, "S.b.x", Axis.MUTATE) == Value(wanted)
	assert rule in rules_for(body, "S.b.x", Axis.MUTATE)


def test_error_propagating_is_advisory_only() -> None:
	"""Section 13.5: reported in the map, no capability effect."""
	plain = coded(CTR)
	noisy = coded(CTR + " error_propagating;")
	for path in ("S.b.x", "S.t"):
		for axis in (Axis.MUTATE, Axis.OFFSET, Axis.ACCESS, Axis.STAGE):
			assert axis_of(plain, path, axis) == axis_of(noisy, path, axis)


# -- rows: delimiter-framed data (section 8.6.1) ----------------------------

DELIMITED = 'struct S { u8 line[] until "\\r\\n"; u8 rest[remaining]; }'


def test_a_delimited_member_is_unbounded_and_shifting() -> None:
	"""Its length is wherever the delimiter turns out to be, which the schema
	does not know and the data does not state."""
	assert axis_of(DELIMITED, "S.line", Axis.SIZE) == Value("Unbounded")
	assert axis_of(DELIMITED, "S.line", Axis.MUTATE) == Value("Shifting")
	assert rules_for(DELIMITED, "S.line", Axis.MUTATE)[0] == "delimited-member"
	# The size comes from the generic row, not from this one. A delimited row
	# claiming Unbounded would have reported a capped scan as unbounded, which
	# contradicts the remedy it names.
	assert rules_for(DELIMITED, "S.line", Axis.SIZE) == ["unbounded-size"]


def test_an_uncapped_scan_costs_on_every_read() -> None:
	"""Reading walks to the delimiter, so the cost of a read depends on the
	data rather than the schema -- which is a property a caller budgeting for
	an embedded target has to know before they choose the format."""
	assert axis_of(DELIMITED, "S.line", Axis.EFFECT) == Value("EffectOnRead")
	assert rules_for(DELIMITED, "S.line", Axis.EFFECT) == ["unbounded-scan"]


@pytest.mark.parametrize(("member", "name"), [
	("variant v switch (k) { case 1: u16 a; default: u8 b; }", "v"),
	("opaque v[k];", "v"),
	("coded v(c) { u16 a; }", "v"),
	("authenticated { u16 a; } tag u8[16];", "authenticated"),
	("authenticated { u16 a; } tag u8[16];", "tag"),
	("pad_to(4);", "<pad>"),
	("reserved u16;", "<reserved0>"),
	("u16 v;", "v"),
	("inner v;", "v"),
	("inner v[2];", "v"),
])
def test_every_kind_of_member_after_a_scan_is_searched_for(
		member: str, name: str) -> None:
	"""Only a field recorded the scan ahead of it, so the map said a variant,
	a region, a tag or a pad there was reached at random, by arithmetic,
	where the accessor scans (26.1745)."""
	body = ("codec c { length_preserving; granularity = byte; invertible;"
	        " deterministic; }\nstruct inner { u16 x; }\n"
	        'struct S { u8 k; u8 line[] until ";"; ' + member + " }")
	assert axis_of(body, f"S.{name}", Axis.OFFSET) == Value("Scanned")
	assert axis_of(body, f"S.{name}", Axis.ACCESS) == Value("Sequential")


AHEAD = """varint_type var { encoding = leb128; max_bits = 32; minimal; }
struct sized { u8 n; u8 x[n]; }
struct texted { u8 line[] until ";"; u8 z; }
struct listed { u8 n; sized runs[n]; }
"""


@pytest.mark.parametrize(("ahead", "offset", "access"), [
	# Stepped over, element by element.
	("sized r[k];",                                  "Dynamic", "Sequential"),
	("sized r[] while (n != 0);",                    "Dynamic", "Sequential"),
	("var r[k];",                                    "Dynamic", "Sequential"),
	("listed r;",                                    "Dynamic", "Sequential"),
	("variant r switch (k) { case 1: listed a; default: u8 b; }",
	 "Dynamic", "Sequential"),
	# Searched for, below the member that is ahead.
	("texted r;",                                    "Scanned", "Sequential"),
	("variant r switch (k) { case 1: texted a; default: u8 b; }",
	 "Scanned", "Sequential"),
	# Lengths already read, which add up.
	("u8 r[k];",                                     "Dynamic", "Random"),
	("sized r;",                                     "Dynamic", "Random"),
	("var r;",                                       "Dynamic", "Random"),
	("variant r[k] switch (k) { case 1: texted a; default: u8 b; }",
	 "Dynamic", "Random"),
	("variant r switch (k) { case 1: sized a; default: u8 b; }",
	 "Dynamic", "Random"),
])
def test_what_is_ahead_decides_how_a_member_is_reached(
		ahead: str, offset: str, access: str) -> None:
	"""A field behind a run of records that say their own lengths was
	`Random`, reached "by arithmetic over values already read", where every
	accessor steps over the run: DNS's `qtype`, behind a name (26.1746)."""
	body = AHEAD + "struct S { u8 k; " + ahead + " u16 after; }"
	assert axis_of(body, "S.after", Axis.OFFSET) == Value(offset)
	assert axis_of(body, "S.after", Axis.ACCESS) == Value(access)


TWICE = """struct pair { u8 a; u8 b; }
struct whole { u8 a; u8 rest[remaining]; }
"""


@pytest.mark.parametrize(("body", "one", "other"), [
	('u8 k skip " ";', b"a", b"  a"),
	("u8 k; variant v switch (k) [equalize] { case 1: u8 p; default: u32 q; }",
	 b"\1p\0\0\0", b"\1p\1\2\3"),
	("u8 k; u8 n; variant v[n] switch (k) { case 1: pair p; default: u32 q; }",
	 b"\1\3ab\0", b"\1\3ab\1"),
	("u8 off; u8 x at off;", b"\2\0x", b"\2\1x"),
	("u8 k; u8 x at 4;", b"k\0\0\0x", b"k\1\2\3x"),
])
def test_a_reading_two_messages_share_is_not_canonical(
		body: str, one: bytes, other: bytes) -> None:
	"""`require canonical` is stated before signing, and held over each of
	these (26.1749). Both messages validate, which is the claim's disproof."""
	text     = TWICE + "struct S { " + body + " }"
	resolved = resolve_text(text)
	image    = load(pack(parse_text(PREAMBLE + text), resolved,
	                     metadata=True)[0])
	shape    = image.struct_names.index("S")
	assert [failed_check(image, acquire(image, held, shape), shape)
	        for held in (one, other)] == [CLEAN, CLEAN]
	assert resolved.structs["S"].vector.get(Axis.CANONICAL) \
		== Value("NonCanonical")


@pytest.mark.parametrize("body", [
	# Every byte is some member's.
	"u8 k; variant v switch (k) [equalize] { case 1: u8 p; default: u8 q; }",
	"u8 k; variant v switch (k) { case 1: u8 p; default: u32 q; }",
	"u8 k; u8 n; variant v[n] switch (k) { case 1: whole p; "
	"case 2: u8 q[remaining]; case 3: u8 r[n]; default: error; }",
	"u8 k; variant v[2] switch (k) { case 1: pair p; default: u16 q; }",
	"u8 k; u8 x at 1;",
	"u8 k; reserved u8;",
])
def test_a_member_that_leaves_nothing_unread_stays_canonical(
		body: str) -> None:
	held = resolve_text(TWICE + "struct S { " + body + " }")
	assert held.structs["S"].vector.get(Axis.CANONICAL) == Value("Canonical")


def test_the_remedies_for_a_walked_run_restore_random_access() -> None:
	"""Both are taken, so that the rule's text is not a guess (26.1746)."""
	list_of = "struct list { sized r[remaining]; }\n"
	for body in ("u8 k; u16 after; sized r[k];",
	             "u8 k; u8 r[k] [holds = list]; u16 after;"):
		assert axis_of(AHEAD + list_of + "struct S { " + body + " }", "S.after",
		               Axis.ACCESS) == Value("Random")


def test_a_capped_scan_does_not() -> None:
	"""`until D max N` is the remedy the row names, so it has to work."""
	capped = 'struct S { u8 line[] until "\\r\\n" max 128; u8 rest[remaining]; }'

	assert axis_of(capped, "S.line", Axis.EFFECT) == Value("Pure")
	assert axis_of(capped, "S.line", Axis.SIZE).base == "Bounded"


def test_a_member_after_a_scan_is_reached_by_searching() -> None:
	"""`Scanned` rather than `Dynamic`: a dynamic offset is arithmetic over
	values already read and cannot fail, and this is a search that can."""
	assert axis_of(DELIMITED, "S.rest", Axis.OFFSET) == Value("Scanned")
	assert axis_of(DELIMITED, "S.rest", Axis.ACCESS) == Value("Sequential")
	assert axis_of(DELIMITED, "S.rest", Axis.ADDRESS) == Value("Unstable")
	assert "scanned-predecessor" in rules_for(DELIMITED, "S.rest", Axis.OFFSET)


def test_the_delimited_member_itself_is_not_past_a_scan() -> None:
	"""Reaching it is still arithmetic; only what follows it is a search.
	Setting the cause before the placement blamed the member for its own
	delimiter."""
	assert axis_of(DELIMITED, "S.line", Axis.OFFSET) == Value("AbsoluteStatic", ("0x00",))


def test_a_relaxed_delimiter_costs_canonicity() -> None:
	"""A quoted delimiter is inert, so the same value has more than one
	spelling -- which is the trade `[quoted]` buys and has to be stated."""
	relaxed = 'struct S { u8 field[] until "," [quoted = "\\""]; u8 rest[remaining]; }'

	assert axis_of(relaxed, "S.field", Axis.CANONICAL) == Value("NonCanonical")
	assert rules_for(relaxed, "S.field", Axis.CANONICAL) == ["relaxed-delimiter"]


def test_a_bare_delimiter_stays_canonical() -> None:
	"""Without a relaxation the content may not contain the delimiter at all,
	so exactly one byte sequence encodes a given value. That exclusion is the
	thing `validate` checks, and it is what makes the round trip total."""
	assert axis_of(DELIMITED, "S.line", Axis.CANONICAL) == Value("Canonical")


def test_a_padded_text_number_is_canonical() -> None:
	"""`007` is not a second spelling of `7` in a three-digit field -- it is
	the only one, because `7` alone does not fit and the parse refuses a
	space. The padding is forced rather than optional, which is the whole
	difference from a delimited number."""
	body = "struct S { decimal u16 code[3]; u8 rest[remaining]; }"

	assert axis_of(body, "S.code", Axis.CANONICAL) == Value("Canonical")


def test_a_delimited_text_number_is_not() -> None:
	"""The half that keeps the other honest: there the padding is optional,
	so a value has more than one spelling."""
	body = 'struct S { decimal u16 code until "\\r\\n"; u8 rest[remaining]; }'

	assert axis_of(body, "S.code", Axis.CANONICAL) == Value("NonCanonical")


def test_a_number_whose_digits_may_stop_short_is_not() -> None:
	"""`[padded]` gives one value three spellings in a field of eight:
	`0000644` and a NUL, `644` and five NULs, and `00000644` (26.948)."""
	body = "struct S { octal u32 mode[8] [padded]; u8 rest[remaining]; }"

	assert rules_for(body, "S.mode", Axis.CANONICAL) == ["padded-text-number"]


def test_a_number_of_as_many_bytes_as_are_said() -> None:
	"""`00 05` and `05` are one value (26.1983). Assembled, and never digits
	that are none, so not `TextConverted`; and a width a field says leaves no
	place at which it could be written over."""
	body = "struct S { u8 n; number u32 v[n]; u8 rest[remaining]; }"

	assert axis_of(body, "S.v", Axis.REPR) == Value("ValueConverted")
	assert "sized-number" in rules_for(body, "S.v", Axis.REPR)
	assert rules_for(body, "S.v", Axis.CANONICAL) \
		== ["non-minimal-sized-number"]
	assert axis_of(body.replace("];", "] [minimal];", 1), "S.v",
	               Axis.CANONICAL) == Value("Canonical")


# -- the spec table and the rows that run (section 11.3) --------------------

SPEC = ROOT / "project.md"


def spec_rows() -> dict[str, tuple[str, str]]:
	"""Every `| `rule` | construct | effect |` line in section 11.3."""
	text    = SPEC.read_text(encoding="utf-8")
	section = text[text.index("### 11.3 Propagation rules"):
	               text.index("**The critical rule, stated once:**")]

	found = {}
	for line in section.splitlines():
		if not line.startswith("| `"):
			continue
		cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
		name, construct, effect = (cell.strip() for cell in cells)
		found[name.strip("`")] = (construct, effect)
	return found


def test_the_spec_table_matches_the_rows() -> None:
	"""Section 11.3 says it is normative, so it has to be true.

	It was hand-maintained and fell about twenty rows behind -- every text
	protocol rule, every codec rule, and the two added this year -- all of them
	things the compiler was already doing and the specification did not
	mention. A normative table nobody checks is a comment with a promise on it.
	"""
	listed = spec_rows()

	assert set(listed) == {row.rule.name for row in TABLE}

	for row in TABLE:
		construct, effect = listed[row.rule.name]
		assert construct == row.rule.construct, row.rule.name

		expected = ", ".join(f"`{one.axis.value} := {one.value.render()}`"
		                     for one in row.rule.effects)
		assert effect == (expected or "computed from the construct"), \
			row.rule.name


def test_an_index_measured_from_the_region_keeps_a_frame_stable_address() -> None:
	"""The default, and the reason it is the default: an offset that cannot
	name a byte outside the region is bounded by the region's own extent, so
	the check at the boundary covers it (decision 0024)."""
	assert axis_of(INDEXED, "T.entries", Axis.ADDRESS) == Value("FrameStable")


def test_an_index_measured_from_a_member_stays_frame_stable() -> None:
	"""A member base reaches outside the *region* and not outside the frame, so
	the check at the frame boundary still covers it. `example/sqlite` is what
	made the distinction concrete: a cell pointer is measured from the start of
	the page, which is a member of the page."""
	body = ("struct R { u32 id; }"
	        "struct T { u32 head; u16 n;"
	        " indexed(offset_type = u16, count = n, base = head)"
	        " { R entries[]; } }")

	assert axis_of(body, "T.entries", Axis.ADDRESS) == Value("FrameStable")


def test_an_index_measured_from_the_message_is_unstable() -> None:
	"""Section 9.8 makes this argument for `at expr`, and an index table is the
	same shape with a table in front of it: nothing about the region says an
	element is inside it."""
	assert axis_of(INDEXED_FROM_MESSAGE, "T.entries", Axis.ADDRESS) \
		== Value("Unstable")


def test_the_weaker_address_is_blamed_on_the_base() -> None:
	"""Both rows apply -- the construct's and the base's -- and the one a
	reader needs is the one naming what to change."""
	named = rules_for(INDEXED_FROM_MESSAGE, "T.entries", Axis.ADDRESS)

	assert "indexed-outside-the-region" in named


# -- the file target (0047) -------------------------------------------------


FILE_PREAMBLE   = "target file;\nendian big;\nbit_order msb_first;\n"
APPEND_PREAMBLE = "target file append;\nendian big;\nbit_order msb_first;\n"
BUFFER_PREAMBLE = "target buffer;\nendian big;\nbit_order msb_first;\n"

ON_A_FILE = "struct s { u16 n [max = 8]; u8 body[n]; u32 seq; }\n"


def test_a_store_to_a_file_is_not_a_pure_store() -> None:
	"""The one assumption `target file` carries that cannot be said otherwise.

	Measured before it was built: `effect` was `Pure` on all 130 members of
	the seven file-format examples and all 209 of the five wire ones, and
	tree-wide the only 26 exceptions were the `mmio` register example. Outside
	a register nothing in situ had ever had an effect (0047).
	"""
	assert axis_of(ON_A_FILE, "s.seq", Axis.EFFECT, FILE_PREAMBLE) \
		== Value("EffectOnWrite")
	assert "file-durable-write" in rules_for(ON_A_FILE, "s.seq", Axis.EFFECT,
	                                        FILE_PREAMBLE)

	# The control, and the reason the row is keyed on the target rather than
	# on anything about the member: the same member in a buffer is a pure
	# store.
	assert axis_of(ON_A_FILE, "s.seq", Axis.EFFECT, BUFFER_PREAMBLE) \
		== Value("Pure")


def test_the_medium_decides_durability_not_the_member() -> None:
	"""0047 says "every writable member", and the row fires for every member.

	`Immutable` is reached by four separate rows -- a derived field, a
	non-invertible codec, a tag, a read-only register -- and a row cannot see
	an axis another row is deciding. It does not need to: a store to a mapped
	file outlives the process whatever the schema lets anyone store, and
	whether there is a store at all is what `mutate` says. The two axes are
	independent by design, which is the separation 14.2 already makes between
	mutation being possible and its invalidating a tag.
	"""
	covered = ("struct s {\n"
	           "\tauthenticated summed {\n"
	           "\t\tu16 a;\n"
	           "\t\tchecksum u8 sum[2] covers(summed) [self_as = 0];\n"
	           "\t}\n"
	           "}\n")
	found = entries(covered, FILE_PREAMBLE)

	# The tag is Immutable and still reports the medium's effect.
	assert found["s.sum"].vector.get(Axis.MUTATE) == Value("Immutable")
	assert found["s.sum"].vector.get(Axis.EFFECT) == Value("EffectOnWrite")


def test_append_unsettles_every_address() -> None:
	"""A resize may move the mapping, so no pointer into it survives one.

	Written rather than implied: it flips 117 of the 130 addresses in the
	measured file-format examples, and exactly one of the seven has an extent
	that needs it.
	"""
	assert axis_of(ON_A_FILE, "s.n", Axis.ADDRESS, APPEND_PREAMBLE) \
		== Value("Unstable")
	assert "file-append" in rules_for(ON_A_FILE, "s.n", Axis.ADDRESS,
	                                  APPEND_PREAMBLE)

	# Without it the addresses are whatever the layout makes them, which for
	# a member before the variable one is stable.
	assert axis_of(ON_A_FILE, "s.n", Axis.ADDRESS, FILE_PREAMBLE) \
		== Value("Stable")


# -- advice that can be taken (26.189) --------------------------------------


def remedy_for(body: str, path: str, axis: Axis,
		preamble: str = PREAMBLE) -> str:
	found = entries(body, preamble)[path].blame(axis)
	return " ".join(w.rule.remedy for w in found)


def test_the_unbounded_remedy_names_the_construct_that_applies() -> None:
	"""It fires on five shapes and described one of them.

	Across the tree `unbounded-size` fires 49 times: 19 delimited scans, 18
	`[remaining]` members, 10 aggregates inheriting the unboundedness from
	something inside, one `while` run -- and **one** member actually driven
	by a length field, which is the only case "give the driving length field
	a `[max = N]`" fitted.

	For a delimited member the compiler refuses that advice in as many
	words, which is the sharpest form of advice that cannot be taken.
	"""
	said = remedy_for('struct s { u8 v; u8 line[] until "\\r\\n"; }',
	                  "s.line", Axis.SIZE)
	assert "after `until`" in said, said

	# Why the old text was wrong, pinned rather than described: the literal
	# advice does not parse.
	with pytest.raises(SituError) as refused:
		parse_text(PREAMBLE + "struct s { u8 rest[remaining] [max = 128]; }")
	assert "`[max]` means nothing here" in refused.value.diagnostic.render()


def test_preserve_excludes_bits_rather_than_carrying_them() -> None:
	"""The remedy said `[preserve]` carries the bits through "without
	accepting them as free". It does neither.

	`[preserve]` and `[unknown]` generate byte-identical code and neither
	emits a constraint check; only `[must_be_zero]` does. What `[preserve]`
	does is exclude the bits from canonical comparison -- a claim about what
	a rewriter owes, not something the generated code performs -- so the old
	wording was a promise 14.5 forbids a schema to make.
	"""
	said = remedy_for("struct s { reserved u8 [unknown]; u8 a; }",
	                  "s.<reserved0>", Axis.CANONICAL)
	assert "carry the bits through" not in said, said
	assert "excludes the bits from canonical comparison" in said, said
	assert "the caller's to honour" in said, said

	# And the axis behaviour the wording now describes.
	assert axis_of("struct s { reserved u8 [unknown]; u8 a; }",
	               "s.<reserved0>", Axis.CANONICAL) == Value("NonCanonical")
	assert axis_of("struct s { reserved u8 [preserve]; u8 a; }",
	               "s.<reserved0>", Axis.CANONICAL) == Value("Canonical")
