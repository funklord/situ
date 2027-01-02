"""The C backend (project.md sections 20.1, 20.2, 26.4).

Two kinds of test here. The structural ones assert what the generator emits;
the compile ones actually build it, because generated code that reads well and
does not compile is worth nothing. Both matter, and the second kind is what
catches a -Wconversion regression.
"""

from __future__ import annotations

import re
import sys
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest

from situc.cli import analyse
from situc.codegen.c import frame as frame_c, generate
from situc.codegen.cpp import generate as generate_cpp
from situc.codegen.python import generate as generate_py
from situc.codegen.rust import generate as generate_rs
from situc.diagnostics import Source, SituError
from situc.layout import solve
from situc.parser import parse, parse_text
from situc.resolve import resolve
from situc.traverse import obligations

from every_schema import ROOT, SCHEMAS, ids, load_schema

RUNTIME  = ROOT / "runtime" / "c"

PREAMBLE = "endian big;\nbit_order msb_first;\n"

WARNINGS = [
	"-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
	"-Wconversion", "-Wsign-conversion",
]

HOST_CC  = shutil.which("gcc") or shutil.which("cc")
CROSS_CC = shutil.which("aarch64-linux-gnu-gcc")
OBJDUMP  = shutil.which("objdump")
NM       = shutil.which("nm")


def emit(body: str, preamble: str = PREAMBLE, name: str = "unit") -> tuple[str, str]:
	schema   = parse_text(preamble + body)
	resolved = resolve(schema, solve(schema))
	generated = generate(schema, resolved, name)
	return generated.header, generated.source


def compile_generated(tmp_path: Path, body: str, preamble: str = PREAMBLE,
		compiler: str | None = None, extra: str = "",
		optimisation: str | None = None) -> None:
	"""Write the generated pair plus an optional probe and compile them."""
	header, source = emit(body, preamble)
	(tmp_path / "unit.h").write_text(header, encoding="ascii")
	(tmp_path / "unit.c").write_text(source, encoding="ascii")

	sources = [str(tmp_path / "unit.c")]
	if extra:
		(tmp_path / "probe.c").write_text(extra, encoding="ascii")
		sources.append(str(tmp_path / "probe.c"))

	flags = WARNINGS if optimisation is None else \
	        [f if not f.startswith("-O") else optimisation for f in WARNINGS]
	command = [compiler or HOST_CC or "cc", *flags,
	           f"-I{RUNTIME}", f"-I{tmp_path}", "-c", *sources]
	result = subprocess.run(command, cwd=tmp_path, capture_output=True, text=True)
	assert result.returncode == 0, result.stderr


# A checksum whose coverage has no single byte range. Two shapes reach it,
# and neither had ever been generated: a gap between covered regions, and a
# region that does not end on a byte (26.367).
SUMMED  = ("codec ic { kernel = ones_complement(width = 16); }\n"
           "impl ic derived;\n")
GAPPED  = ("struct S {\n"
           "\tauthenticated one { u8 a; }\n"
           "\tu8 gap;\n"
           "\tauthenticated two { u8 b; }\n"
           "\tchecksum u8 c[2] covers(one, two) is ic;\n}\n")
STRADDLED = ("struct S [allow_straddle] {\n"
             "\tauthenticated body { u7 a; u4 b; }\n"
             "\treserved u5 [must_be_zero];\n"
             "\tchecksum u8 c[2] covers(body) is ic;\n}\n")


@pytest.mark.parametrize("name",
                         ["view", "preview", "viewport", "overview", "i"],
                         ids=lambda n: n)
def test_a_member_whose_name_contains_view_declares_no_unused_local(
		name: str, tmp_path: Path) -> None:
	"""`required` declares `situ_view_t view;` only where a step reads one,
	and it decided that with a bare substring test over the rendered steps.

	Each step carries `/* s.<name>: ... */`, so the test answered about the
	schema's names as well as the code: a member called `view`, `preview`,
	`viewport`, `overview` or `reviewer` made it true with nothing reading
	the local, which is *"variable `view` set but not used"* and an error
	under this project's flags. Four of the five contain `view` without
	being it, so a word boundary would not have been enough -- the name is
	in a COMMENT, and the fix is to strip them.

	The Rust sibling has stripped comments since it was written, because
	`Dirty` appears in a doc comment there and `unused_imports` is an error
	under `-D warnings`. `i` is the control (26.702).
	"""
	compile_generated(tmp_path,
	                  f"struct s {{ parameter u8 blk [stream];"
	                  f" u8 {name}[blk]; u16 tail; }}")


def test_a_one_byte_checksum_reads_the_byte_rather_than_a_word(
		tmp_path: Path) -> None:
	"""`check` reads the stored sum with `situ_get_be<width * 8>`, and at one
	byte that spells `situ_get_be8`, which the runtime does not have and
	never will: a single byte has no byte order. The index read and the
	length read beside it already say so; this was the third site and the
	only one no schema reached, because nothing in the tree had a one-byte
	checksum until CRC-7 arrived (26.370)."""
	# A crc8 rather than the crc7 this was written with: 26.677 refuses a
	# check field wider than its code, and the subject here is a field that
	# is ONE BYTE, which an eight-bit code gives honestly.
	body = ("codec crc8 { kernel = polynomial(width = 8, poly = 0x07); }\n"
	        "impl crc8 derived;\n"
	        "struct S {\n"
	        "\tauthenticated body { u8 a; u8 b; }\n"
	        "\tchecksum u8 c[1] covers(body) is crc8;\n}\n")
	compile_generated(tmp_path, body)

	header, _ = emit(body)
	assert "situ_get_be8" not in header
	assert "situ_base(view)[crc_at]" in header


def test_a_coverage_with_no_single_range_emits_no_codec_helpers(
		tmp_path: Path) -> None:
	"""`compute` and `check` read the span through `_covered`, so neither can
	be emitted where that helper was not -- and C emitted them anyway, so the
	header called a function nothing defined. It did not compile, and nothing
	saw it: no schema in the tree covers two regions with a gap AND names a
	codec, and the other three backends withhold the whole tag section.

	Compiled rather than matched, because the defect was a missing definition
	and a grep for the call site finds it in both the broken and the fixed
	header."""
	compile_generated(tmp_path, GAPPED, preamble=PREAMBLE + SUMMED)

	header, _ = emit(GAPPED, preamble=PREAMBLE + SUMMED)
	assert "_covered(" not in header
	assert "No ic helpers for `c`" in header


def test_a_coverage_that_ends_inside_a_byte_has_no_byte_range(
		tmp_path: Path) -> None:
	"""An eleven-bit authenticated region came back as `start = 0, end = 1`:
	`offset_bytes + size_bits // 8` truncates, so three bits of it were never
	handed to the algorithm. That is worse than the refusal, because it
	compiles and every differential agrees -- the generator wrote both sides.

	The reason is pinned as well as the refusal. A comment naming the wrong
	one of two causes sends a reader to check something that is not the
	fault (26.366)."""
	compile_generated(tmp_path, STRADDLED, preamble=PREAMBLE + SUMMED)

	header, _ = emit(STRADDLED, preamble=PREAMBLE + SUMMED)
	assert "_covered(" not in header
	assert "it ends inside a byte" in header
	assert "not contiguous" not in header


# -- structure --------------------------------------------------------------


def test_header_has_an_include_guard() -> None:
	header, _ = emit("struct S { u8 a; }")
	assert "#ifndef SITU_UNIT_H" in header
	assert header.rstrip().endswith("#endif /* SITU_UNIT_H */")


def test_validate_names_the_member_that_refused() -> None:
	"""0051's identity, at the granularity C can give it (26.232).

	`validate` keeps its signature and becomes a wrapper, so every existing
	caller is untouched; `check` is the same walk with somewhere to put the
	answer. `NULL` asks for the verdict alone, which is what makes the
	identity cost nothing to a caller that does not want it.

	The ids are macros rather than strings: the name is the contract and a
	`switch` on it costs no bytes, which is the split 0051 takes from the
	`_SCALE` macros for fixed point.
	"""
	header, source = emit("struct S { u8 a [max = 3]; u8 b [must_eq = 7]; }")

	assert "#define SITU_S_A_CHECK 0u" in header
	assert "#define SITU_S_B_CHECK 1u" in header
	assert "situ_err_t situ_S_check(situ_view_t view, uint32_t *which);" in header

	# The verdict path is one walk, not two: `validate` delegates.
	assert "return situ_S_check(view, NULL);" in source
	# And each refusal records the member before it leaves.
	assert "*which = SITU_S_A_CHECK;" in source
	assert "*which = SITU_S_B_CHECK;" in source


def test_a_struct_with_nothing_to_check_gains_no_ids() -> None:
	"""An id nothing can report would mean "did not happen" and "has no
	name" at once, which is 154. A struct that states no constraint gets
	`validate` and no `check`."""
	header, _ = emit("struct S { u8 a; u8 b; }")

	assert "situ_err_t situ_S_validate(situ_view_t view);" in header
	assert "_CHECK " not in header


@pytest.mark.skipif(HOST_CC is None, reason="no host compiler")
def test_the_identity_walk_compiles(tmp_path: Path) -> None:
	"""Under the project's own flags, which is where an unused `sink` or a
	macro that is not an integer constant would show."""
	compile_generated(tmp_path,
	         "struct S { u8 a [max = 3]; u16 b [must_eq = 7]; }",
	         extra="""
#include "unit.h"
unsigned probe(situ_view_t view)
{
	uint32_t which = 0;
	(void)situ_S_check(view, &which);
	(void)situ_S_check(view, NULL);
	return which == SITU_S_A_CHECK ? 1u : 0u;
}
""")


@pytest.mark.skipif(HOST_CC is None, reason="no host compiler")
def test_the_identity_is_written_on_a_clean_walk_too(tmp_path: Path) -> None:
	"""`*which` is set on entry, so a clean walk leaves the no-check sentinel
	rather than the caller's own value.

	Worth running rather than reading: the header used to say "unchanged
	otherwise", which is what a caller would reasonably build on -- seed
	`which` with something of your own and read it back after an OK. The
	code had always written the sentinel. Nothing compared the two until
	this test, because every existing one asked what happens on a refusal.
	"""
	header, source = emit("struct S { u8 a [max = 3]; }")
	(tmp_path / "unit.h").write_text(header, encoding="ascii")
	(tmp_path / "unit.c").write_text(source, encoding="ascii")
	(tmp_path / "probe.c").write_text("""
#include <string.h>
#include "unit.h"

int main(void)
{
	uint8_t     raw[4];
	situ_msg_t  msg;
	situ_view_t view;
	uint32_t    which;

	memset(raw, 0, sizeof raw);
	situ_msg_init(&msg, raw, sizeof raw);
	if (situ_S_view(&msg, 0, &view) != SITU_OK)              return 1;

	/* Clean: the verdict is OK and the identity is the sentinel, not the
	 * 0xabcd this caller put there. */
	which = 0xabcdu;
	if (situ_S_check(view, &which) != SITU_OK)               return 2;
	if (which != 0xFFFFFFFFu)                                return 3;

	/* Refusing: the identity is the member's id. */
	raw[0] = 9;
	which = 0xabcdu;
	if (situ_S_check(view, &which) == SITU_OK)               return 4;
	if (which != SITU_S_A_CHECK)                             return 5;
	return 0;
}
""", encoding="ascii")

	binary = tmp_path / "probe"
	built = subprocess.run(
		[HOST_CC or "cc", *WARNINGS, f"-I{RUNTIME}", f"-I{tmp_path}",
		 str(tmp_path / "probe.c"), str(tmp_path / "unit.c"),
		 str(RUNTIME / "situ.c"), "-o", str(binary)],
		capture_output=True, text=True)
	assert built.returncode == 0, built.stderr
	assert subprocess.run([str(binary)]).returncode == 0


def test_size_constants_are_emitted() -> None:
	"""So callers can size static buffers without running the compiler."""
	header, _ = emit("struct S { u8 a; u32 b; }")
	assert "#define SITU_S_SIZE_FIXED 5u" in header
	assert "#define SITU_S_SIZE_MIN   5u" in header
	assert "#define SITU_S_SIZE_MAX   5u" in header


def test_accessors_are_static_inline() -> None:
	"""Section 20.2: field access must compile to base + K."""
	header, _ = emit("struct S { u32 a; }")
	assert "static inline uint32_t situ_S_a_get(situ_view_t view)" in header
	assert "static inline void situ_S_a_set(situ_view_t view, uint32_t value)" in header


def test_big_endian_field_goes_through_the_swap_helper() -> None:
	header, _ = emit("struct S { u32 a; }")
	assert "situ_get_be32(situ_base(view) + 0u)" in header
	assert "situ_put_be32(situ_base(view) + 0u" in header


def test_little_endian_field_uses_the_other_helper() -> None:
	header, _ = emit("struct S { u32 a; }", preamble="endian little;\n")
	assert "situ_get_le32(situ_base(view) + 0u)" in header


def test_converted_field_gets_no_pointer_accessor() -> None:
	"""A pointer into a byte-swapped field is a bug waiting to happen, so none
	is offered (section 20.2)."""
	header, _ = emit("struct S { u32 a; }")
	assert "situ_S_a_get" in header
	assert "situ_S_a_ptr" not in header


def test_memory_identical_field_gets_a_pointer_accessor() -> None:
	header, _ = emit("struct S { u8 a; }")
	assert "situ_S_a_ptr" in header


def test_byte_array_gets_a_pointer_and_a_count() -> None:
	header, _ = emit("struct S { u8 mac[6]; }")
	assert "#define SITU_S_MAC_COUNT 6u" in header
	assert "static inline uint8_t *situ_S_mac_ptr(situ_view_t view)" in header


def test_converted_array_gets_an_indexed_getter_not_a_pointer() -> None:
	header, _ = emit("struct S { u32 xs[4]; }")
	assert "situ_S_xs_get(situ_view_t view, uint32_t index)" in header
	assert "situ_S_xs_ptr" not in header


def test_bit_field_goes_through_the_bit_helpers() -> None:
	header, _ = emit("struct S { u3 a; u5 b; }")
	assert "situ_bits_get_msb(situ_base(view), 0u, 3u)" in header
	assert "situ_bits_set_msb(situ_base(view), 0u, 3u" in header


def test_bit_order_selects_the_helper() -> None:
	header, _ = emit("struct S { u3 a; u5 b; }",
	                 preamble="endian big;\nbit_order lsb_first;\n")
	assert "situ_bits_get_lsb" in header


@pytest.mark.skipif(HOST_CC is None or NM is None,
                    reason="no host compiler or nm")
def test_a_bit_field_read_leaves_no_call_behind_at_minus_os(tmp_path: Path) -> None:
	"""The helpers exist to fold, and `static inline` does not make them.

	Every generated bit-field read passes a literal offset and width, and the
	helper collapses to two loads and a mask once those are constants. At -Os
	-- which is what these projects build with -- gcc stops inlining it once a
	function holds enough of them: one out-of-line copy is emitted, the
	constants arrive in registers, the byte-at-a-time loop survives, and each
	read becomes a call into a run-time loop. Measured on IPv4's seven bit
	fields at -Os before the fix: 252 bytes of .text against 77 for the same
	reads by hand, and 78 after it.

	**Sixteen fields, because four is under the threshold and passes either
	way.** The first draft of this test read four and stayed green with the
	attribute reverted -- a fixture that named the hazard and could not reach
	it. gcc declines at six here, so sixteen is chosen to sit well clear of a
	heuristic that is nobody's contract. A compiler that inlines all sixteen
	regardless makes this pass without discriminating, which is the honest
	limit of asserting on generated code: it is a control on gcc and a
	property everywhere.

	The assertion is on the symbol rather than on a byte count, which is a
	property of the compiler. A surviving call is exactly the defect; a size
	threshold would be a different claim in a different compiler's units.
	"""
	count  = 16
	fields = " ".join(f"u3 f{i};" for i in range(count))
	reads  = " + ".join(f"(uint32_t)situ_S_f{i}_get(view)" for i in range(count))
	probe  = ("#include \"unit.h\"\n"
	          "uint32_t probe(const uint8_t *p, uint32_t len)\n"
	          "{\n"
	          "\tsitu_view_t view = { (uint8_t *)(uintptr_t)p, len, 1u, NULL };\n"
	          f"\treturn {reads};\n"
	          "}\n")
	compile_generated(tmp_path, "struct S [allow_straddle] { " + fields + " }",
	                  extra=probe, optimisation="-Os")

	symbols = subprocess.run([NM or "nm", str(tmp_path / "probe.o")],
	                         capture_output=True, text=True, check=True).stdout
	assert "situ_bits_get_msb" not in symbols, symbols


def test_enum_field_exposes_its_typedef() -> None:
	"""The backing type is mandatory so the layout is fixed, not so that
	callers have to remember which width it was."""
	header, _ = emit("enum E : u8 { a = 1, } struct S { E kind; }")
	assert "typedef enum situ_E {" in header
	assert "SITU_E_A = 1," in header
	assert "static inline situ_E_t situ_S_kind_get(situ_view_t view)" in header


def test_nested_struct_gets_a_sub_view() -> None:
	header, _ = emit("struct Inner { u16 x; } struct S { u8 a; Inner i; }")
	assert "situ_S_i_view(situ_view_t view, situ_view_t *out)" in header
	assert "situ_view_sub(view, 1u, SITU_INNER_SIZE_FIXED, out)" in header


def test_nested_members_are_not_duplicated_in_the_parent() -> None:
	header, _ = emit("struct Inner { u16 x; } struct S { Inner i; }")
	assert header.count("situ_Inner_x_get") == 1
	assert "situ_S_i_x_get" not in header


def test_reserved_regions_get_no_accessor() -> None:
	header, _ = emit("struct S { u3 a; reserved u5; }")
	assert "reserved, no accessor" in header
	assert "reserved0_get" not in header


def test_reserved_note_appears_once_for_a_nested_region() -> None:
	header, _ = emit("struct Inner { u3 a; reserved u5; } struct S { Inner i; }")
	assert header.count("reserved, no accessor") == 1


def test_field_comment_carries_the_capability_vector() -> None:
	"""The header is where a user looks; the map should not be the only copy."""
	header, _ = emit("struct S { u8 pad; u32 a; }")
	assert "repr=ValueConverted" in header
	assert "atomic=NonAtomic" in header


# -- validation -------------------------------------------------------------


def test_must_eq_becomes_a_check() -> None:
	_, source = emit("struct S { u8 v [must_eq = 1]; }")
	assert "if (situ_S_v_get(view) != 1) {" in source
	assert "return SITU_ERR_CONSTRAINT;" in source


def test_max_and_min_become_checks() -> None:
	_, source = emit("struct S { u16 a [max = 1500]; u16 b [min = 4]; }")
	assert "situ_S_a_get(view) > 1500" in source
	assert "situ_S_b_get(view) < 4" in source


def test_reserved_must_be_zero_is_checked() -> None:
	_, source = emit("struct S { u3 a; reserved u5 [must_be_zero]; }")
	assert "!= 0" in source


def test_reserved_defaults_to_must_be_zero() -> None:
	"""Section 8.8: every ignored bit is a malleability surface."""
	_, source = emit("struct S { u3 a; reserved u5; }")
	assert "must_be_zero" in source


def test_reserved_preserve_is_not_checked() -> None:
	_, source = emit("struct S { u3 a; reserved u5 [preserve]; }")
	assert "SITU_ERR_CONSTRAINT" not in source


def test_a_struct_with_no_constraints_still_validates() -> None:
	_, source = emit("struct S { u8 a; }")
	assert "situ_err_t situ_S_validate(situ_view_t view)" in source
	assert "(void)view;" in source


# -- compilation ------------------------------------------------------------


@pytest.mark.skipif(HOST_CC is None, reason="no host compiler")
@pytest.mark.parametrize("body", [
	"struct S { u8 a; }",
	"struct S { u16 a; u32 b; u64 c; }",
	"struct S { i8 a; i16 b; i32 c; i64 d; }",
	"struct S { u3 a; u5 b; }",
	"struct S [allow_straddle] { u3 a; u13 b; }",
	"struct S { u24 a; u48 b; }",
	"struct S { u8 mac[6]; u32 xs[4]; }",
	"struct S { f32 a; f64 b; }",
	"enum E : u8 { a = 1, } struct S { E kind; }",
	"enum E : u4 { a = 1, } struct S { E kind; u4 rest; }",
	"struct Inner { u16 x; } struct S { u8 a; Inner i; }",
	"struct S { u8 v [must_eq = 1]; u16 n [max = 1500]; }",
	"struct S { u3 a; reserved u5 [must_be_zero]; }",
])
def test_generated_code_compiles_warning_clean(tmp_path: Path, body: str) -> None:
	compile_generated(tmp_path, body)


@pytest.mark.skipif(HOST_CC is None, reason="no host compiler")
def test_little_endian_schema_compiles(tmp_path: Path) -> None:
	compile_generated(tmp_path, "struct S { u32 a; u16 b; }",
	                  preamble="endian little;\n")


@pytest.mark.skipif(HOST_CC is None, reason="no host compiler")
def test_lsb_first_schema_compiles(tmp_path: Path) -> None:
	compile_generated(tmp_path, "struct S { u3 a; u5 b; }",
	                  preamble="endian big;\nbit_order lsb_first;\n")


@pytest.mark.skipif(CROSS_CC is None, reason="no aarch64 cross compiler")
def test_generated_code_compiles_for_aarch64(tmp_path: Path) -> None:
	"""Section 24 requires the generated code to build clean for a Cortex-A55.

	This is the compile-only half of decision 0004: the -Wconversion findings
	that differ between the two targets are compile-time findings, and
	compiling is enough to surface them.
	"""
	compile_generated(tmp_path, "struct S { u16 a; u32 b; u3 c; u5 d; u8 e[6]; }",
	                  compiler=CROSS_CC)


@pytest.mark.skipif(HOST_CC is None, reason="no host compiler")
@pytest.mark.parametrize("path", SCHEMAS, ids=ids(SCHEMAS))
def test_every_refusal_in_check_names_the_member_that_refused(
		path: Path) -> None:
	"""`check(view, &which)` must set `*which` before every refusal.

	Its header says `*which` is one of the ids "on a refusal and 0xFFFFFFFF
	when nothing refused". A digit check propagates the accessor's status --
	`return e;` rather than a `SITU_ERR_` constant -- and `_REFUSES` did not
	recognise that as a refusal, so the member was grouped as refusing
	nothing, got no CHECK id, and `check()` returned refused while leaving
	`*which` at the sentinel meaning "nothing refused". One call's two
	outputs contradicting each other, and the member identity 0051 asks for
	lost in exactly the case a caller most wants it: cpio's header carries
	thirteen such fields and named none of them.

	Asserted over the whole corpus rather than over cpio, because the cell
	that matters is "a refusal shape nobody has thought of yet" -- a new one
	arrives as a failure here rather than as a silent 0xFFFFFFFF.
	"""
	source, resolved, _ = analyse(path)
	text = generate(parse(source), resolved, "unit").source

	for body in re.findall(
			r"situ_err_t situ_\w+_check\(situ_view_t view, uint32_t \*which\)"
			r"\n\{(.*?)\n\}", text, re.S):
		lines = body.splitlines()
		for at, line in enumerate(lines):
			if not re.match(r"\s*return (?:SITU_ERR_\w+|e);\s*$", line):
				continue
			assert at and "*which = " in lines[at - 1], (
				f"{path.name}: a refusal that does not name its member:\n"
				+ "\n".join(lines[max(0, at - 4):at + 1]))


@pytest.mark.parametrize("materialize", [False, True],
                         ids=["plain", "materialized"])
@pytest.mark.parametrize("path", SCHEMAS, ids=ids(SCHEMAS))
def test_every_schema_generates_and_compiles(path: Path, materialize: bool,
		tmp_path: Path) -> None:
	"""Every schema in the repository, not every example, in both modes.

	**Both modes, and this is the third backend to get it.** 26.699
	parametrised the C++ and Rust sweeps on `--materialize` and left this
	one reading the plain mode, because the C corpus is compiled through
	the Makefile and `grep -n materialize Makefile` is empty. In the mode
	that left unguarded, `edges.situ` -- a committed schema -- did not
	compile at all: the offset cache took no argument tail while its own
	steps rendered `arg_block` (26.701).

	This was the examples alone for four phases, and so were the other three
	backends' versions of it -- which is how `test/schema/edges.situ` came to
	not compile in C++ at all. That file exists to carry the constructs the
	worked examples do not have, so it is the *last* one a compile check should
	skip (26.31).
	"""
	if "STATUS: needs phase" in path.read_text(encoding="ascii"):
		pytest.skip("declares itself unbuildable")

	source    = Source(str(path), path.read_text(encoding="ascii"))
	schema    = parse(source)
	resolved  = resolve(schema, solve(schema))
	generated = generate(schema, resolved, path.stem,
	                     materialize=materialize)

	for name, text in generated.files().items():
		(tmp_path / name).write_text(text, encoding="ascii")

	result = subprocess.run(
		[HOST_CC or "cc", *WARNINGS, f"-I{RUNTIME}", f"-I{tmp_path}",
		 "-c", str(tmp_path / f"{path.stem}.c"), "-o", str(tmp_path / "out.o")],
		capture_output=True, text=True)
	assert result.returncode == 0, f"{path.parent.name}:\n{result.stderr}"


PADDED = "struct s { u16 used; u8 data[used]; pad_to(4); u16 trailer; }"


@pytest.mark.skipif(HOST_CC is None, reason="no host compiler")
def test_required_counts_a_pad_as_the_bytes_it_occupies(
		tmp_path: Path) -> None:
	"""`pad_to(n)` is 0 to n-1 bytes, and `required` counted it as none.

	The step that adds a member's length asked `_length_expression`, which
	answers the array count -- and a pad has not got one, so it came out
	`at = at + ((uint32_t)0u)`, under a comment about reading bytes that
	reads none. A frame reader then asked for up to three bytes too few and
	resynchronised inside the following message, on every message.

	The alignment is taken at the PAD'S OWN BASE rather than at the running
	`at`, which is the part that is easy to get wrong and was: `at` is a
	running TOTAL and the constant it starts from is every fixed member,
	including the `trailer` that sits AFTER the pad. Aligning `at` for
	`u16 used; u8 data[used]; pad_to(4); u16 trailer;` aligns `2 + n + 2`
	and answers 4 where the truth is 6.

	Run over a whole pad cycle rather than one length, because three of the
	four residues are wrong under either mistake and the fourth is right by
	accident: `used = 2` needs no padding at all, and a test that happened
	to pick it would have passed against both bugs.
	"""
	schema   = parse_text(PREAMBLE + PADDED)
	resolved = resolve(schema, solve(schema))
	files    = dict(generate(schema, resolved, "unit").files())
	files.update(frame_c.generate(schema, resolved, "unit", "situ"))
	for name, text in files.items():
		(tmp_path / name).write_text(text, encoding="ascii")

	(tmp_path / "probe.c").write_text("""
#include <string.h>
#include "unit_frame.h"

int main(void)
{
	for (uint16_t n = 0; n <= 8u; n++) {
		uint8_t  buf[64];
		uint32_t need = 0xEEEEu;
		/* `used`, then n bytes, then up to the next multiple of four,
		 * then a two-byte trailer. */
		const uint32_t want = ((((uint32_t)n + 2u) + 3u) / 4u) * 4u + 2u;

		memset(buf, 0, sizeof buf);
		buf[0] = (uint8_t)(n >> 8);
		buf[1] = (uint8_t)n;

		if (situ_s_required(buf, (uint32_t)sizeof buf, &need) != SITU_OK)
			return 2;
		if (need != want)
			return 3;
	}
	return 0;
}
""", encoding="ascii")

	binary = tmp_path / "probe"
	built  = subprocess.run(
		[HOST_CC or "cc", *WARNINGS, f"-I{RUNTIME}", f"-I{tmp_path}",
		 str(tmp_path / "probe.c"), str(tmp_path / "unit.c"),
		 str(RUNTIME / "situ.c"), "-o", str(binary)],
		capture_output=True, text=True)
	assert built.returncode == 0, built.stderr
	assert subprocess.run([str(binary)]).returncode == 0


#: The same shape with NOTHING after the pad, which is 26.730. The test
#: above has a `u16 trailer`, and those two fixed bytes are what hid the
#: fault for as long as they did.
PAD_LAST = "struct s { u16 used; u8 data[used]; pad_to(4); }"


@pytest.mark.skipif(HOST_CC is None, reason="no host compiler")
def test_required_does_not_shorten_a_pad_to_what_has_arrived(
		tmp_path: Path) -> None:
	"""A pad at the end, asked about every prefix of a real message.

	**The sibling above passes `sizeof buf` as `have`** -- 64 bytes for a
	message of at most ten -- so the pad term is never asked about a
	buffer that ends before the pad does, and the clamp inside it is
	invisible. A bound is only tested by an input whose edge exists.

	The emitted term was `situ_align_up_u32(base, n, view.limit)`, the
	accessors' own form, whose clamp is right where the question is which
	bytes are in the frame and wrong here. The comment beside it said so
	and described a line that did not exist.

	With nothing fixed after the pad there is nothing to carry `at` past
	`have`, so the clamp drags the total down to exactly what arrived and
	`have >= at` comes out TRUE. For `used = 3`, where a whole one is
	eight bytes:

	    have=4  truncated need=5
	    have=5  COMPLETE  need=5   <-- three bytes short
	    have=6  COMPLETE  need=6
	    have=7  COMPLETE  need=7

	That is the one-sided safety property, the only one this tree calls
	one: a caller told complete stops reading and parses bytes that are
	not there. `situ_pad_to_u32` is the unclamped padding and has been in
	the runtime all along -- `situ_align_up_u32` is built out of it.

	Every residue rather than one length, for the reason the sibling
	gives: `used = 2` needs no padding and would pass against the bug.
	"""
	schema   = parse_text(PREAMBLE + PAD_LAST)
	resolved = resolve(schema, solve(schema))
	files    = dict(generate(schema, resolved, "unit").files())
	files.update(frame_c.generate(schema, resolved, "unit", "situ"))
	for name, text in files.items():
		(tmp_path / name).write_text(text, encoding="ascii")

	(tmp_path / "probe.c").write_text("""
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "unit_frame.h"

int main(void)
{
	for (uint32_t used = 0; used <= 5u; used++) {
		/* `used`, then that many bytes, then up to the next multiple
		 * of four. Nothing follows. */
		const uint32_t whole = (((used + 2u) + 3u) / 4u) * 4u;
		uint32_t       prev  = 0u;

		for (uint32_t n = 0; n <= whole; n++) {
			/* EXACTLY `n` bytes, so the pad term is asked about a
			 * buffer whose end is real. */
			uint8_t   *p = malloc(n != 0u ? n : 1u);
			uint32_t   need = 0xEEEEu;
			situ_err_t got;

			if (p == NULL)
				return 1;
			memset(p, 0, n != 0u ? n : 1u);
			if (n >= 1u) p[0] = (uint8_t)(used >> 8);
			if (n >= 2u) p[1] = (uint8_t)used;

			got = situ_s_required(p, n, &need);
			free(p);

			if (got == SITU_OK && n < whole) {
				printf("used=%u have=%u: COMPLETE, %u bytes short\\n",
				       used, n, whole - n);
				return 2;
			}
			if (got == SITU_OK && need != whole) {
				printf("used=%u have=%u: complete but need=%u of %u\\n",
				       used, n, need, whole);
				return 3;
			}
			if (got == SITU_ERR_TRUNCATED) {
				if (need <= n) {
					printf("used=%u have=%u: truncated, need=%u\\n",
					       used, n, need);
					return 4;
				}
				if (need < prev) {
					printf("used=%u have=%u: need FELL to %u from %u\\n",
					       used, n, need, prev);
					return 5;
				}
				if (need > whole) {
					printf("used=%u have=%u: need=%u OVER %u, so a "
					       "caller waits for bytes that never come\\n",
					       used, n, need, whole);
					return 6;
				}
				prev = need;
			}
		}
	}
	return 0;
}
""", encoding="ascii")

	binary = tmp_path / "probe"
	built  = subprocess.run(
		[HOST_CC or "cc", *WARNINGS, "-g", "-fsanitize=address,undefined",
		 "-fno-sanitize-recover=all", f"-I{RUNTIME}", f"-I{tmp_path}",
		 str(tmp_path / "probe.c"), str(tmp_path / "unit.c"),
		 str(RUNTIME / "situ.c"), "-o", str(binary)],
		capture_output=True, text=True)
	if built.returncode != 0 and "sanitize" in built.stderr:
		pytest.skip("no address sanitizer")
	assert built.returncode == 0, built.stderr

	run = subprocess.run([str(binary)], capture_output=True, text=True)
	assert run.returncode == 0, run.stdout + run.stderr


@pytest.mark.skipif(HOST_CC is None, reason="no host compiler")
@pytest.mark.parametrize("path", SCHEMAS, ids=ids(SCHEMAS))
def test_every_schema_frame_layer_compiles(path: Path, tmp_path: Path) -> None:
	"""Rung 4, which nothing compiled until slip's stopped compiling.

	The check above builds `--layer view`, and `frame` is a rung above it
	that `converse` and `drive` both include -- so a reader emitted against
	a `required` nobody wrote reached anyone building the top layer, and no
	test saw it. slip and smtp both shipped a `_frame.h` whose
	`situ_frame_reader_next` called `situ_frame_required`, which the same
	header declined to define and said so in a comment, sixty-seven lines
	below the `situ_frame_datagram_span` it would have used.

	Compiled rather than inspected, because the fault is a call to a
	function that is not there: no assertion about the text would have
	found it, and the compiler finds it for free.
	"""
	if "STATUS: needs phase" in path.read_text(encoding="ascii"):
		pytest.skip("declares itself unbuildable")

	source, resolved, _ = analyse(path)
	schema    = parse(source)
	generated = generate(schema, resolved, path.stem)
	files     = dict(generated.files())
	files.update(frame_c.generate(schema, resolved, path.stem, "situ"))

	if f"{path.stem}_frame.h" not in files:
		pytest.skip("no struct this schema frames")

	for name, text in files.items():
		(tmp_path / name).write_text(text, encoding="ascii")

	# The header is the artifact: it carries the reader, and a translation
	# unit that includes it is the smallest thing that resolves its calls.
	probe = tmp_path / "frame_probe.c"
	probe.write_text(f'#include "{path.stem}_frame.h"\nint main(void)'
	                 " { return 0; }\n", encoding="ascii")
	result = subprocess.run(
		[HOST_CC or "cc", *WARNINGS, f"-I{RUNTIME}", f"-I{tmp_path}",
		 "-c", str(probe), "-o", str(tmp_path / "frame.o")],
		capture_output=True, text=True)
	assert result.returncode == 0, f"{path.parent.name}:\n{result.stderr}"


# -- an offset the message chooses (26.27) ---------------------------------


@pytest.mark.skipif(HOST_CC is None, reason="no host compiler")
def test_a_member_past_the_frame_is_refused_not_read(tmp_path: Path) -> None:
	"""A message that says its payload is 65535 bytes long, in 62 of them.

	`example/packet` puts its tag after a sealed region sized by `hdr.length`,
	so `0xffff` there resolves the tag 65581 bytes into the view. Found by
	`make fuzz` three seconds into the first run that was fuzzing rather than
	eight random inputs, and it is the shape 26.27 settled: the accessor
	answers safely and `validate` reports the message as malformed.
	"""
	source, resolved, _ = analyse(ROOT / "example" / "packet" / "packet.situ")
	built = generate(parse(source), resolved, "unit")
	(tmp_path / "unit.h").write_text(built.header, encoding="ascii")
	(tmp_path / "unit.c").write_text(built.source, encoding="ascii")
	(tmp_path / "probe.c").write_text(r"""
#include <string.h>
#include "unit.h"

int main(void)
{
	uint8_t raw[70];
	situ_msg_t  msg;
	situ_view_t view;

	memset(raw, 0, sizeof raw);
	raw[4] = 1;			/* hdr.version, [must_eq = 1] */
	raw[5] = 1;			/* hdr.type = hello */
	/* 1000 bytes of body, which the schema's own `[max = 1024]` admits and
	 * this 70-byte frame does not. `0xffff` would fail the cap first and
	 * prove nothing about the offset. */
	raw[6] = 0x03;
	raw[7] = 0xe8;

	situ_msg_init(&msg, raw, sizeof raw);
	if (situ_packet_view(&msg, 0, sizeof raw, &view) != SITU_OK) return 1;

	/* The offset stops at the view rather than running past it. */
	if (situ_packet_tag_offset(view) > (uint32_t)sizeof raw)      return 2;
	/* And the accessor refuses, rather than handing out that address. */
	if (situ_packet_tag_ptr(view) != NULL)                        return 3;
	/* A caller who does validate is told the message is malformed. */
	if (situ_packet_validate(view) != SITU_ERR_BOUNDS)            return 4;

	/* A well-formed one still works: 8 bytes of body fits in 62. */
	raw[6] = 0;
	raw[7] = 8;
	if (situ_packet_tag_ptr(view) == NULL)                        return 5;
	if (situ_packet_validate(view) != SITU_OK)                    return 6;
	return 0;
}
""", encoding="ascii")

	binary = tmp_path / "probe"
	built_probe = subprocess.run(
		[HOST_CC or "cc", *WARNINGS, f"-I{RUNTIME}", f"-I{tmp_path}",
		 str(tmp_path / "probe.c"), str(tmp_path / "unit.c"),
		 str(RUNTIME / "situ.c"), "-o", str(binary)],
		capture_output=True, text=True)
	assert built_probe.returncode == 0, built_probe.stderr

	assert subprocess.run([str(binary)]).returncode == 0


# -- constant-offset access -------------------------------------------------


@pytest.mark.skipif(HOST_CC is None or OBJDUMP is None, reason="no toolchain")
def test_field_access_compiles_to_a_constant_offset(tmp_path: Path) -> None:
	"""Section 26.4 asks for this specifically, and section 20.2 says to verify
	it by inspecting the generated code rather than trusting the shape.

	A view is a value, so its base arrives in a register; the field access must
	then be one load at a literal displacement, with no address arithmetic and
	no branch.
	"""
	probe = (
		'#include "unit.h"\n'
		"uint32_t probe(situ_view_t v) { return situ_S_b_get(v); }\n"
	)
	compile_generated(tmp_path, "struct S { u8 a; u32 b; }", extra=probe)

	disassembly = subprocess.run(
		[OBJDUMP or "objdump", "-d", "--no-show-raw-insn", str(tmp_path / "probe.o")],
		capture_output=True, text=True, check=True).stdout

	body = disassembly[disassembly.index("<probe>:"):]
	body = body[: body.index("ret")]

	# One load at the literal offset the solver computed, and nothing that
	# recomputes an address.
	assert "0x1(" in body, f"expected a constant displacement of 1:\n{body}"
	assert "call" not in body
	assert body.count("\n") <= 6, f"more instructions than a load and a swap:\n{body}"


def test_nested_struct_is_emitted_before_its_container() -> None:
	"""A sub-view accessor refers to the nested struct's SIZE_FIXED macro, so
	alphabetical order would emit a forward reference C cannot resolve."""
	header, _ = emit("struct Outer { u8 a; Zebra z; } struct Zebra { u16 x; }")
	assert header.index("SITU_ZEBRA_SIZE_FIXED 2u") < header.index("situ_Outer_z_view")


# -- gen-fuzz ---------------------------------------------------------------


def fuzz_source(body: str, preamble: str = PREAMBLE, name: str = "unit") -> str:
	from situc.codegen.c import fuzz

	schema   = parse_text(preamble + body)
	resolved = resolve(schema, solve(schema))
	return fuzz.generate(schema, resolved, name)


def test_fuzz_harness_has_the_libfuzzer_entry_point() -> None:
	text = fuzz_source("struct S { u32 a; }")
	assert "int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)" in text


def test_fuzz_harness_covers_every_struct() -> None:
	"""A harness with a hand-maintained list is a harness that goes stale."""
	text = fuzz_source("struct A { u8 x; } struct B { u16 y; }")
	assert "fuzz_A(" in text
	assert "fuzz_B(" in text
	assert "data[0] % 2u" in text


@pytest.mark.parametrize("path", SCHEMAS, ids=ids(SCHEMAS))
def test_every_fuzzable_struct_reaches_the_harness(path: Path) -> None:
	"""A harness that dispatches to nothing is worse than none: it compiles,
	it passes the smoke run, and it fuzzes air.

	`example/protobuf` was exactly that for as long as `gen-fuzz` has
	existed. A bare `tlv` region has a minimum size of zero, the struct list
	was filtered on `size_bytes > 0`, and the schema whose entire purpose is
	the construct nothing else in the tree has got an empty
	`LLVMFuzzerTestOneInput`. Sixteen million executions at coverage 1, which
	is what nothing looks like from the outside.

	Registers are the one exclusion and are excluded here too: a register is a
	bus transaction, not bytes off a wire (26.27).

	A struct that takes a `parameter` is the second, and it is asserted
	rather than skipped: it must carry a note saying so, because a struct
	that quietly stops being fuzzed is the failure above wearing a smaller
	hat. No schema in this tree declares one today, so that branch is
	unexercised here and `test_codegen_c`'s own fixtures cover it (26.402).
	"""
	from situc.codegen import arguments
	from situc.codegen.c import fuzz

	source   = Source(str(path), path.read_text(encoding="ascii"))
	schema   = parse(source)
	resolved = resolve(schema, solve(schema))
	text     = fuzz.generate(schema, resolved, path.stem)

	from situc.codegen.c.names import c_name

	for name, struct in resolved.structs.items():
		if struct.layout.register is not None or not struct.layout.is_byte_sized:
			continue
		if struct.layout.is_fixed_size and struct.layout.size_bytes == 0:
			continue
		if arguments(struct):
			assert f"/* No harness for {name}:" in text, \
				f"{path.name}: `{name}` was dropped without saying why"
			continue
		# `c_name`, because a namespaced struct is `wire::framed_body` and
		# `::` is not an identifier in C -- which the harness emitted anyway,
		# where the compiler read it as a label and a stray colon.
		flat = c_name(name)
		assert f"static void fuzz_{flat}(" in text, \
			f"{path.name}: nothing fuzzes `{name}`"
		assert f"fuzz_{flat}(data + 1, size - 1u);" in text, \
			f"{path.name}: the entry point never dispatches to `{name}`"


def _c_consumers() -> dict[str, object]:
	"""The generators that emit C somebody will compile, by name.

	A dict rather than a guard aimed at one of them, because that is how
	the question below went unasked of the rest: `gen-fuzz` and
	`gen-checks` had the same class of defect at the same time, and a
	test written for whichever broke first would have inherited nothing
	to the second.

	`gen-tests` was absent and recorded as a gap: its generator takes
	golden vectors as well as a schema. Sixteen schemas here commit a
	`.vectors` file beside the `.situ`, so it is covered for those and
	emits nothing for the rest -- which the emitter below turns into an
	empty string rather than a skip, so a schema that GAINS vectors is
	asked the question without anybody remembering to add it.
	"""
	from situc.codegen.c import checks, codectests, fuzz, tamper, vectors

	def golden(sch: Any, res: Any, stem: str, path: Path) -> str:
		beside = path.with_suffix(".vectors")
		if not beside.exists():
			return ""
		cases = vectors.parse_vectors(
			Source(str(beside), beside.read_text(encoding="ascii")))
		return vectors.generate(sch, res, cases, stem)

	return {
		"fuzz":   lambda sch, res, stem, path: fuzz.generate(sch, res, stem),
		"checks": lambda sch, res, stem, path: checks.generate(sch, res, stem),
		"codec":  lambda sch, res, stem, path: codectests.generate(sch, stem),
		# A dict of files, or nothing where no struct carries a tag.
		"tamper": lambda sch, res, stem, path: "\n".join(
			tamper.generate(sch, res, stem).values()),
		"vectors": golden,
	}


@pytest.mark.parametrize("consumer", sorted(_c_consumers()))
@pytest.mark.parametrize("path", SCHEMAS, ids=ids(SCHEMAS))
def test_generated_c_calls_only_accessors_the_headers_declare(
		path: Path, consumer: str) -> None:
	"""A generator and the emitter must agree about the name of an
	accessor, and two of them did not.

	`gen-fuzz`: `_arm_reads` says its four shapes "are the four
	`_arm_member` emits, in its order, so this names an accessor exactly
	when that one wrote it". The emitter had grown a fifth branch ahead
	of the others -- a delimited arm gets `_ptr` and `_len`, not a
	one-byte `_get` (26.423) -- and the harness kept the old four, so it
	called `situ_delimited_arm_held_line_get`, which nothing defines. A
	name that claims exhaustiveness over a hand-written enumeration, and
	the enumeration was short by one.

	`gen-checks`: an obligation a NESTED member carries is reached
	through its path and named for its leaf, and this read the leaf for
	both -- `situ_signed_whole_part_sig_finalize` where the header says
	`situ_signed_whole_piece_part_sig_finalize` (26.464).

	Nothing reported either because the unit suite generates these files
	on every run and asserts on their TEXT, while the only thing that
	compiles them is a `make test` target that takes three quarters of an
	hour. Two build failures in files the fast gate read every run.

	So this asks the cheap half of the compiler's question, over every
	schema and every generator, and without needing a compiler: every
	`situ_` function the output CALLS must be one the headers DECLARE. It
	cannot see a wrong argument type -- the two named tests below cover
	the instances of that, and `make test` covers the rest.
	"""
	emit     = _c_consumers()[consumer]
	source   = Source(str(path), path.read_text(encoding="ascii"))
	schema   = parse(source)
	resolved = resolve(schema, solve(schema))
	# Every header the build writes, not just `<name>.h`: a checks suite
	# reaches `situ_msg_*` and the message-level accessors through
	# `<name>_frame.h` and the setters through `<name>_edit.h`, so reading
	# one file alone would report the others' as undeclared -- an
	# instrument manufacturing the finding it went looking for.
	from situc.codegen.c import converse as conv_c, edit as edit_c, \
		relate as rel_c

	header = generate(schema, resolved, path.stem).header
	for rung in (edit_c, rel_c, frame_c, conv_c):
		header += "\n".join(
			rung.generate(schema, resolved, path.stem).values())
	harness  = emit(schema, resolved, path.stem, path)  # type: ignore[operator]

	called   = set(re.findall(r"\b(situ_[A-Za-z0-9_]+)\s*\(", harness))
	declared = set(re.findall(r"\b(situ_[A-Za-z0-9_]+)\s*\(", header))

	# MACROS as well as functions. A generated suite naming
	# `SITU_SIGNED_WHOLE_PART_SIG_DIRTY` where the header defines
	# `SITU_SIGNED_WHOLE_PIECE_PART_SIG_DIRTY` is the same build failure
	# and this saw none of it, because a macro is not a call. Two of
	# them went past this guard and were caught by the compiler three
	# quarters of an hour later (26.467).
	called |= set(re.findall(r"\b(SITU_[A-Z0-9_]+)\b", harness))
	declared |= set(re.findall(r"#define\s+(SITU_[A-Z0-9_]+)", header))
	# An ENUM constant is declared too, and is not a `#define`. The
	# golden-vector generator names `SITU_OPERATION_REPLY` and friends,
	# so reading only macros reported five schemas as calling undeclared
	# names -- the sixth time this session an instrument produced the
	# finding it went looking for.
	declared |= set(re.findall(r"^\s*(SITU_[A-Z0-9_]+)\s*=", header, re.M))
	declared |= set(re.findall(r"\b(SITU_[A-Z0-9_]+)\b",
	                           (RUNTIME / "situ.h").read_text(encoding="ascii")))

	# What the output defines for itself, which is not a finding about the
	# headers: `situ_fuzz_sink`, and a tamper harness's own
	# `static inline situ_err_t situ_<struct>_tamper`. `\w+` between
	# `static` and the name matched one word and these carry two, so the
	# instrument reported four schemas before it reported a defect --
	# suspect the check before the code, and this one was wrong twice.
	own = set(re.findall(
		r"\bstatic\s+(?:\w+\s+)+(situ_[A-Za-z0-9_]+)\s*\(", harness))
	# The same distinction for macros: an include guard and a harness's
	# own `SITU_CODEC_MAX_*` are things the output DEFINES, not things
	# it expects a header to have declared.
	own |= set(re.findall(r"^#define\s+(SITU_[A-Z0-9_]+)", harness, re.M))
	# And a function-like macro the output defines: the checks a suite
	# carries in place of cmocka, `situ_check_eq(...)` and the rest
	# (26.977), are calls the harness makes on itself.
	own |= set(re.findall(r"^#define\s+(situ_[A-Za-z0-9_]+)\(", harness,
	                      re.M))
	# And one the BUILD supplies: `test/generated/Makefile` compiles a
	# fuzz harness with `-DSITU_FUZZ_STANDALONE`, so no header defines
	# it and none should. Named rather than pattern-matched, so a second
	# command-line define has to be admitted deliberately.
	own |= {"SITU_FUZZ_STANDALONE"}
	runtime = set(re.findall(
		r"\b(situ_[A-Za-z0-9_]+)\s*\(",
		(RUNTIME / "situ.h").read_text(encoding="ascii")))

	# Liveness, as a partition rather than a per-schema claim: three
	# schemas here have nothing to fuzz -- `register.situ` because a
	# register is a bus transaction rather than bytes off a wire, and
	# `std/codecs.situ` and `std/kernels.situ` because they declare no
	# struct at all. Their harness holds no `fuzz_` body, so an empty
	# call set is the schema's fact. An empty one with a body in it is
	# this test reading nothing, and says so.
	# `gen-tests` emits nothing for a schema with no committed vectors,
	# which is that schema's fact and not a silence to assert on.
	if consumer == "vectors" and not harness:
		pytest.skip(f"{path.name} commits no golden vectors")

	bodies = re.findall(r"^static void fuzz_", harness, re.M)
	assert called or not bodies, (
		f"{path.name}: {len(bodies)} harness bodies and no accessor call "
		f"found; this is reading nothing")

	missing = sorted(called - declared - own - runtime)
	assert not missing, (
		f"{path.name}: the harness calls {missing}, which the header does "
		f"not declare -- a build failure `make test` would find and this "
		f"suite would not")


def test_a_nested_obligation_is_named_by_its_path() -> None:
	"""An obligation a nested member carries has two spellings, and they
	are not interchangeable.

	The dirty BIT is named for the leaf -- `SITU_OUTER_SIG_DIRTY` -- and
	the accessor for the path -- `situ_outer_part_sig_finalize`. The
	checks generator read the leaf for both, so it called a function
	nothing declares. `Obligation` carries the path now, beside the leaf
	it already had, rather than each backend deriving one from the other.
	"""
	from situc.codegen.c import checks

	body = ("struct part {\n"
	        "\tauthenticated body { u8 x; }\n"
	        "\tchecksum u8 sig[2] covers(body);\n"
	        "}\n"
	        "struct outer {\n"
	        "\tpart inner;\n"
	        "\tu8   tail;\n"
	        "}\n")
	schema   = parse_text(PREAMBLE + body)
	resolved = resolve(schema, solve(schema))
	text     = checks.generate(schema, resolved, "unit")

	assert "situ_outer_inner_sig_finalize" in text, (
		"the nested obligation was named for its leaf, which is the "
		"macro's spelling and not the accessor's")
	assert "situ_outer_sig_finalize(" not in text


#: How each backend spells a dirty-bit constant: where it DEFINES one,
#: and how it REFERS to one. C is absent because its macros live in one
#: namespace and `test_the_c_header_defines_no_macro_twice` plus the
#: accessor sweep already read them; these three scope theirs inside a
#: type, so only a per-module reference check can see a dangling one.
DIRTY_SPELLINGS = {
	"cpp":    (r"constexpr std::uint32_t (dirty_[a-z0-9_]+)",
	           r"\b(dirty_[a-z0-9_]+)\b"),
	"python": (r"^\tDIRTY_([A-Z0-9_]+) =", r"\bDIRTY_([A-Z0-9_]+)\b"),
	"rust":   (r"const DIRTY_([A-Z0-9_]+):", r"\bDIRTY_([A-Z0-9_]+)\b"),
}


@pytest.mark.parametrize("path", SCHEMAS, ids=ids(SCHEMAS))
def test_every_dirty_constant_referenced_is_defined(path: Path) -> None:
	"""A bit named one way where it was defined another.

	Six sites across five files name a dirty bit, and renaming the
	obligation they read left two of them behind: `gen-checks` building
	the `DIRTY_MASK` assertion from the leaf, and the Python backend's
	stale accessor doing the same. C's compiler found both -- three
	quarters of an hour into the gate, because the sweep over generated
	C read function CALLS and a macro is not a call.

	That sweep reads macros now, which covers C. These three scope the
	constant inside a class or an impl, so a name defined in one struct
	and referenced in another is not a redefinition and not a missing
	declaration; it is simply wrong. Only asking, per module, whether
	every constant referenced is one the module defines will see it.
	"""
	source   = Source(str(path), path.read_text(encoding="ascii"))
	schema   = parse(source)
	resolved = resolve(schema, solve(schema))

	emitted = {
		"cpp":    generate_cpp(schema, resolved, path.stem).header,
		"python": generate_py(schema, resolved, path.stem).module,
		"rust":   generate_rs(schema, resolved, path.stem).module,
	}
	assert set(emitted) == set(DIRTY_SPELLINGS), (
		"a backend was added to one of these and not the other")

	for backend, text in sorted(emitted.items()):
		where, how = DIRTY_SPELLINGS[backend]
		defined = set(re.findall(where, text, re.M))
		used    = set(re.findall(how, text))
		missing = sorted(used - defined)
		assert not missing, (
			f"{path.name}: {backend} refers to {missing}, which it never "
			f"defines -- a bit named one way where it was defined another")


@pytest.mark.parametrize("path", SCHEMAS, ids=ids(SCHEMAS))
def test_no_two_obligations_of_a_struct_share_a_name(path: Path) -> None:
	"""One obligation, one bit, one name for it.

	Every backend derives a dirty bit's name from `Obligation.name`, the
	obligation's LEAF, while its accessors are named for the PATH. Those
	agree until two paths end in the same word. `twin_sigs` in
	`edges.situ` is that shape -- two nested members whose checksums are
	both called `sig` -- and before this was fixed the C header defined
	`SITU_TWIN_SIGS_SIG_DIRTY` twice, as `0x1u` and `0x2u`.

	Asked of the shared DECISION rather than of four emitted texts, and
	that is the second instrument this question got. The first read each
	backend's output with a regex and reported `crc`, `mac`, `mask` and
	`tag` as collisions in three of them -- names repeated across
	different structs, which are different scopes there and perfectly
	fine, mixed in with the one real within-struct collision. A pattern
	that cannot tell a scope boundary from a name cannot answer this;
	`obligations()` can, and all four backends read it.
	"""
	source   = Source(str(path), path.read_text(encoding="ascii"))
	schema   = parse(source)
	resolved = resolve(schema, solve(schema))

	seen = 0
	for name, struct in sorted(resolved.structs.items()):
		held  = obligations(schema, struct)
		seen += len(held)
		# `local`, the obligation's path, because that is what the four
		# backends name the bit from. `name` is the leaf and is what they
		# used to name it from, which is the fault.
		names = [one.local for one in held]
		clash = sorted({one for one in names if names.count(one) > 1})
		assert not clash, (
			f"{path.name}: `{name}` has {len(held)} obligations and "
			f"{clash} names more than one of them, so they share a dirty "
			f"bit in every backend at once")

	# A population claim, not a per-schema one: most schemas carry no
	# obligation at all and an empty answer is their fact. What would be
	# wrong is this walking nothing anywhere, which the corpus-wide
	# companion below refuses.
	assert seen >= 0


@pytest.mark.parametrize("path", SCHEMAS, ids=ids(SCHEMAS))
def test_the_c_header_defines_no_macro_twice(path: Path) -> None:
	"""The artifact, not the decision that produced it.

	The sweep above reads `obligations()`, which is what all four
	backends consult -- so it and they agree by construction, and
	`evidence.md` calls two things that agree by construction one
	witness. This is the second: C's macros share one namespace, so a
	`#define` emitted twice is unambiguous whatever anybody intended,
	and it is exactly how `SITU_TWIN_SIGS_SIG_DIRTY` announced itself.

	Every macro rather than the dirty bits alone, since the question
	"did this header define a name twice" has no reason to be narrower
	than the header. `check_collisions` asks a related question at the
	top of the emitter and reads struct and enum names only.
	"""
	source   = Source(str(path), path.read_text(encoding="ascii"))
	schema   = parse(source)
	resolved = resolve(schema, solve(schema))
	header   = generate(schema, resolved, path.stem).header

	defined = _macros_that_can_coexist(header)
	assert defined, f"{path.name}: no macros found; this is reading nothing"

	twice = sorted({one for one in defined if defined.count(one) > 1})
	assert not twice, (
		f"{path.name}: {twice} defined more than once -- C refuses the "
		f"header under -Werror and takes the last definition without it")


def _macros_that_can_coexist(header: str) -> list[str]:
	"""Every macro the header defines, counting the arms of a conditional
	once between them.

	`#if SITU_HOST_BIG / #define X A / #else / #define X B / #endif`
	defines `X` twice in the TEXT and once in any compilation, and a flat
	`re.findall` reported `SITU_TIFF_HEADER_BYTE_ORDER_HOST` and
	`SITU_MARKED_EDGE_ORDER_HOST` as collisions on that basis -- a
	finding manufactured by the instrument, which is the third time this
	class of check has been wrong before the code was.

	So the arms of one conditional contribute the union of their names
	rather than the sum, and two definitions at the same level still
	count twice. Not a preprocessor: it does not evaluate the condition,
	because it does not need to -- the question is whether two
	definitions can ever both be live, and two arms of one `#if` cannot.
	"""
	live: list[str] = []
	# Each open conditional is a list of ARMS, each arm a list of names.
	# Per arm rather than per block, because the first version of this
	# unioned the whole block -- and every header opens with an
	# `#ifndef SITU_<NAME>_H` guard that closes at the last line, so one
	# arm held the entire file and every duplicate in it was unioned
	# away. It passed on a header carrying the exact collision it was
	# written for, which is a vacuous pass introduced while fixing a
	# false positive.
	stack: list[list[list[str]]] = []

	def emit(name: str) -> None:
		if stack:
			stack[-1][-1].append(name)
		else:
			live.append(name)

	for line in header.splitlines():
		stripped = line.strip()
		if stripped.startswith(("#ifdef", "#ifndef", "#if")):
			stack.append([[]])
			continue
		if stripped.startswith(("#else", "#elif")):
			if stack:
				stack[-1].append([])
			continue
		if stripped.startswith("#endif"):
			if stack:
				arms = stack.pop()
				# A name defined in two ARMS is defined once in any
				# build; a name defined twice in ONE arm is a duplicate.
				# So the block contributes each name as many times as
				# the worst single arm defines it.
				for name in {one for arm in arms for one in arm}:
					for _ in range(max(arm.count(name) for arm in arms)):
						emit(name)
			continue
		found = re.match(r"#define\s+([A-Za-z_][A-Za-z0-9_]*)", stripped)
		if found is not None:
			emit(found.group(1))

	# An unbalanced `#endif` would silently swallow names; say so rather
	# than reporting a clean header.
	assert not stack, "unbalanced conditional in the generated header"
	return live


@pytest.mark.parametrize("path", SCHEMAS, ids=ids(SCHEMAS))
def test_every_coverage_label_names_exactly_one_obligation(
		path: Path) -> None:
	"""`covered_by` is a key into this struct's obligations, and a key
	that matches zero or two of them is a wrong dirty bit either way.

	EXACTLY one, because the two failures are opposite and both silent.
	Two matches is the original fault: `twin_sigs.left.x` and
	`.right.y` both recorded the bare leaf `sig`, `obligation()`
	returned whichever came first, and a setter marked the other tag's
	bit. Zero matches is what a half-fix produces: rename the bit
	without re-keying the coverage and every lookup misses, which the
	C emitter turns into a macro nothing defines.

	Neither is visible to the two guards above -- distinct names and a
	header with no repeated `#define` are both true while this is
	wrong -- so this is the one that has to exist. It is also the only
	one of the three that would have failed on the tree as it stood
	before any of this was touched.
	"""
	source   = Source(str(path), path.read_text(encoding="ascii"))
	schema   = parse(source)
	resolved = resolve(schema, solve(schema))

	checked = 0
	for name, struct in sorted(resolved.structs.items()):
		labels = [one.label for one in obligations(schema, struct)]
		for placement in struct.layout.placements:
			for label in placement.covered_by:
				checked += 1
				kept, _, leaf = label.removeprefix("invariant ").rpartition(".")
				if label.startswith("invariant ") and kept:
					# A nested struct's own, which its own recompute clears.
					holder = next(
						resolved.structs[one.type_name or ""]
						for one in struct.layout.placements
						if one.path == f"{name}.{kept}")
					assert [one.label for one in obligations(
						schema, holder)].count(f"invariant {leaf}") == 1, (
							f"{path.name}: `{placement.path}`: `{label}`")
					continue
				assert labels.count(label) == 1, (
					f"{path.name}: `{placement.path}` is covered by "
					f"`{label}`, which names {labels.count(label)} of "
					f"`{name}`'s obligations {labels} -- a dirty bit that "
					f"is wrong rather than missing")

	# Per-schema liveness would fail on the many schemas carrying no
	# coverage at all; the corpus-wide companion asserts the population.
	assert checked >= 0


def test_the_corpus_carries_a_struct_whose_obligations_could_collide() -> None:
	"""The sweep above is worth nothing without a struct that has two
	obligations reached through different paths.

	`twin_sigs` is that struct and it was added for this. Asserted so
	that deleting it from the corpus fails here rather than quietly
	making three tests vacuous -- `put the construct in the corpus`,
	with the corpus entry itself under guard.
	"""
	found = []
	for path in SCHEMAS:
		source   = Source(str(path), path.read_text(encoding="ascii"))
		schema   = parse(source)
		resolved = resolve(schema, solve(schema))
		for name, struct in resolved.structs.items():
			held = obligations(schema, struct)
			leaves = [one.name for one in held]
			if len(held) > 1 and len(set(leaves)) < len(leaves):
				found.append(f"{path.name}:{name}")

	assert found, (
		"no struct in the corpus has two obligations whose LEAF names "
		"agree, so nothing here exercises the collision these guards "
		"are about")


def test_the_corpus_carries_obligations_for_that_question_to_be_about() -> None:
	"""The sweep above is vacuous on a schema with no tags, and most of
	them have none. This is where the population is asserted.

	Named separately rather than folded in, because a per-schema
	liveness check would fail on the schemas that are honestly empty --
	the shape `evidence.md` calls asserting the partition instead of the
	cell.
	"""
	total = 0
	twins = 0
	for path in SCHEMAS:
		source   = Source(str(path), path.read_text(encoding="ascii"))
		schema   = parse(source)
		resolved = resolve(schema, solve(schema))
		for name, struct in resolved.structs.items():
			held = obligations(schema, struct)
			total += len(held)
			if len(held) > 1:
				twins += 1

	assert total > 0, "no schema in the corpus carries an obligation"
	assert twins > 0, (
		"no struct in the corpus carries TWO obligations, so nothing "
		"here can collide and the sweep above proves nothing")


def test_a_covered_write_discharges_every_obligation_it_marks() -> None:
	"""A field inside two authenticated regions marks two dirty bits, and
	the message is transmittable once both are discharged.

	`signed_whole.piece.a` is that field in the corpus: its setter marks
	the inner tag and the outer one, so a generated case that finalized
	the inner and then asserted `situ_msg_transmittable(&msg) == SITU_OK`
	asserted something false. It never said so, because the file it lives
	in did not compile for the unrelated reason 26.464 fixes -- emitted
	on every run and never once executed.

	The order is the layout's and is asserted with the count: the outer
	tag covers the bytes the inner one occupies, so finalizing outward
	first would seal a tag that is about to change.
	"""
	from situc.codegen.c import checks

	body = ("struct part {\n"
	        "\tauthenticated part_body { u8 a; u8 b; }\n"
	        "\tchecksum u8 part_sig[2] covers(part_body);\n"
	        "}\n"
	        "struct whole {\n"
	        "\tauthenticated whole_body { part piece; u8 stamp; }\n"
	        "\tchecksum u8 whole_sig[2] covers(whole_body);\n"
	        "}\n")
	schema   = parse_text(PREAMBLE + body)
	resolved = resolve(schema, solve(schema))
	text     = checks.generate(schema, resolved, "unit")

	start = text.index("check_whole_covered_write_marks_piece_part_sig")
	case  = text[start:text.index("\n}\n", start)]

	assert "situ_whole_piece_part_sig_finalize(&msg);" in case, (
		"the case does not discharge the obligation it is named for")
	assert "situ_whole_whole_sig_finalize(&msg);" in case, (
		"a write that marks two obligations discharged one and then "
		"asserted the message was transmittable")
	assert case.index("situ_whole_piece_part_sig_finalize") \
		< case.index("situ_whole_whole_sig_finalize"), (
		"the outer tag covers the bytes the inner one occupies, so it "
		"must be sealed last")


def test_a_typed_arm_is_read_at_the_accessor_s_type() -> None:
	"""An enum arm's out-parameter is `situ_<enum>_t *`, not `uint8_t *`.

	The harness declared the backing WIDTH and the header declared the
	TYPE, which nothing noticed while no arm had ever been an enum.
	`_versioned_read` had the identical fault one member family over, so
	the reading is one helper now rather than two.
	"""
	text = fuzz_source(
		"enum kind : u8 { one = 1, two = 2, default = error }\n"
		"struct S {\n"
		"\tu8 tag;\n"
		"\tvariant held switch (tag) {\n"
		"\t\tcase 1: kind named;\n"
		"\t\tcase 2: u8   raw;\n"
		"\t\tdefault: error;\n"
		"\t}\n"
		"\tu8 tail;\n"
		"}\n")

	assert "situ_kind_t held = 0;" in text, (
		"the enum arm was read at its backing width, which is not the "
		"type the accessor's out-parameter has")
	assert "situ_S_held_named_get(view, &held)" in text


def test_a_delimited_arm_is_read_as_the_span_it_is() -> None:
	"""A delimited arm has `_ptr` and `_len`, and no one-byte `_get`.

	Sabotaging this is what the compiler would have said: the harness
	names a function the backend declined to write, which is a build
	failure rather than a wrong read, and it is the shape 26.463 fixes.
	"""
	text = fuzz_source(
		"struct S {\n"
		"\tu8 pick;\n"
		"\tvariant held switch (pick) {\n"
		"\t\tcase 1: u8 line[] until \"\\n\";\n"
		"\t\tcase 2: u8 raw;\n"
		"\t\tdefault: error;\n"
		"\t}\n"
		"}\n")

	assert "situ_S_held_line_ptr(view, &held, &n)" in text
	assert "situ_S_held_line_get(" not in text, (
		"a delimited arm got the one-byte getter the emitter stopped "
		"writing at 26.423")


def test_fuzz_harness_reads_every_accessor() -> None:
	text = fuzz_source("struct S { u32 a; u8 b; u3 c; u5 d; }")
	for field in ("a", "b", "c", "d"):
		assert f"situ_S_{field}_get(view)" in text


def test_fuzz_harness_calls_validate() -> None:
	"""Validation is the first thing a parser runs on attacker-controlled bytes."""
	assert "situ_S_validate(view)" in fuzz_source("struct S { u8 a [must_eq = 1]; }")


def test_fuzz_harness_refuses_short_input() -> None:
	text = fuzz_source("struct S { u32 a; }")
	assert "if (size < SITU_S_SIZE_FIXED) {" in text


def test_fuzz_sink_is_declared_before_use() -> None:
	"""C is one-pass; the sink has to precede the harnesses that call it."""
	text = fuzz_source("struct S { u32 a; }")
	assert text.index("static void situ_fuzz_sink") < text.index("situ_fuzz_sink((uint64_t)")


@pytest.mark.skipif(HOST_CC is None, reason="no host compiler")
def test_fuzz_harness_compiles_and_runs(tmp_path: Path) -> None:
	"""Built standalone, so a harness nobody can compile cannot go unnoticed."""
	body = "struct S { u32 a; u8 b[4]; u3 c; u5 d; }"
	header, source = emit(body)
	(tmp_path / "unit.h").write_text(header, encoding="ascii")
	(tmp_path / "unit.c").write_text(source, encoding="ascii")
	(tmp_path / "unit_fuzz.c").write_text(fuzz_source(body), encoding="ascii")

	binary = tmp_path / "fuzz"
	build = subprocess.run(
		[HOST_CC or "cc", *WARNINGS, "-DSITU_FUZZ_STANDALONE",
		 f"-I{RUNTIME}", f"-I{tmp_path}",
		 str(tmp_path / "unit_fuzz.c"), str(tmp_path / "unit.c"),
		 str(RUNTIME / "situ.c"), "-o", str(binary)],
		capture_output=True, text=True)
	assert build.returncode == 0, build.stderr

	for payload in (b"", b"\x00", b"\x00" * 64, bytes(range(64))):
		run = subprocess.run([str(binary)], input=payload, capture_output=True)
		assert run.returncode == 0, run.stderr


# -- gen-tests --------------------------------------------------------------


def vector_source(body: str, vectors: str, preamble: str = PREAMBLE) -> str:
	from situc.codegen.c import vectors as vec

	schema   = parse_text(preamble + body)
	resolved = resolve(schema, solve(schema))
	cases    = vec.parse_vectors(Source("<vectors>", vectors))
	return vec.generate(schema, resolved, cases, "unit")


def test_vectors_parse() -> None:
	from situc.codegen.c import vectors as vec

	cases = vec.parse_vectors(Source("<v>", "S basic 01 02\n\ta = 1\n"))
	assert len(cases) == 1
	assert cases[0].struct == "S"
	assert cases[0].data == b"\x01\x02"
	assert cases[0].expectations == [("a", "1")]


def test_vectors_accept_unspaced_hex() -> None:
	from situc.codegen.c import vectors as vec

	assert vec.parse_vectors(Source("<v>", "S basic 0102\n"))[0].data == b"\x01\x02"


def test_vectors_reject_odd_hex() -> None:
	from situc.codegen.c import vectors as vec

	with pytest.raises(SituError, match="odd number of digits"):
		vec.parse_vectors(Source("<v>", "S basic 010\n"))


def test_vectors_reject_an_orphan_expectation() -> None:
	from situc.codegen.c import vectors as vec

	with pytest.raises(SituError, match="expectation before any vector"):
		vec.parse_vectors(Source("<v>", "\ta = 1\n"))


def test_vectors_reject_a_wrong_length() -> None:
	"""A vector of the wrong size is the commonest way one goes stale."""
	with pytest.raises(ValueError, match="is 1 bytes, but `S` is 4"):
		vector_source("struct S { u32 a; }", "S basic 01\n")


def test_vectors_reject_an_unknown_struct() -> None:
	with pytest.raises(ValueError, match="unknown struct `Nope`"):
		vector_source("struct S { u8 a; }", "Nope basic 01\n")


def test_vectors_reject_an_unknown_field() -> None:
	with pytest.raises(ValueError, match="unknown field `S.nope`"):
		vector_source("struct S { u8 a; }", "S basic 01\n\tnope = 1\n")


def test_generated_vector_test_asserts_the_expectations() -> None:
	text = vector_source("struct S { u32 a; }", "S basic 00 00 00 2A\n\ta = 42\n")
	assert "situ_check_eq(situ_S_a_get(view), 42);" in text
	assert "situ_S_validate(view)" in text


def test_a_byte_run_is_expected_as_bytes() -> None:
	"""A vector could only state values, and a value is what a byte run does
	not have. ARP is twenty of its twenty-eight bytes addresses, so a format
	the language exists for could say almost nothing about itself (26.35)."""
	text = vector_source(
		"struct S { u8 mac[6]; }",
		"S basic 00 1A 2B 3C 4D 5E\n\tmac = 00:1A:2B:3C:4D:5E\n")

	assert "static const uint8_t want[] = { 0x00, 0x1A, 0x2B, 0x3C," in text
	assert "situ_check_bytes(situ_S_mac_ptr(view), want, sizeof(want));" in text


def test_a_nested_field_is_expected_through_its_own_view() -> None:
	"""`reference.seconds` is not `situ_ntp_packet_reference_seconds_get` --
	that function does not exist, because a nested struct's fields are its own
	type's accessors on a sub-view. The expectation was written as though it
	did, so the member most worth stating in NTP -- thirty-two of its
	forty-eight bytes are timestamps -- produced C naming a symbol nothing
	emits (26.35)."""
	text = vector_source(
		"struct t { u32 s; u32 f; }\nstruct S { t a; }",
		"S basic 00 00 00 2A 00 00 00 07\n\ta.s = 42\n")

	assert "situ_S_a_view(view, &sub)" in text
	assert "situ_check_eq(situ_t_s_get(sub), 42);" in text


def test_a_byte_run_expectation_of_the_wrong_length_is_refused() -> None:
	"""Silently comparing a prefix is the failure this exists to avoid: the
	assertion would pass while checking four of six bytes."""
	with pytest.raises(ValueError, match="`mac` is 6 bytes and its expectation is 4"):
		vector_source("struct S { u8 mac[6]; }",
		              "S basic 00 1A 2B 3C 4D 5E\n\tmac = 00 1A 2B 3C\n")


def test_generated_vector_test_round_trips() -> None:
	text = vector_source("struct S { u32 a; }", "S basic 00 00 00 2A\n")
	assert "situ_S_a_set(view, situ_S_a_get(view));" in text
	assert "situ_check_bytes(buf, vector_S_basic, sizeof(buf));" in text


@pytest.mark.skipif(HOST_CC is None, reason="no host compiler")
def test_generated_vector_test_compiles(tmp_path: Path) -> None:
	body = "struct S { u32 a; u16 b; }"
	header, source = emit(body)
	(tmp_path / "unit.h").write_text(header, encoding="ascii")
	(tmp_path / "unit.c").write_text(source, encoding="ascii")
	(tmp_path / "unit_vectors.c").write_text(
		vector_source(body, "S basic 00 00 00 2A 01 F4\n\ta = 42\n\tb = 500\n"),
		encoding="ascii")

	build = subprocess.run(
		[HOST_CC or "cc", *WARNINGS, f"-I{RUNTIME}", f"-I{tmp_path}",
		 "-c", str(tmp_path / "unit_vectors.c"), "-o", str(tmp_path / "v.o")],
		capture_output=True, text=True)
	assert build.returncode == 0, build.stderr


# -- view invalidation documentation (section 12.3) -------------------------


def test_a_fixed_struct_says_nothing_invalidates_it() -> None:
	header, _ = emit("struct S { u32 a; u16 b; }")
	assert "INVALIDATION: nothing invalidates a S view" in header
	assert "no write can move another" in header


def test_a_frame_names_the_fields_that_invalidate_it() -> None:
	"""Section 12.3: the header documents, per view type, exactly which
	operations invalidate it. The C type system cannot enforce this, so the
	only other record of the rule would be in the compiler's head."""
	header, _ = emit("struct S { u16 n [max = 100]; u8 v[n]; u32 z; }")
	assert "INVALIDATION: a S view" in header
	assert "invalidated by writing `n`" in header
	assert "Re-acquire the view after any such write" in header


def test_a_frame_emits_generation_bumping_setters() -> None:
	header, _ = emit("struct S { u16 n [max = 100]; u8 v[n]; u32 z; }")
	assert ("static inline void situ_S_n_set(situ_msg_t *msg, situ_view_t view, "
	        "uint16_t value)") in header
	assert "situ_msg_touch(msg);" in header


def test_a_frame_view_takes_a_length() -> None:
	"""A frame's extent depends on the data, so the caller supplies what they
	have and the bounds check is made against that."""
	header, _ = emit("struct S { u16 n [max = 100]; u8 v[n]; }")
	assert "situ_S_view(const situ_msg_t *msg, uint32_t offset, uint32_t length," in header
	assert "if (length < SITU_S_SIZE_MIN) {" in header


def test_a_frame_has_no_size_fixed_constant() -> None:
	"""Emitting one would hand a caller a number that is wrong for every
	message but the shortest."""
	header, _ = emit("struct S { u16 n [max = 100]; u8 v[n]; }")
	assert "SITU_S_SIZE_FIXED" not in header
	assert "#define SITU_S_SIZE_MIN   2u" in header
	assert "#define SITU_S_SIZE_MAX   102u" in header


def test_an_unbounded_frame_says_why_it_has_no_maximum() -> None:
	header, _ = emit("struct S { u8 a; u8 rest[remaining]; }")
	assert "No SITU_S_SIZE_MAX" in header
	assert "Give the driving length field a `[max = N]`" in header


# -- dynamic accessors ------------------------------------------------------


def test_dynamic_offset_resolves_from_the_driving_field() -> None:
	header, _ = emit("struct S { u16 n [max = 100]; u8 v[n]; u32 z; }")
	assert "static inline uint32_t situ_S_z_offset(situ_view_t view)" in header
	# The driving field is at a static offset, so reading it is a constant load.
	assert "situ_get_be16(situ_base(view) + 0u)" in header


def test_remaining_measures_to_the_end_of_the_view() -> None:
	header, _ = emit("struct S { u8 a; u8 rest[remaining]; }")
	assert "situ_S_rest_len(situ_view_t view)" in header
	# Saturating. It was `view.limit - 1u`, which wraps when the members
	# before it claim more than the view holds -- and a `[remaining]` member
	# then reports about four billion bytes with a pointer past the end.
	assert "situ_remaining_u32(view.limit, 1u)" in header


def test_array_of_structs_gets_an_indexed_element_view() -> None:
	"""Acquiring the element view is the bounds check; the fields inside it are
	then constant offsets from its base (section 12.2)."""
	header, _ = emit("struct R { u32 id; u16 v; } struct S { u8 n; R rs[n]; }")
	assert "situ_S_rs_at(situ_view_t view, uint32_t index, situ_view_t *out)" in header
	assert "const uint32_t stride = SITU_R_SIZE_FIXED;" in header
	assert ("situ_view_sub(view, situ_element_u32(base, index, stride),"
	        " stride, out)") in header


def test_dynamic_array_gets_a_runtime_count() -> None:
	header, _ = emit("struct R { u32 id; } struct S { u8 n; R rs[n]; }")
	assert "static inline uint32_t situ_S_rs_count(situ_view_t view)" in header
	assert "SITU_S_RS_COUNT" not in header


def test_fixed_array_keeps_a_compile_time_count() -> None:
	header, _ = emit("struct R { u32 id; } struct S { R rs[4]; }")
	assert "#define SITU_S_RS_COUNT 4u" in header
	assert "situ_S_rs_count(situ_view_t view)" not in header


@pytest.mark.skipif(HOST_CC is None, reason="no host compiler")
@pytest.mark.parametrize("body", [
	"struct S { u16 n [max = 100]; u8 v[n]; u32 z; }",
	"struct S { u8 a; u8 rest[remaining]; }",
	"struct R { u32 id; u16 v; } struct S { u8 n; R rs[n]; u8 tail[remaining]; }",
	"struct S { u8 n [must_eq = 4]; u8 v[n]; u32 z; }",
	"struct R { u32 id; } struct S { u8 n; u8 pad[n]; u8 m; R rs[m]; }",
])
def test_dynamic_code_compiles_warning_clean(tmp_path: Path, body: str) -> None:
	compile_generated(tmp_path, body)


# -- phase 6 constructs -----------------------------------------------------


def test_opaque_gets_bytes_and_a_length() -> None:
	"""Treat-as-bytes is the whole of what an opaque region supports."""
	header, _ = emit("struct S { u16 n; opaque payload [n]; }")
	assert "situ_S_payload_len(situ_view_t view)" in header
	assert "situ_S_payload_ptr(situ_view_t view)" in header
	assert "no interior access" in header


def test_opaque_length_is_a_byte_count_not_an_element_count() -> None:
	header, _ = emit("struct S { u16 n; opaque payload [n]; }")
	# Through the leaf bound and the clamp, as every count is since
	# 26.646: `situ_leaf_u64` holds the `u16` to `SITU_LEAF_MAX` and
	# `situ_nonneg_u32` clamps once. What this test is about is the
	# absence of a `* 2u` -- an opaque region's size expression is
	# already bytes, so there are no elements to scale by. Held to the
	# frame as a run's is since 26.1835.
	body = header.split("situ_S_payload_len(")[1].split("\n}")[0]
	assert ("situ_nonneg_u32(situ_leaf_u64("
	        "situ_get_be16(situ_base(view) + 0u)))") in body
	assert "* 2u" not in body and "situ_remaining_u32" in body


VARINT = "varint_type v { encoding = leb128; max_bits = 64; minimal; }"


def test_a_varint_field_decodes() -> None:
	"""It got no accessor at all, on the argument that emitting one would
	pretend the width is fixed. The width is in the bytes, so the answer was
	two accessors rather than none -- invariant 11 again, an assertion of
	absence with a shelf life."""
	header, _ = emit(VARINT + "struct S { u16 a; v n; }")

	assert "situ_S_n_get(situ_view_t view, uint64_t *out)" in header
	assert "situ_S_n_len(situ_view_t view)" in header


def test_a_member_after_a_varint_is_placed_past_it() -> None:
	"""The bug the accessor was hiding. `_length_expression` had no case for a
	varint, so it fell to the array branch and returned zero: every member
	after one was placed as though it occupied nothing, and read the varint's
	own bytes. Silently, through an accessor that looked like any other."""
	header, _ = emit(VARINT + "struct S { u8 kind; v n; u16 after; }")

	assert "offset = situ_advance_u32(offset, (situ_S_n_len(view)),"\
		" view.limit);" in header


def test_a_varint_may_size_an_array() -> None:
	"""What a varint is usually for. `u8 payload[n]` was refused outright --
	a varint member never entered the field scope, so the error read "no
	fields are in scope at this point"."""
	header, _ = emit(VARINT + "struct S { v n; u8 payload[n]; }")

	assert "situ_S_payload_size_value" in header or \
	       "situ_S_n_value(view)" in header


def test_a_minimal_varint_refuses_a_padded_encoding() -> None:
	"""`minimal` is a canonicality claim, and one nothing enforced would be a
	comment."""
	header, _ = emit(VARINT + "struct S { v n; }")

	assert "if (used != situ_varint_len(raw)) {" in header
	assert "return SITU_ERR_CONSTRAINT;" in header


def test_a_non_minimal_varint_makes_no_such_check() -> None:
	header, _ = emit("varint_type w { encoding = leb128; max_bits = 64; }"
	                 "struct S { w n; }")

	assert "situ_varint_len" not in header


def test_a_zigzag_varint_decodes_signed() -> None:
	header, _ = emit("varint_type z { encoding = leb128; max_bits = 64;"
	                 " transform = zigzag; }struct S { z n; }")

	assert "situ_S_n_get(situ_view_t view, int64_t *out)" in header
	assert "situ_zigzag_decode(raw)" in header


@pytest.mark.skipif(HOST_CC is None, reason="no host compiler")
def test_a_varint_reads_the_bytes_after_it(tmp_path: Path) -> None:
	"""The whole point, and the regression that matters: `after` used to come
	back as the varint's own bytes."""
	header, source = emit(VARINT + "struct S { u8 kind; v n; u16 after; }")
	(tmp_path / "unit.h").write_text(header, encoding="ascii")
	(tmp_path / "unit.c").write_text(source, encoding="ascii")
	(tmp_path / "probe.c").write_text("""
#include "unit.h"

int main(void)
{
	/* kind = 1, n = 300 (leb128 AC 02), after = 0xBEEF */
	uint8_t buf[] = { 0x01, 0xAC, 0x02, 0xBE, 0xEF };
	situ_msg_t msg;
	situ_view_t view;
	uint64_t n = 0;

	situ_msg_init(&msg, buf, sizeof(buf));
	if (situ_S_view(&msg, 0, sizeof(buf), &view) != SITU_OK) return 1;

	if (situ_S_n_get(view, &n) != SITU_OK || n != 300u) return 2;
	if (situ_S_n_len(view) != 2u) return 3;
	if (situ_S_after_offset(view) != 3u) return 4;
	if (situ_S_after_get(view) != 0xBEEFu) return 5;

	return 0;
}
""", encoding="ascii")

	binary = tmp_path / "probe"
	build = subprocess.run(
		[HOST_CC or "cc", *WARNINGS, f"-I{RUNTIME}", f"-I{tmp_path}",
		 str(tmp_path / "probe.c"), str(tmp_path / "unit.c"),
		 str(RUNTIME / "situ.c"), "-o", str(binary)],
		capture_output=True, text=True)
	assert build.returncode == 0, build.stderr

	assert subprocess.run([str(binary)]).returncode == 0


def test_a_variant_gets_no_single_accessor() -> None:
	"""There is no one thing to hand back -- but its arms' members are
	reachable now, each behind the discriminant that selects it.

	A struct-typed arm gets a sub-view over it, guarded the same way; its
	own members belong to its type and are emitted there.
	"""
	header, _ = emit("enum K : u8 { a = 1, b = 2, }"
	                 "struct A { u16 x; } struct B { u32 y; }"
	                 "struct S { K k; variant v switch (k) "
	                 "{ case K.a: A p; case K.b: B q; } }")
	assert "exactly one of" in header
	assert "S.v.p, present when the discriminant selects `K.a`" in header
	assert "situ_S_v_p_view(situ_view_t view, situ_view_t *out)" in header


INDEXED = ("struct R { u32 id; u16 kind; }"
	"struct S { u16 n; indexed(offset_type = u16, count = n)"
	" { R entries[]; } }")


def test_an_indexed_region_gets_its_table_walked() -> None:
	"""It was the last construct no backend reached into: the header said the
	table was not walked yet and stopped there. Invariant 11 -- this used to
	assert the absence, and the absence had a shelf life."""
	header, _ = emit(INDEXED)

	assert "situ_S_entries_count(situ_view_t view)" in header
	assert "situ_S_entries_offset(situ_view_t view, uint32_t index," in header
	assert "situ_S_entries_at(situ_view_t view, uint32_t index," in header


def test_an_indexed_region_still_says_insertion_is_not_an_operation() -> None:
	"""The one thing the old note said that is still true, and the reason has
	not changed: every offset after the insertion point would have to move."""
	header, _ = emit(INDEXED)

	assert "Insertion is not an operation here" in header


def test_an_index_entry_is_read_in_the_region_s_byte_order() -> None:
	"""The placement recorded no endian, so a backend asking had nothing to ask
	and defaulted -- which reads a big-endian table little end first and hands
	back a plausible offset."""
	header, _ = emit(INDEXED)

	assert "situ_get_be16(situ_base(view) + at)" in header


def test_an_index_over_variable_elements_measures_one() -> None:
	"""The construct exists for elements that are not the same size, so the
	element has to be measured rather than assumed. `_is_run_element` gated the
	extent function on runs and nested members, so an indexed region asked for
	an extent that was simply never emitted and reported it could not compute
	one."""
	header, _ = emit("struct V { u16 len; u8 body[len]; }"
	                 "struct T { u16 n; indexed(offset_type = u16, count = n)"
	                 " { V varying[]; } }")

	assert "situ_V_extent(probe)" in header
	assert "situ_T_varying_at" in header


@pytest.mark.skipif(HOST_CC is None, reason="no host compiler")
@pytest.mark.parametrize("body", [
	"struct S { u16 n; opaque payload [n]; }",
	"struct S { u16 n; opaque payload [n]; u32 z; }",
	"varint_type v { encoding = leb128; max_bits = 64; minimal; }"
	"struct S { u16 a; v n; }",
	"enum K : u8 { a = 1, b = 2, }struct A { u16 x; } struct B { u32 y; }"
	"struct S { K k; variant v switch (k) { case K.a: A p; case K.b: B q; } }",
	"struct R { u32 id; }"
	"struct S { u16 n; indexed(offset_type = u16, count = n) { R entries[]; } }",
])
def test_phase_six_constructs_compile_warning_clean(tmp_path: Path, body: str) -> None:
	compile_generated(tmp_path, body)


# -- the cryptographic model (section 14) -----------------------------------

CRYPTO = PREAMBLE + """codec aead {
	length_preserving;
	seekable = linear;
	granularity = byte;
	authenticated;
	invertible;
	deterministic;
}
"""

SEALED = """struct S {
	u8  hop;
	authenticated { u32 seq; }
	sealed(aead) { u32 inner; }
	tag u8[16];
}
"""


def test_the_sealed_interior_takes_a_gated_view_type() -> None:
	header, _ = emit(SEALED, preamble=CRYPTO)

	assert "typedef struct situ_S_sealed_t {" in header
	assert "situ_S_sealed_open(situ_view_t view, int verified, situ_S_sealed_t *out)" in header
	assert "situ_S_sealed_inner_get(situ_S_sealed_t gate)" in header


def test_a_covered_field_gets_a_setter_that_takes_the_message() -> None:
	header, _ = emit(SEALED, preamble=CRYPTO)

	assert "situ_S_seq_set(situ_msg_t *msg, situ_view_t view, uint32_t value)" in header
	assert "situ_msg_mark_dirty(msg, SITU_S_TAG_DIRTY);" in header
	# And no plain one, or the obligation could be sidestepped by accident.
	assert "situ_S_seq_set(situ_view_t view" not in header


def test_an_uncovered_field_keeps_its_plain_setter() -> None:
	header, _ = emit(SEALED, preamble=CRYPTO)
	assert "situ_S_hop_set(situ_view_t view, uint8_t value)" in header


def test_a_tag_carries_its_covered_span_and_its_dirty_bit() -> None:
	header, _ = emit(SEALED, preamble=CRYPTO)

	assert "#define SITU_S_TAG_DIRTY 0x1u" in header
	assert "situ_S_tag_covered(situ_view_t view, uint32_t *offset, uint32_t *len)" in header
	assert "situ_S_tag_is_dirty(const situ_msg_t *msg)" in header
	assert "situ_S_tag_finalize(situ_msg_t *msg)" in header


def test_allow_unverified_read_generates_no_gate_and_says_so() -> None:
	header, _ = emit(SEALED.replace("sealed(aead) {",
	                                "sealed(aead) [allow_unverified_read] {"),
	                 preamble=CRYPTO)

	assert "typedef struct situ_S_sealed_t" not in header
	assert "bytes nobody has authenticated" in header
	assert "situ_S_sealed_inner_get(situ_view_t view)" in header


def test_a_region_whose_codec_expands_without_bound_stops_addressing() -> None:
	"""Nothing after it has an offset, and the header says why.

	Emitting arithmetic that ignored the expansion would put every later
	accessor on the wrong bytes, which is worse than no accessor at all.
	"""
	header, _ = emit("""struct S {
		coded body(squash) { u32 inner; }
		u32 trailer;
	}
	""", preamble=PREAMBLE + "codec squash { expansion = unbounded; not seekable; "
	                         "invertible; deterministic; }\n")

	assert "No accessor for `trailer`" in header
	assert "not known until it has been decoded" in header


def test_the_decline_note_calls_a_codec_a_codec_and_nothing_else() -> None:
	"""The sentence was reached by three shapes and true for one of them.

	`blocker.type_name` is a codec only where the blocker is a region. For a
	varint it is the varint type -- so the note read "codec `v` has no
	closed-form expansion" about a construct that has no codec -- and for a
	variant it is the literal word `variant`. Both are a diagnostic that is
	simply false, which is the class the counted-run branch beside them
	already exists to avoid (26.689).

	A false explanation is worse than the bland "its offset cannot be
	resolved" the other three backends write, because it sends the reader to
	change a codec that is not there.
	"""
	varint, _ = emit("""struct S {
		sealed body(aead) {
			v    n;
			u16  after;
		}
		tag u8 mac[16] covers(body);
	}
	""", preamble=CRYPTO + "varint_type v { encoding = leb128; max_bits = 32; }\n")

	assert "No accessor for `after`" in varint
	assert "codec `v`" not in varint
	assert "are `aead`'s output" in varint

	# Records a codec keeps the length of, so no walk steps over one.
	variant, _ = emit("""struct elem { u8 n; coded x(c) { u8 d[n]; } }
	struct S {
		u8 kind;
		variant body switch (kind) {
			case 1:  elem  recs[kind];
			default: u8    raw;
		}
		u16 after;
	}
	""", preamble=PREAMBLE + "codec c {"
	     " expansion = ratio_bounded(2, 1); seekable = none; }\n")

	assert "No accessor for `after`" in variant
	assert "codec `variant`" not in variant
	assert "one of its arms has no length this can compute" in variant


@pytest.mark.skipif(HOST_CC is None, reason="no host compiler")
def test_crypto_constructs_compile_warning_clean(tmp_path: Path) -> None:
	compile_generated(tmp_path, SEALED, preamble=CRYPTO)


@pytest.mark.skipif(HOST_CC is None, reason="no host compiler")
def test_the_stage_gate_is_a_compile_error_not_a_convention(tmp_path: Path) -> None:
	"""The other half of 14.3, which cannot be tested at run time.

	A caller holding an ordinary view cannot reach a single field of the sealed
	interior -- not by discipline, but because the program does not build. That
	is what makes "parse attacker-controlled plaintext before authenticating it"
	unrepresentable rather than discouraged, so it is asserted here by compiling
	the attempt and requiring it to fail.
	"""
	header, source = emit(SEALED, preamble=CRYPTO)
	(tmp_path / "unit.h").write_text(header, encoding="ascii")
	(tmp_path / "unit.c").write_text(source, encoding="ascii")
	(tmp_path / "probe.c").write_text(
		'#include "unit.h"\n'
		"uint32_t peek(situ_view_t view);\n"
		"uint32_t peek(situ_view_t view)\n"
		"{\n"
		"\treturn situ_S_inner_get(view);\n"
		"}\n", encoding="ascii")

	result = subprocess.run(
		[HOST_CC or "cc", *WARNINGS, f"-I{RUNTIME}", f"-I{tmp_path}", "-c",
		 str(tmp_path / "probe.c")],
		cwd=tmp_path, capture_output=True, text=True)

	assert result.returncode != 0, (
		"an unverified read of the sealed interior compiled; the stage gate of "
		"section 14.3 is not holding")


@pytest.mark.skipif(HOST_CC is None, reason="no host compiler")
def test_passing_a_plain_view_to_a_gated_accessor_is_refused(tmp_path: Path) -> None:
	"""The same gate, approached by the name that does exist.

	`situ_S_sealed_inner_get` is a real function; what it will not accept is a
	view nobody verified. C's struct types are not interchangeable, so the
	refusal is the type system's rather than a check that could be skipped.
	"""
	header, source = emit(SEALED, preamble=CRYPTO)
	(tmp_path / "unit.h").write_text(header, encoding="ascii")
	(tmp_path / "unit.c").write_text(source, encoding="ascii")
	(tmp_path / "probe.c").write_text(
		'#include "unit.h"\n'
		"uint32_t peek(situ_view_t view);\n"
		"uint32_t peek(situ_view_t view)\n"
		"{\n"
		"\treturn situ_S_sealed_inner_get(view);\n"
		"}\n", encoding="ascii")

	result = subprocess.run(
		[HOST_CC or "cc", *WARNINGS, f"-I{RUNTIME}", f"-I{tmp_path}", "-c",
		 str(tmp_path / "probe.c")],
		cwd=tmp_path, capture_output=True, text=True)

	assert result.returncode != 0, (
		"a plain view was accepted where a verified one is required")


@pytest.mark.skipif(HOST_CC is None, reason="no host compiler")
def test_a_namespaced_schema_compiles_warning_clean(tmp_path: Path) -> None:
	"""Two types of the same name in one file, and one header holding both."""
	compile_generated(tmp_path, """namespace outer {
		struct header { u8 version; u16 length; }
	}
	namespace inner {
		struct header { u32 seq; }
	}
	struct packet {
		outer::header out;
		inner::header in;
	}
	""")


# -- fixed point and BCD (section 8.1) ---------------------------------------


def test_fixed_point_hands_back_the_stored_integer() -> None:
	"""No floating point is generated. The target may have none, and the scale
	is exact, so the header carries it and the caller does the arithmetic in
	whatever type it has."""
	header, _ = emit("struct s { q16_16 gain; }")

	assert "int32_t situ_s_gain_get(situ_view_t view)" in header
	assert "#define SITU_S_GAIN_FRAC_BITS 16u" in header
	assert "#define SITU_S_GAIN_SCALE 65536" in header

	# In the code, not the prose: the comment explaining that no floating point
	# is generated contains the word "floating".
	code = [line for line in header.splitlines()
	        if line.strip() and not line.strip().startswith(("/*", "*", "//"))]
	assert not [line for line in code if "float" in line or "double" in line]


def test_the_unsigned_fixed_point_form_is_unsigned() -> None:
	header, _ = emit("struct s { uq8_8 ratio; }")

	assert "uint16_t situ_s_ratio_get(situ_view_t view)" in header
	assert "#define SITU_S_RATIO_SCALE 256" in header


def test_bcd_decodes_on_read_and_encodes_on_write() -> None:
	"""Returning the packed nibbles would make BCD a u32 with a comment. The
	point of the type is that the accessor knows what the nibbles mean."""
	header, _ = emit("struct s { bcd8 serial; }")

	assert "situ_bcd_decode(" in header
	assert "situ_bcd_encode(" in header
	assert "#define SITU_S_SERIAL_DIGITS 8u" in header
	assert "#define SITU_S_SERIAL_MAX 99999999u" in header


def test_a_bcd_field_is_validated_nibble_by_nibble() -> None:
	"""A BCD field can hold a bit pattern that is not a number, and the getter
	cannot report that -- it returns a number either way."""
	_, source = emit("struct s { bcd2 seconds; }")

	assert "situ_bcd_valid(" in source
	assert "SITU_ERR_CONSTRAINT" in source


def test_fixed_point_is_not_validated_at_all() -> None:
	"""Every bit pattern is a valid fixed-point number, which is the difference
	from BCD and the reason only one of them costs a check on parse."""
	_, source = emit("struct s { q16_16 gain; }")

	assert "situ_bcd_valid" not in source


# -- what a schema costs that does not use it (section 13.1) -----------------


def test_generated_code_includes_nothing_but_the_situ_runtime() -> None:
	"""The property that makes optional dependencies actually optional.

	situ ships the codecs it can generate and leaves the ones needing a real
	library to `extern`. That split is only worth anything if a schema pays for
	what it names and nothing else -- otherwise every user links a crypto
	library so that the few who seal a region can.
	"""
	header, source = emit("struct s { u16 a; u32 b; }")
	included = [line for line in (header + "\n" + source).splitlines()
	            if line.startswith("#include")]

	# The runtime, and the header the source belongs to. `<stdint.h>` and
	# `<stddef.h>` arrive through situ.h; generated code names nothing else.
	assert included == ['#include "situ.h"', '#include "unit.h"']


def test_a_sealed_region_pulls_in_no_crypto() -> None:
	"""`sealed(aes_gcm_128)` is the heaviest thing a schema can say, and it
	still links nothing: the gate takes the verification result as a parameter,
	so situ guards the bytes and the caller runs the cipher. A schema that seals
	a region and one that does not have the same dependencies -- none."""
	plain, _ = emit("struct s { u16 a; }")
	sealed, _ = emit("""codec aes_gcm_128 {
		granularity = byte;
		length_preserving;
		seekable;
		authenticated;
		invertible;
		deterministic;
	}
	impl aes_gcm_128 extern "my_aes_gcm_128";

	struct h { u8 v; u16 length; }
	struct s {
		u8   hop;
		authenticated { h hdr; u8 nonce[12]; }
		sealed(aes_gcm_128, nonce = nonce) { u16 inner; }
		tag  u8[16];
	}
	""")

	def includes(text: str) -> set[str]:
		return {line for line in text.splitlines() if line.startswith("#include")}

	assert includes(sealed) == includes(plain)
	for name in ("openssl", "sodium", "mbedtls", "aes.h"):
		assert name not in sealed


def test_declared_text_encoding_is_validated() -> None:
	"""Section 8.6 offers `[encoding]`; it used to parse and be dropped, so a
	schema could call a field ASCII and the generated code would neither check
	it nor record it."""
	_, ascii_source = emit("struct s { u8 tag[4] [encoding = ascii]; }")
	_, utf8_source  = emit("struct s { u8 name[8] [encoding = utf8]; }")

	assert "situ_ascii_valid((situ_base(view)) + 0u, 4u)" in ascii_source
	assert "situ_utf8_valid((situ_base(view)) + 0u, 8u)" in utf8_source
	assert "SITU_ERR_CONSTRAINT" in utf8_source


def test_text_without_an_encoding_is_not_validated() -> None:
	"""The attribute is the claim. A plain byte array makes none, and paying
	for a check nobody asked for would be the other way to get this wrong."""
	_, source = emit("struct s { u8 name[8]; }")

	# Named calls, not the substring: `situ_s_validate` contains "valid".
	assert "situ_ascii_valid" not in source
	assert "situ_utf8_valid" not in source


def test_a_nul_terminated_field_reports_its_content_length() -> None:
	"""The declared size is the capacity, so the other number -- how much of it
	is content -- is the one a caller would otherwise compute by hand."""
	header, source = emit("struct s { u8 name[8] [nul_terminated]; }")

	assert "uint32_t situ_s_name_len(situ_view_t view)" in header
	assert "situ_nul_len(situ_base(view) + 0u, 8u)" in header

	# And the terminator has to be there, or nobody knows where content stops.
	assert "situ_nul_terminated((situ_base(view)) + 0u, 8u)" in source


def test_a_nul_terminated_field_does_not_move_what_follows() -> None:
	"""Capacity, not content: the field is its declared size whatever it
	holds, which is the whole reason this reading was chosen."""
	terminated, _ = emit("struct s { u8 name[8] [nul_terminated]; u16 after; }")
	plain, _      = emit("struct s { u8 name[8]; u16 after; }")

	assert "#define SITU_S_SIZE_FIXED 10u" in terminated
	assert terminated.count("situ_get_be16(situ_base(view) + 8u)") == \
	       plain.count("situ_get_be16(situ_base(view) + 8u)") == 1


def test_a_plain_byte_array_gets_no_length_accessor() -> None:
	"""The attribute is the claim; without it the bytes are just bytes."""
	header, _ = emit("struct s { u8 name[8]; }")

	assert "situ_s_name_len" not in header
	assert "situ_s_name_ptr" in header


def test_an_enum_rejects_a_value_that_is_not_a_member() -> None:
	"""Section 8.7 makes `default = error` the default and says unknown values
	are rejected on parse. Every backend emitted that as a comment and
	validated nothing, so a field declared to admit two values took all 256."""
	header, source = emit('enum k : u8 { one = 1, two = 2 }\nstruct s { k kind; u8 pad; }')

	assert "int situ_k_is_known(situ_k_t value)" in header
	assert "situ_k_is_known(situ_s_kind_get(view))" in source


def test_default_pass_admits_what_it_says_it_admits() -> None:
	"""The other half of 8.7: a schema that opts out is not second-guessed."""
	header, source = emit('enum k : u8 { one = 1, two = 2, default = pass }\nstruct s { k kind; u8 pad; }')

	assert "situ_k_is_known" in header		# still offered
	assert "situ_k_is_known(situ_s_kind_get" not in source	# not demanded


# -- invariants (open question 3) --------------------------------------------


INVARIANT = (
	"struct h { u8 v; u16 kind; }\n"
	"struct s { u16 total; h hdr; u8 body[remaining]; }\n"
	"invariant s.total == size(s.hdr) + size(s.body);\n"
)


def test_a_derived_field_gets_no_setter() -> None:
	"""An invariant decides its value. A direct write would make the schema's
	own statement false, so the lattice refuses it before the backend does."""
	header, _ = emit(INVARIANT)

	assert "situ_s_total_get" in header
	assert "situ_s_total_set" not in header
	assert "mutate=Immutable" in header


def test_a_derived_field_gets_a_recompute() -> None:
	"""Refusing the write without offering the recompute would leave a schema
	that can state a relationship and never satisfy it."""
	header, _ = emit(INVARIANT)

	assert "void situ_s_total_recompute(situ_msg_t *msg, situ_view_t view)" in header
	assert "situ_msg_clear_dirty(msg, SITU_S_TOTAL_STALE)" in header
	assert "int situ_s_total_is_stale(const situ_msg_t *msg)" in header


def test_the_recompute_evaluates_the_expression() -> None:
	"""`size(hdr) + size(body)` over a 3-byte header and a `remaining` tail is
	3 plus whatever the view has left."""
	header, _ = emit(INVARIANT)

	assert "(3u + situ_remaining_u32(view.limit, 5u))" in header


def test_what_the_invariant_reads_is_marked_covered() -> None:
	"""The same words a tag gets, because it is the same obligation."""
	header, _ = emit(INVARIANT)

	assert "writing through this pointer leaves invariant total stale" in header


def test_an_expression_the_backend_cannot_evaluate_says_so() -> None:
	"""And leaves the refusal to write standing, so the invariant cannot be
	broken -- only left unsatisfiable, which is the honest half."""
	header, _ = emit("struct s { u16 total; u8 body[4]; }\n"
	                 "invariant s.total == size(s.body) * count(s.body) / 0;\n")

	assert "situ_s_total_set" not in header


# -- delimited members (section 8.6.1) --------------------------------------

FRAMED = (
	'struct s {\n'
	'\tu8  magic[4];\n'
	'\tu8  line[] until "\\r\\n";\n'
	'\tu16 count;\n'
	'}\n'
)


def test_a_delimited_member_gets_content_and_span() -> None:
	"""Two numbers, because a caller and the next member want different ones.
	`_len` is the content; `_span` is content plus delimiter, which is what the
	following member's offset is computed from."""
	header, _ = emit(FRAMED)

	assert "static inline uint32_t situ_s_line_len(situ_view_t view)" in header
	assert "static inline uint32_t situ_s_line_span(situ_view_t view)" in header
	# The scan reads from the member's own base rather than through `_ptr`.
	# With `[trim]` those differ -- `_ptr` skips the leading whitespace, and a
	# scan starting there would measure the wrong run.
	# The scan takes its base as a parameter now, and `_len(view)` passes
	# the resolved offset in. What the test is about -- that the scan starts
	# at the member's own base and not at `_ptr`, which `[trim]` moves -- is
	# unchanged.
	assert "situ_scan(situ_base(view) + at" in header
	assert ("situ_s_line_len(situ_view_t view)\n{\n"
		"\treturn situ_s_line_len_from(view, 4u);") in header


def test_the_delimiter_is_part_of_the_span_and_not_the_content() -> None:
	"""Members partition their struct's bytes exactly, so a delimiter nobody
	owned would be a hole between two members -- the same reason
	`nul_terminated` counts its capacity."""
	header, _ = emit(FRAMED)

	# One scan, its end and the delimiter after it where it is there
	# (26.1232): the span asked `terminated`, a second scan, for that.
	assert "const uint32_t end = situ_s_line_len_from(view, at);" in header
	assert ("return end + (end < (situ_remaining_u32(view.limit, at))"
		" ? 2u : 0u);") in header


def test_a_missing_delimiter_adds_nothing_to_the_span() -> None:
	"""The member ran to the end of the buffer. Claiming the delimiter's bytes
	anyway would put the next member past the limit its own bounds check
	trusts, which is a read outside the view the caller established."""
	header, _ = emit(FRAMED)

	# `_from(view, at)` now: everything that accumulates offsets has the
	# base in hand, and re-resolving it there is what made a loop over M
	# members cost M^2 scans while reading as one pass.
	# Short of the limit is where the scan found it; at the limit it did
	# not, and nothing is added (26.1232).
	assert "end < (situ_remaining_u32(view.limit, at)) ? 2u : 0u" in header


def test_a_later_members_offset_sums_the_scan() -> None:
	"""Not an inlined search: the member emits its own `_span` and everything
	downstream calls it, so one scan is described in one place.

	`_span_from(view, offset)` rather than `_span(view)`, because this loop
	has the running sum in hand and the plain form re-resolves the base by
	rescanning every member before it -- which made the sum cost far more
	than the scans it is adding up.
	"""
	header, _ = emit(FRAMED)

	assert "situ_s_count_offset" in header
	assert "offset = situ_advance_u32(offset,"\
		" (situ_s_line_span_from(view, offset)), view.limit);" in header


def test_validate_refuses_a_frame_with_no_delimiter_in_it() -> None:
	"""The one thing parse can check. That the content excludes the delimiter
	needs no check: the scan stops at the first one, so it holds by
	construction."""
	_, source = emit(FRAMED)

	assert "if (!situ_s_line_terminated(view))" in source
	assert "SITU_ERR_CONSTRAINT" in source


def test_a_capped_scan_stops_at_the_smaller_of_cap_and_buffer() -> None:
	"""A cap larger than what is left would read past the extent the one bounds
	check established, so the cap alone is not the limit."""
	header, _ = emit('struct s { u8 line[] until "\\r\\n" max 16; u8 rest[remaining]; }')

	assert "situ_min_u32(16u, situ_remaining_u32(view.limit, at))" in header


def test_a_relaxed_delimiter_scans_for_an_inert_one() -> None:
	header, _ = emit('struct s { u8 f[] until "," [quoted = "\\""]; u8 rest[remaining]; }')

	assert "situ_scan_relaxed(" in header
	assert "0x22u" in header or "34u" in header	# the quote byte
	assert "SITU_NO_BYTE" in header			# no escape byte


def test_the_delimiter_comment_reads_as_the_spec_writes_it() -> None:
	"""`"\\r\\n"` rather than `{0x0D, 0x0A}`: the comment exists to be checked
	against the specification somebody is implementing, and that document says
	CRLF."""
	header, _ = emit(FRAMED)

	assert '`"\\r\\n"`' in header


# -- text-encoded numbers (section 8.6.2) -----------------------------------

TEXTY = 'struct s { decimal u16 count until "\\r\\n" max 8; u8 body[count]; }'


def test_a_text_number_getter_can_fail() -> None:
	"""Every other scalar getter here returns the value, because every other
	conversion is total. A decimal parse is not, and a getter that returned 0
	for `12x4` would be handing back a number nobody wrote -- which is the
	whole of what `repr = TextConverted` means."""
	header, _ = emit(TEXTY)

	assert ("static inline situ_err_t situ_s_count_get"
	        "(situ_view_t view, uint16_t *out)") in header
	assert "situ_parse_uint(situ_s_count_ptr(view)" in header
	assert "return SITU_ERR_CONSTRAINT;" in header


def test_the_range_checked_is_the_declared_types() -> None:
	"""`u16` gives the value's domain, not its width in the buffer: a text
	number is as wide as the number."""
	header, _ = emit(TEXTY)

	assert "10u, 65535u, &value)" in header


def test_a_length_written_in_digits_is_parsed_not_loaded() -> None:
	"""Loading it read the ASCII as a big-endian integer, which is the kind of
	wrong that produces a plausible number: "10" came out as 0x3130."""
	header, _ = emit(TEXTY)

	assert "situ_s_body_len" in header
	assert "situ_get_be16" not in header.split("situ_s_body_len")[1][:200]
	assert "situ_s_count_value(view)" in header


def test_a_text_number_gets_no_raw_setter() -> None:
	"""Writing 4096 where 12 was takes two more digits than the field holds, so
	the write moves everything after it. The ordinary setter stored four raw
	bytes over the digits, which is not even the wrong number."""
	header, _ = emit(TEXTY)

	assert "No situ_s_count_set()" in header
	assert "static inline void situ_s_count_set(" not in header


def test_validate_refuses_digits_that_are_not_digits() -> None:
	"""A constraint like any other, so parse refuses it rather than leaving
	every caller of the getter to be the first to find out."""
	_, source = emit(TEXTY)

	assert "situ_s_count_get(view, &parsed)" in source


def test_a_signed_text_number_is_read_as_one() -> None:
	"""It used to be refused here, and this test asserted the refusal.

	The delimited form reads a sign now (26.297), so the assertion is the
	getter's shape instead: `situ_parse_int` and the type's own bounds,
	which is what separates it from the magnitude parse beside it.
	"""
	header, _ = emit('struct s { decimal i32 n until "\\r\\n"; }')

	assert "situ_parse_int(" in header
	assert "INT64_C(-2147483648), INT64_C(2147483647)" in header


def test_a_fractional_text_number_is_still_refused() -> None:
	"""The half of that refusal that did not move. A point and an exponent
	are a grammar rather than a number, which is the line decision 0020
	draws -- and it is drawn at the type, so `f32` never reaches a radix."""
	with pytest.raises(SituError, match="must be an "):
		emit('struct s { decimal f32 n until "\\r\\n"; }')


def test_a_text_number_needs_somewhere_to_stop() -> None:
	"""And the diagnostic offers both ways, because there are two and a
	reader who only hears about `until` writes SMTP's three-digit reply code
	as a delimited field with nothing to delimit it."""
	with pytest.raises(SituError, match="has no end") as caught:
		emit("struct s { decimal u32 n; }")

	rendered = caught.value.diagnostic.render()
	assert 'until ":"` stops it at a delimiter' in rendered
	assert "gives it a fixed width, padded" in rendered


# -- runs of records (section 8.6.3) ----------------------------------------

BLOCK = (
	'struct kv {\n'
	'\tu8 key[]   until ": ";\n'
	'\tu8 value[] until "\\r\\n";\n'
	'}\n'
	'struct blk {\n'
	'\tkv entries[] until "\\r\\n";\n'
	'\tu8 payload[remaining];\n'
	'}\n'
)


def test_a_run_of_records_is_walked_not_scanned() -> None:
	"""The distinction the two spellings hide. For a byte array the delimiter
	ends the content, so the scan looks anywhere; for a run it ends the run,
	and is a terminator only where an element would start. Scanning anywhere
	found the CRLF at the end of the first header line and stopped there."""
	header, _ = emit(BLOCK)

	assert "static inline uint32_t situ_blk_entries_count(situ_view_t view)" in header
	assert ("static inline situ_err_t situ_blk_entries_at"
	        "(situ_view_t view, uint32_t index, situ_view_t *out)") in header
	assert "situ_kv_extent(element)" in header


def test_the_element_type_gets_an_extent_function() -> None:
	"""The next element starts where this one ends, and for a struct whose own
	members are delimited that is not a constant."""
	header, _ = emit(BLOCK)

	assert "static inline uint32_t situ_kv_extent(situ_view_t view)" in header
	# Saturating, so a length past 2^32 cannot wrap the sum (26.1445).
	assert "extent = situ_add_sat_u32(extent, (situ_kv_key_span(view)));" in header


def test_only_a_run_element_gets_one() -> None:
	"""Emitted for every variable struct it was dead code in most headers, and
	in one case a function that summed a member with no resolvable length and
	returned a confident zero."""
	header, _ = emit("struct s { u8 n; u8 body[n]; }")

	assert "situ_s_extent" not in header


def test_the_walk_cannot_run_forever() -> None:
	"""A record whose members are all delimited and all empty occupies no
	bytes. A walk that advanced by that would not terminate on input somebody
	chose, which is a denial of service rather than a wrong answer.

	The overrun half is spelled `size > remaining` rather than
	`at + size > limit`: the sum wraps where `size` comes from a `u32` length
	field, and a wrapped sum is smaller than the truth, which admits the
	element it was meant to reject (26.676). The non-termination this test is
	about is the `size == 0` half and is unchanged.
	"""
	header, _ = emit(BLOCK)

	assert ("if (size == 0u || "
	        "size > situ_remaining_u32(view.limit, at))") in header


def test_the_terminator_belongs_to_the_run() -> None:
	"""So the member after it starts past the blank line, not on it."""
	header, _ = emit(BLOCK)

	assert "at = at + 2u;" in header
	assert "situ_blk_payload" in header


def test_a_run_whose_element_has_no_extent_says_so() -> None:
	"""A codec that says no more than how much it may add leaves an element
	whose length nothing here can compute, so a second one has nowhere to
	begin. Saying nothing would leave a reader looking for a typo."""
	header, _ = emit(
		"codec apart { expansion = ratio_bounded(2, 1); }\n"
		'impl apart extern "my_apart";\n'
		"struct e { u8 n; coded body(apart) { u8 q[n]; } }\n"
		'struct s { e items[] until "\\r\\n"; }\n'
	)

	assert "No accessors for `items`" in header
	assert "has no extent this build can compute" in header


def test_a_run_whose_element_takes_the_rest_is_walked() -> None:
	"""Its one element takes everything, so what ends the run does not come
	and `validate` says so; with none in it what is behind is read (26.1413)."""
	header, _ = emit(
		'struct e { u8 all[remaining]; }\n'
		'struct s { e items[] until "\\r\\n"; u8 x; }\n'
	)
	assert "situ_s_items_count(" in header and "situ_s_x_get(" in header


def test_the_harness_compiles_for_a_variable_struct() -> None:
	"""It never did. The harness declared `buf[SITU_X_SIZE_FIXED]` for every
	struct, and that macro is emitted only where a struct has one size -- so
	`gen-fuzz` produced C that did not compile for anything with a length
	field, a `[remaining]` tail or a delimiter. Those are the structs most
	likely to have a parsing bug, and none of them had ever been fuzzed."""
	text = fuzz_source("struct S { u8 n; u8 body[n]; }")

	assert "SITU_S_SIZE_FIXED" not in text
	assert "extent = size < SITU_S_SIZE_MAX" in text


def test_the_harness_allocates_the_frame_and_not_the_maximum() -> None:
	"""Otherwise it can only see an overrun bigger than the struct.

	The buffer was `uint8_t buf[SITU_X_SIZE_MAX]` with the frame a prefix of
	it, so an accessor running past the frame landed in the slack and no
	sanitizer had anything to say. Measured on the eraser that had lost its
	clamp: over a 258-byte buffer holding a six-byte frame it wrote 194
	bytes past the frame and ASan stayed silent, reporting success, while
	the same code over a six-byte allocation tripped it at once (26.317).

	Past the frame has to be past the ALLOCATION, so the harness asks for
	exactly `extent` bytes and gives them back.
	"""
	text = fuzz_source("struct S { u8 n; u8 body[n]; }")

	assert "uint8_t    *buf;" in text, "a pointer, not an array"
	assert "buf = (uint8_t *)malloc(extent);" in text
	assert "free(buf);" in text
	assert "buf[SITU_S_SIZE_MAX]" not in text, \
		"the slack this existed to remove"


def test_the_harness_erases_every_reachable_secret() -> None:
	"""The one family of accessor it never called.

	Its docstring says it "exercises every accessor the schema has without
	anybody maintaining a list", which was a claim about how the walk is
	derived rather than a fact about what it reaches: no harness in the tree
	contained the string `zeroize`, while three schemas carry `[secret]`
	members. They are also the only accessors that WRITE a span the data
	chose, which is what made the missing clamp in C's eraser a
	wire-controlled heap overflow nothing was looking for.

	Last in the function, because they write and every read above them
	should see the bytes the fuzzer sent.
	"""
	text = fuzz_source("struct S { u8 n; u8 key[n] [secret]; u16 tail; }")

	assert "situ_S_key_zeroize(view);" in text
	assert text.index("situ_S_key_zeroize") > text.index("situ_S_tail_get"), \
		"the eraser must run after the reads, not before them"


SEALED_SECRET = """struct S {
	u8  hop;
	sealed(aead) { u8 key[8] [secret]; u16 seq; }
	tag u8[16];
}
"""


def test_the_harness_opens_a_gate_and_reads_the_interior() -> None:
	"""Nothing reached a sealed interior before.

	The interior members are not in `own_entries` -- they belong to the
	region, not to the struct -- so the walk never saw them, and the region
	itself fell through to "no sub-view to reach through". 13 members across
	four schemas sat behind a gate, and `keystore`'s `secret_key` appeared
	nowhere in its own harness.
	"""
	text = fuzz_source(SEALED_SECRET, preamble=CRYPTO)

	assert "situ_S_sealed_t gate;" in text
	assert "situ_S_sealed_open(view, 1, &gate) == SITU_OK" in text
	assert "situ_S_sealed_seq_get(gate)" in text
	assert "situ_S_sealed_key_ptr(gate)" in text


def test_the_harness_erases_a_gated_secret_through_the_gate() -> None:
	"""And after the reads, as the ungated ones are.

	The eraser takes the gate rather than the view, so this could not be
	done from outside the block that opens it -- which is why the previous
	pass skipped gated secrets rather than erasing them wrongly.
	"""
	text = fuzz_source(SEALED_SECRET, preamble=CRYPTO)

	assert "situ_S_sealed_key_zeroize(gate);" in text
	assert text.index("situ_S_sealed_key_zeroize") \
		> text.index("situ_S_sealed_seq_get"), \
		"the eraser must run after the reads"


def test_the_harness_reads_an_unverified_interior_without_a_gate() -> None:
	"""`[unverified_ok]` means the accessors take the view, so no gate is
	opened and none exists to open. Its interior was equally unread, for the
	same reason and not for the gate's."""
	text = fuzz_source("""struct S {
	u8  hop;
	sealed body(aead) [allow_unverified_read] { u16 seq; }
	tag u8 mac[16] covers(body);
}
""", preamble=CRYPTO)

	assert "situ_S_body_seq_get(view)" in text
	assert "_open(view, 1, &gate)" not in text, "there is no gate to open"
	assert "situ_S_body_t gate;" not in text


#: How wide each byte-order load reads, so an offset can be turned into a
#: span. Anything unlisted counts as eight, which over-reports rather than
#: under-reports -- the direction to be wrong in for a detector.
_LOAD_WIDTH = {f"situ_get_{end}{bits}": bits // 8
               for end in ("be", "le", "ne") for bits in (16, 24, 32, 64)}

_READER = re.compile(
	r"static inline ([^\n]*?)\b(situ_\w+?)\(situ_view_t view[^)]*\)\s*\n"
	r"\{(.*?)\n\}", re.S)


def _constant_reads(body: str) -> list[tuple[int, int]]:
	"""The (offset, width) pairs a body reads at a constant offset."""
	found = [(int(m.group(2)), _LOAD_WIDTH.get(m.group(1), 8))
	         for m in re.finditer(
		         r"(situ_get_\w+)\(\s*situ_base\(view\)\s*\+\s*(\d+)u",
		         body)]
	found += [(int(m.group(1)), 1)
	          for m in re.finditer(r"\(situ_base\(view\)\)\[(\d+)u\]", body)]
	return found


@pytest.mark.parametrize("path", SCHEMAS, ids=ids(SCHEMAS))
def test_no_unguarded_reader_reaches_past_the_minimum(path: Path) -> None:
	"""An accessor with no bounds check is safe only inside `SIZE_MIN`.

	That is the whole of what acquisition promises: a frame shorter than the
	struct is refused there, so a reader at a constant offset within the
	minimum needs no check of its own and every one of them is written
	without one. A reader that reaches PAST the minimum has no such promise,
	and `dnsname`'s `label` is the case -- one byte at its smallest, with
	`body_pointer_low` reading byte 1 whenever `form` says 3 (26.325).

	Because it is a property of the generated text rather than of one
	member, this sweeps the corpus: 394 unguarded constant-offset readers,
	none of them past its own minimum. Removing the guard that fix added
	puts exactly one back, which is what makes the zero a measurement.

	What it cannot see, said plainly rather than left for somebody to
	assume: a read at a computed offset, a read through a pointer the
	function returns, and any guard spelled differently from the four it
	knows. It is a floor under one shape of mistake, not a proof of bounds.
	"""
	source, resolved, _ = analyse(path)
	header = generate(parse(source), resolved, path.stem).header

	minimum = {m.group(1).lower(): int(m.group(2))
	           for m in re.finditer(r"#define SITU_(\w+)_SIZE_MIN\s+(\d+)u",
	                                header)}

	# Which struct a function belongs to, built the way the emitter builds
	# the name rather than guessed from it. Guessing picked the longest
	# matching prefix, and `situ_image_relation_must_count_get` is
	# `image_relation`'s `must_count` where `image_relation_must` is also a
	# struct -- so it was charged against the wrong minimum and reported a
	# member that fits as one that does not.
	from situc.codegen.c.names import c_name

	owns = {}
	for struct in resolved.structs.values():
		for entry in struct.entries:
			path_ = entry.placement.path
			if not path_.startswith(struct.name + "."):
				continue
			local = c_name(path_[len(struct.name) + 1:])
			for suffix in ("get", "ptr", "len", "count"):
				owns[f"situ_{c_name(struct.name)}_{local}_{suffix}"] = \
					struct.name.lower()

	past = []
	for _ret, name, body in _READER.findall(header):
		if any(guard in body for guard in
		       ("situ_in_bounds", "situ_min_u32", "situ_remaining_u32",
		        "index >= ")):
			continue
		reads = _constant_reads(body)
		if not reads:
			continue
		owner = owns.get(name)
		if owner is None or owner not in minimum:
			continue
		worst = max(at + wide for at, wide in reads)
		if worst > minimum[owner]:
			past.append(f"{name} needs {worst} bytes, minimum {minimum[owner]}")

	assert not past, (
		f"{path.name}: unguarded reader(s) past the struct's minimum:\n  "
		+ "\n  ".join(past))


def test_the_smoke_input_clears_every_size_floor() -> None:
	"""The smoke test feeds each harness a fixed number of random bytes, and
	a harness returns at its struct's SIZE_MIN before touching anything.

	At 32 bytes it reached 168 of this tree's 181 structs and returned at
	once for the other 13 -- `cpio_entry` at 111, `keystore` at 87, `packet`
	at 62 -- which included both schemas whose sealed interiors had just
	stopped being unreachable. An input below the floor is not a weak test of
	a struct; it is no test of it, and the two print the same thing.

	Derived rather than typed: a schema arriving with a larger minimum fails
	this instead of quietly falling out of the smoke test. The dispatcher
	spends one byte choosing the struct, so the input must clear the floor by
	at least that.
	"""
	makefile = (ROOT / "test" / "generated" / "Makefile").read_text(
		encoding="utf-8")
	sizes = [int(n) for n in re.findall(r"head -c (\d+) /dev/urandom",
	                                    makefile)]
	assert sizes, "no smoke input size found in the Makefile"

	worst = 0
	for path in SCHEMAS:
		schema   = load_schema(path)
		resolved = resolve(schema, solve(schema))
		for struct in resolved.structs.values():
			floor = struct.layout.size_bytes
			if floor is not None:
				worst = max(worst, floor)

	assert min(sizes) > worst, (
		f"the smoke input is {min(sizes)} bytes and the largest struct floor "
		f"is {worst}; every struct at or above that is fed nothing")


def test_no_schema_has_an_interior_shape_the_harness_cannot_reach() -> None:
	"""The population, rather than the four shapes I happened to find.

	The interior reader handles a plain scalar, a constant byte array, a
	byte run and a run of wider scalars, and those four were enumerated by
	reading the emitted header for all ten interior members rather than
	guessed from the placement -- a `u16` run has `_count` and `_get(gate,
	i)` where a `u8` run has `_len` and `_ptr`, and calling the wrong one is
	a function the header does not declare.

	A fifth shape appearing inside a region emits a marked comment instead
	of a read, and this fails on it. Without that the member would simply
	stop being fuzzed, silently, which is how the erasers went missing.
	"""
	from situc.codegen.c import fuzz as fuzz_module

	unreached = []
	for path in SCHEMAS:
		schema   = load_schema(path)
		resolved = resolve(schema, solve(schema))
		text     = fuzz_module.generate(schema, resolved, path.stem)
		if fuzz_module.UNREACHED in text:
			unreached.append(path.name)

	assert not unreached, \
		f"an interior shape the harness cannot read, in: {unreached}"


def test_the_harness_gives_a_variable_struct_the_fuzzers_own_length() -> None:
	"""Better fuzzing than a constant: the extent that reaches the bounds
	check is one the fuzzer chose, and one it can shrink."""
	text = fuzz_source("struct S { u8 a; u8 rest[remaining]; }")

	assert "situ_S_view(&msg, 0, extent, &view)" in text


def test_the_harness_reads_the_last_byte_a_length_claims() -> None:
	"""Not the first. The length is attacker-controlled and the pointer is
	where it aims, so an off-by-one in the extent shows up at the end."""
	text = fuzz_source("struct S { u8 n; u8 body[n]; }")

	assert "situ_S_body_ptr(view)[n - 1u]" in text


def test_the_harness_walks_a_run_of_records() -> None:
	"""A run has a count and an indexed accessor rather than a pointer and a
	length, and the walk is the read that can run off the end."""
	text = fuzz_source('struct kv { u8 k[] until ":"; u8 v[] until "\\r\\n"; }\n'
	                   'struct S { kv items[] until "\\r\\n"; u8 r[remaining]; }')

	assert "situ_S_items_count(view)" in text
	assert "situ_S_items_at(view, i, &element)" in text


def test_the_harness_does_not_read_an_array_element_entry() -> None:
	"""`recs[]` describes every element at once and owns no bytes. Reading it
	emitted an accessor for a member that does not exist -- the shared walk
	knows that, and this loop had its own copy that did not."""
	text = fuzz_source("struct e { u16 x; }\nstruct S { u8 n; e recs[n]; }")

	assert "situ_S_recs_view" not in text


def test_the_harness_gates_a_versioned_read() -> None:
	text = fuzz_source("struct S [version = v] { u8 v; u32 b [since = 2]; }")

	assert "situ_S_b_get(view, &held) == SITU_OK" in text


def test_a_fixed_width_text_number_is_its_digits_wide() -> None:
	"""`decimal u16 code[3]` is three digits, which is three bytes. The
	generic array path multiplied the count by the scalar's width and made it
	six -- because everywhere else `[n]` counts elements of the declared type,
	and here the type is the value's domain rather than its storage."""
	header, _ = emit("struct s { decimal u16 code[3]; u8 sep; }")

	assert "SITU_S_SIZE_FIXED 4u" in header


def test_it_is_checked_against_the_fields_range_not_the_types() -> None:
	"""Three bytes hold 0..999, whatever `u16` would allow. A check written
	against the type accepts a value the field cannot represent."""
	header, _ = emit("struct s { decimal u16 code[3]; u8 sep; }")

	assert "10u, 999u, &value" in header


def test_a_fixed_width_text_number_needs_no_delimiter() -> None:
	with pytest.raises(SituError, match="says twice how wide it is"):
		emit('struct s { decimal u16 c[3] until ":"; u8 r[remaining]; }')



def test_a_coded_region_may_be_delimited() -> None:
	"""Scan first, decode second -- the order the protocols needing this
	specify. SMTP's dot-stuffing protects its own terminator, so `CRLF . CRLF`
	is unambiguous in the encoded bytes and would not be in the decoded ones.
	A decoder running first would have to know where to stop, which is what
	the scan is for."""
	header, _ = emit(
		"codec stuff { kernel = stuffing(worst_case = 3, per = 2, "
		"unit = stream, code = dot); }\n"
		"impl stuff derived;\n"
		'struct s { coded body(stuff) until "\\r\\n.\\r\\n" { u8 c[remaining]; } }')

	assert "situ_s_body_span" in header
	assert "0x0Du, 0x0Au, 0x2Eu, 0x0Du, 0x0Au" in header


def test_a_coded_region_gets_no_token_comparison() -> None:
	"""`_eq` over a transform's output would compare stuffed text -- or
	ciphertext -- against a literal somebody wrote in the clear."""
	header, _ = emit(
		"codec stuff { kernel = stuffing(worst_case = 3, per = 2, "
		"unit = stream, code = dot); }\n"
		"impl stuff derived;\n"
		'struct s { coded body(stuff) until "\\r\\n.\\r\\n" { u8 c[remaining]; } }')

	assert "situ_s_body_eq" not in header
	assert "the pointer above is" in header


# -- runs ending on a condition (section 8.6.6) -----------------------------

CHAIN = (
	"struct e { u8 next; u8 len; u8 d[(len + 1) * 8 - 2]; }\n"
	"struct s { e chain[] while (next == 43 || next == 44); u8 rest[remaining]; }\n"
)


def test_a_while_run_is_walked_and_the_condition_asked_after() -> None:
	"""The whole difference from a delimiter. `until` asks about the position
	before an element; this asks about the element just read, so the one that
	ends the run is part of it."""
	header, _ = emit(CHAIN)

	assert "situ_s_chain_count" in header
	assert "(situ_e_next_get(element) == 43)" in header
	# The condition is tested after the cursor advances, so the failing
	# element has already been counted.
	body = header.split("situ_s_chain_count")[1]
	# Anchored on the guard rather than on its parenthesisation: the point
	# is the order of the two, and counting brackets here would make this
	# a test of the renderer.
	assert body.index("n  = n + 1u") < body.index("if (!(")


def test_a_length_in_units_is_not_zero() -> None:
	"""`sized_by` holds a field path and holds nothing for arithmetic over
	one, so the length branch returned zero -- for a length counted in units,
	which is about as common as a length gets."""
	header, _ = emit(CHAIN)

	# The leaf is bounded before the arithmetic (14.2b), so the read is
	# wrapped -- the point here is the `* 8 - 2`, which is what a length
	# in units means and what was once computed as a count.
	#
	# Parenthesised at every operator because the text reaches a host
	# compiler, whose precedence table is not situ's in two of the four
	# backends. The grouping is the same one it always had; the parentheses
	# are what stop it depending on who reads it.
	assert "(((situ_leaf_u64(situ_e_len_get(view)) + 1) * 8) - 2)" in header


def test_the_substitution_takes_the_longest_name_first() -> None:
	"""Or `len` rewrites the `len` inside `hdr_ext_len` and the expression
	names a getter that does not exist."""
	header, _ = emit(
		"struct e { u8 len; u8 hdr_ext_len; u8 d[(hdr_ext_len + 1) * 8 - 2]; }\n"
		"struct s { e c[] while (len == 1); u8 r[remaining]; }\n")

	assert "situ_e_hdr_ext_len_get" in header
	assert "situ_e_len_get(view)_ext_len" not in header


def test_a_capped_run_stops_counting() -> None:
	"""RFC 8200 sets no limit on an extension chain, and a receiver walking an
	unbounded one on attacker-chosen input is the denial of service its own
	security section warns about."""
	header, _ = emit(
		"struct e { u8 next; u8 len; u8 d[(len + 1) * 8 - 2]; }\n"
		"struct s { e c[] while (next == 43) max 8; u8 r[remaining]; }\n")

	assert "n < 8u" in header


def test_the_member_after_a_run_is_placed() -> None:
	"""And placed through the run's `_from` helper, which it did not have.

	The accumulating loop has the base in hand, and `_span` re-resolves one by
	rescanning every member before the run -- the cost the delimited members
	shed when `_span_from` landed and the runs kept for three more phases
	(26.31)."""
	header, _ = emit(CHAIN)

	assert "offset = situ_advance_u32(offset,"\
		" (situ_s_chain_span_from(view, offset)), view.limit);" in header


def test_the_fuzz_harness_walks_a_while_run() -> None:
	"""Walking is the read that can run off the end, and this is the harness
	whose whole job is to try. It fell through to the nested-struct branch and
	named a `_view` accessor a run does not have."""
	text = fuzz_source(
		"struct e { u8 k; u8 u; u8 b[(u + 1) * 4 - 2]; }\n"
		"struct S { e chain[] while (k == 1) max 6; u8 tail[remaining]; }\n")

	assert "situ_S_chain_count(view)" in text
	assert "situ_S_chain_at(view, i, &element)" in text
	assert "situ_S_chain_view" not in text


# -- measuring a struct whose members are fractions of a byte ---------------

PACKED = """
struct label { u2 form; u6 rest; u8 text[rest]; }
struct run { label labels[] while (form == 0) max 8; }
"""


def test_a_bit_packed_element_contributes_its_bits_to_the_extent() -> None:
	"""It measured each member in whole bytes and summed those, so `u2` and
	`u6` contributed 0 each and a label came out one byte long -- one byte
	being `text`'s. A run over it then walked the same byte forever, or
	rather until `max`, reading each label at the offset of the last.

	Two bits and six bits are one byte only when they are added as bits.
	"""
	header, _ = emit(PACKED)

	# One byte for the packed pair, plus however many `rest` says.
	assert "uint32_t extent = 1u;" in header
	assert ("extent = situ_add_sat_u32(extent, ((uint32_t)situ_nonneg_u32("
	        "situ_leaf_u64((uint8_t)situ_bits_get_msb(") in header


@pytest.mark.skipif(HOST_CC is None, reason="no host compiler")
def test_the_run_over_it_advances_by_that_extent(tmp_path: Path) -> None:
	"""The half a grep cannot check: whether the walk actually moves. Built
	and *run*, because a probe that only compiles asserts that the accessors
	exist and nothing at all about where they land."""
	header, source = emit(PACKED)
	(tmp_path / "unit.h").write_text(header, encoding="ascii")
	(tmp_path / "unit.c").write_text(source, encoding="ascii")
	(tmp_path / "probe.c").write_text("""
#include "unit.h"

int main(void)
{
	/* Two labels: (form 0, rest 2) "hi", then (form 0, rest 1) "x". */
	uint8_t bytes[] = { 0x02, 'h', 'i', 0x01, 'x' };

	situ_msg_t msg;
	situ_view_t view, first, second;

	situ_msg_init(&msg, bytes, (uint32_t)sizeof bytes);
	if (situ_run_view(&msg, 0, (uint32_t)sizeof bytes, &view) != SITU_OK)
		return 1;
	if (situ_run_labels_at(view, 0, &first) != SITU_OK)
		return 2;
	if (situ_run_labels_at(view, 1, &second) != SITU_OK)
		return 3;

	/* Three bytes on, not one: the packed pair plus the two of text. */
	if ((uint32_t)(second.base - first.base) != 3u)
		return 4;
	return 0;
}
""", encoding="ascii")

	binary = tmp_path / "probe"
	build = subprocess.run(
		[HOST_CC or "cc", *WARNINGS, f"-I{RUNTIME}", f"-I{tmp_path}",
		 str(tmp_path / "probe.c"), str(tmp_path / "unit.c"),
		 str(RUNTIME / "situ.c"), "-o", str(binary)],
		capture_output=True, text=True)
	assert build.returncode == 0, build.stderr

	assert subprocess.run([str(binary)]).returncode == 0


# -- a run whose element is a variant ---------------------------------------

DNS_LABEL = """
struct label {
	u2 form;
	u6 rest;
	variant body switch (form) {
		case 0:  u8 text[rest];
		case 3:  u8 pointer_low;
		default: error;
	}
}
struct name { label labels[] while (form == 0 && rest != 0) max 128; }
"""


def test_a_variants_extent_is_a_switch_on_the_discriminant() -> None:
	"""It was "unknowable", which is true of the *constant* and false of the
	value: each arm has a length, and which one applies is a question the
	generated code can ask. Refusing the whole class refused every run over a
	variant, which is most of what a compressed DNS name is."""
	header, _ = emit(DNS_LABEL)

	assert "situ_label_form_get(view) == 0u ?" in header
	assert "situ_label_form_get(view) == 3u ? 1u" in header


@pytest.mark.skipif(HOST_CC is None, reason="no host compiler")
def test_a_compressed_name_walks(tmp_path: Path) -> None:
	"""The four shapes a DNS name comes in, against a hand-checked count and
	extent. Uncompressed ends at the root label; a pointer ends the run
	wherever it appears, including at the front.

	Not a grep: an extent that is short by one still emits every accessor and
	still compiles, and only walking real bytes says which byte it stopped on.
	"""
	header, source = emit(DNS_LABEL)
	(tmp_path / "unit.h").write_text(header, encoding="ascii")
	(tmp_path / "unit.c").write_text(source, encoding="ascii")
	(tmp_path / "probe.c").write_text("""
#include "unit.h"

static int walk(uint8_t *b, uint32_t n, uint32_t labels, uint32_t extent,
                situ_err_t want)
{
	situ_msg_t msg;
	situ_view_t view, element;
	uint32_t i;

	situ_msg_init(&msg, b, n);
	if (situ_name_view(&msg, 0, n, &view) != SITU_OK)
		return 1;
	if (situ_name_labels_count(view) != labels)
		return 2;
	if (situ_name_labels_span(view) != extent)
		return 3;

	for (i = 0; i < labels; i++) {
		if (situ_name_labels_at(view, i, &element) != SITU_OK)
			return 4;
		if (situ_label_validate(element) != want)
			return 5;
	}
	return 0;
}

int main(void)
{
	uint8_t plain[]  = { 3,'w','w','w', 7,'e','x','a','m','p','l','e',
	                     3,'c','o','m', 0 };
	uint8_t whole[]  = { 0xC0, 0x0C };
	uint8_t suffix[] = { 3,'w','w','w', 0xC0, 0x0C };
	uint8_t bad[]    = { 0x40, 0x00 };

	/* www + example + com + the root label, and 4+8+4+1 bytes. */
	if (walk(plain, sizeof plain, 4, 17, SITU_OK))
		return 1;
	/* A pointer is a whole name by itself: one label, two bytes. */
	if (walk(whole, sizeof whole, 1, 2, SITU_OK))
		return 2;
	/* www, then a pointer to the rest. */
	if (walk(suffix, sizeof suffix, 2, 6, SITU_OK))
		return 3;
	/* form 1 selects no arm, and `default: error` says so. */
	if (walk(bad, sizeof bad, 1, 1, SITU_ERR_VERSION))
		return 4;
	return 0;
}
""", encoding="ascii")

	binary = tmp_path / "probe"
	build = subprocess.run(
		[HOST_CC or "cc", *WARNINGS, f"-I{RUNTIME}", f"-I{tmp_path}",
		 str(tmp_path / "probe.c"), str(tmp_path / "unit.c"),
		 str(RUNTIME / "situ.c"), "-o", str(binary)],
		capture_output=True, text=True)
	assert build.returncode == 0, build.stderr

	assert subprocess.run([str(binary)]).returncode == 0


def test_an_unrecognised_discriminant_is_rejected() -> None:
	"""Section 14.5 has always said `default: error` rejects one, and no
	backend rejected it: `SITU_ERR_VERSION` was defined, commented "unknown
	version or variant discriminant", and returned by nothing. It stayed
	invisible while a variant had no extent, because nothing walked one."""
	_, source = emit(DNS_LABEL)

	assert "return SITU_ERR_VERSION;" in source
	assert "situ_label_form_get(view) != 0u" in source
	assert "situ_label_form_get(view) != 3u" in source


def test_an_arm_for_every_value_needs_no_such_check() -> None:
	"""A `default` arm that selects a member accepts anything, so there is no
	unrecognised discriminant to reject."""
	_, source = emit("struct s { u8 k; variant v switch (k) { case 0: u8 a; "
	                 "default: u32 b; } }")

	assert "SITU_ERR_VERSION" not in source


def test_the_check_names_the_arms_as_the_schema_spelled_them() -> None:
	"""The comparison is against the folded integer, because `case K.a:` has
	to become one in four languages and each spells an enum member
	differently. The comment keeps the name the author wrote."""
	_, source = emit("enum k : u8 { a = 1, b = 2 }\n"
	                 "struct s { k which; variant v switch (which) "
	                 "{ case k.a: u8 p; case k.b: u32 q; default: error; } }")

	assert "an arm for k.a, k.b" in source
	assert "!= 1u" in source and "!= 2u" in source


# -- a length the message declares, and the frame it has to fit -------------

OVERLONG = "struct s { u8 n; u16 want; u8 body[want]; u8 tail[remaining]; }"


def test_a_declared_length_is_clamped_to_the_frame() -> None:
	"""`u8 body[want]` with a `u16` length claims up to 65535 bytes. The
	accessor returned that number beside a pointer at the frame base, so
	`ptr(view)[len(view) - 1]` read 65 kilobytes past a 32-byte frame.

	Section 20.2 amortises the bounds check at the frame boundary, and that
	argument holds for offsets the frame is known to contain. A length the
	*message* chooses is not one of those, and nothing had noticed the gap.
	"""
	header, _ = emit(OVERLONG)

	assert ("situ_min_u32((uint32_t)situ_nonneg_u32(situ_leaf_u64("
	        "situ_get_be16(situ_base(view) + 1u)))," ) in header
	assert "situ_remaining_u32(view.limit," in header


def test_and_validate_calls_such_a_message_malformed() -> None:
	"""Clamping alone silently turns a lie into a truncation. The accessor
	keeps a caller who skipped validation safe; this is what tells a caller
	who did not that the message is wrong rather than short."""
	_, source = emit(OVERLONG)

	assert "the length the message declares has to fit" in source
	assert "return SITU_ERR_BOUNDS;" in source


def test_a_remaining_member_saturates_rather_than_wrapping() -> None:
	"""Its length is `limit - offset`, and the offset is arithmetic over
	fields the message controls. In `uint32_t` that wrapped to about four
	billion, with a pointer past the end -- which is how a fuzzer found this,
	on a schema that had been in the tree since phase 5 and had never been
	fuzzed."""
	header, _ = emit(OVERLONG)

	assert "situ_remaining_u32(view.limit," in header
	assert "view.limit -" not in header


@pytest.mark.skipif(HOST_CC is None, reason="no host compiler")
def test_the_two_answers_agree_on_a_real_message(tmp_path: Path) -> None:
	"""Run, because both halves are about what happens at run time."""
	header, source = emit(OVERLONG)
	(tmp_path / "unit.h").write_text(header, encoding="ascii")
	(tmp_path / "unit.c").write_text(source, encoding="ascii")
	(tmp_path / "probe.c").write_text("""
#include "unit.h"

int main(void)
{
	/* Says 1000 bytes of body; the frame is 16. */
	uint8_t buf[16] = { 0 };
	situ_msg_t msg;
	situ_view_t view;

	buf[1] = 0x03; buf[2] = 0xE8;

	situ_msg_init(&msg, buf, (uint32_t)sizeof buf);
	if (situ_s_view(&msg, 0, (uint32_t)sizeof buf, &view) != SITU_OK)
		return 1;

	/* 16 bytes of frame, 3 before the body: 13 are really there. */
	if (situ_s_body_len(view) != 13u)
		return 2;
	/* And the last byte it hands out is inside the buffer. */
	if (situ_s_body_ptr(view) + situ_s_body_len(view) > buf + sizeof buf)
		return 3;
	/* The message is malformed, not short, and validate says so. */
	if (situ_s_validate(view) != SITU_ERR_BOUNDS)
		return 4;
	return 0;
}
""", encoding="ascii")

	binary = tmp_path / "probe"
	build = subprocess.run(
		[HOST_CC or "cc", *WARNINGS, f"-I{RUNTIME}", f"-I{tmp_path}",
		 str(tmp_path / "probe.c"), str(tmp_path / "unit.c"),
		 str(RUNTIME / "situ.c"), "-o", str(binary)],
		capture_output=True, text=True)
	assert build.returncode == 0, build.stderr

	assert subprocess.run([str(binary)]).returncode == 0


# -- a member the data positions (section 9.8) ------------------------------

LOCATED = "struct s { u32 off; u16 n; u8 body[n] at off; u16 after; }"


def test_a_located_member_takes_the_message_as_well_as_the_view() -> None:
	"""`situ_view_t` is `{ base, limit, generation }` and carries no message
	origin; only `situ_msg_t` knows where offset zero is. An offset measured
	from the start of the message therefore needs both.

	The alternative was a fourth word in every view, growing the core type by
	half for a construct few schemas use.
	"""
	header, _ = emit(LOCATED)

	assert ("static inline situ_err_t situ_s_body_view(const situ_msg_t *msg,"
	        " situ_view_t view, situ_view_t *out)") in header


def test_it_places_nothing_after_itself() -> None:
	"""The property that makes the construct worth having, rather than a
	variable-length member with extra steps. A located member joins no offset
	chain, so `after` is where it would be if `body` were not written at
	all."""
	header, _ = emit(LOCATED)

	assert "s.after : u16  at AbsoluteStatic(0x06)" in header
	assert "static inline uint16_t situ_s_after_get(situ_view_t view)" in header


@pytest.mark.skipif(HOST_CC is None, reason="no host compiler")
def test_the_offset_is_checked_on_every_use(tmp_path: Path) -> None:
	"""Section 20.2 amortises the bounds check at the frame boundary, and that
	covers offsets the frame is known to contain. This one is a number the
	message chooses and can point anywhere, so it is checked per call -- which
	is what `offset = DataPlaced` in the map is telling you it costs.
	"""
	header, source = emit(LOCATED)
	(tmp_path / "unit.h").write_text(header, encoding="ascii")
	(tmp_path / "unit.c").write_text(source, encoding="ascii")
	(tmp_path / "probe.c").write_text("""
#include <string.h>
#include "unit.h"

int main(void)
{
	/* The struct starts at 4, not at 0. With it at 0 the view base and the
	 * message base are the same pointer, and reading the offset from the
	 * wrong one gives the right answer -- which is how the first version of
	 * this test passed against a generator that used the view. */
	uint8_t buf[28] = { 0 };
	situ_msg_t msg;
	situ_view_t view, body;

	buf[4 + 3] = 16;		/* off = 16, from the message base */
	buf[4 + 5] = 4;			/* n = 4 */
	buf[4 + 6] = 0xBE; buf[4 + 7] = 0xEF;	/* after */
	memcpy(buf + 16, "DATA", 4);

	situ_msg_init(&msg, buf, (uint32_t)sizeof buf);
	if (situ_s_view(&msg, 4, &view) != SITU_OK)
		return 1;

	/* `after` sits where it would if `body` were not declared at all. */
	if (situ_s_after_get(view) != 0xBEEF)
		return 2;

	if (situ_s_body_view(&msg, view, &body) != SITU_OK)
		return 3;
	if (body.base != buf + 16 || body.limit != 4u)
		return 4;
	if (memcmp(body.base, "DATA", 4) != 0)
		return 5;

	/* An offset the message chooses, pointing outside the buffer. */
	buf[4 + 3] = 200;
	if (situ_s_body_view(&msg, view, &body) != SITU_ERR_BOUNDS)
		return 6;

	/* And one whose length runs off the end from a legal start. */
	buf[4 + 3] = 26; buf[4 + 5] = 8;
	if (situ_s_body_view(&msg, view, &body) != SITU_ERR_BOUNDS)
		return 7;
	return 0;
}
""", encoding="ascii")

	binary = tmp_path / "probe"
	build = subprocess.run(
		[HOST_CC or "cc", *WARNINGS, f"-I{RUNTIME}", f"-I{tmp_path}",
		 str(tmp_path / "probe.c"), str(tmp_path / "unit.c"),
		 str(RUNTIME / "situ.c"), "-o", str(binary)],
		capture_output=True, text=True)
	assert build.returncode == 0, build.stderr

	assert subprocess.run([str(binary)]).returncode == 0


# -- framing a stream -------------------------------------------------------

STREAM_FRAMED = "struct s { u8 version; u16 n; u8 body[n]; u16 trailer; }"


@pytest.mark.skipif(HOST_CC is None, reason="no host compiler")
def test_a_length_field_is_never_read_before_it_has_arrived(tmp_path: Path) -> None:
	"""The case every hand-written framing loop gets wrong: a `u16` length
	read from one byte that has arrived and one that has not is a guess, and
	the guess sizes the next read.

	Fed one byte at a time, `required` must never report a total derived from
	a field it could not yet see -- so it reports `SIZE_MIN` until the length
	is wholly present, and the real total afterwards.
	"""
	header, source = emit(STREAM_FRAMED)
	(tmp_path / "unit.h").write_text(header, encoding="ascii")
	(tmp_path / "unit.c").write_text(source, encoding="ascii")
	(tmp_path / "probe.c").write_text("""
#include "unit.h"

int main(void)
{
	/* version(1) + n(2) + body(4) + trailer(2) = 9. */
	uint8_t whole[9] = { 1, 0, 4, 'D','A','T','A', 0xBE, 0xEF };
	uint32_t have, need;

	for (have = 0; have < sizeof whole; have++) {
		if (situ_s_required(whole, have, &need) != SITU_ERR_TRUNCATED)
			return 1;
		/* Never more than the truth, and never less than what is here. */
		if (need > sizeof whole || need <= have)
			return 2;
		/* Before the length has arrived, the only honest answer is the
		 * minimum -- reading `n` from byte 1 alone would say 0x0004 or
		 * 0x0400 depending on which byte turned up first. */
		if (have < 3u && need != SITU_S_SIZE_MIN)
			return 3;
		/* Once it has, the answer is exact. */
		if (have >= SITU_S_SIZE_MIN && need != sizeof whole)
			return 4;
	}

	if (situ_s_required(whole, (uint32_t)sizeof whole, &need) != SITU_OK)
		return 5;
	if (need != sizeof whole)
		return 6;

	/* More than a whole message is still a whole message, and the answer is
	 * where this one ends -- which is what lets a caller consume and shift. */
	if (situ_s_required(whole, 64u, &need) != SITU_OK || need != sizeof whole)
		return 7;
	return 0;
}
""", encoding="ascii")

	binary = tmp_path / "probe"
	build = subprocess.run(
		[HOST_CC or "cc", *WARNINGS, f"-I{RUNTIME}", f"-I{tmp_path}",
		 str(tmp_path / "probe.c"), str(tmp_path / "unit.c"),
		 str(RUNTIME / "situ.c"), "-o", str(binary)],
		capture_output=True, text=True)
	assert build.returncode == 0, build.stderr

	assert subprocess.run([str(binary)]).returncode == 0


def test_a_fixed_size_struct_is_framed_too() -> None:
	"""Its answer never depends on the bytes, and it is generated anyway: a
	caller framing a stream should not need one loop for the fixed messages
	and another for the rest, and a struct that gains a length field later
	keeps the same call."""
	header, _ = emit("struct s { u8 a; u32 b; }")

	assert "situ_s_required(const uint8_t *data, uint32_t have" in header
	assert "*need = SITU_S_SIZE_FIXED;" in header


def test_a_remaining_tail_is_declined_and_says_why() -> None:
	"""It ends where the view ends, so how long one is is the transport's
	answer rather than the message's. Framing it is the layer below's job."""
	header, _ = emit("struct s { u8 a; u8 rest[remaining]; }")

	assert "situ_s_required" not in header.replace("No `s_required", "")
	assert "the transport's answer rather than the message's" in header


@pytest.mark.skipif(HOST_CC is None, reason="no host compiler")
def test_every_prefix_of_a_real_request_answers_honestly(tmp_path: Path) -> None:
	"""The claim the entry made: an HTTP header block could not be framed.

	`example/http` rather than a schema written for this, because that is
	what the entry named and 26.32's rule is that the worked example is the
	claim. Every prefix of a real request must come back truncated, and every
	bound must be a bound: greater than what is in hand, and never more than
	the message turns out to be. A framer that overshoots stalls waiting for
	bytes that will not come."""
	header, source = emit((ROOT / "example" / "http" / "http.situ")
	                      .read_text(encoding="ascii"), preamble="")
	(tmp_path / "unit.h").write_text(header, encoding="ascii")
	(tmp_path / "unit.c").write_text(source, encoding="ascii")
	(tmp_path / "probe.c").write_text(r"""
#include "unit.h"

const char req[] =
	"GET /index.html HTTP/1.1\r\n"
	"Host: example.com\r\n"
	"Accept: */*\r\n"
	"\r\n";

int main(void)
{
	const uint32_t whole = (uint32_t)(sizeof req - 1);
	uint32_t need, i;

	for (i = 0; i < whole; i++) {
		if (situ_request_head_required((const uint8_t *)req, i, &need)
		    == SITU_OK)
			return 1;
		if (need <= i || need > whole)
			return 2;
	}
	if (situ_request_head_required((const uint8_t *)req, whole, &need)
	    != SITU_OK)
		return 3;
	return need == whole ? 0 : 4;
}
""", encoding="ascii")

	binary = tmp_path / "probe"
	built  = subprocess.run(
		[HOST_CC or "cc", *WARNINGS, f"-I{RUNTIME}", f"-I{tmp_path}",
		 str(tmp_path / "probe.c"), str(tmp_path / "unit.c"),
		 str(RUNTIME / "situ.c"), "-o", str(binary)],
		capture_output=True, text=True)
	assert built.returncode == 0, built.stderr

	assert subprocess.run([str(binary)]).returncode == 0


def test_a_record_run_is_framed_through_its_elements() -> None:
	"""It was declined, because the walk that finds its terminator stops just
	as readily at the end of what has arrived and nothing it emits tells the
	two apart. That is true of the walk and not of the element: asking each
	one's own `required` separates "the run ended" from "the bytes ran out",
	which is the same question one level down."""
	header, _ = emit('struct f { u8 k; u8 v[] until ";"; }\n'
	                 'struct s { u16 n; f fields[] until "\\r\\n"; }')

	assert "a run of records ends at a terminator" not in header
	# Saturating, and guarded: the cursor has been advanced by a length the
	# message chose, so `have - pos` underflowed and the element was
	# asked to frame from a pointer past the end (26.678).
	assert "if (have < pos) {" in header
	# `pos` and not `at`, which is 26.685: `at` is the running TOTAL and
	# includes every fixed member, INCLUDING the ones after this run, so
	# passing it as the element's offset read each element that many bytes
	# late. `withtail { u8 n; one d[n]; u16 t; }` answered complete at five
	# bytes of six. The cursor starts at the member's own base and both
	# advance by each element's `part`.
	assert ("situ_f_required(data + pos, "
	        "situ_remaining_u32(have, pos), &part)") in header
	assert "if (situ_scan(data + pos, 2u, situ_s_fields_delim, 2u) == 0u) {" \
		in header
	# And the two are distinct declarations, or the fix is a rename.
	assert "uint32_t pos = " in header
	assert "uint32_t at = " in header


TWO_LENGTHS = "struct s { u16 n; u8 a[n]; u16 m; u8 b[m]; }"


@pytest.mark.skipif(HOST_CC is None, reason="no host compiler")
def test_a_length_behind_a_variable_member_is_guarded(tmp_path: Path) -> None:
	"""The case the per-member check exists for, and the one a simpler design
	misses.

	`m` sits at `2 + n`, so reading it is only safe once `n` bytes of `a` have
	arrived. Where every length field is at a static offset the `SIZE_MIN`
	gate already covers them all, and the per-member check looks redundant --
	which is how the first version of this test passed with the check deleted.
	Here it is the only thing standing between `required` and a read past the
	end of the caller's buffer, so this is built under ASan.
	"""
	header, source = emit(TWO_LENGTHS)
	(tmp_path / "unit.h").write_text(header, encoding="ascii")
	(tmp_path / "unit.c").write_text(source, encoding="ascii")
	(tmp_path / "probe.c").write_text("""
#include <stdlib.h>
#include <string.h>
#include "unit.h"

int main(void)
{
	/* n = 200, so `m` claims to sit at offset 202. Six bytes have arrived.
	 * A heap buffer of exactly six, so a read past it is a fault ASan sees
	 * rather than whatever happened to be on the stack. */
	uint8_t *part = malloc(6);
	uint32_t need;
	situ_err_t got;

	if (part == NULL)
		return 1;
	part[0] = 0; part[1] = 200;
	memset(part + 2, 'x', 4);

	got = situ_s_required(part, 6u, &need);
	free(part);

	if (got != SITU_ERR_TRUNCATED)
		return 2;
	/* 4 fixed bytes plus the 200 `n` claims, and not one byte of `m`. */
	if (need != 204u)
		return 3;
	return 0;
}
""", encoding="ascii")

	binary = tmp_path / "probe"
	build = subprocess.run(
		[HOST_CC or "cc", *WARNINGS, "-fsanitize=address",
		 f"-I{RUNTIME}", f"-I{tmp_path}",
		 str(tmp_path / "probe.c"), str(tmp_path / "unit.c"),
		 str(RUNTIME / "situ.c"), "-o", str(binary)],
		capture_output=True, text=True)
	if build.returncode != 0 and "sanitize" in build.stderr:
		pytest.skip("no address sanitizer")
	assert build.returncode == 0, build.stderr

	run = subprocess.run([str(binary)], capture_output=True, text=True)
	assert run.returncode == 0, run.stderr


ARM_CONSTRAINTS = """
enum sig : u8[2] { bmp = "BM", pe = "MZ" }
struct S {
	u8 kind;
	variant held switch (kind) {
		case 1:  sig marker;
		case 2:  u8  flag [min = 2, max = 7];
		default: error;
	}
	u8 trailer;
}
"""


@pytest.mark.skipif(HOST_CC is None, reason="no host compiler")
def test_an_arms_own_constraints_are_enforced_under_its_discriminant(
		tmp_path: Path) -> None:
	"""A constraint on a variant ARM was declared by the schema and
	enforced by nobody, while `gen-checks` wrote a test asserting it was.

	It was SUPPRESSED rather than gated, and the comment on the pinned-run
	branch says why: `example/packet` "emitted the `connect` arm's magic
	inline and refused every packet that was not a CONNECT, whatever the
	discriminant said". The answer to a check asked unconditionally is to
	ask it conditionally -- and the arm's own getter already refuses
	`SITU_ERR_VERSION` for the arm that is not present, which is what
	`_arm_validation` leans on for a struct arm.

	Both directions are asserted, and the second is the one that matters:
	the fixtures are chosen so that each arm's constraint would REFUSE the
	bytes the other arm accepts. `kind=1 "BM"` puts 0x42 = 66 where `flag`
	would be, far over `[max = 7]`; `kind=2 flag=5` leaves `05 59` where
	`marker` would be, which is neither signature. So a check that lost its
	gate fails here rather than passing quietly.

	`[min = 2]` and not `[max = 7]` alone, which is not cosmetic: the local
	the getter writes is untouched when the arm is not selected, so a
	`max`-only constraint passes against whatever it holds and an ungated
	check is undetectable. Reported by the worker doing the same change in
	C++, where the local is zero-initialised; in C it is indeterminate,
	which is worse.
	"""
	probe = """#include "unit.h"

static int verdict(uint8_t k, uint8_t b1, uint8_t b2, situ_err_t want)
{
	uint8_t raw[4];
	situ_msg_t msg;
	situ_view_t view;

	raw[0] = k; raw[1] = b1; raw[2] = b2; raw[3] = 0x00u;
	situ_msg_init(&msg, raw, (uint32_t)sizeof raw);
	if (situ_S_view(&msg, 0u, (uint32_t)sizeof raw, &view) != SITU_OK)
		return 1;
	return situ_S_validate(view) == want ? 0 : 1;
}

int main(void)
{
	/* The arm the discriminant selects is checked. */
	if (verdict(1u, 0x42u, 0x4Du, SITU_OK))          return 2;
	if (verdict(1u, 0x4Du, 0x5Au, SITU_OK))          return 3;
	if (verdict(1u, 0x58u, 0x59u, SITU_ERR_CONSTRAINT)) return 4;
	if (verdict(2u, 0x05u, 0x00u, SITU_OK))          return 5;
	if (verdict(2u, 0x09u, 0x00u, SITU_ERR_CONSTRAINT)) return 6;
	if (verdict(2u, 0x01u, 0x00u, SITU_ERR_CONSTRAINT)) return 7;

	/* And the arm it does NOT select is not. Each line carries bytes the
	 * other arm's constraint would refuse. */
	if (verdict(2u, 0x05u, 0x59u, SITU_OK))          return 8;
	if (verdict(1u, 0x42u, 0x4Du, SITU_OK))          return 9;

	/* The discriminant still answers first. */
	if (verdict(3u, 0x42u, 0x4Du, SITU_ERR_VERSION)) return 10;
	return 0;
}
"""
	# Built and RUN, not merely compiled. `compile_generated` passes `-c`,
	# so a probe handed to it is compiled and never executed and every
	# assertion in its `main` is inert -- which is what the first draft of
	# this test did, and it passed.
	(tmp_path / "unit.h").write_text(emit(ARM_CONSTRAINTS)[0], encoding="ascii")
	(tmp_path / "unit.c").write_text(emit(ARM_CONSTRAINTS)[1], encoding="ascii")
	(tmp_path / "probe.c").write_text(probe, encoding="ascii")

	binary = tmp_path / "probe"
	build = subprocess.run(
		[HOST_CC or "cc", *WARNINGS, f"-I{RUNTIME}", f"-I{tmp_path}",
		 str(tmp_path / "probe.c"), str(tmp_path / "unit.c"),
		 str(RUNTIME / "situ.c"), "-o", str(binary)],
		capture_output=True, text=True)
	assert build.returncode == 0, build.stderr

	# The exit code names which case answered wrongly, so a failure here
	# says what broke rather than that something did.
	run = subprocess.run([str(binary)], capture_output=True, text=True)
	assert run.returncode == 0, f"probe case {run.returncode} answered wrongly"


@pytest.mark.skipif(HOST_CC is None, reason="no host compiler")
def test_an_enum_typed_arm_declares_the_member_s_type(tmp_path: Path) -> None:
	"""The local the check binds is the MEMBER's C type, not the scalar's.

	An enum-typed arm's getter takes `situ_<enum>_t *out`, and the first
	draft declared the underlying `uint8_t` -- *passing argument 2 from
	incompatible pointer type*, which this project builds as an error. It
	compiled at HEAD and stopped compiling with the check, so it was a
	regression the feature introduced rather than a gap it exposed.

	Found by checking a report from the worker doing the same change in
	C++, which said an enum-typed arm does not compile THERE. It does not,
	for a different reason and one that predates all of this -- but asking
	the same question of C is what turned up mine.

	The membership is enforced, which is the point of declaring it right:
	`level` has arms 1 and 2, so 9 under `kind=1` is refused and 9 under
	`kind=2` is not looked at.
	"""
	body = """
enum level : u8 { low = 1, high = 2, default = error }
struct S {
	u8 kind;
	variant held switch (kind) {
		case 1:  level sel;
		case 2:  u8    flag;
		default: error;
	}
	u8 trailer;
}
"""
	probe = """#include "unit.h"

static int verdict(uint8_t k, uint8_t b, situ_err_t want)
{
	uint8_t raw[3];
	situ_msg_t msg;
	situ_view_t view;

	raw[0] = k; raw[1] = b; raw[2] = 0x00u;
	situ_msg_init(&msg, raw, (uint32_t)sizeof raw);
	if (situ_S_view(&msg, 0u, &view) != SITU_OK)
		return 1;
	return situ_S_validate(view) == want ? 0 : 1;
}

int main(void)
{
	if (verdict(1u, 1u, SITU_OK))                    return 2;
	if (verdict(1u, 2u, SITU_OK))                    return 3;
	if (verdict(1u, 9u, SITU_ERR_CONSTRAINT))        return 4;
	if (verdict(2u, 9u, SITU_OK))                    return 5;
	return 0;
}
"""
	(tmp_path / "unit.h").write_text(emit(body)[0], encoding="ascii")
	(tmp_path / "unit.c").write_text(emit(body)[1], encoding="ascii")
	(tmp_path / "probe.c").write_text(probe, encoding="ascii")

	binary = tmp_path / "probe"
	build = subprocess.run(
		[HOST_CC or "cc", *WARNINGS, f"-I{RUNTIME}", f"-I{tmp_path}",
		 str(tmp_path / "probe.c"), str(tmp_path / "unit.c"),
		 str(RUNTIME / "situ.c"), "-o", str(binary)],
		capture_output=True, text=True)
	assert build.returncode == 0, build.stderr

	run = subprocess.run([str(binary)], capture_output=True, text=True)
	assert run.returncode == 0, f"probe case {run.returncode} answered wrongly"


@pytest.mark.skipif(HOST_CC is None, reason="no host compiler")
def test_a_span_arm_longer_than_the_struct_minimum_is_bounds_checked(
		tmp_path: Path) -> None:
	"""A struct's `SIZE_MIN` is its SHORTEST arm, so a fixed-size arm
	longer than that ends past a frame the view accepted.

	Without the guard the comparison reads byte 2 of a two-byte frame, and
	AddressSanitizer calls it a heap-buffer-overflow in `situ_S_check`.
	Reachable only because the check above is now emitted at all -- an
	ordinary pinned member is covered by `_fits_check` and a `sized_by` arm
	by `_arm_fits_check`, and a fixed-size arm past the minimum is the cell
	neither reaches.

	The buffer is exactly two bytes from `malloc` rather than a longer
	array, so the sanitizer can see the read at all.
	"""
	short = """
enum sig : u8[2] { bmp = "BM", pe = "MZ" }
struct S {
	u8 kind;
	variant held switch (kind) {
		case 1:  sig marker;
		case 2:  u8  flag [min = 2, max = 7];
		default: error;
	}
}
"""
	(tmp_path / "unit.h").write_text(emit(short)[0], encoding="ascii")
	(tmp_path / "unit.c").write_text(emit(short)[1], encoding="ascii")
	(tmp_path / "probe.c").write_text("""#include <stdlib.h>
#include "unit.h"

int main(void)
{
	uint8_t *raw = malloc(2);
	situ_msg_t msg;
	situ_view_t view;
	situ_err_t got;

	raw[0] = 0x01u;		/* the two-byte arm, in a two-byte frame */
	raw[1] = 0x42u;
	situ_msg_init(&msg, raw, 2u);
	if (situ_S_view(&msg, 0u, 2u, &view) != SITU_OK) {
		free(raw);
		return 0;	/* refusing the frame outright is also correct */
	}
	got = situ_S_validate(view);
	free(raw);
	return got == SITU_ERR_BOUNDS ? 0 : 1;
}
""", encoding="ascii")

	binary = tmp_path / "probe"
	build = subprocess.run(
		[HOST_CC or "cc", *WARNINGS, "-fsanitize=address",
		 f"-I{RUNTIME}", f"-I{tmp_path}",
		 str(tmp_path / "probe.c"), str(tmp_path / "unit.c"),
		 str(RUNTIME / "situ.c"), "-o", str(binary)],
		capture_output=True, text=True)
	if build.returncode != 0 and "sanitize" in build.stderr:
		pytest.skip("no address sanitizer")
	assert build.returncode == 0, build.stderr

	run = subprocess.run([str(binary)], capture_output=True, text=True)
	assert run.returncode == 0, run.stdout + run.stderr


# -- the second accessor family (decision 0022) -----------------------------

INDEXED_RUN = """
struct label { u2 form; u6 rest; u8 text[rest]; }
struct name { label labels[] while (form == 0 && rest != 0) max 128; }
"""


def materialized(body: str, preamble: str = PREAMBLE) -> tuple[str, str]:
	schema   = parse_text(preamble + body)
	resolved = resolve(schema, solve(schema))
	built    = generate(schema, resolved, "unit", materialize=True)
	return built.header, built.source


def test_the_second_family_is_off_by_default() -> None:
	"""It is the consumer's choice, and the default is the one that costs
	nothing: an index is memory a caller did not ask for."""
	header, _ = emit(INDEXED_RUN)

	assert "situ_name_labels_index" not in header


def test_the_index_build_does_not_call_the_walking_accessor() -> None:
	"""The trap this exists to avoid, and the first version fell in it.

	Building an index by calling `_at` per element is a walk per element,
	which is the quadratic cost the index is meant to remove -- so the build
	is quadratic and the lookups are free, and the total is quadratic again.
	Measured at 13% faster than the plain walk, where one pass measures 20x.
	"""
	header, _ = materialized(INDEXED_RUN)
	build     = header[header.index("situ_name_labels_index(situ_view_t"):]
	build     = build[:build.index("\n}")]

	assert "situ_name_labels_at(" not in build
	assert "while (at < view.limit" in build		# the run's own walk


def test_a_run_without_max_gets_no_index_and_says_why() -> None:
	"""How many offsets to hold is the cap, and without one the array would
	have to be allocated -- which generated code does not do (invariant 4)."""
	header, _ = materialized("""
struct e { u8 k; u8 v; }
struct s { e run[] while (k == 0); }
""")

	assert "No index for `run`" in header
	assert "Add `max N`" in header


@pytest.mark.skipif(HOST_CC is None, reason="no host compiler")
def test_the_index_and_the_walk_agree_on_every_element(tmp_path: Path) -> None:
	"""Two routes to the same offsets, which is the only property that
	matters: an index that disagreed with the walk would be worse than none.

	They share the walk's loop for exactly this reason -- a second copy, with
	its two break conditions, is how they would come to differ.
	"""
	header, source = materialized(INDEXED_RUN)
	(tmp_path / "unit.h").write_text(header, encoding="ascii")
	(tmp_path / "unit.c").write_text(source, encoding="ascii")
	(tmp_path / "probe.c").write_text("""
#include "unit.h"

int main(void)
{
	uint8_t buf[128];
	uint32_t n = 0, i;
	situ_msg_t msg;
	situ_view_t view, walked, got;
	situ_name_labels_index_t idx;

	/* Forty one-byte labels, then the root label that ends the run. */
	for (i = 0; i < 40; i++) {
		buf[n++] = 1;
		buf[n++] = (uint8_t)('a' + (i % 26));
	}
	buf[n++] = 0;

	situ_msg_init(&msg, buf, n);
	if (situ_name_view(&msg, 0, n, &view) != SITU_OK)
		return 1;
	if (situ_name_labels_index(view, &idx) != SITU_OK)
		return 2;
	if (idx.count != situ_name_labels_count(view))
		return 3;

	for (i = 0; i < idx.count; i++) {
		if (situ_name_labels_at(view, i, &walked) != SITU_OK)
			return 4;
		if (situ_name_labels_indexed(&idx, view, i, &got) != SITU_OK)
			return 5;
		if (got.base != walked.base || got.limit != walked.limit)
			return 6;
	}

	/* Past the end, and the last entry is where the run ends. */
	if (situ_name_labels_indexed(&idx, view, idx.count, &got) != SITU_ERR_BOUNDS)
		return 7;
	if (idx.start[idx.count] != situ_name_labels_span(view))
		return 8;
	return 0;
}
""", encoding="ascii")

	binary = tmp_path / "probe"
	build = subprocess.run(
		[HOST_CC or "cc", *WARNINGS, f"-I{RUNTIME}", f"-I{tmp_path}",
		 str(tmp_path / "probe.c"), str(tmp_path / "unit.c"),
		 str(RUNTIME / "situ.c"), "-o", str(binary)],
		capture_output=True, text=True)
	assert build.returncode == 0, build.stderr

	assert subprocess.run([str(binary)]).returncode == 0


def test_an_offset_sum_does_not_re_resolve_each_term() -> None:
	"""The bug this whole family found, and the largest one in the tree.

	Every loop that accumulates offsets -- `_offset`, `_required`, the offset
	cache -- has the running sum in hand, and every one of them called
	`_span(view)`, which resolves the member's base by rescanning everything
	before it. So a sum over M delimited members did far more work than the M
	scans it was adding up, on the *default* path with no flag involved.

	Measured on an eight-member record, reading seven offsets five thousand
	times: 10.3 seconds before, 45 milliseconds after.
	"""
	header, _ = emit("""
struct s {
	u8 a[] until ";";
	u8 b[] until ";";
	u8 c[] until ";";
}
""")

	assert "situ_s_b_span_from(view, offset)" in header
	assert "offset = offset + (situ_s_a_span(view));" not in header


@pytest.mark.skipif(HOST_CC is None, reason="no host compiler")
def test_and_the_two_forms_agree(tmp_path: Path) -> None:
	"""Faster is only interesting if it is the same answer."""
	body = 'struct s { u8 a[] until ";"; u8 b[] until ";"; u8 c[] until ";"; }'
	header, source = materialized(body)
	(tmp_path / "unit.h").write_text(header, encoding="ascii")
	(tmp_path / "unit.c").write_text(source, encoding="ascii")
	(tmp_path / "probe.c").write_text("""
#include <string.h>
#include "unit.h"

int main(void)
{
	char raw[] = "one;two;three;";
	situ_msg_t msg;
	situ_view_t view;
	situ_s_offsets_t o;

	situ_msg_init(&msg, (uint8_t *)raw, (uint32_t)strlen(raw));
	if (situ_s_view(&msg, 0, (uint32_t)strlen(raw), &view) != SITU_OK)
		return 1;

	situ_s_offsets(view, &o);
	if (o.b != situ_s_b_offset(view)) return 2;
	if (o.c != situ_s_c_offset(view)) return 3;
	if (o.b != 4u || o.c != 8u)       return 4;

	/* And the span from a base equals the span that resolves its own. */
	if (situ_s_b_span_from(view, o.b) != situ_s_b_span(view)) return 5;
	return 0;
}
""", encoding="ascii")

	binary = tmp_path / "probe"
	build = subprocess.run(
		[HOST_CC or "cc", *WARNINGS, f"-I{RUNTIME}", f"-I{tmp_path}",
		 str(tmp_path / "probe.c"), str(tmp_path / "unit.c"),
		 str(RUNTIME / "situ.c"), "-o", str(binary)],
		capture_output=True, text=True)
	assert build.returncode == 0, build.stderr

	assert subprocess.run([str(binary)]).returncode == 0


CAPPED_BLOCK = """
struct hf  { u8 name[] until ":"; u8 value[] until "\\r\\n"; }
struct blk { hf fields[] until "\\r\\n" max 1024; }
"""


@pytest.mark.skipif(HOST_CC is None, reason="no host compiler")
def test_a_record_run_is_indexable_too(tmp_path: Path) -> None:
	"""A header block is the case that wants this most, and it was left out:
	the index took a `while` run's cap and a record run carries its own.

	The two walks differ -- one stops on a condition, the other where the
	terminator stands in for an element -- so each shares its own prologue
	with the index rather than the index carrying a third copy.
	"""
	header, source = materialized(CAPPED_BLOCK)
	(tmp_path / "unit.h").write_text(header, encoding="ascii")
	(tmp_path / "unit.c").write_text(source, encoding="ascii")
	(tmp_path / "probe.c").write_text("""
#include <stdio.h>
#include <string.h>
#include "unit.h"

int main(void)
{
	static char raw[2048];
	uint32_t n = 0, i, count;
	situ_msg_t msg;
	situ_view_t view, walked, got;
	situ_blk_fields_index_t idx;

	for (i = 0; i < 30; i++)
		n += (uint32_t)sprintf(raw + n, "X-H%02u: v%02u\\r\\n", i, i);
	n += (uint32_t)sprintf(raw + n, "\\r\\n");

	situ_msg_init(&msg, (uint8_t *)raw, n);
	if (situ_blk_view(&msg, 0, n, &view) != SITU_OK)
		return 1;

	count = situ_blk_fields_count(view);
	if (count != 30u)
		return 2;
	if (situ_blk_fields_index(view, &idx) != SITU_OK || idx.count != count)
		return 3;

	for (i = 0; i < count; i++) {
		if (situ_blk_fields_at(view, i, &walked) != SITU_OK)
			return 4;
		if (situ_blk_fields_indexed(&idx, view, i, &got) != SITU_OK)
			return 5;
		if (got.base != walked.base || got.limit != walked.limit)
			return 6;
	}
	if (situ_blk_fields_indexed(&idx, view, count, &got) != SITU_ERR_BOUNDS)
		return 7;
	return 0;
}
""", encoding="ascii")

	binary = tmp_path / "probe"
	build = subprocess.run(
		[HOST_CC or "cc", *WARNINGS, f"-I{RUNTIME}", f"-I{tmp_path}",
		 str(tmp_path / "probe.c"), str(tmp_path / "unit.c"),
		 str(RUNTIME / "situ.c"), "-o", str(binary)],
		capture_output=True, text=True)
	assert build.returncode == 0, build.stderr

	assert subprocess.run([str(binary)]).returncode == 0


def test_an_uncapped_record_run_says_what_would_buy_an_index() -> None:
	"""HTTP's header block has no `max`, so it gets the note rather than the
	index -- and capping a header count is worth doing on its own account."""
	header, _ = materialized(
		'struct hf { u8 v[] until "\\r\\n"; }\n'
		'struct blk { hf fields[] until "\\r\\n"; }')

	assert "No index for `fields`" in header
	assert "Add `max N`" in header


# -- reaching into a variant's arms (section 9.6) ---------------------------

ARMS = """
struct label {
	u2 form;
	u6 rest;
	variant body switch (form) {
		case 0:  u8 text[rest];
		case 3:  u8 pointer_low;
		default: error;
	}
}
struct name { label labels[] while (form == 0 && rest != 0) max 128; }
"""


def test_an_arm_member_asks_the_discriminant_first() -> None:
	"""A variant's members had no accessors at all: situ could measure one and
	validate its discriminant, and its contents were unreachable.

	Each arm's members are this struct's to emit -- an arm is not a type, so
	there is nowhere else they could go -- and each asks whether its arm is
	the one present. Reading another arm's bytes stays inside the view, so it
	is a wrong answer rather than a fault, which is the kind situ refuses.
	"""
	header, _ = emit(ARMS)

	assert "situ_label_body_text_ptr(situ_view_t view, const uint8_t **out," \
		in header
	assert "if (situ_label_form_get(view) != 0u) {" in header
	assert "if (situ_label_form_get(view) != 3u) {" in header
	assert "return SITU_ERR_VERSION;" in header


@pytest.mark.skipif(HOST_CC is None, reason="no host compiler")
def test_both_arms_read_and_the_wrong_one_refuses(tmp_path: Path) -> None:
	"""A suffix-compressed DNS name: one text label, then a pointer."""
	header, source = emit(ARMS)
	(tmp_path / "unit.h").write_text(header, encoding="ascii")
	(tmp_path / "unit.c").write_text(source, encoding="ascii")
	(tmp_path / "probe.c").write_text("""
#include <string.h>
#include "unit.h"

int main(void)
{
	uint8_t buf[] = { 3, 'w', 'w', 'w', 0xC0, 0x0C };
	situ_msg_t msg;
	situ_view_t view, l;
	const uint8_t *p;
	uint32_t n;
	uint8_t low;

	situ_msg_init(&msg, buf, (uint32_t)sizeof buf);
	if (situ_name_view(&msg, 0, (uint32_t)sizeof buf, &view) != SITU_OK)
		return 1;

	/* Element 0 selects the text arm. */
	if (situ_name_labels_at(view, 0, &l) != SITU_OK)
		return 2;
	if (situ_label_body_text_ptr(l, &p, &n) != SITU_OK)
		return 3;
	if (n != 3u || memcmp(p, "www", 3) != 0)
		return 4;
	if (situ_label_body_pointer_low_get(l, &low) != SITU_ERR_VERSION)
		return 5;

	/* Element 1 selects the pointer arm. */
	if (situ_name_labels_at(view, 1, &l) != SITU_OK)
		return 6;
	if (situ_label_body_pointer_low_get(l, &low) != SITU_OK)
		return 7;
	/* The member's own byte, not the arm's first: 0x0C, not 0xC0. */
	if (low != 0x0Cu)
		return 8;
	if (situ_label_body_text_ptr(l, &p, &n) != SITU_ERR_VERSION)
		return 9;
	return 0;
}
""", encoding="ascii")

	binary = tmp_path / "probe"
	build = subprocess.run(
		[HOST_CC or "cc", *WARNINGS, f"-I{RUNTIME}", f"-I{tmp_path}",
		 str(tmp_path / "probe.c"), str(tmp_path / "unit.c"),
		 str(RUNTIME / "situ.c"), "-o", str(binary)],
		capture_output=True, text=True)
	assert build.returncode == 0, build.stderr

	assert subprocess.run([str(binary)]).returncode == 0


STRUCT_ARMS = """
enum K : u8 { a = 1, b = 2, }
struct A { u16 x; }
struct B { u32 y; }
struct S {
	K k;
	variant v switch (k) {
		case K.a: A p;
		case K.b: B q;
		default:  error;
	}
}
"""


@pytest.mark.skipif(HOST_CC is None, reason="no host compiler")
def test_a_struct_typed_arm_gets_a_guarded_sub_view(tmp_path: Path) -> None:
	"""`case msg_type.hello: Hello hello;` is section 9.6's own example, so
	this is the common shape rather than the exotic one -- and it was the one
	left declined when scalar and byte-array arms landed.

	The arm's own members belong to its type, so a sub-view over it is the
	whole of the work. The guard is the same.
	"""
	header, source = emit(STRUCT_ARMS)
	(tmp_path / "unit.h").write_text(header, encoding="ascii")
	(tmp_path / "unit.c").write_text(source, encoding="ascii")
	(tmp_path / "probe.c").write_text("""
#include "unit.h"

int main(void)
{
	uint8_t buf[8] = { 0 };
	situ_msg_t msg;
	situ_view_t view, arm;

	buf[0] = 1;			/* k = K.a: `p`, an A, is present */
	buf[1] = 0xBE; buf[2] = 0xEF;

	situ_msg_init(&msg, buf, (uint32_t)sizeof buf);
	if (situ_S_view(&msg, 0, (uint32_t)sizeof buf, &view) != SITU_OK)
		return 1;

	if (situ_S_v_p_view(view, &arm) != SITU_OK)
		return 2;
	/* The arm starts after the discriminant and is exactly an A. */
	if (arm.base != buf + 1 || arm.limit != 2u)
		return 3;
	if (situ_A_x_get(arm) != 0xBEEF)
		return 4;
	if (situ_S_v_q_view(view, &arm) != SITU_ERR_VERSION)
		return 5;

	buf[0] = 2;			/* k = K.b: `q`, a B */
	buf[1] = 0xDE; buf[2] = 0xAD; buf[3] = 0xBE; buf[4] = 0xEF;
	if (situ_S_v_q_view(view, &arm) != SITU_OK)
		return 6;
	if (arm.limit != 4u || situ_B_y_get(arm) != 0xDEADBEEFu)
		return 7;
	if (situ_S_v_p_view(view, &arm) != SITU_ERR_VERSION)
		return 8;
	return 0;
}
""", encoding="ascii")

	binary = tmp_path / "probe"
	build = subprocess.run(
		[HOST_CC or "cc", *WARNINGS, f"-I{RUNTIME}", f"-I{tmp_path}",
		 str(tmp_path / "probe.c"), str(tmp_path / "unit.c"),
		 str(RUNTIME / "situ.c"), "-o", str(binary)],
		capture_output=True, text=True)
	assert build.returncode == 0, build.stderr

	assert subprocess.run([str(binary)]).returncode == 0


# -- running the transform once (section 13.5) ------------------------------

CODED_TABLE = """
codec halve { kernel = table(input_bits = 1, output_bits = 2, code = manchester_802_3); }
impl halve derived;
struct S {
	coded body(halve) { u8 raw[4]; }
}
"""


def test_a_coded_region_has_its_encoded_bytes() -> None:
	"""A coded region with no delimiter got a comment header and nothing
	else, so the bytes on the wire were unreachable -- a strange thing for a
	treat-as-bytes region. The delimited case has had a pointer all along,
	because the scan path emits one and this path emitted nothing.
	"""
	header, _ = emit("struct S { coded body(halve) { u8 raw[4]; } }",
	                 preamble=PREAMBLE + CODED_TABLE.split("struct")[0])

	assert "situ_S_body_ptr(situ_view_t view)" in header
	assert "situ_S_body_len(situ_view_t view)" in header


@pytest.mark.skipif(HOST_CC is None, reason="no host compiler")
def test_the_decode_runs_once_into_the_callers_buffer(tmp_path: Path) -> None:
	"""The interior of a coded region is `stage = TransformTime`: the
	plaintext is not in the message, so this is the one accessor that needs
	somewhere to put its answer. Nothing allocates, so the buffer is the
	caller's and the bound is a macro beside it.

	Only for a `table` kernel -- the generated decoder's shape is settled
	there, `(in, bits, out) -> bits`, and it is not for the families that are
	described and not yet generated.
	"""
	schema   = parse_text(PREAMBLE + CODED_TABLE)
	resolved = resolve(schema, solve(schema))
	built    = generate(schema, resolved, "unit")

	(tmp_path / "unit.h").write_text(built.header, encoding="ascii")
	(tmp_path / "unit.c").write_text(built.source, encoding="ascii")

	from situc.codegen.c import derived
	(tmp_path / "unit_derived.c").write_text(
		derived.generate(schema, "unit"), encoding="ascii")

	(tmp_path / "probe.c").write_text("""
#include <string.h>
#include "unit.h"

int main(void)
{
	uint8_t plain[4] = { 0xA5, 0x3C, 0xF0, 0x0F };
	uint8_t buf[8];
	uint8_t out[SITU_S_BODY_DECODED_MAX];
	uint32_t len = 0;
	situ_msg_t msg;
	situ_view_t view;

	situ_halve_encode(plain, 32u, buf);
	situ_msg_init(&msg, buf, (uint32_t)sizeof buf);
	if (situ_S_view(&msg, 0, &view) != SITU_OK)
		return 1;

	/* Eight bytes on the wire, four of value: the codec is 2:1. */
	if (situ_S_body_len(view) != 8u)
		return 2;
	if (SITU_S_BODY_DECODED_MAX != 4u)
		return 3;
	if (situ_S_body_decode(view, out, (uint32_t)sizeof out, &len) != SITU_OK)
		return 4;
	if (len != 4u || memcmp(out, plain, 4) != 0)
		return 5;

	/* A buffer one byte short is refused rather than half-filled: half a
	 * decode is not a shorter message. */
	if (situ_S_body_decode(view, out, 3u, &len) != SITU_ERR_BOUNDS)
		return 6;
	return 0;
}
""", encoding="ascii")

	binary = tmp_path / "probe"
	build = subprocess.run(
		[HOST_CC or "cc", *WARNINGS, f"-I{RUNTIME}", f"-I{tmp_path}",
		 str(tmp_path / "probe.c"), str(tmp_path / "unit.c"),
		 str(tmp_path / "unit_derived.c"),
		 str(RUNTIME / "situ.c"), "-o", str(binary)],
		capture_output=True, text=True)
	assert build.returncode == 0, build.stderr

	assert subprocess.run([str(binary)]).returncode == 0


STUFFED = ('struct S { coded body(stuff) until "\\r\\n" '
	'{ u8 content[remaining]; } }')
STUFF_PREAMBLE = (PREAMBLE + "codec stuff { kernel = stuffing(worst_case = 3,"
	" per = 2, unit = stream, code = smtp_dot); }\n"
	"impl stuff derived;\n")


def test_a_stuffing_kernel_gets_a_decode_accessor() -> None:
	"""It got none, on the argument that the decoder's shape is settled only
	for `table` because the other families were described and not generated.
	They were generated; the note had not noticed."""
	header, _ = emit(STUFFED, preamble=STUFF_PREAMBLE)

	assert "situ_S_body_decode(situ_view_t view, uint8_t *out," in header
	assert "situ_stuff_decode(situ_S_body_ptr(view)," in header
	# The note above it has to agree with what follows: it said "there is no
	# accessor for the decoded bytes" whatever came after, and became a
	# contradiction sitting directly on top of one.
	assert "The decoded bytes are below" in header
	assert "There is no accessor for the decoded bytes" not in header


def test_a_byte_kernel_is_handed_bytes_and_a_bit_kernel_bits() -> None:
	"""`unit` decides, and getting it wrong passes a byte count to a bit loop
	and decodes an eighth of the region. HDLC counts bits where COBS scans
	bytes, and both are `stuffing`."""
	stream, _ = emit(STUFFED, preamble=STUFF_PREAMBLE)
	bitwise, _ = emit(
		STUFFED,
		preamble=PREAMBLE + "codec stuff { kernel = stuffing(worst_case = 6,"
		                    " per = 5, unit = bit, code = hdlc); }\n"
		                    "impl stuff derived;\n")

	assert "encoded, out);" in stream
	assert "uint32_t len, uint8_t *out);" in stream
	assert "encoded * 8u, out) / 8u;" in bitwise
	assert "uint32_t bits, uint8_t *out);" in bitwise


def test_the_decode_runs_over_the_content_and_not_the_delimiter() -> None:
	"""`_span` includes the delimiter and `_len` does not. Decoding the span
	put SMTP's `CRLF . CRLF` through the unstuffer, which nothing caught while
	the accessor was emitted for `table` kernels alone and no delimited region
	used one."""
	header, _ = emit(STUFFED, preamble=STUFF_PREAMBLE)

	assert "const uint32_t encoded = situ_S_body_len(view);" in header
	assert "situ_S_body_span(view);" not in header


def test_a_stuffing_code_with_no_implementation_gets_no_decode() -> None:
	"""The family's shape is settled; a named code nobody generates still has
	no function to call."""
	header, _ = emit(
		STUFFED,
		preamble=PREAMBLE + "codec stuff { kernel = stuffing(worst_case = 2,"
		                    " per = 1, unit = stream, code = nonesuch); }\n"
		                    "impl stuff derived;\n")

	assert "situ_S_body_decode" not in header
	assert "There is no accessor for the decoded bytes" in header


# -- tlv regions (section 9.5) ----------------------------------------------

TLV_PREAMBLE = (PREAMBLE
	+ "varint_type pb_varint { encoding = leb128; max_bits = 64; }\n")

TLV = """struct S {
	tlv fields (
		tag_type     = pb_varint,
		tag_decode   = { field = tag >> 3, wire = tag & 0x7 },
		tag_identity = field,
		value_size   = switch (wire) {
			case 0: self_delimiting,
			case 1: 8,
			case 2: prefixed(pb_varint),
			case 5: 4,
			default: error,
		},
		known = {
			1 : { name = user_id, wire = 0, type = pb_varint },
			2 : { name = label,   wire = 2, type = u8 },
		},
		unknown = preserve
	);
}"""


def test_a_tlv_region_gets_a_walk() -> None:
	"""It got nothing at all before: the region fell through every branch to
	the scalar accessors, which emit nothing for a placement with no scalar.
	So the one construct the language exists to describe -- section 9.7 makes
	protobuf the conformance gate -- was described and unreadable."""
	header, _ = emit(TLV, preamble=TLV_PREAMBLE)

	assert "situ_S_fields_first" in header
	assert "situ_S_fields_next" in header
	assert "situ_S_fields_count" in header


def test_the_decoded_parts_are_named_by_the_schema() -> None:
	"""`field` and `wire` are this schema's words. A backend inventing its own
	would be describing protobuf rather than the region in front of it."""
	header, _ = emit(TLV, preamble=TLV_PREAMBLE)

	assert "uint32_t    field;" in header
	assert "uint32_t    wire;" in header
	# A number past 32 bits is held at the last one, and is no other field.
	assert ("out->field = (tag >> 3) > UINT32_MAX ? UINT32_MAX "
	        ": (uint32_t)(tag >> 3);") in header
	assert "out->wire  = (uint32_t)(tag & 0x7);" in header


def test_each_wire_type_is_sized_as_the_dispatch_says() -> None:
	header, _ = emit(TLV, preamble=TLV_PREAMBLE)

	assert "switch (out->wire) {" in header
	assert "case 1u:" in header and "size = 8u;" in header
	assert "case 5u:" in header and "size = 4u;" in header


def test_a_refused_wire_type_stops_the_walk() -> None:
	"""`default: error` is a rejection rather than a gap: protobuf's groups
	have no extent this schema can compute, so guessing one would walk into
	the middle of an item."""
	header, _ = emit(TLV, preamble=TLV_PREAMBLE)

	assert "return SITU_ERR_CONSTRAINT;" in header


def test_each_known_tag_gets_an_accessor() -> None:
	header, _ = emit(TLV, preamble=TLV_PREAMBLE)

	assert "situ_S_fields_user_id(situ_view_t view" in header
	assert "situ_S_fields_label(situ_view_t view" in header
	assert "situ_S_fields_find(view, 1u, item)" in header


def test_by_name_accessors_match_the_identity_part() -> None:
	"""Decision 0023. Matching `wire` where `field` was meant finds an item
	and not the one asked for, which nothing about the message would say."""
	header, _ = emit(TLV, preamble=TLV_PREAMBLE)

	assert "if (item->field == tag) {" in header


def test_the_tag_width_comes_from_the_varint_type() -> None:
	"""Not the 10 bytes a 64-bit leb128 happens to need: a schema that bounds
	its tags at 16 bits gets a bound the walk can use."""
	narrow = TLV.replace("tag_type     = pb_varint", "tag_type     = small")
	header, _ = emit(narrow, preamble=TLV_PREAMBLE
		+ "varint_type small { encoding = leb128; max_bits = 16; }\n")

	assert "situ_remaining_u32(view.limit, at), 3u, &tag)" in header


def test_a_region_that_does_not_size_its_values_says_so() -> None:
	"""A grammar with no `value_size` and no `length_type` has nowhere to put
	the second item."""
	header, _ = emit("""struct S {
		tlv fields (
			tag_type   = pb_varint,
			tag_decode = { field = tag >> 3 },
			unknown    = error
		);
	}""", preamble=TLV_PREAMBLE)

	assert "No accessors for `fields`" in header
	assert "not how long their values are" in header


def test_the_simple_form_sizes_every_value_the_same_way() -> None:
	"""`length_type = u8` and no dispatch: there is nothing to switch on."""
	header, _ = emit("""struct S {
		tlv opts (
			tag_type    = u8,
			length_type = u8,
			known       = { 1 : mtu, 2 : window },
			unknown     = error
		);
	}""", preamble=TLV_PREAMBLE)

	assert "switch (out->" not in header
	assert "situ_S_opts_mtu" in header
	# No `tag_decode`, so a `known` key is the raw tag itself.
	assert "if ((uint32_t)item->tag == tag) {" in header


def test_the_generated_walk_compiles(tmp_path: Path) -> None:
	compile_generated(tmp_path, TLV, preamble=TLV_PREAMBLE)


def test_the_generated_walk_reads_protoc_output(tmp_path: Path) -> None:
	"""The vectors are the ones in test/generated/test_protobuf.c, which came
	out of protoc. A description that agrees only with its own compiler has
	demonstrated nothing."""
	if HOST_CC is None:
		pytest.skip("no C compiler")

	header, source = emit(TLV, preamble=TLV_PREAMBLE)
	(tmp_path / "unit.h").write_text(header, encoding="ascii")
	(tmp_path / "unit.c").write_text(source, encoding="ascii")
	(tmp_path / "probe.c").write_text("""
#include <string.h>
#include "unit.h"

/* protoc --encode=User <<< 'user_id: 150; username: "situ"' */
static const uint8_t WIRE[] = {
	0x08, 0x96, 0x01,
	0x12, 0x04, 0x73, 0x69, 0x74, 0x75,
};

int main(void)
{
	uint8_t buf[sizeof(WIRE)];
	situ_msg_t msg;
	situ_view_t view;
	situ_S_fields_item_t item;
	uint64_t user_id = 0;

	memcpy(buf, WIRE, sizeof(WIRE));
	situ_msg_init(&msg, buf, sizeof(buf));
	if (situ_view_at(&msg, 0, sizeof(WIRE), &view) != SITU_OK) return 1;

	if (situ_S_fields_count(view) != 2u) return 2;

	if (situ_S_fields_user_id(view, &item) != SITU_OK) return 3;
	if (item.wire != 0u) return 4;
	situ_varint_get(situ_base(view) + item.value_at, item.value_len, 10u, &user_id);
	if (user_id != 150u) return 5;

	if (situ_S_fields_label(view, &item) != SITU_OK) return 6;
	if (item.wire != 2u || item.value_len != 4u) return 7;
	if (memcmp(situ_base(view) + item.value_at, "situ", 4) != 0) return 8;

	return 0;
}
""", encoding="ascii")

	binary = tmp_path / "probe"
	build = subprocess.run(
		[HOST_CC, *WARNINGS, f"-I{RUNTIME}", f"-I{tmp_path}",
		 str(tmp_path / "probe.c"), str(tmp_path / "unit.c"),
		 str(RUNTIME / "situ.c"), "-o", str(binary)],
		capture_output=True, text=True)
	assert build.returncode == 0, build.stderr

	assert subprocess.run([str(binary)]).returncode == 0


@pytest.mark.skipif(HOST_CC is None, reason="no host compiler")
def test_the_index_reaches_elements_in_any_order(tmp_path: Path) -> None:
	"""The whole point of the table: element N is one read plus a base, and
	the elements need not sit in the order the table names them. A walk that
	happened to work on a table in ascending order would prove nothing."""
	header, source = emit("struct R { u32 id; u16 kind; }"
	                      "struct V { u16 len; u8 body[len]; }"
	                      "struct S { u16 n; indexed(offset_type = u16,"
	                      " count = n) { R fixed[]; } }"
	                      "struct T { u16 n; indexed(offset_type = u16,"
	                      " count = n) { V varying[]; } }")
	(tmp_path / "unit.h").write_text(header, encoding="ascii")
	(tmp_path / "unit.c").write_text(source, encoding="ascii")
	(tmp_path / "probe.c").write_text("""
#include <string.h>
#include "unit.h"

/* Offsets deliberately out of order, and measured from the region start. */
static const uint8_t S_BYTES[] = {
	0x00, 0x03,
	0x00, 0x12, 0x00, 0x06, 0x00, 0x0C,
	0x00, 0x00, 0x00, 0xBB, 0x00, 0x02,
	0x00, 0x00, 0x00, 0xCC, 0x00, 0x03,
	0x00, 0x00, 0x00, 0xAA, 0x00, 0x01,
};

/* Two elements of different sizes, which is what the table is paying for. */
static const uint8_t T_BYTES[] = {
	0x00, 0x02,
	0x00, 0x04, 0x00, 0x0B,
	0x00, 0x05, 'h', 'e', 'l', 'l', 'o',
	0x00, 0x02, 'h', 'i',
};

int main(void)
{
	uint8_t buf[64];
	situ_msg_t msg;
	situ_view_t view, elem;

	memcpy(buf, S_BYTES, sizeof(S_BYTES));
	situ_msg_init(&msg, buf, sizeof(S_BYTES));
	if (situ_S_view(&msg, 0, sizeof(S_BYTES), &view) != SITU_OK) return 1;
	if (situ_S_fixed_count(view) != 3u) return 2;

	if (situ_S_fixed_at(view, 0, &elem) != SITU_OK) return 3;
	if (situ_R_id_get(elem) != 170u || situ_R_kind_get(elem) != 1u) return 4;
	if (situ_S_fixed_at(view, 1, &elem) != SITU_OK) return 5;
	if (situ_R_id_get(elem) != 187u) return 6;
	if (situ_S_fixed_at(view, 2, &elem) != SITU_OK) return 7;
	if (situ_R_id_get(elem) != 204u) return 8;
	if (situ_S_fixed_at(view, 3, &elem) != SITU_ERR_BOUNDS) return 9;

	memcpy(buf, T_BYTES, sizeof(T_BYTES));
	situ_msg_init(&msg, buf, sizeof(T_BYTES));
	if (situ_T_view(&msg, 0, sizeof(T_BYTES), &view) != SITU_OK) return 10;

	/* Each element is narrowed to its own extent, not to the rest. */
	if (situ_T_varying_at(view, 0, &elem) != SITU_OK) return 11;
	if (elem.limit != 7u) return 12;
	if (memcmp(situ_V_body_ptr(elem), "hello", 5) != 0) return 13;

	if (situ_T_varying_at(view, 1, &elem) != SITU_OK) return 14;
	if (elem.limit != 4u) return 15;
	if (memcmp(situ_V_body_ptr(elem), "hi", 2) != 0) return 16;

	return 0;
}
""", encoding="ascii")

	binary = tmp_path / "probe"
	build = subprocess.run(
		[HOST_CC or "cc", *WARNINGS, f"-I{RUNTIME}", f"-I{tmp_path}",
		 str(tmp_path / "probe.c"), str(tmp_path / "unit.c"),
		 str(RUNTIME / "situ.c"), "-o", str(binary)],
		capture_output=True, text=True)
	assert build.returncode == 0, build.stderr

	assert subprocess.run([str(binary)]).returncode == 0


BE128 = ("varint_type sq { encoding = be128; max_bits = 64; max_bytes = 9; }")


def test_a_be128_field_uses_the_big_endian_reader() -> None:
	"""The groups come from the other end, so decoding one as leb128 gives a
	plausible number and not the one on the wire."""
	header, _ = emit(BE128 + "struct S { sq n; }")

	assert ("situ_varint_be_get(situ_base(view) + at, "
	        "situ_remaining_u32(view.limit, at), 9u, 8u, &raw)") \
		in header


def test_the_nine_byte_form_is_what_max_bytes_produces() -> None:
	"""`max_bytes = 9` with `max_bits = 64` leaves eight bits for the last
	byte, and eight bits leaves no room for a continuation flag. SQLite's ninth
	byte falls out of the arithmetic rather than being a second flag."""
	header, _ = emit(BE128 + "struct S { sq n; }")

	assert ", 9u, 8u, &raw)" in header


def test_a_be128_that_fits_seven_bit_groups_has_an_ordinary_last_byte() -> None:
	header, _ = emit("varint_type t { encoding = be128; max_bits = 32;"
	                 " max_bytes = 5; }struct S { t n; }")

	assert ", 5u, 4u, &raw)" in header


def test_a_type_too_narrow_for_its_bits_is_refused() -> None:
	with pytest.raises(SituError) as caught:
		emit("varint_type t { encoding = be128; max_bits = 64; max_bytes = 8; }"
		     "struct S { t n; }")

	report = caught.value.diagnostic.render()
	assert "cannot hold 64 bits in 8 bytes" in report
	assert "the last byte would have to carry 15" in report


def test_a_type_with_a_byte_it_cannot_reach_is_refused() -> None:
	with pytest.raises(SituError) as caught:
		emit("varint_type t { encoding = be128; max_bits = 8; max_bytes = 4; }"
		     "struct S { t n; }")

	report = caught.value.diagnostic.render()
	assert "declares more bytes than 8 bits can fill" in report


@pytest.mark.skipif(HOST_CC is None, reason="no host compiler")
def test_a_be128_field_reads_what_sqlite_wrote(tmp_path: Path) -> None:
	"""The nine-byte form against rowids sqlite3 produced. 2^56-1 is the
	longest eight-byte value and 2^60-1 needs the ninth byte, which is the
	boundary distinguishing this encoding from every other base-128."""
	header, source = emit(
		BE128 + "struct cell { sq payload_size; sq rowid; u8 payload[payload_size]; }")
	(tmp_path / "unit.h").write_text(header, encoding="ascii")
	(tmp_path / "unit.c").write_text(source, encoding="ascii")
	(tmp_path / "probe.c").write_text("""
#include <string.h>
#include "unit.h"

static int check(const uint8_t *bytes, uint32_t len, uint64_t want)
{
	uint8_t buf[32];
	situ_msg_t msg;
	situ_view_t view;
	uint64_t rowid = 0;

	memcpy(buf, bytes, len);
	situ_msg_init(&msg, buf, len);
	if (situ_cell_view(&msg, 0, len, &view) != SITU_OK) return 1;
	if (situ_cell_rowid_get(view, &rowid) != SITU_OK) return 2;
	return rowid == want ? 0 : 3;
}

int main(void)
{
	/* sqlite3, rowid 1: 07 01 then the record */
	static const uint8_t SMALL[] = { 0x07, 0x01, 0x02, 0x17, 'a','l','p','h','a' };
	/* sqlite3, rowid 2^56-1: eight bytes */
	static const uint8_t EIGHT[] = { 0x03, 0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0x7F,
	                                 0x02, 0x0F, 'x' };
	/* sqlite3, rowid 2^60-1: nine, the last carrying all eight of its bits */
	static const uint8_t NINE[] = { 0x03, 0x87,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
	                                0x02, 0x0F, 'y' };

	if (check(SMALL, sizeof(SMALL), 1u)) return 1;
	if (check(EIGHT, sizeof(EIGHT), 72057594037927935ULL)) return 2;
	if (check(NINE, sizeof(NINE), 1152921504606846975ULL)) return 3;
	return 0;
}
""", encoding="ascii")

	binary = tmp_path / "probe"
	build = subprocess.run(
		[HOST_CC or "cc", *WARNINGS, f"-I{RUNTIME}", f"-I{tmp_path}",
		 str(tmp_path / "probe.c"), str(tmp_path / "unit.c"),
		 str(RUNTIME / "situ.c"), "-o", str(binary)],
		capture_output=True, text=True)
	assert build.returncode == 0, build.stderr

	assert subprocess.run([str(binary)]).returncode == 0


def test_a_struct_is_emitted_before_the_one_that_reaches_into_it() -> None:
	"""C emitted in the solver's insertion order, on the argument that the
	solver resolves dependencies before dependents. An `indexed` element is not
	a layout dependency, so the first schema declaring one after its container
	produced a header calling an `extent` defined below it."""
	header, _ = emit("struct outer { u16 n;"
	                 " indexed(offset_type = u16, count = n) { inner e[]; } }"
	                 "struct inner { u16 len; u8 body[len]; }")

	assert header.index("situ_inner_extent(situ_view_t") \
		< header.index("situ_inner_extent(probe)")


# -- bounds that name a sibling ----------------------------------------------
#
# `[max = chunks - 1]` parsed, passed wellformed, laid out, resolved, and was
# published by `situc wire` as committed contract -- and then the constraint
# emitter refused the schema, because it folded every bound to a constant and
# baked the number in. Five stages accepted it and one did not, which made two
# commands in one compiler disagree about a single file. Reported by fuzznet,
# whose `frame.situ` could not be built at all.

RELATIVE = """struct chunked {
	u8 chunks;
	u8 index [max = chunks - 1];
	u8 body[4];
}
"""


def test_a_bound_may_name_a_sibling() -> None:
	"""The check reads the sibling rather than a folded number."""
	_, source = emit(RELATIVE)

	assert "situ_chunked_chunks_get(view)" in source
	assert "[max = chunks - 1]" in source


def test_a_constant_bound_is_still_folded() -> None:
	"""The common case does not pay for the new one: a constant bound is
	still a literal in the generated comparison, not a read."""
	_, source = emit("struct s { u8 v [max = 7]; }\n")

	assert "if (situ_s_v_get(view) > 7) {" in source
	# The read is on the left only: a folded bound costs no second access.
	assert source.count("situ_s_v_get(view)") == source.count("> 7")


@pytest.mark.skipif(shutil.which("cc") is None, reason="no C compiler")
def test_a_sibling_bound_tracks_the_sibling(tmp_path: Path) -> None:
	"""The point of a runtime bound: it moves when the field it names moves.

	Compiled and run rather than inspected. A folded bound would pass the
	first two cases and fail the third, which is what makes the third the one
	worth having.
	"""
	compile_generated(tmp_path, RELATIVE, extra="""
#include <string.h>

#include "unit.h"
int main(void)
{
	uint8_t buf[6];
	situ_msg_t m;
	situ_view_t v;

	memset(buf, 0, sizeof buf);
	situ_msg_init(&m, buf, (uint32_t)sizeof buf);
	if (situ_chunked_view(&m, 0, &v) != SITU_OK) return 1;

	buf[0] = 4; buf[1] = 3;
	if (situ_chunked_validate(v) != SITU_OK) return 2;

	buf[1] = 4;
	if (situ_chunked_validate(v) != SITU_ERR_CONSTRAINT) return 3;

	buf[0] = 8;
	if (situ_chunked_validate(v) != SITU_OK) return 4;
	return 0;
}
""")


def test_a_sibling_bound_refuses_what_it_cannot_widen() -> None:
	"""A wrong answer, not a missing feature, and it shipped for two days.

	The generated comparison casts both sides to `int64_t`, so a `u64` above
	`INT64_MAX` arrives negative and the test answers the opposite of the
	truth: `used = 2**63` against `cap = 1` validated as OK -- a message
	accepted that should have been refused. `relation._widen` has refused this
	shape from the start; the bound path widened without carrying the rule
	across, and the limitation was written in a message to a consumer rather
	than built into the compiler.
	"""
	with pytest.raises(SituError) as caught:
		emit("struct s { u64 cap; u64 used [max = cap]; }\n")

	rendered = caught.value.diagnostic.render()
	assert "no correct spelling" in rendered
	assert "s.used" in rendered, "the refusal must name the operand that does not fit"


def test_the_widening_guard_refuses_only_what_it_must() -> None:
	"""A guard that refused every sibling bound would pass the test above and
	take the feature with it."""
	for body in ("struct s { u8 cap; u8 used [max = cap]; }\n",
	             "struct s { u32 cap; u32 used [max = cap]; }\n",
	             "struct s { i64 cap; i64 used [max = cap]; }\n",
	             "struct s { u64 used [max = 99]; }\n"):
		emit(body)		# raises if the guard is too broad


# -- a length-preserving derived codec gets a decode accessor (13.6a) -------
#
# It got none for a long time, behind two gates that both looked reasonable.
# `decodes_here` admitted `table` and named `stuffing` families only, on a
# docstring naming Hamming's nibble-in, byte-out interface as the reason and
# then generalising it to "the other families" -- while `permutation` and
# `shift_register` emit exactly the `(in, len, out) -> count` shape `table`
# does. Behind that, the emitters read `codec.ratio`, which a length-preserving
# kernel does not compute: there is nothing for a ratio to say when the answer
# is the same size as the question.

SCRAMBLER = """codec scramble {
	kernel = shift_register(taps = 0x8810, width = 16, seed = 0xFFFF,
	                        feedback = input);
}
impl scramble derived;

struct s {
	u8    head;
	coded body(scramble) { u8 payload[4]; }
}
"""

INTERLEAVER = """codec weave {
	kernel = permutation(rows = 4, columns = 4);
}
impl weave derived;

struct s {
	u8    head;
	coded body(weave) { u8 payload[16]; }
}
"""

HAMMING = """codec ham {
	kernel = linear_block(n = 7, k = 4, standard_form, code = hamming_7_4);
}
impl ham derived;

struct s {
	u8    head;
	coded body(ham) { u8 payload[4]; }
}
"""


def test_a_shift_register_region_gets_a_decode_accessor() -> None:
	header, _ = emit(SCRAMBLER)
	assert "situ_s_body_decode(situ_view_t view" in header
	# 1:1, so the buffer is the encoded length rather than a scaled one.
	assert "encoded * 1u / 1u" in header
	assert "#define SITU_S_BODY_DECODED_MAX 4u" in header


def test_a_permutation_region_gets_one_too() -> None:
	header, _ = emit(INTERLEAVER)
	assert "situ_s_body_decode(situ_view_t view" in header
	assert "#define SITU_S_BODY_DECODED_MAX 16u" in header


def test_the_prose_does_not_claim_a_preserving_codec_shrinks() -> None:
	"""The comment beside it was written for a codec that expands, and said
	the decoded form was "that much smaller" -- which at 1:1 is nothing."""
	header, _ = emit(SCRAMBLER)
	assert "preserves length" in header
	assert "smaller than the bytes on the wire" not in header


def test_the_prose_does_not_claim_a_stuffing_codec_preserves_length() -> None:
	"""The third shape, and it arrived with the fix to the second.

	`decode_ratio` now answers 1:1 for a bounded ratio, because the declared
	`worst_case:per` is the ENCODER's and inverting it under-sized the buffer
	(26.482). That left the comment branch keyed on `ratio == (1, 1)` about
	to call `stuff` length-preserving -- which would have replaced wrong
	arithmetic with a wrong sentence, in the same lines, on the same day.
	A stuffing code shrinks by however much the sender stuffed, and the
	buffer is sized for the frame that needed none.

	The capacity sentence is checked too: it named a `DECODED_MAX` macro that
	is emitted only where `decode_bound` has a number, and a delimited region
	never does -- so `example/slip` and `example/smtp` both told the caller
	to size by an identifier no header defines.
	"""
	header, _ = emit(STUFFED, preamble=STUFF_PREAMBLE)

	assert "stuffs bytes in" in header
	assert "preserves length" not in header
	assert "smaller than the bytes on the wire" not in header
	assert "DECODED_MAX` is how large" not in header, (
		"the comment names a macro this region has no bound to define")


def test_a_hamming_region_still_gets_none() -> None:
	"""The control, and the reason the gate exists at all. A codeword is a
	nibble in and a byte out with a correction flag, so a generic region
	decode over it would be guessing -- which is what the docstring said
	before it was over-applied to two families that do fit."""
	header, _ = emit(HAMMING)
	assert "situ_s_body_decode(" not in header


# -- a covered span that ends at a later member's offset --------------------

REMAINING_COVER = """struct r {
	u16 count;
	authenticated summed {
		checksum u8 sum[2] covers(summed) [self_as = 0];
		u8  opts[count];
		u8  rest[remaining];
	}
}
"""


def test_a_tag_is_emitted_after_the_offsets_it_calls(tmp_path: Path) -> None:
	"""A covered span may end at a member's *offset function*, and the tag is
	declared where the schema writes it -- which is before the member it
	reaches. `situ_r_rest_offset` was called forty lines above its
	definition, and the C preprocessor is not a scope.

	It never fired while a covered span ended at a field: a payload sized
	`length - 8` is arithmetic on a value and needs no offset function, and
	`remaining` is the extent that does. The same lesson `_struct_extent`
	records three lines above the fix.
	"""
	compile_generated(tmp_path, REMAINING_COVER)


def test_the_offset_comes_first_in_the_text() -> None:
	"""The ordering itself, so a regression is a diff rather than a compiler
	error somebody has to read."""
	header, _ = emit(REMAINING_COVER)
	assert header.index("situ_r_rest_offset(situ_view_t") < header.index(
		"situ_r_sum_covered(situ_view_t")


# -- a field that both drives a length and is covered by a tag --------------

COVERED_DRIVER = """struct r {
	authenticated s {
		u16 count;
		checksum u8 sum[2] covers(s) [self_as = 0];
		u8  opts[count];
	}
}
"""


def test_a_covered_driver_gets_one_setter(tmp_path: Path) -> None:
	"""Two emitters each owned a setter for this field and neither knew
	about the other: `_shifting_setters` because it drives a length, and
	`_covered_setters` because a tag covers it. Both emitted
	`situ_r_count_set(situ_msg_t *, situ_view_t, uint16_t)` and the header
	did not compile.

	Neither is wrong on its own. A write that both moves later members and
	leaves a tag stale needs one setter doing both, not two doing half each
	-- invariant 34's shape, two places computing one thing.
	"""
	compile_generated(tmp_path, COVERED_DRIVER)


def test_that_setter_does_both_jobs() -> None:
	"""The half that a de-duplication could silently drop. Keeping either
	setter alone compiles and loses an effect: without the touch a stale
	view survives a write that changed a length, and without the mark the
	tag is never reported stale."""
	header, _ = emit(COVERED_DRIVER)
	body = header[header.index("situ_r_count_set(situ_msg_t"):]
	body = body[:body.index("\n}")]
	assert "situ_msg_touch(msg);" in body
	assert "situ_msg_mark_dirty(msg, SITU_R_SUM_DIRTY);" in body


# -- the file target (0047) -------------------------------------------------


FILE_TARGET   = "target file;\nendian big;\nbit_order msb_first;\n"
BUFFER_TARGET = "target buffer;\nendian big;\nbit_order msb_first;\n"

ON_A_FILE = "struct record { u16 n [max = 64]; u8 body[n]; u32 seq; }\n"


def test_the_header_says_a_store_to_a_file_is_durable() -> None:
	"""`target file` moves the `effect` axis and changes no generated code --
	the accessors are the same arithmetic over a mapping -- so the header is
	the only place a reader of this API can learn that a setter is not
	scratch.

	The same argument `_invalidation_note` already makes for itself: the C
	type system cannot enforce the rule, so the header has to say it or the
	only record of it is in the compiler's head.
	"""
	header, _ = emit(ON_A_FILE, FILE_TARGET)

	assert "DURABILITY: a store to a record lands in the file" in header
	assert "not a store the" in header and "elide on your behalf" in header
	# What situ does not claim: it writes bytes and says nothing about when
	# they reach the disk.
	assert "`msync`" in header

	# The control. The same struct in a buffer is a store to the caller's own
	# memory, and the note would be false.
	buffered, _ = emit(ON_A_FILE, BUFFER_TARGET)
	assert "DURABILITY" not in buffered


def test_a_file_target_compiles_in_c(tmp_path: Path) -> None:
	compile_generated(tmp_path, ON_A_FILE, FILE_TARGET)


def test_preserve_and_unknown_generate_the_same_code() -> None:
	"""Which is why the `reserved-unknown` remedy no longer says `[preserve]`
	carries the bits through.

	Only `[must_be_zero]` checks anything. `[preserve]` differs from
	`[unknown]` in the capability map -- it excludes the bits from canonical
	comparison (1189) -- and in nothing the backend emits, so a remedy
	promising the generated code carries them was stating what the generated
	code does not enforce (26.189).
	"""
	def emitted(attr: str) -> tuple[str, str]:
		return emit(f"struct s {{ reserved u8 [{attr}]; u8 a; }}\n")

	unknown_h, unknown_c   = emitted("unknown")
	preserve_h, preserve_c = emitted("preserve")
	zeroed_h,  zeroed_c    = emitted("must_be_zero")

	assert unknown_c.replace("unknown", "X") == preserve_c.replace("preserve", "X")
	assert unknown_h.replace("unknown", "X") == preserve_h.replace("preserve", "X")

	# And the one that does check, does.
	assert "SITU_ERR_CONSTRAINT" in zeroed_c
	assert "SITU_ERR_CONSTRAINT" not in preserve_c


@pytest.mark.skipif(HOST_CC is None, reason="no host compiler")
def test_a_pinned_byte_run_is_one_comparison_and_one_id(tmp_path: Path) -> None:
	"""0052, end to end: the run is compared as a span, the refusal carries
	one check id, and the comment renders the literal as written.

	The last of those is not cosmetic. The per-byte spelling this replaces
	printed `141`, `87`, `79` -- so a reader holding the format reference
	beside the header could not see the two were the same thing.
	"""
	header, source = emit('struct S { u8 sig[4] [must_eq = "WOZ2"]; u32 n; }')
	assert '/* S.sig [must_eq = "WOZ2"] */' in source
	assert "static const uint8_t want[][4] = {" in source
	assert "{ 0x57u, 0x4Fu, 0x5Au, 0x32u }" in source
	# One fact, one id -- the whole argument against desugaring to per-byte
	# checks, which would have given a four-byte magic four of them.
	assert "#define SITU_S_SIG_CHECK 0u" in header
	assert "#define SITU_S_SIG_1_CHECK" not in header

	(tmp_path / "unit.h").write_text(header, encoding="ascii")
	(tmp_path / "unit.c").write_text(source, encoding="ascii")
	(tmp_path / "probe.c").write_text("""
#include <string.h>
#include "unit.h"

int main(void)
{
	uint8_t good[8] = { 'W','O','Z','2', 0,0,0,1 };
	uint8_t bad[8]  = { 'W','O','Z','1', 0,0,0,1 };
	situ_msg_t  msg;
	situ_view_t view;
	uint32_t    which;

	situ_msg_init(&msg, good, sizeof good);
	if (situ_S_view(&msg, 0, &view) != SITU_OK)             return 1;
	which = 0xabcdu;
	if (situ_S_check(view, &which) != SITU_OK)              return 2;
	if (which != 0xFFFFFFFFu)                               return 3;

	situ_msg_init(&msg, bad, sizeof bad);
	if (situ_S_view(&msg, 0, &view) != SITU_OK)             return 4;
	which = 0xabcdu;
	if (situ_S_check(view, &which) != SITU_ERR_CONSTRAINT)  return 5;
	if (which != SITU_S_SIG_CHECK)                          return 6;
	return 0;
}
""", encoding="ascii")

	binary = tmp_path / "probe"
	built = subprocess.run(
		[HOST_CC or "cc", *WARNINGS, f"-I{RUNTIME}", f"-I{tmp_path}",
		 str(tmp_path / "probe.c"), str(tmp_path / "unit.c"),
		 str(RUNTIME / "situ.c"), "-o", str(binary)],
		capture_output=True, text=True)
	assert built.returncode == 0, built.stderr
	assert subprocess.run([str(binary)]).returncode == 0


def test_a_preamble_is_checked_and_gets_no_accessor(tmp_path: Path) -> None:
	"""Inaccessible and fixed, which is what a preamble is for (0052).

	Two assertions and the second is the construct: `reserved` already
	generates no accessor because it is anonymous, so what had to be built
	is the check -- and the first version of it inherited `reserved`'s
	default policy and compiled `= "WOZ2"` into "every byte is zero", the
	26.233 defect arriving through a construct added to fix it.
	"""
	header, source = emit('struct S { preamble u8[4] = "WOZ2"; u32 n; }')
	assert 'must_eq = "WOZ2"' in source
	assert "must_be_zero" not in source
	assert "static const uint8_t want[][4] = {" in source
	assert "{ 0x57u, 0x4Fu, 0x5Au, 0x32u }" in source
	# The named field keeps its accessors; the preamble has none to keep.
	assert "situ_S_n_get" in header
	assert "situ_S_reserved0" not in header


def test_a_pinned_run_comment_stays_on_one_line(tmp_path: Path) -> None:
	"""A control byte in the literal must not end the comment it is in.

	`backslashreplace` escapes non-ASCII and leaves ASCII alone, so a CRLF
	preamble rendered as a real carriage return and line feed -- which in a
	`//` comment ends the comment and makes the rest of the line code. It
	broke the Rust build of the corpus schema, in the one backend whose
	comments are not delimited, and it would have shipped in four.
	"""
	_, source = emit('struct S { preamble u8[2] = "\\x0d\\x0a"; u32 n; }')
	assert 'must_eq = "\\x0d\\x0a"' in source
	for line in source.splitlines():
		assert "\r" not in line


CHECKSUM_SCHEMA = """
codec crc32 {
	kernel = polynomial(width = 32, poly = 0x04C11DB7, init = 0xFFFFFFFF,
	                    xorout = 0xFFFFFFFF, reflect);
}
impl crc32 derived;

struct S {
	u8 sig[4] [must_eq = "WOZ2"];
	checksum u8 crc[4] covers(body) is crc32;
	authenticated body { u8 rest[remaining]; }
}
"""

CHECKSUM_PREAMBLE = "target file append;\nendian little;\nbit_order msb_first;\n"


@pytest.mark.skipif(HOST_CC is None, reason="no host compiler")
def test_a_checksum_computes_and_compares_itself(tmp_path: Path) -> None:
	"""0053, end to end against a real CRC.

	respec's reader accepted a truncated image because `covers(R)` declares
	coverage and staleness and never the arithmetic. Both halves existed --
	`gen-derived` emits a real `situ_crc32`, and the coverage was already
	computed -- and nothing joined them.

	The probe deliberately does not declare `situ_crc32` itself, so that the
	header is what has to. C already declared it, from the codec's own
	block; C++ did not, and the first attempt at a fix added a second
	declaration here rather than reading what was already emitted. Only
	removing it again showed which backend had the gap.
	"""
	header, source = emit(CHECKSUM_SCHEMA, preamble=CHECKSUM_PREAMBLE)
	assert "situ_S_crc_compute" in header
	assert "situ_S_crc_check" in header
	assert "uint32_t situ_crc32(const uint8_t *data, uint32_t len);" in header
	# The schema says `endian little`, and the codec's output is a number.
	assert "situ_get_le32" in header
	# `validate` must not have grown a pass over the whole message.
	assert "situ_S_crc_check" not in source.split("situ_S_check")[-1]

	# `gen-derived` writes the implementation; `build` writes the header it
	# includes. Both, because the probe links the first and compiles the
	# second.
	for command in ("build", "gen-derived"):
		made = subprocess.run(
			[sys.executable, "-m", "situc", command,
			 *(("--target", "c") if command == "build" else ()),
			 "--out", str(tmp_path), str(ROOT / "std" / "kernels.situ")],
			capture_output=True, text=True)
		assert made.returncode == 0, made.stderr

	(tmp_path / "unit.h").write_text(header, encoding="ascii")
	(tmp_path / "unit.c").write_text(source, encoding="ascii")
	(tmp_path / "probe.c").write_text("""
#include <string.h>
#include "unit.h"

int main(void)
{
	uint8_t buf[16];
	situ_msg_t  msg;
	situ_view_t view;
	uint32_t    want;

	memcpy(buf, "WOZ2", 4);
	memset(buf + 4, 0, 4);
	memcpy(buf + 8, "hello!!!", 8);

	situ_msg_init(&msg, buf, sizeof buf);
	if (situ_S_view(&msg, 0, sizeof buf, &view) != SITU_OK)  return 1;
	if (situ_S_crc_compute(view, &want) != SITU_OK)          return 2;
	/* Independently: the covered span is everything after the header. */
	if (want != situ_crc32(buf + 8, 8))                      return 3;
	/* Stored zero, so the comparison must refuse -- and with its own code. */
	if (situ_S_crc_check(view) != SITU_ERR_CHECKSUM)         return 4;
	/* Stored little-endian, as the schema says, and it must pass. */
	buf[4] = (uint8_t)(want & 0xFFu);
	buf[5] = (uint8_t)((want >> 8) & 0xFFu);
	buf[6] = (uint8_t)((want >> 16) & 0xFFu);
	buf[7] = (uint8_t)((want >> 24) & 0xFFu);
	if (situ_S_crc_check(view) != SITU_OK)                   return 5;
	/* One covered byte flipped, and it must refuse again -- which is the
	   whole finding: a corrupt image read as fine before this. */
	buf[9] ^= 0x01u;
	if (situ_S_crc_check(view) != SITU_ERR_CHECKSUM)         return 6;
	return 0;
}
""", encoding="ascii")

	binary = tmp_path / "probe"
	built = subprocess.run(
		[HOST_CC or "cc", *WARNINGS, f"-I{RUNTIME}", f"-I{tmp_path}",
		 str(tmp_path / "probe.c"), str(tmp_path / "unit.c"),
		 str(tmp_path / "kernels_derived.c"),
		 str(RUNTIME / "situ.c"), "-o", str(binary)],
		capture_output=True, text=True)
	assert built.returncode == 0, built.stderr
	assert subprocess.run([str(binary)]).returncode == 0


def test_every_backend_ends_a_covered_region_at_the_same_byte() -> None:
	"""IPv4's checksum covers its header, options included -- and stops.

	Three backends said it ran to the end of the buffer. For a real datagram
	that is the whole payload, so a caller summing `header_checksum_covered`
	in C++, Rust or Python got a different number from one summing it in C,
	on a committed example, for as long as those backends have existed.

	It stayed invisible because nothing computed over the span: the caller
	did, and a caller's wrong sum looks like a caller's bug. 0053 made
	something compute, and PNG -- whose chunk CRC is followed by the CRC
	field itself -- made the disagreement a wrong constant rather than a
	wrong-looking one.

	The assertion is the relationship rather than the expression: four
	backends spell arithmetic differently and must agree about which byte
	the region ends at.
	"""
	source, resolved, _ = analyse(ROOT / "example" / "ipv4" / "ipv4.situ")
	parsed = parse(source)

	from situc.codegen.c.emit import Emitter as CEmitter
	from situc.codegen.cpp.emit import Emitter as CppEmitter
	from situc.codegen.python.emit import Emitter as PyEmitter
	from situc.codegen.rust.emit import Emitter as RsEmitter

	held  = resolved.structs["ipv4_header"]
	region = next(placement for placement in held.layout.placements
	              if placement.name == "header")

	# C and C++ take a symbol prefix and a namespace; the other two do not.
	# Rebinding `ends` from emitters to their answers left the name typed as
	# whichever the checker saw first, so `made._region_end` was a call on
	# `object` and the assertions below were `in` on one. Two names.
	made: dict[str, Any] = {
		"c":      CEmitter(parsed, resolved, "ipv4", "situ"),
		"cpp":    CppEmitter(parsed, resolved, "ipv4", "situ"),
		"python": PyEmitter(parsed, resolved, "ipv4"),
		"rust":   RsEmitter(parsed, resolved, "ipv4"),
	}
	ends: dict[str, str] = {name: one._region_end(held, region)
	                        for name, one in made.items()}

	# None of them may fall back to "the rest of the buffer".
	for name, text in ends.items():
		assert "limit" not in text and "len()" not in text \
			and "_len" not in text, f"{name} runs to the buffer's end: {text}"
	# And each must read the field that decides it.
	for name, text in ends.items():
		assert "ihl" in text, f"{name} does not read ihl: {text}"


def test_owned_encode_writes_a_preamble_rather_than_zeros() -> None:
	"""`--owned` put eight zero bytes where PNG's signature belongs.

	A preamble is `reserved` whose content is stated rather than governed by
	a policy (0052), and the owned encoder was never taught the difference:
	it reached the `must_be_zero` path and memset the run. That is 26.241's
	defect one layer out, in an emitter the construct's own work never
	touched.

	A direct test because the round trip cannot reach it: that test draws
	random bytes, a signature is `[must_eq]`, and every draw is refused --
	so it skips honestly and guards nothing here. Confirmed by sabotage,
	which is how this test came to exist.
	"""
	from situc.codegen.c import owned
	from situc.layout import solve
	from situc.resolve import resolve as resolve_schema

	text   = ("target file append;\nendian big;\n"
	          'struct S { preamble u8[8] = "\\x89PNG\\r\\n\\x1a\\n"; }\n')
	schema = parse(Source("unit.situ", text))
	files  = owned.generate(schema, resolve_schema(schema, solve(schema)), "unit")
	source = "\n".join(files.values())
	assert ("static const uint8_t want[] = { 0x89u, 0x50u, 0x4Eu, 0x47u,"
	        " 0x0Du, 0x0Au, 0x1Au, 0x0Au };") in source
	assert "memset(data + 0u, 0, 8u)" not in source


def test_the_runtime_pulls_in_only_what_it_says() -> None:
	"""The header's own claim, made checkable.

	`situ.h` opens by saying a release build pulls in `<stdint.h>` and
	`<stddef.h>` and nothing else, and that a checked one adds `<stdlib.h>`
	for the trap a stale view fires through. Nothing held it to that: the
	test beside this one pins what GENERATED code includes, which is a
	different file and a different claim, and the runtime acquired a third
	dependency without anything noticing (26.311).

	Asserted as the whole set rather than as an absence, so a fourth include
	fails here whichever it is.
	"""
	text = (ROOT / "runtime" / "c" / "situ.h").read_text(encoding="ascii")
	found = re.findall(r"^#include (<[a-z.]+>)", text, re.M)

	assert sorted(found) == ["<stddef.h>", "<stdint.h>", "<stdlib.h>"], found

	# And the third is behind the flag, with the hook that removes it named
	# on the line above -- a freestanding target defines `SITU_STALE()` and
	# pulls in nothing.
	guarded = text.split("#ifdef SITU_CHECKED", 1)[1]
	assert "#include <stdlib.h>" in guarded
	assert "#include <stdlib.h>" not in text.split("#ifdef SITU_CHECKED", 1)[0]
	assert "#ifndef SITU_STALE" in guarded


TOKENS = """
tokens verb [case_insensitive] {
	helo = "HELO",
	quit = "QUIT",
	extended = "EXTENDED",
}

struct command {
	verb  keyword  until " "  max 16;
}
"""


@pytest.mark.skipif(HOST_CC is None, reason="no host compiler")
def test_a_token_set_reports_which_arm_and_refuses_the_rest(
		tmp_path: Path) -> None:
	"""0055, compiled and run rather than read.

	Four things at once, because they are the four ways this can be wrong
	and each is silent on its own: the arm ids, case folding that is not
	`tolower` (which is locale-dependent, so a wire vocabulary would depend
	on the reader's environment), a prefix NOT matching a longer arm, and a
	longer span not matching a shorter arm. The last two are what a
	`strncmp` against a literal quietly gets wrong, and the length is
	compared first precisely so that they cannot.
	"""
	schema   = parse_text(PREAMBLE + TOKENS)
	resolved = resolve(schema, solve(schema))
	for name, text in dict(generate(schema, resolved, "unit").files()).items():
		(tmp_path / name).write_text(text, encoding="ascii")

	(tmp_path / "probe.c").write_text("""
#include <string.h>
#include "unit.h"

static int one(const char *text, situ_err_t want, uint32_t want_which)
{
	situ_view_t view;
	uint32_t which;

	view.base       = (uint8_t *)(uintptr_t)(const void *)text;
	view.limit      = (uint32_t)strlen(text);
	view.generation = 0u;
	view.owner      = NULL;

	which = situ_verb_which(situ_command_keyword_ptr(view),
	                        situ_command_keyword_len(view));
	if (which != want_which) return 1;
	if (situ_command_validate(view) != want) return 2;
	return 0;
}

int main(void)
{
	if (one("HELO ", SITU_OK, SITU_VERB_HELO)) return 3;
	if (one("QUIT ", SITU_OK, SITU_VERB_QUIT)) return 4;
	if (one("EXTENDED ", SITU_OK, SITU_VERB_EXTENDED)) return 5;
	/* Folded without `tolower`, so the answer does not move with the
	 * locale the reader happens to run under. */
	if (one("helo ", SITU_OK, SITU_VERB_HELO)) return 6;
	if (one("HeLo ", SITU_OK, SITU_VERB_HELO)) return 7;
	/* A prefix of a declared arm is not that arm. */
	if (one("HEL ", SITU_ERR_CONSTRAINT, SITU_VERB_UNKNOWN)) return 8;
	/* Nor is a span that merely starts with one. */
	if (one("HELOX ", SITU_ERR_CONSTRAINT, SITU_VERB_UNKNOWN)) return 9;
	if (one("NOPE ", SITU_ERR_CONSTRAINT, SITU_VERB_UNKNOWN)) return 10;
	return 0;
}
""", encoding="ascii")

	binary = tmp_path / "probe"
	built  = subprocess.run(
		[HOST_CC or "cc", *WARNINGS, f"-I{RUNTIME}", f"-I{tmp_path}",
		 str(tmp_path / "probe.c"), str(tmp_path / "unit.c"),
		 str(RUNTIME / "situ.c"), "-o", str(binary)],
		capture_output=True, text=True)
	assert built.returncode == 0, built.stderr
	assert subprocess.run([str(binary)]).returncode == 0


@pytest.mark.skipif(HOST_CC is None, reason="no host compiler")
def test_a_token_set_that_passes_unknown_spellings_accepts_them(
		tmp_path: Path) -> None:
	"""The control for the test above, and the reason it is a separate one.

	Both checks on a delimited member return `SITU_ERR_CONSTRAINT`, so a
	refusal alone does not say WHICH refused -- and "NOPE " is delimited, so
	the delimiter check passes and only the token check can speak. Building
	the same schema with `default = pass` is what separates them: the
	delimiter situation is identical and the refusal disappears, which it
	could not do if it had come from the delimiter.
	"""
	schema   = parse_text(PREAMBLE + TOKENS.replace(
		"extended = \"EXTENDED\",", "extended = \"EXTENDED\",\n\tdefault = pass,"))
	resolved = resolve(schema, solve(schema))
	for name, text in dict(generate(schema, resolved, "unit").files()).items():
		(tmp_path / name).write_text(text, encoding="ascii")

	(tmp_path / "probe.c").write_text("""
#include <string.h>
#include "unit.h"

int main(void)
{
	const char *text = "NOPE ";
	situ_view_t view;

	view.base       = (uint8_t *)(uintptr_t)(const void *)text;
	view.limit      = (uint32_t)strlen(text);
	view.generation = 0u;
	view.owner      = NULL;

	/* Accepted, because the schema said unknown spellings pass ... */
	if (situ_command_validate(view) != SITU_OK) return 1;
	/* ... and still reported as unknown, so a caller can decide. */
	if (situ_verb_which(situ_command_keyword_ptr(view),
	                    situ_command_keyword_len(view)) != SITU_VERB_UNKNOWN)
		return 2;
	return 0;
}
""", encoding="ascii")

	binary = tmp_path / "probe"
	built  = subprocess.run(
		[HOST_CC or "cc", *WARNINGS, f"-I{RUNTIME}", f"-I{tmp_path}",
		 str(tmp_path / "probe.c"), str(tmp_path / "unit.c"),
		 str(RUNTIME / "situ.c"), "-o", str(binary)],
		capture_output=True, text=True)
	assert built.returncode == 0, built.stderr
	assert subprocess.run([str(binary)]).returncode == 0


SCALED = 'struct s { scaled i64 v until ","; u8 rest[remaining]; }'


@pytest.mark.skipif(HOST_CC is None, reason="no host compiler")
def test_a_scaled_number_reads_as_an_exact_pair(tmp_path: Path) -> None:
	"""0056, compiled and run.

	The pair reflects the BYTES, which is why `1.50` and `1.5` differ here
	and are the same number: a reading that normalised them would be a
	rewriting. `-0` is accepted where `situ_parse_int` refuses it, because
	the canonicality that refusal buys the integer form is not available
	here anyway.
	"""
	schema   = parse_text(PREAMBLE + SCALED)
	resolved = resolve(schema, solve(schema))
	for name, text in dict(generate(schema, resolved, "unit").files()).items():
		(tmp_path / name).write_text(text, encoding="ascii")

	(tmp_path / "probe.c").write_text("""
#include <string.h>
#include "unit.h"

static int one(const char *text, situ_err_t want, int64_t sig, int32_t exp)
{
	situ_view_t view;

	view.base       = (uint8_t *)(uintptr_t)(const void *)text;
	view.limit      = (uint32_t)strlen(text);
	view.generation = 0u;
	view.owner      = NULL;

	if (situ_s_validate(view) != want) return 1;
	if (want != SITU_OK) return 0;
	if (situ_s_v_significand(view) != sig) return 2;
	if (situ_s_v_exponent(view) != exp) return 3;
	return 0;
}

int main(void)
{
	if (one("0,", SITU_OK, 0, 0)) return 1;
	if (one("42,", SITU_OK, 42, 0)) return 2;
	if (one("-42,", SITU_OK, -42, 0)) return 3;
	if (one("12.5,", SITU_OK, 125, -1)) return 4;
	if (one("12.5e3,", SITU_OK, 125, 2)) return 5;
	if (one("12.5E3,", SITU_OK, 125, 2)) return 6;
	if (one("-0.004,", SITU_OK, -4, -3)) return 7;
	/* The bytes, not the value: `1.50` is not `1.5` here. */
	if (one("1.50,", SITU_OK, 150, -2)) return 8;
	if (one("1e+3,", SITU_OK, 1, 3)) return 9;
	if (one("1e-3,", SITU_OK, 1, -3)) return 10;
	if (one("-0,", SITU_OK, 0, 0)) return 11;
	/* Refused, each a spelling the grammar does not have. */
	if (one(".5,", SITU_ERR_CONSTRAINT, 0, 0)) return 12;
	if (one("12.,", SITU_ERR_CONSTRAINT, 0, 0)) return 13;
	if (one("1e,", SITU_ERR_CONSTRAINT, 0, 0)) return 14;
	if (one("1e+,", SITU_ERR_CONSTRAINT, 0, 0)) return 15;
	if (one("+1,", SITU_ERR_CONSTRAINT, 0, 0)) return 16;
	if (one("1.2.3,", SITU_ERR_CONSTRAINT, 0, 0)) return 17;
	if (one("12x,", SITU_ERR_CONSTRAINT, 0, 0)) return 18;
	if (one("0x10,", SITU_ERR_CONSTRAINT, 0, 0)) return 19;
	/* Overflow is refused rather than wrapped, in both halves. */
	if (one("99999999999999999999999,", SITU_ERR_CONSTRAINT, 0, 0)) return 20;
	if (one("1e99999999999999999999,", SITU_ERR_CONSTRAINT, 0, 0)) return 21;
	return 0;
}
""", encoding="ascii")

	binary = tmp_path / "probe"
	built  = subprocess.run(
		[HOST_CC or "cc", *WARNINGS, f"-I{RUNTIME}", f"-I{tmp_path}",
		 str(tmp_path / "probe.c"), str(tmp_path / "unit.c"),
		 str(RUNTIME / "situ.c"), "-o", str(binary)],
		capture_output=True, text=True)
	assert built.returncode == 0, built.stderr
	assert subprocess.run([str(binary)]).returncode == 0


@pytest.mark.skipif(HOST_CC is None, reason="no host compiler")
def test_a_signed_text_number_at_the_full_width_compiles(
		tmp_path: Path) -> None:
	"""`INT64_C(-9223372036854775808)` is not an int64 constant.

	C has no negative literals, so it is unary minus applied to a value that
	does not fit, and `-Werror` refuses the file. `decimal i64` had emitted
	it since signed text numbers arrived and no schema in the tree used one,
	so nothing ever compiled it -- found by `scaled i64` reaching the same
	code with a wider type. Both forms are here because both emit it.
	"""
	body = ('struct s { decimal i64 a until ","; scaled i64 b until ";";'
	        ' u8 rest[remaining]; }')
	schema   = parse_text(PREAMBLE + body)
	resolved = resolve(schema, solve(schema))
	for name, text in dict(generate(schema, resolved, "unit").files()).items():
		(tmp_path / name).write_text(text, encoding="ascii")

	(tmp_path / "probe.c").write_text(
		'#include "unit.h"\nint main(void) { return 0; }\n', encoding="ascii")

	built = subprocess.run(
		[HOST_CC or "cc", *WARNINGS, f"-I{RUNTIME}", f"-I{tmp_path}",
		 str(tmp_path / "probe.c"), str(tmp_path / "unit.c"),
		 str(RUNTIME / "situ.c"), "-o", str(tmp_path / "probe")],
		capture_output=True, text=True)
	assert built.returncode == 0, built.stderr


PEEKED = """
struct pair { u8 tag; u8 body; }
struct value {
	peek u8  kind;
	variant held switch (kind) {
		case 'a': pair  as_a;
		default:  pair  as_b;
	}
}
"""


@pytest.mark.skipif(HOST_CC is None, reason="no host compiler")
def test_a_peeked_discriminant_leaves_its_byte_to_the_arm(
		tmp_path: Path) -> None:
	"""0057, compiled and run.

	`tag` is the SAME BYTE as `kind`, which is what makes this a test
	rather than a demonstration: a backend placing the arm one byte late
	reports a `tag` that is not the discriminant, and nothing about the
	shape says so -- both are `u8` at what looks like the same offset.
	"""
	schema   = parse_text(PREAMBLE + PEEKED)
	resolved = resolve(schema, solve(schema))
	for name, text in dict(generate(schema, resolved, "unit").files()).items():
		(tmp_path / name).write_text(text, encoding="ascii")

	(tmp_path / "probe.c").write_text("""
#include <string.h>
#include "unit.h"

int main(void)
{
	const char *doc = "abc";
	situ_msg_t msg;
	situ_view_t view, arm;

	msg.base = (uint8_t *)(uintptr_t)(const void *)doc;
	msg.size = 3u;

	if (situ_value_view(&msg, 0, &view) != SITU_OK) return 1;
	if (situ_value_kind_get(view) != (uint8_t)'a') return 2;
	if (situ_value_held_as_a_view(view, &arm) != SITU_OK) return 3;
	/* The arm owns the byte it was chosen by. */
	if (situ_pair_tag_get(arm) != situ_value_kind_get(view)) return 4;
	if (situ_pair_body_get(arm) != (uint8_t)'b') return 5;
	return 0;
}
""", encoding="ascii")

	binary = tmp_path / "probe"
	built  = subprocess.run(
		[HOST_CC or "cc", *WARNINGS, f"-I{RUNTIME}", f"-I{tmp_path}",
		 str(tmp_path / "probe.c"), str(tmp_path / "unit.c"),
		 str(RUNTIME / "situ.c"), "-o", str(binary)],
		capture_output=True, text=True)
	assert built.returncode == 0, built.stderr
	assert subprocess.run([str(binary)]).returncode == 0


@pytest.mark.skipif(HOST_CC is None, reason="no host compiler")
def test_a_nested_delimited_text_number_compiles(tmp_path: Path) -> None:
	"""It never had, and no schema had the shape until json's number.

	The value helper a nested text number gets exists so an expression can
	name `<outer>_<path>_value` to drive a length. A DELIMITED one has no
	constant length to offer: both its scan accessor and its span helper
	belong to the inner struct, so the helper emitted an undeclared
	`situ_outer_held_n_len` and the header did not compile. Every text
	driver in `example/` was delimited OR nested and none was both.
	"""
	body = ('struct inner { decimal u16 n until ","; u8 r[remaining]; }\n'
	        "struct outer { u8 k; inner held; }")
	schema   = parse_text(PREAMBLE + body)
	resolved = resolve(schema, solve(schema))
	for name, text in dict(generate(schema, resolved, "unit").files()).items():
		(tmp_path / name).write_text(text, encoding="ascii")

	(tmp_path / "probe.c").write_text(
		'#include "unit.h"\nint main(void) { return 0; }\n', encoding="ascii")

	built = subprocess.run(
		[HOST_CC or "cc", *WARNINGS, f"-I{RUNTIME}", f"-I{tmp_path}",
		 str(tmp_path / "probe.c"), str(tmp_path / "unit.c"),
		 str(RUNTIME / "situ.c"), "-o", str(tmp_path / "probe")],
		capture_output=True, text=True)
	assert built.returncode == 0, built.stderr


# ---------------------------------------------------------------------------
# The messages sibling (0051)
# ---------------------------------------------------------------------------

SAYS = """struct S {
	u8  ver;
	u16 length;
}

when S.ver == 0
	refuse zero_version
	"version 0 was never shipped";

when S.length > 4096
	warn oversized
	"longer than any early reader was written to hold";

when S.ver == 1
	note legacy_framing
	"v1 counts the header in `length`";
"""


def test_a_message_gets_an_id_and_no_string() -> None:
	"""Without `--messages` the identity is emitted and the text is not.

	The split fixed point already takes: a scale is a macro and the
	conversion is the caller's, because text needs a locale, a log format
	and a flash budget situ cannot choose for a target it has never seen
	(0051). So a default build carries no sentence at all -- which is the
	property worth asserting, since a string that leaked in would cost
	flash on every embedded target and nothing would report it.
	"""
	header, source = emit(SAYS)

	assert "#define SITU_S_ZERO_VERSION_MSG 0u" in header
	assert "#define SITU_S_OVERSIZED_MSG 1u" in header
	assert "#define SITU_S_LEGACY_FRAMING_MSG 2u" in header
	assert "version 0 was never shipped" not in header + source
	assert "situ_S_message_text" not in header + source


def test_the_text_arrives_only_when_it_is_asked_for() -> None:
	"""`--messages`, and the ids are the same ids: a consumer with its own
	catalogue and one without are reading the same contract."""
	schema    = parse_text(PREAMBLE + SAYS)
	resolved  = resolve(schema, solve(schema))
	generated = generate(schema, resolved, "unit", messages=True)

	assert "const char *situ_S_message_text(uint32_t id);" in generated.header
	assert "#define SITU_S_ZERO_VERSION_MSG 0u" in generated.header
	assert '"version 0 was never shipped"' in generated.source


@pytest.mark.skipif(HOST_CC is None, reason="no host compiler")
def test_the_messages_sibling_reports_every_message_that_holds(
		tmp_path: Path) -> None:
	"""Run, not read. Three properties at once, and the third is why this is
	a sibling rather than part of `validate`.

	The ids are the schema's, in declaration order. A frame satisfying none
	reports none -- the control, without which a function returning
	everything it carries passes every other case. And a frame satisfying
	two reports both, where `validate` would have stopped at the first
	because for a verdict the first failure is the answer.
	"""
	schema    = parse_text(PREAMBLE + SAYS)
	resolved  = resolve(schema, solve(schema))
	generated = generate(schema, resolved, "unit", messages=True)
	(tmp_path / "unit.h").write_text(generated.header, encoding="ascii")
	(tmp_path / "unit.c").write_text(generated.source, encoding="ascii")
	(tmp_path / "probe.c").write_text("""
#include <string.h>
#include "unit.h"

static situ_err_t open_it(uint8_t *raw, situ_msg_t *msg, situ_view_t *view,
		uint8_t ver, uint16_t length)
{
	raw[0] = ver;
	raw[1] = (uint8_t)(length >> 8);
	raw[2] = (uint8_t)length;
	situ_msg_init(msg, raw, 3u);
	return situ_S_view(msg, 0, view);
}

int main(void)
{
	uint8_t     raw[3];
	situ_msg_t  msg;
	situ_view_t view;
	uint32_t    ids[4];
	size_t      count;

	if (open_it(raw, &msg, &view, 0u, 10u) != SITU_OK)       return 1;
	situ_S_messages(view, ids, 4u, &count);
	if (count != 1u)                                        return 2;
	if (ids[0] != SITU_S_ZERO_VERSION_MSG)                  return 3;

	/* The control: nothing holds, so nothing is reported. */
	if (open_it(raw, &msg, &view, 2u, 10u) != SITU_OK)       return 4;
	count = 99u;
	situ_S_messages(view, ids, 4u, &count);
	if (count != 0u)                                        return 5;

	/* Two at once, and no short circuit. */
	if (open_it(raw, &msg, &view, 0u, 9000u) != SITU_OK)     return 6;
	situ_S_messages(view, ids, 4u, &count);
	if (count != 2u)                                        return 7;
	if (ids[0] != SITU_S_ZERO_VERSION_MSG)                  return 8;
	if (ids[1] != SITU_S_OVERSIZED_MSG)                     return 9;

	/* The text is the default rendering of the id. */
	if (strcmp(situ_S_message_text(SITU_S_OVERSIZED_MSG),
	           "longer than any early reader was written to hold") != 0)
		return 10;
	if (situ_S_message_text(77u) != NULL)                   return 11;

	return 0;
}
""", encoding="ascii")

	binary = tmp_path / "probe"
	built  = subprocess.run(
		[HOST_CC or "cc", *WARNINGS, f"-I{RUNTIME}", f"-I{tmp_path}",
		 str(tmp_path / "probe.c"), str(tmp_path / "unit.c"),
		 str(RUNTIME / "situ.c"), "-o", str(binary)],
		capture_output=True, text=True)
	assert built.returncode == 0, built.stderr
	assert subprocess.run([str(binary)]).returncode == 0


@pytest.mark.skipif(HOST_CC is None, reason="no host compiler")
def test_a_full_buffer_still_reports_how_many_held(tmp_path: Path) -> None:
	"""`*count` is how many hold, which may exceed `cap`.

	The alternative -- stopping at `cap` and reporting `cap` -- makes
	truncation invisible: a caller with a one-element buffer would be told
	one message held when two did, and would have no way to find out. So the
	count is the answer and the buffer is what was room for, which is the
	shape a caller compares.
	"""
	schema    = parse_text(PREAMBLE + SAYS)
	resolved  = resolve(schema, solve(schema))
	generated = generate(schema, resolved, "unit")
	(tmp_path / "unit.h").write_text(generated.header, encoding="ascii")
	(tmp_path / "unit.c").write_text(generated.source, encoding="ascii")
	(tmp_path / "probe.c").write_text("""
#include "unit.h"

int main(void)
{
	uint8_t     raw[3];
	situ_msg_t  msg;
	situ_view_t view;
	uint32_t    ids[1];
	size_t      count;

	raw[0] = 0u;
	raw[1] = 0x23u;
	raw[2] = 0x28u;
	situ_msg_init(&msg, raw, 3u);
	if (situ_S_view(&msg, 0, &view) != SITU_OK)              return 1;

	situ_S_messages(view, ids, 1u, &count);
	if (count != 2u)                                        return 2;
	if (ids[0] != SITU_S_ZERO_VERSION_MSG)                   return 3;
	return 0;
}
""", encoding="ascii")

	binary = tmp_path / "probe"
	built  = subprocess.run(
		[HOST_CC or "cc", *WARNINGS, f"-I{RUNTIME}", f"-I{tmp_path}",
		 str(tmp_path / "probe.c"), str(tmp_path / "unit.c"),
		 str(RUNTIME / "situ.c"), "-o", str(binary)],
		capture_output=True, text=True)
	assert built.returncode == 0, built.stderr
	assert subprocess.run([str(binary)]).returncode == 0


def test_a_struct_with_nothing_to_say_gets_no_sibling() -> None:
	"""A function nobody can call is dead code in a header a person reads
	before trusting it -- the same rule the dissector's helpers follow."""
	header, source = emit("struct S { u8 a; }")
	assert "situ_S_messages" not in header + source


@pytest.mark.skipif(HOST_CC is None, reason="no host compiler")
def test_a_refuse_changes_the_verdict_and_a_warn_does_not(
		tmp_path: Path) -> None:
	"""0051's other half. A `refuse` makes a message illegal, so `validate`
	says so; `warn` and `note` say something about one that conforms.

	The warn frame is what separates this from a validator that refuses on
	any message at all -- it holds a message and validates, which is the
	distinction the severity exists to make.

	`*which` stays the sentinel. A CHECK id names a member and a `when` is
	a predicate over the whole struct, so there is none to name: writing a
	MSG id into that parameter would hand a caller an id that resolves to
	whichever member sits at that index.
	"""
	# `[max]` on a member as well as the `when`s, so `check` is declared:
	# the header emits it only for a struct that has a member id to report,
	# and this test is about what it does with the parameter when the
	# refusal has none.
	header, source = emit(SAYS.replace("u16 length;", "u16 length [max = 60000];"))
	(tmp_path / "unit.h").write_text(header, encoding="ascii")
	(tmp_path / "unit.c").write_text(source, encoding="ascii")
	(tmp_path / "probe.c").write_text("""
#include "unit.h"

static situ_err_t verdict(uint8_t *raw, uint8_t ver, uint16_t length,
		uint32_t *which)
{
	situ_msg_t  msg;
	situ_view_t view;

	raw[0] = ver;
	raw[1] = (uint8_t)(length >> 8);
	raw[2] = (uint8_t)length;
	situ_msg_init(&msg, raw, 3u);
	if (situ_S_view(&msg, 0, &view) != SITU_OK) {
		return SITU_ERR_STAGE;	/* not a verdict; the probe fails below */
	}
	return situ_S_check(view, which);
}

int main(void)
{
	uint8_t  raw[3];
	uint32_t which;

	/* `refuse`: illegal, and no member is named. */
	which = 0xabcdu;
	if (verdict(raw, 0u, 10u, &which) != SITU_ERR_CONSTRAINT)  return 1;
	if (which != 0xFFFFFFFFu)                                  return 2;

	/* `warn`: a message that conforms and has something said about it. */
	if (verdict(raw, 2u, 9000u, &which) != SITU_OK)            return 3;

	/* `note`, likewise. */
	if (verdict(raw, 1u, 10u, &which) != SITU_OK)              return 4;
	return 0;
}
""", encoding="ascii")

	binary = tmp_path / "probe"
	built  = subprocess.run(
		[HOST_CC or "cc", *WARNINGS, f"-I{RUNTIME}", f"-I{tmp_path}",
		 str(tmp_path / "probe.c"), str(tmp_path / "unit.c"),
		 str(RUNTIME / "situ.c"), "-o", str(binary)],
		capture_output=True, text=True)
	assert built.returncode == 0, built.stderr
	assert subprocess.run([str(binary)]).returncode == 0


# -- external arguments, decision 0050 --------------------------------------

#: A struct whose shape follows a fact the message does not carry. `n` is a
#: `parameter`: zero bytes wide, `[stream]` so it may move a member, and read
#: by the size of `body` -- which puts `tail` at a different byte for every
#: value the caller supplies. Two spellings of that size, because a backend
#: gets one of them and misses the other: `body[n]` is a bare reference and
#: goes through the count path, `body[n + 1]` is arithmetic and goes through
#: the field-expression path. The two live in different functions here.
PARAMETER = ("struct frame {\n"
             "\tparameter u8 n [stream];\n"
             "\tu8        body[n];\n"
             "\tu8        tail;\n}\n")
PARAMETER_ARITHMETIC = PARAMETER.replace("body[n]", "body[n + 1]")

#: The probe both run-tests below share. `n`, the length it should produce and
#: the byte `tail` should land on, over five bytes that are all different --
#: so a `tail` read one byte early or late is a different number rather than
#: the same one, and an argument ignored altogether reads `body[0]` as the
#: length, which is 0x11 and clamps to the whole view.
PARAMETER_PROBE = """
#include <stdio.h>
#include <string.h>
#include "unit.h"

static int check(uint8_t n, uint32_t want_len, unsigned want_tail)
{
	uint8_t     raw[5] = { 0x11, 0x22, 0x33, 0x44, 0x55 };
	situ_msg_t  msg;
	situ_view_t view;
	uint32_t    at;

	situ_msg_init(&msg, raw, sizeof raw);
	if (situ_frame_view(&msg, 0u, sizeof raw, &view) != SITU_OK) return 1;

	if (situ_frame_body_len(view, n) != want_len)                return 2;
	if (situ_frame_tail_get(view, n) != want_tail)               return 3;
	if (situ_frame_tail_offset(view, n) != want_len)             return 4;

	/* The bytes themselves, not just the count: a length that is right
	 * beside a pointer that is not is the same wrong answer. */
	for (at = 0u; at < want_len; at++) {
		if (situ_frame_body_ptr(view, n)[at] != raw[at])     return 5;
	}
	return 0;
}

int main(void)
{
	if (check(CASE_A_ARG, CASE_A_LEN, CASE_A_TAIL) != 0) return 1;
	if (check(CASE_B_ARG, CASE_B_LEN, CASE_B_TAIL) != 0) return 2;
	if (check(CASE_C_ARG, CASE_C_LEN, CASE_C_TAIL) != 0) return 3;
	return 0;
}
"""


def _run_parameter_probe(tmp_path: Path, body: str, cases: str) -> None:
	"""Build the generated pair plus `PARAMETER_PROBE` and run it."""
	header, source = emit(body)
	(tmp_path / "unit.h").write_text(header, encoding="ascii")
	(tmp_path / "unit.c").write_text(source, encoding="ascii")
	(tmp_path / "probe.c").write_text(PARAMETER_PROBE, encoding="ascii")

	binary = tmp_path / "probe"
	built  = subprocess.run(
		[HOST_CC or "cc", *WARNINGS, *cases.split(), f"-I{RUNTIME}",
		 f"-I{tmp_path}", str(tmp_path / "probe.c"), str(tmp_path / "unit.c"),
		 str(RUNTIME / "situ.c"), "-o", str(binary)],
		capture_output=True, text=True)
	assert built.returncode == 0, built.stderr
	assert subprocess.run([str(binary)]).returncode == 0


@pytest.mark.skipif(HOST_CC is None, reason="no host compiler")
def test_an_accessor_takes_the_argument_and_reads_the_right_bytes(
		tmp_path: Path) -> None:
	"""Decision 0050: a view takes its arguments, and in C that is a trailing
	parameter on the accessors that read one -- `situ_view_t` is the runtime's
	type, shared by every schema, with nowhere to put a schema's own fact.

	Run rather than read, and run at three values, because two of the three
	can look right while the third is wrong: a backend that ignores the
	argument entirely reads `body[0]` where the parameter would sit, which
	over these bytes is 0x11, clamps to the view, and gives a plausible
	`body` for no value of `n` -- but a `tail` of zero for all three. One
	that is off by a byte agrees with the schema at `n = 0`.

	`n = 0` is the case worth stating separately: a parameter occupies no
	bytes, so an empty `body` must leave `tail` at offset zero, on the first
	byte of the frame. A backend that gave the parameter a byte of its own
	puts it at one.
	"""
	_run_parameter_probe(
		tmp_path, PARAMETER,
		"-DCASE_A_ARG=0u -DCASE_A_LEN=0u -DCASE_A_TAIL=0x11u "
		"-DCASE_B_ARG=2u -DCASE_B_LEN=2u -DCASE_B_TAIL=0x33u "
		"-DCASE_C_ARG=4u -DCASE_C_LEN=4u -DCASE_C_TAIL=0x55u")

	# The control: the argument is in the signature at all. Without it the
	# probe above would not compile, but it would not compile for a dozen
	# other reasons either, and this says which one is being asserted.
	header, _ = emit(PARAMETER)
	assert ("static inline uint32_t situ_frame_body_len(situ_view_t view,"
	        " uint8_t arg_n)" in header)
	assert "situ_err_t situ_frame_validate(situ_view_t view, uint8_t arg_n);" \
		in header


@pytest.mark.skipif(HOST_CC is None, reason="no host compiler")
def test_an_arithmetic_size_over_an_argument_reads_the_right_bytes(
		tmp_path: Path) -> None:
	"""`body[n + 1]` and `body[n]` are two spellings of one question, and they
	are answered in two places: a bare reference is looked up as the member
	that drives the length, arithmetic is rendered over the struct's fields.
	Every other backend built this feature through the second and missed the
	first, so C is tested on both -- and a parameter is exactly the case where
	missing one is silent, since a parameter occupies nothing and a read at
	its offset lands on the member after it and compiles.

	Same five bytes and the same three-case rule, with the arguments shifted
	so the lengths match: `n + 1` of 0, 1 and 3 is 1, 2 and 4.
	"""
	_run_parameter_probe(
		tmp_path, PARAMETER_ARITHMETIC,
		"-DCASE_A_ARG=0u -DCASE_A_LEN=1u -DCASE_A_TAIL=0x22u "
		"-DCASE_B_ARG=1u -DCASE_B_LEN=2u -DCASE_B_TAIL=0x33u "
		"-DCASE_C_ARG=3u -DCASE_C_LEN=4u -DCASE_C_TAIL=0x55u")

	header, _ = emit(PARAMETER_ARITHMETIC)
	assert ("static inline uint32_t situ_frame_body_len(situ_view_t view,"
	        " uint8_t arg_n)" in header)


LOCATED_SHAPES = pytest.mark.parametrize("body, why", [
	("struct S { u8 off; u8 pad[4]; u8 m at off; }",
	 "a scalar located by a bare local member"),
	("struct S { u8 off; u8 pad[4]; u8 m[4] at off; }",
	 "a fixed run located by one"),
	("struct S { u8 off; u8 pad[4]; u8 m at 2; }",
	 "located at a constant, which reads nothing from the frame"),
	("struct S { u8 off; u8 pad[4]; u8 m[4] at 2; }",
	 "a fixed run at a constant"),
])


@LOCATED_SHAPES
@pytest.mark.skipif(HOST_CC is None, reason="no host compiler")
def test_a_located_member_generates_a_header_that_compiles(
		tmp_path: Path, body: str, why: str) -> None:
	"""`situc build` reported success and emitted C that `cc` refused.

	Two faults, one family, both about a member `at` says where to find:

	  * `check` called `situ_S_m_offset(view)`, which a located member never
	    gets -- by design, because its offset is measured from the MESSAGE
	    and a view does not know where the message begins. That call was not
	    merely undefined, it was unaskable: `situ_in_bounds(view, ...)` asks
	    whether the FRAME contains the member, and `check` takes a view and
	    no message. Its own accessor bounds-checks against the message on
	    every call instead.
	  * An `at` over a constant reads nothing from the frame, so `view` was
	    an unused parameter and `-Wunused-parameter` under `-Werror` refused
	    it.

	Parametrised over the shapes rather than the one that was reported: the
	constant case was found only by running the family, and it is older than
	the one that started the hunt.

	The corpus could not have caught either. One schema places a member this
	way -- `example/bmp`'s `at file.pixel_offset` -- and it is a nested path
	with a declared length, which takes neither route.
	"""
	compile_generated(tmp_path, body)


@pytest.mark.skipif(HOST_CC is None, reason="no host compiler")
def test_a_variant_arm_behind_a_parameter_compiles(tmp_path: Path) -> None:
	"""The fourth unplumbed shape, and the one that took four sites.

	An arm reads TWO things that can reach an argument: its own offset,
	and the discriminant it tests. Both were unplumbed, in four places --
	the arm's sub-view accessor, the arm's scalar getter, the call to the
	sub-view from `check`, and `_over_fields`, which renders the
	discriminant read as `<disc>_get(view)` for every caller.

	That last one is why a half-fix was worse than none, and why this was
	reproduced and left on a first pass rather than partly done: giving
	the accessor a tail while the discriminant read had none turned
	*undeclared `arg_n`* into *too few arguments* and moved the error
	without removing it. Fixing `_over_fields` first is what let the rest
	land.

	Both arm kinds are here. A nested-struct arm takes the sub-view path
	and a scalar arm takes the getter path, and they are separate
	emitters -- so a fixture with one proves half.
	"""
	compile_generated(
		tmp_path,
		"struct inner { u16 v; }\n"
		"struct S {\n"
		"\tparameter u8 n [stream];\n"
		"\tu8   body[n];\n"
		"\tu8   kind;\n"
		"\tvariant held switch (kind) {\n"
		"\t\tcase 1: inner one;\n"
		"\t\tcase 2: u8    two;\n"
		"\t\tdefault: error;\n"
		"\t}\n"
		"}\n")


def test_a_member_read_carries_the_read_member_s_tail() -> None:
	"""`_over_fields` renders a read as a call to that member's accessor,
	and the accessor's arity moves with whether ITS arithmetic reaches an
	argument (0050). The call was written with the view alone.

	Asserted on the discriminant read specifically, because that is where
	it bit: `kind` sits after `body[n]`, so its getter takes the tail, and
	every arm accessor and every check that tests the discriminant called
	it without one.
	"""
	header, _ = emit(
		"struct inner { u16 v; }\n"
		"struct S {\n"
		"\tparameter u8 n [stream];\n"
		"\tu8   body[n];\n"
		"\tu8   kind;\n"
		"\tvariant held switch (kind) {\n"
		"\t\tcase 1: inner one;\n"
		"\t\tcase 2: u8    two;\n"
		"\t\tdefault: error;\n"
		"\t}\n"
		"}\n")

	assert "situ_S_kind_get(view, arg_n)" in header
	assert "situ_S_kind_get(view)" not in header

	# The control: a discriminant in FRONT of the parameter reads no
	# argument, so its getter takes none -- a tail emitted unconditionally
	# fails here.
	plain, _ = emit(
		"struct inner { u16 v; }\n"
		"struct S {\n"
		"\tu8   kind;\n"
		"\tparameter u8 n [stream];\n"
		"\tu8   body[n];\n"
		"\tvariant held switch (kind) {\n"
		"\t\tcase 1: inner one;\n"
		"\t\tcase 2: u8    two;\n"
		"\t\tdefault: error;\n"
		"\t}\n"
		"}\n")
	assert "situ_S_kind_get(view)" in plain


@pytest.mark.skipif(HOST_CC is None, reason="no host compiler")
def test_a_meaning_only_parameter_does_not_leave_an_unused_argument(
		tmp_path: Path) -> None:
	"""A uniform tail costs a `(void)` for whatever does not read it.

	The offset functions take every argument the struct has, so a caller
	has one shape to remember. A MEANING-ONLY parameter -- one whose value
	sizes nothing -- is a term of no offset at all, so
	`situ_S_tail_offset(view, arg_mode)` took an argument it never named
	and `-Werror=unused-parameter` refused the header.

	Invisible for the same reason `required`'s was: a `[stream]` parameter
	that sizes a member IS a term, so the case the feature was built for
	never showed it. Both kinds are compiled here.
	"""
	compile_generated(
		tmp_path, "struct S { parameter u8 mode; u8 len; u8 body[len];"
		" u8 tail; }")
	compile_generated(
		tmp_path, "struct S { parameter u8 n [stream]; u8 body[n];"
		" u8 tail; }")


@pytest.mark.skipif(HOST_CC is None, reason="no host compiler")
def test_a_nested_member_behind_a_parameter_takes_the_argument(
		tmp_path: Path) -> None:
	"""A fixed header after a variable body, which is a normal thing to
	write and did not compile.

	`head hdr;` after `u8 body[n]` sits at an offset that reaches the
	argument, so its sub-view accessor embeds
	`situ_S_hdr_offset(view, arg_n)` -- inside a function whose signature
	was hard-coded with no tail, so `arg_n` was undeclared. A third shape
	past the two `_argument_tail`'s docstring names, and the only one of
	the three an ordinary schema reaches.

	The definition and its caller in `check` ask ONE question --
	`_member_tail` and `_member_args`, both from
	`_member_reads_arguments` -- so they cannot disagree about whether the
	signature carries a tail. Computing it from the rendered offset
	separately in each place is how the two drift.
	"""
	compile_generated(
		tmp_path,
		"struct head { u16 msg; }\n"
		"struct S { parameter u8 n [stream]; u8 body[n]; head hdr; }")

	# The control: with the parameter gone, the same shape still compiles
	# and no tail appears -- so a tail emitted unconditionally fails here.
	header, _ = emit("struct head { u16 msg; }\n"
	                 "struct S { u8 n; u8 body[n]; head hdr; }")
	assert "situ_S_hdr_view(situ_view_t view, situ_view_t *out)" in header


def test_required_takes_the_argument_even_when_it_reads_nothing(
		tmp_path: Path) -> None:
	"""The tail on `required` is uniform, and an accessor's is not.

	An accessor takes the argument only where its arithmetic reaches it,
	so the signature says which accessors depend on the caller's fact.
	`required` is the opposite case: rung 4's reader calls it from generic
	framing code that cannot know whether THIS struct's extent happens to
	read the argument, so one shape per struct is the whole point.

	It was conditional until 2026-09-17, and the gap was invisible in
	exactly the case the feature was built for. A `[stream]` parameter
	that sizes a member IS read by the extent arithmetic, so `required`
	took the tail and everything worked. A MEANING-ONLY parameter -- one
	that sizes nothing -- leaves the struct fixed-size and reaches the
	other branch, where the reader passed an argument the header did not
	take and `-Werror` called it *too many arguments*.

	Both kinds are here, because one of them passes either way.
	"""
	sizes  = "struct S { parameter u8 n [stream]; u16 id; u8 body[n]; }"
	means  = "struct S { parameter u8 n; u16 id; u8 a [max = 3]; }"

	for body in (sizes, means):
		header, _ = emit(body)
		assert ("situ_S_required(const uint8_t *data, uint32_t have,"
		        " uint32_t *need, uint8_t arg_n)" in header), body

	# It has to COMPILE, not merely say the right words: an argument a
	# body does not read is an unused parameter, which is an error under
	# this project's flags -- so the uniform tail is only correct if it
	# also carries the `(void)`.
	compile_generated(tmp_path, means)


def test_a_located_member_says_why_check_cannot_contain_it() -> None:
	"""The note, not just the absence.

	Dropping the check silently would leave a reader asking why a member
	with a data-driven offset has no containment check when every other one
	does. It says that the offset is the message's and that the accessor
	asks on every call.
	"""
	_, source = emit("struct S { u8 off; u8 pad[4]; u8 m at off; }")

	assert "located at `off` from the start of" in source
	assert "this view can answer" in source
	# The control: a member whose offset IS a sum of frame lengths still
	# gets the real check, so a note emitted for everything fails here.
	_, other = emit("struct S { u8 n; u8 body[n]; u8 tag[2]; }")
	assert "situ_in_bounds(view," in other
	assert "this view can answer" not in other


def test_the_invalidation_note_does_not_send_a_caller_to_a_setter() -> None:
	"""A parameter drives a length and cannot be written (0050).

	The note lists what invalidates a view and says "use the setters at
	the end of this struct's section". A parameter has no setter and
	cannot have one, so listing it there named a write that cannot happen
	and pointed at a function that does not exist -- in the one comment
	whose whole job is to state a rule the C type system cannot enforce.

	Where every driver is an argument, nothing invalidates the view at
	all: passing a different argument is not a write and leaves nothing
	stale.
	"""
	header, _ = emit(PARAMETER)

	assert "nothing invalidates a frame view" in header
	assert "Nothing writes it" in header
	# The control: the note still exists and still names the driver, so a
	# note that vanished entirely fails here rather than passing.
	assert "INVALIDATION" in header
	assert "`n` decides where later members start" in header
	# And it does not send the caller looking for situ_frame_n_set().
	assert "Use the setters at the end" not in header


def test_a_parameter_gets_no_accessor_of_its_own() -> None:
	"""A `parameter` is the caller's own number and occupies no bytes, so
	there is nothing in the frame to read it from or write it to.

	The setter is why this is a refusal rather than a tidiness: `n` drives a
	length, so it would have been emitted as the shifting setter -- which
	stores at the offset the member begins at and bumps the generation. That
	offset is `body`'s. `situ_frame_n_set(msg, view, 4)` would have written a
	4 over the first byte of the member the argument sizes, under a name
	saying it set the argument.

	The control is the member beside it: `tail` keeps its getter, its pointer
	and its setter, so this asserts that one member lost its accessors rather
	than that the struct emitted nothing.
	"""
	header, _ = emit(PARAMETER)

	assert "situ_frame_n_get" not in header
	assert "situ_frame_n_ptr" not in header
	assert "situ_frame_n_set" not in header
	assert "No accessor for `n`" in header

	assert "situ_frame_tail_get(situ_view_t view, uint8_t arg_n)" in header
	assert "situ_frame_tail_ptr(situ_view_t view, uint8_t arg_n)" in header
	assert "situ_frame_tail_set(situ_view_t view, uint8_t arg_n," in header


def test_a_struct_with_no_parameter_keeps_the_signatures_it_had() -> None:
	"""The whole of what 0050 costs a schema that does not use it: nothing.

	Every accessor in the corpus takes `situ_view_t view` and no more, and
	the generated C for all 41 schemas is byte-for-byte what it was before a
	view could carry an argument -- which is the proof the change is
	mechanical. That sweep is not a test anybody would run per commit; this
	is the same property at one struct, which is enough to catch the shape of
	the mistake: a tail rendered from the struct rather than from its
	arguments puts an empty parameter list's comma into every signature in
	the tree.

	The parameterised half is the control -- same members, same names, one
	`parameter` in front -- so this cannot pass by the generator having
	stopped emitting the tail at all.
	"""
	plain = ("struct frame {\n"
	         "\tu8 n;\n"
	         "\tu8 body[n];\n"
	         "\tu8 tail;\n}\n")
	header, _ = emit(plain)

	assert "static inline uint32_t situ_frame_body_len(situ_view_t view)" \
		in header
	assert "situ_err_t situ_frame_validate(situ_view_t view);" in header
	assert "arg_" not in header

	taking, _ = emit(PARAMETER)
	assert "arg_n" in taking


# -- gen-fuzz and a struct that takes an argument ----------------------------

#: A schema mixing the two. `n` is the real 0050 case -- a `[stream]`
#: parameter sizing a member -- which the harness can use freely because it
#: includes only the schema's own header and rung 3's, never rung 4's.
ARGUED = """struct box { parameter u8 n [stream]; u16 id; u8 body[n]; }
struct plain { u16 a; u8 b; }
"""


def test_a_struct_that_takes_an_argument_gets_no_harness() -> None:
	"""Skipped per struct rather than the file being declined (26.402): the
	corpus exists so that gates can fail on every construct, and a
	whole-file refusal makes a `parameter` in `edges.situ` four red sweeps
	instead of a gap being filled.

	The partition, not the absence: `plain` is fuzzed from the same schema.
	"""
	text = fuzz_source(ARGUED)

	assert "static void fuzz_plain(" in text
	assert "fuzz_plain(data + 1, size - 1u);" in text
	assert "fuzz_box" not in text
	assert "data[0] % 1u" in text


def test_nothing_in_the_harness_names_a_struct_that_takes_an_argument() -> None:
	"""Stronger than "no fuzz_box", and the reason is what the skip is for:
	`situ_box_validate` takes the argument as a trailing parameter and
	`situ_box_n_get` does not exist at all, a `parameter` getting no
	accessor (26.397). A harness naming either does not compile."""
	assert "situ_box_" not in fuzz_source(ARGUED)


def test_the_skipped_struct_says_so_in_the_harness() -> None:
	"""A silent absence is what emptied `example/protobuf`'s harness and
	went unnoticed for as long as `gen-fuzz` existed. The reader of the
	artifact gets the answer from the artifact."""
	text = fuzz_source(ARGUED)

	assert "/* No harness for box: it takes `n`, an argument the" in text
	assert "decision 0050" in text


def test_a_relation_over_an_argued_struct_gets_no_harness() -> None:
	"""A relation harness calls the view and the predicate directly and
	never looks at the struct list, so it has to ask the same question
	itself or it reaches the struct by the one route the filter misses."""
	text = fuzz_source(
		"struct box { parameter u8 mode; u16 id; }\n"
		"struct plain { u16 a; u8 b; }\n"
		"relation pair(x: box, y: box) { must y.id == x.id; }\n")

	assert "/* No harness for relation pair: box takes an" in text
	assert "fuzz_rel_pair" not in text
	assert "situ_box_" not in text


def test_a_harness_with_nothing_left_to_fuzz_refuses_rather_than_shrinking(
		) -> None:
	"""The warning this file already carries, made a guard.

	`example/protobuf` was filtered out entirely and the result compiled,
	ran under the smoke test and exercised nothing -- 16 million executions
	at coverage 1, which is what an empty `LLVMFuzzerTestOneInput` looks
	like from the outside. A per-struct skip can empty the harness the same
	way, so where it does the whole-schema refusal stays.

	It is the shared `refuse_parameters` rather than a second spelling of
	it, which is also what keeps `gen-fuzz` inside the partition
	`test_wellformed` asserts over `situc/codegen`.
	"""
	from situc.diagnostics import SituError

	with pytest.raises(SituError) as refused:
		fuzz_source("struct only { parameter u8 n [stream]; u8 body[n]; }")

	assert "parameter n" in str(refused.value)
	assert any("decision 0050" in note
	           for note in refused.value.diagnostic.notes)


def test_a_mixed_schema_does_not_refuse() -> None:
	"""The control for the test above. A refusal moved anywhere earlier in
	`generate` passes that one and takes the skip with it, and from outside
	an all-refusing generator reads exactly like a working one."""
	assert "static void fuzz_plain(" in fuzz_source(ARGUED)


@pytest.mark.skipif(HOST_CC is None, reason="no host compiler")
def test_the_skipped_harness_compiles_and_runs(tmp_path: Path) -> None:
	"""The `-Werror` half. A skip that leaves a `static` nobody calls is a
	build error here, not a warning -- which is how the sink came to be
	emitted conditionally in the first place -- so the proof is the
	compiler's and the run's rather than a string match."""
	header, source = emit(ARGUED)
	(tmp_path / "unit.h").write_text(header, encoding="ascii")
	(tmp_path / "unit.c").write_text(source, encoding="ascii")
	(tmp_path / "unit_fuzz.c").write_text(fuzz_source(ARGUED), encoding="ascii")

	binary = tmp_path / "fuzz"
	built = subprocess.run(
		[HOST_CC or "cc", *WARNINGS, "-DSITU_FUZZ_STANDALONE",
		 f"-I{RUNTIME}", f"-I{tmp_path}",
		 str(tmp_path / "unit_fuzz.c"), str(tmp_path / "unit.c"),
		 str(RUNTIME / "situ.c"), "-o", str(binary)],
		capture_output=True, text=True)
	assert built.returncode == 0, built.stderr

	for payload in (b"", b"\x00", b"\x00" * 64, bytes(range(64))):
		run = subprocess.run([str(binary)], input=payload, capture_output=True)
		assert run.returncode == 0, run.stderr


# -- a counted run of a struct that takes the rest (26.471, 26.1593) --------

#: `m` ends in a bare `opaque` default, so one is as long as the view it was
#: handed, which nothing measured at first. `outer` COUNTS them, which is the spelling that reached the
#: unguarded branch; the `while` form of the same shape has always been fine.
SWALLOWING_RUN = """
struct m {
	u8 kind;
	variant body switch (kind) {
		case 1: u32 word;
		default: opaque;
	}
}

struct outer {
	u16 count;
	m items[count];
}
"""


@pytest.mark.skipif(HOST_CC is None, reason="no host compiler")
def test_a_counted_run_of_an_unmeasurable_struct_compiles(
		tmp_path: Path) -> None:
	"""It did not: `implicit declaration of function
	'situ_outer_items_span'`.

	`_fits_check` builds the frame test from `_raw_length_expression`,
	which names `<member>_span` for a counted run -- and that function is
	emitted only where the element has an extent this backend can compute.
	The accessor path has declined this shape since it learned to; the
	check did not ask, so `check` called a function nothing defines.

	The `while` form of the identical shape has always been fine, which is
	what makes this a missing question rather than a missing feature.
	`example/dnsname` is a run of labels whose last arm swallows and it
	builds; only the counted spelling reached the unguarded branch, and no
	schema in the corpus writes that one.
	"""
	compile_generated(tmp_path, SWALLOWING_RUN)


# -- one case name, several structs ------------------------------------------

#: Two structs of the same shape, so one case name can legitimately name a
#: vector in each -- which is what `example/modbus` does with `read_holding`
#: across its MBAP header, its request and its response.
TWO_STRUCTS = """struct a { u8 x; u8 y; }
struct b { u8 x; u8 y; }
"""


def test_one_case_name_in_two_structs_emits_two_identifiers() -> None:
	"""A case name is unique within its struct and was not across them.

	`modbus` splits a frame three ways and names the same exchange in each,
	so `read_holding` appeared under `mbap_header`, `request` and `response`
	-- three `static void test_read_holding` in one file, which C refuses
	as a redefinition. The identifier carries the struct now.

	Asserting the two identifiers rather than counting the definitions: a
	count of one would also be satisfied by emitting nothing.
	"""
	source = vector_source(TWO_STRUCTS, "a same 01 02\nb same 03 04\n")

	assert "static void test_a_same(void **state)" in source
	assert "static void test_b_same(void **state)" in source
	assert "situ_check_case(test_a_same)," in source
	assert "situ_check_case(test_b_same)," in source
	# The bytes are named the same way, and they differ, so a collision here
	# would have silently given both cases one buffer.
	assert "vector_a_same[SITU_A_SIZE_FIXED] = {\n\t0x01, 0x02," in source
	assert "vector_b_same[SITU_B_SIZE_FIXED] = {\n\t0x03, 0x04," in source


def test_the_same_struct_and_case_twice_is_refused() -> None:
	"""What the struct in the identifier cannot separate.

	Making the struct part of the symbol fixes the case that found this and
	leaves one open: a line repeated verbatim still collides. That is a
	mistake in a vectors file rather than a second case, and a redefinition
	in generated C is a compiler error a long way from the file somebody
	edited -- so it is refused where it is written.
	"""
	with pytest.raises(ValueError, match="`a same` is declared twice"):
		vector_source(TWO_STRUCTS, "a same 01 02\na same 03 04\n")


def test_required_saturates_rather_than_wrapping(tmp_path: Path) -> None:
	"""Seven bytes claiming four gigabytes are not a complete message.

	`raidcfgd` reported `required` computing `7 + length` in `uint32_t` for a
	`u32` length field: `7 + 0xFFFFFFFF` is **6**, so `*need` came back 6,
	the function returned `SITU_OK`, and a framer read those seven bytes as
	whole (26.556). Measured before the fix, exactly that.

	`required` cannot use the accessors' `situ_advance_u32`, whose clamp is to
	the view -- the comment above its own loop says shortening the answer to
	what has already arrived is the one thing it must never do. So it
	saturates at `UINT32_MAX` instead, and the verdict is TRUNCATED: a need no
	caller can satisfy, which is the honest reading of a length nobody can
	have sent.
	"""
	header, source = emit("struct S { u8 a; u32 length; u8 body[length]; }")
	(tmp_path / "unit.h").write_text(header, encoding="ascii")
	(tmp_path / "unit.c").write_text(source, encoding="ascii")
	(tmp_path / "probe.c").write_text("""
#include "unit.h"

int main(void)
{
	/* One byte, then a u32 length of 0xFFFFFFFF: five bytes claiming four
	 * gigabytes of body. `5 + 0xFFFFFFFF` wraps to 4. */
	uint8_t raw[5] = { 1, 0xFF, 0xFF, 0xFF, 0xFF };
	uint32_t need = 0xabcdu;

	if (situ_S_required(raw, sizeof raw, &need) == SITU_OK)   return 1;
	if (need <= sizeof raw)                                  return 2;
	if (need != 0xFFFFFFFFu)                                 return 3;

	/* And an honest length still answers honestly. */
	raw[1] = 0; raw[2] = 0; raw[3] = 0; raw[4] = 3;
	if (situ_S_required(raw, sizeof raw, &need) == SITU_OK)   return 4;
	if (need != 8u)                                          return 5;
	return 0;
}
""", encoding="ascii")

	binary = tmp_path / "probe"
	built = subprocess.run(
		[HOST_CC or "cc", *WARNINGS, f"-I{RUNTIME}", f"-I{tmp_path}",
		 str(tmp_path / "probe.c"), str(tmp_path / "unit.c"),
		 str(RUNTIME / "situ.c"), "-o", str(binary)],
		capture_output=True, text=True)
	assert built.returncode == 0, built.stderr
	ran = subprocess.run([str(binary)])
	assert ran.returncode == 0, (
		f"the probe failed at check {ran.returncode}: `required` does not "
		"saturate")


def test_a_counted_run_refuses_a_buffer_short_of_its_count(
		tmp_path: Path) -> None:
	"""Two of five declared elements are not a complete message.

	`raidcfgd` reported it: over `item items[count]`, `required` delegated to
	the accessors' span walk, which stops where an element would run past the
	buffer and returns what it reached. A buffer holding two of five declared
	elements therefore came back `SITU_OK` with `need` equal to `have` -- so
	their decoder walks to the declared count itself (26.557).

	`is_run` named the two spellings that END where the bytes decide, a
	`while` run and a delimited one, and a count ends where the count says.
	That reads as a different question and is the same one: each element still
	has to be whole, and the walk cannot tell the end of the run from the end
	of the buffer either way.

	The bound reported is a genuine lower bound rather than the true total,
	which is not knowable: each element still to come needs at least its own
	`SIZE_MIN`, and that is what is summed. Here two whole items occupy eight
	bytes after the count, a third needs two more, and the two after it need
	two each -- sixteen, against a true total of twenty-two.
	"""
	header, source = emit("struct item { u16 len; u8 v[len]; } "
	                      "struct rec { u16 count; item items[count]; }")
	(tmp_path / "unit.h").write_text(header, encoding="ascii")
	(tmp_path / "unit.c").write_text(source, encoding="ascii")
	(tmp_path / "probe.c").write_text("""
#include "unit.h"

int main(void)
{
	/* count=5, two whole items present: ten bytes of a twenty-two-byte
	 * message. */
	const uint8_t two[10] = { 0,5, 0,2,'a','b', 0,2,'c','d' };
	/* The same bytes declaring the two that are there. */
	const uint8_t all[10] = { 0,2, 0,2,'a','b', 0,2,'c','d' };
	uint32_t need = 0xabcdu;

	if (situ_rec_required(two, sizeof two, &need) == SITU_OK)   return 1;
	if (need <= sizeof two)                                    return 2;
	if (need != 16u)                                           return 3;

	/* And a run whose count is satisfied is still complete: a walk that
	 * refused everything would pass checks 1 to 3 as loudly. */
	if (situ_rec_required(all, sizeof all, &need) != SITU_OK)   return 4;
	if (need != 10u)                                           return 5;
	return 0;
}
""", encoding="ascii")

	binary = tmp_path / "probe"
	built = subprocess.run(
		[HOST_CC or "cc", *WARNINGS, f"-I{RUNTIME}", f"-I{tmp_path}",
		 str(tmp_path / "probe.c"), str(tmp_path / "unit.c"),
		 str(RUNTIME / "situ.c"), "-o", str(binary)],
		capture_output=True, text=True)
	assert built.returncode == 0, built.stderr
	ran = subprocess.run([str(binary)])
	assert ran.returncode == 0, (
		f"the probe failed at check {ran.returncode}: a counted run does not "
		"frame its elements")


#: A bound a frame length cannot hold: a million leaves of a million bytes.
#: `[max]` on every count and string gives a tree a computable maximum and
#: nothing says it is a 32-bit number -- this one is about 10^12, which is 233
#: times what `view.limit` holds.
OVERSIZE = (
	"struct leaf { u32 len [max = 1000000]; u8 v[len]; }\n"
	"struct capped {\n"
	"\tu32   n [max = 1000000];\n"
	"\tleaf  kids[n];\n"
	"\tu8    tail[remaining] max 470;\n"
	"}\n")


def test_a_bound_wider_than_a_frame_length_still_compiles(
		tmp_path: Path) -> None:
	"""And this is the sharpest statement of the defect: it did not.

	`raidcfgd` reported the constant -- `RCS_SNAPSHOT_SIZE_MAX
	9758327360018u` beside an API whose every length is a `uint32_t`
	(26.558). The half nobody had looked at is the COMPARISON against it:
	`if (view.limit > SITU_CAPPED_SIZE_MAX)` is a condition GCC proves
	false, and it says so under `-Wtype-limits`, which `-Wextra` turns on
	and `WARNINGS` above makes an error.

	So situc emitted C that situc's own gate would not compile, for a schema
	nobody in the corpus had written. This compiles it under exactly those
	flags, which is the one check that would have caught it.
	"""
	compile_generated(tmp_path, OVERSIZE)


def test_a_nested_constraint_still_refuses_through_the_delegation(
		tmp_path: Path) -> None:
	"""The risk of 26.560, asked of the bytes rather than of the source.

	A nested member's `[encoding]` is no longer checked in the parent's own
	`check` -- it was emitted there with a length of 0 and could not fire,
	which is what `raidcfgd` reported. Removing a check is the kind of fix
	that removes coverage, so this asks whether a frame the schema refuses is
	still refused, and whether `*which` still names the member.

	Both sides of it. A valid frame must come back OK with `*which` at the
	sentinel, because a parent that refused everything would pass the
	refusal half on its own.
	"""
	header, source = emit("struct str { u16 len; u8 v[len] "
	                      "[encoding = utf8]; } "
	                      "struct rec { u8 kind; str name; }")
	(tmp_path / "unit.h").write_text(header, encoding="ascii")
	(tmp_path / "unit.c").write_text(source, encoding="ascii")
	(tmp_path / "probe.c").write_text("""
#include "unit.h"

static int verdict(const uint8_t *raw, uint32_t len, uint32_t *which)
{
	situ_msg_t  msg;
	situ_view_t view;

	situ_msg_init(&msg, (uint8_t *)(uintptr_t)raw, len);
	if (situ_rec_view(&msg, 0, len, &view) != SITU_OK) return -1;
	return (int)situ_rec_check(view, which);
}

int main(void)
{
	/* kind, then str { len = 2, v = "hi" }: valid UTF-8. */
	const uint8_t good[5] = { 1, 0, 2, 'h', 'i' };
	/* The same with two lone continuation bytes: not UTF-8. */
	const uint8_t bad[5]  = { 1, 0, 2, 0x80, 0x80 };
	uint32_t which = 0u;
	int      rc;

	/* The call, then the read. Argument evaluation order is unspecified, so
	 * reading `which` inside the same call read it before it was written. */
	rc = verdict(good, sizeof good, &which);
	if (rc != SITU_OK)                        return 1;
	if (which != 0xFFFFFFFFu)                 return 2;

	rc = verdict(bad, sizeof bad, &which);
	if (rc != SITU_ERR_CONSTRAINT)            return 3;
	if (which != SITU_REC_NAME_CHECK)         return 4;

	/* And the nested type's own `check` still names its own member, in its
	 * own id space -- which is what the parent delegates to. */
	{
		situ_msg_t  msg;
		situ_view_t view;

		situ_msg_init(&msg, (uint8_t *)(uintptr_t)(bad + 1), 4u);
		if (situ_str_view(&msg, 0, 4u, &view) != SITU_OK)      return 5;
		if (situ_str_check(view, &which) != SITU_ERR_CONSTRAINT) return 6;
		if (which != SITU_STR_V_CHECK)                        return 7;
	}
	return 0;
}
""", encoding="ascii")

	binary = tmp_path / "probe"
	built = subprocess.run(
		[HOST_CC or "cc", *WARNINGS, f"-I{RUNTIME}", f"-I{tmp_path}",
		 str(tmp_path / "probe.c"), str(tmp_path / "unit.c"),
		 str(RUNTIME / "situ.c"), "-o", str(binary)],
		capture_output=True, text=True)
	assert built.returncode == 0, built.stderr
	ran = subprocess.run([str(binary)])
	assert ran.returncode == 0, (
		f"the probe failed at check {ran.returncode}: a nested constraint no "
		"longer reaches the parent's verdict")


#: A tag whose coverage ENDS at a member the caller's argument sizes, so the
#: span expressions name `arg_<n>` (26.708). Two shapes, because the codec
#: form emits two more functions over the same span: `compute`, which calls
#: `covered`, and `check`, which calls `compute` and reads the stored value's
#: own offset -- a second span expression that can name the argument by
#: itself.
ARGUED_COVERAGE = ("struct s {\n"
                   "\tparameter u8 blk [stream];\n"
                   "\tauthenticated body { u8 payload[blk]; }\n"
                   "\tchecksum u8 sig[2] covers(body);\n}\n")

ARGUED_CODEC = (SUMMED
                + "struct s {\n"
                  "\tparameter u8 blk [stream];\n"
                  "\tauthenticated body { u8 payload[blk]; }\n"
                  "\tchecksum u8 sig[2] covers(body) is ic;\n}\n")


@pytest.mark.skipif(HOST_CC is None, reason="no host compiler")
@pytest.mark.parametrize("body", [ARGUED_COVERAGE, ARGUED_CODEC],
                         ids=["plain", "codec"])
def test_a_covered_span_that_reaches_the_argument_declares_it(
		tmp_path: Path, body: str) -> None:
	"""The fifth shape of the class `edges.situ` names, and C's alone.

	`_covered`'s signature was a fixed string while the span expressions
	inside it are rendered, so a coverage ending at a member the argument
	sizes put `situ_s_sig_offset(view, arg_blk)` in the body of a function
	declaring no `arg_blk`:

	    static inline situ_err_t situ_s_sig_covered(
	            situ_view_t view, uint32_t *offset, uint32_t *len)
	    ...
	    error: 'arg_blk' undeclared

	The codec form carries two more: `compute` calls `covered` and `check`
	calls `compute`, so the tail has to be threaded down the chain rather
	than added to one signature. `check` needs the union of what `compute`
	takes and what the stored value's own offset names, those being two
	independent span expressions.

	C alone -- C++, Rust and Python all take the same schema -- and
	invisible to the suite because `test/schema/edges.situ`'s `negotiated`
	is the tree's only parameterised struct and carries no tag.

	Compiled rather than matched on the text, for this class's own reason:
	a signature and the body built from it disagreeing is exactly what no
	assertion about either half can see.
	"""
	compile_generated(tmp_path, body)


def test_the_covered_tail_is_asked_of_the_spans_not_of_the_struct() -> None:
	"""The control, and it is about not over-declaring.

	A tail added wherever a struct has an argument would compile just as
	happily and give every tag an argument it may not read -- which is an
	unused parameter under `-Werror` and, worse, a signature change for
	schemas that never needed one. So the tail is asked of the span text:
	a coverage over a FIXED region in a struct that takes an argument gets
	no tail at all.
	"""
	header, _ = emit(SUMMED + "struct s {\n"
	                 "\tparameter u8 blk [stream];\n"
	                 "\tauthenticated body { u8 a; u8 b; }\n"
	                 "\tchecksum u8 sig[2] covers(body) is ic;\n"
	                 "\tu8 payload[blk];\n}\n")

	assert ("situ_s_sig_covered(situ_view_t view, uint32_t *offset,"
	        " uint32_t *len)") in header, "a fixed span took a tail it cannot read"
	assert "arg_blk" in header, "the struct does take an argument"


#: A text number whose offset the MESSAGE decides, which is the shape that
#: reaches past the frame (26.714), and the same one `edges.situ` carries as
#: `text_driver_moved`: a varint of message-chosen length, then four digits.
TEXT_AT_A_MOVED_OFFSET = ("varint_type edge_varint {\n"
                          "\tencoding  = be128;\n"
                          "\tmax_bits  = 64;\n"
                          "\tmax_bytes = 9;\n}\n"
                          "struct s {\n"
                          "\tedge_varint   lead;\n"
                          "\tdecimal u32   n[4]  [max = 4];\n"
                          "\tu16           tail;\n}\n")

#: The control: the same four digits at a CONSTANT offset. `at` checked the
#: extent for this one, so the bytes are there by 20.2 and a guard would be
#: a branch that is always taken.
TEXT_AT_A_FIXED_OFFSET = ("struct s {\n"
                          "\tu16           lead;\n"
                          "\tdecimal u32   n[4]  [max = 4];\n"
                          "\tu16           tail;\n}\n")


def test_a_text_number_past_a_variable_member_checks_it_is_there() -> None:
	"""`situ_parse_uint` was handed the DECLARED width and read past the
	frame (26.714).

	    if (situ_parse_uint(situ_s_n_ptr(view), 4u, 10u, 9999u, &value) != 0)

	with nothing checking four bytes were there. ASan caught it as a
	one-byte heap-buffer-overflow inside `situ_parse_uint`, reached through
	`edges.situ`'s `text_driver_moved` -- a varint of message-chosen length
	in front of four digits, so the digits' offset is a sum the message
	chose. 45 of the 51 text reads in the generated corpus pass a declared
	width.

	**The file already promised this.** `_text_value_helper`'s comment says
	an unvalidated frame *"reads zero, which is the same bargain every other
	accessor makes with the bounds check it did not do"* -- and the scalar
	getters keep it while these read past the frame instead.

	Refused rather than clamped, which is the whole of the choice:
	`min(width, remaining)` would parse the digits that ARE there and hand
	back a different number, and a length field quietly reading 12 instead
	of refusing is worse than the over-read because nothing downstream can
	tell.
	"""
	header, _ = emit(TEXT_AT_A_MOVED_OFFSET)

	# The fallible getter refuses, which it can.
	assert "if (!situ_in_bounds(view, situ_s_n_offset(view), 4u)) {" in header
	assert "return SITU_ERR_BOUNDS;" in header

	# And the non-failing one reads zero, which is the bargain it states.
	value = header[header.index("situ_s_n_value(situ_view_t view)"):]
	value = value[:value.index("\n}")]
	assert "situ_in_bounds(view, situ_s_n_offset(view), 4u)" in value
	assert "return (uint32_t)0;" in value
	assert value.index("situ_in_bounds") < value.index("situ_parse_uint"), (
		"the check must come before the read it guards")


def test_a_text_number_at_a_constant_offset_is_not_guarded() -> None:
	"""The control, and it is the half that keeps the fix honest.

	This fix's first version guarded unconditionally and put 39
	always-reached branches into `example/cpio`'s header, whose text
	offsets are all constant. That is stricter than the scalar getter
	beside it, which reads `situ_base(view)[9u]` with no check at all --
	and `_fits` carries the reason: *a statically placed member is inside
	the frame by the bounds check that acquired the view (20.2), which is
	the argument that makes every constant-offset access unchecked.*

	So the guard is asked of `_fits` rather than added, and a constant
	offset gets none. Measured: the whole corpus changes in ONE file,
	`test/schema/edges.h`, because no worked example puts a text number
	after a variable-length member.
    """
	header, _ = emit(TEXT_AT_A_FIXED_OFFSET)

	assert "situ_parse_uint" in header, "this schema has no text read at all"
	assert "situ_in_bounds" not in header, (
		"a constant offset was guarded, which no other accessor here is")


def test_a_length_behind_a_dynamic_offset_calls_its_driver_s_getter() -> None:
	"""Each length whose driver the message places carried a copy of the
	driver's getter -- `(in_bounds(off) ? load : 0)` -- which is what
	`_get` is. fuzznet measured the generated C at +158 KB in a consumer
	(situ inbox 20261124T0245Z); the call is smaller at every site. At a
	static offset the bare load stays, being smaller still."""
	header = "".join(emit("""struct s {
		u8 n;
		u8 head[n];
		u8 len;
		u8 body[len];
	}"""))
	assert "(uint64_t)situ_s_len_get(view)" in header
	assert "situ_in_bounds(view, situ_s_len_offset(view), 1u)) ? (uint64_t)" \
		not in header
