"""CLI tests (project.md section 21)."""

from __future__ import annotations

import json
import re
from pathlib import Path

import argparse

import pytest

from every_schema import ROOT
from every_schema import SCHEMAS as ALL_SCHEMAS
from every_schema import ids
import situc
from situc import layers
from situc.cli import COPYRIGHT, build_parser, main
from situc.layout import solve
from situc.parser import parse_text
from situc.resolve import resolve

ROOT = Path(__file__).resolve().parent.parent.parent

SCHEMAS = Path(__file__).resolve().parents[1] / "schema"
HEADER  = str(SCHEMAS / "header.situ")


def test_dump_ast_succeeds(capsys: pytest.CaptureFixture[str]) -> None:
	assert main(["dump-ast", HEADER]) == 0
	assert capsys.readouterr().out.startswith("schema\n")


def test_dump_ast_source_format(capsys: pytest.CaptureFixture[str]) -> None:
	assert main(["dump-ast", "--format=source", HEADER]) == 0
	assert capsys.readouterr().out.startswith("target buffer;\n")


def test_parse_error_is_rendered_and_exits_nonzero(
	tmp_path: Path, capsys: pytest.CaptureFixture[str],
) -> None:
	schema = tmp_path / "bad.situ"
	schema.write_text("struct S { u8 a }\n", encoding="ascii")

	assert main(["dump-ast", str(schema)]) == 1

	captured = capsys.readouterr()
	assert captured.out == ""
	assert "expected `;`" in captured.err
	assert "--> " in captured.err


def test_missing_file_reports_cleanly(tmp_path: Path) -> None:
	with pytest.raises(SystemExit) as caught:
		main(["dump-ast", str(tmp_path / "absent.situ")])
	assert "cannot read" in str(caught.value)


def test_an_unplanned_command_is_refused() -> None:
	"""FUTURE_COMMANDS is empty now, so the mechanism it feeds has nothing to
	explain. What must still hold is that a name nobody defined is an error
	rather than a traceback."""
	with pytest.raises(SystemExit):
		main(["gen-telepathy", HEADER])


def test_json_diagnostics_are_emitted(
	tmp_path: Path, capsys: pytest.CaptureFixture[str],
) -> None:
	"""Machine-readable diagnostics so CI and editors need not parse prose."""
	schema = tmp_path / "d.situ"
	schema.write_text(
		"endian big;\nstruct S { u8 a; }\nrequire no_realloc(S);\n",
		encoding="ascii")

	assert main(["--diagnostics=json", "map", str(schema)]) == 0

	payload = json.loads(capsys.readouterr().err)
	assert len(payload["diagnostics"]) == 1
	assert payload["diagnostics"][0]["severity"] == "note"
	assert "not checked by this build" in payload["diagnostics"][0]["message"]


def test_json_diagnostics_on_failure(
	tmp_path: Path, capsys: pytest.CaptureFixture[str],
) -> None:
	schema = tmp_path / "d.situ"
	schema.write_text(
		"endian big;\nstruct S { u8 a; }\nrequire size(S) == 4;\n", encoding="ascii")

	assert main(["--diagnostics=json", "map", str(schema)]) == 1

	payload = json.loads(capsys.readouterr().err)
	assert payload["diagnostics"][0]["severity"] == "error"
	assert payload["diagnostics"][0]["primary"]["line"] == 3


def test_explain_prints_a_vector_and_blame(capsys: pytest.CaptureFixture[str]) -> None:
	assert main(["explain", HEADER, "header.seq"]) == 0

	out = capsys.readouterr().out
	assert "offset     AbsoluteStatic(0x05)" in out
	assert "repr       ValueConverted  <- weakened" in out
	assert "blame:" in out


def test_explain_on_a_struct(capsys: pytest.CaptureFixture[str]) -> None:
	assert main(["explain", HEADER, "header"]) == 0
	assert "struct header" in capsys.readouterr().out


def test_explain_says_a_parameter_is_not_bytes(
	tmp_path: Path, capsys: pytest.CaptureFixture[str],
) -> None:
	"""Every axis of a `parameter`'s vector reads as a fact about a span
	of the message, and none of them is one (0050, 26.404).

	`size Fixed(1)` is how wide the ARGUMENT is; `offset
	AbsoluteStatic(0x00)` is where the member AFTER it begins, a parameter
	occupying nothing; and `mutate InPlaceFixed` promises a setter that
	cannot exist, since writing there would store over the member the
	argument sizes. The vector is not wrong -- it is what the solver
	computed -- but printed bare it reads as a position and a width.

	`situc map` and `situc wire` were both taught to name a parameter and
	place nothing. This is the sixth description, and it was missed because
	no corpus schema declares one, so every command that reads one has only
	ever been asked by hand.
	"""
	schema = tmp_path / "param.situ"
	schema.write_text(
		"struct frame {\n"
		"\tparameter u8 n [stream];\n"
		"\tu8        body[n];\n"
		"\tu8        tail;\n"
		"}\n", encoding="ascii")

	assert main(["explain", str(schema), "frame.n"]) == 0
	out = capsys.readouterr().out

	assert "an argument the caller supplies, not bytes in" in out
	assert "there is no" in out and "setter" in out
	# The axes still print: they are what this command is for, and
	# suppressing them would answer a different question.
	assert "size       Fixed(1)" in out

	# The control, in the same schema: an ordinary member says nothing of
	# the sort, so a note printed unconditionally fails here.
	assert main(["explain", str(schema), "frame.body"]) == 0
	body = capsys.readouterr().out
	assert "an argument the caller supplies" not in body
	assert "offset     AbsoluteStatic(0x00)" in body


def test_explain_on_an_unknown_path(capsys: pytest.CaptureFixture[str]) -> None:
	assert main(["explain", HEADER, "header.nope"]) == 1
	assert "unknown path" in capsys.readouterr().err


def test_gen_fuzz_writes_a_harness(
	tmp_path: Path, capsys: pytest.CaptureFixture[str],
) -> None:
	assert main(["gen-fuzz", HEADER, "--out", str(tmp_path)]) == 0
	text = (tmp_path / "header_fuzz.c").read_text(encoding="ascii")
	assert "LLVMFuzzerTestOneInput" in text
	assert "wrote" in capsys.readouterr().err


def test_gen_fuzz_says_how_many_targets_it_emitted(
	tmp_path: Path, capsys: pytest.CaptureFixture[str],
) -> None:
	"""A harness with no target is invisible from outside, so it is counted.

	`std/kernels.situ` declares no struct, and a register is a bus
	transaction rather than bytes off a wire, so both produce an
	`LLVMFuzzerTestOneInput` that is `(void)data; (void)size; return 0;`.
	Each compiles, runs, and returns zero for every input -- 16 million
	executions at coverage 1 is what that looks like from the outside, which
	the generator's own comment records having cost once already.

	Neither is a fault. What was missing is that nobody was told: a fuzz run
	over 36 harnesses of which two cannot fail reports 34 tests and two
	tautologies. The other four `gen-*` commands already print a count in
	parentheses; this one printed a filename.
	"""
	root = Path(__file__).resolve().parents[2]

	assert main(["gen-fuzz", str(root / "std" / "kernels.situ"),
	             "--out", str(tmp_path)]) == 0
	assert "(0 fuzz target(s))" in capsys.readouterr().err

	assert main(["gen-fuzz", HEADER, "--out", str(tmp_path)]) == 0
	said = capsys.readouterr().err
	assert "(0 fuzz target(s))" not in said, said
	assert "fuzz target(s))" in said, said

	# The count comes from the artifact, so it cannot drift from it.
	text = (tmp_path / "header_fuzz.c").read_text(encoding="ascii")
	assert f"({text.count('static void fuzz_')} fuzz target(s))" in said


def test_gen_tests_writes_a_vector_suite(
	tmp_path: Path, capsys: pytest.CaptureFixture[str],
) -> None:
	vectors = str(Path(HEADER).with_suffix(".vectors"))
	assert main(["gen-tests", HEADER, vectors, "--out", str(tmp_path)]) == 0

	text = (tmp_path / "header_vectors.c").read_text(encoding="ascii")
	assert "situ_check_run" in text
	assert "4 vectors" in capsys.readouterr().err


def test_gen_checks_writes_a_python_bounds_suite(
	tmp_path: Path,
) -> None:
	"""`gen-checks` reached C alone, and `c/checks.py` is 3239 lines over 70
	functions emitting nine kinds (26.829, 26.831). This is the first of the
	nine in Python: a buffer one byte short of a struct's minimum must not
	yield a view.

	That kind first because section 12.3 calls it the single check
	everything after it trusts -- a backend that got it wrong would have
	every other guarantee resting on nothing -- and because it is one
	assertion per struct needing nothing but the acquiring call.

	The module names the eight it does not emit. A suite that checks one of
	nine things and does not say so reads as the whole map having been
	checked.
	"""
	assert main(["gen-checks", HEADER, "--target", "python",
	             "--out", str(tmp_path)]) == 0
	text = (tmp_path / "header_checks.py").read_text(encoding="ascii")

	assert "class Checks(unittest.TestCase):" in text
	assert "def test_header_refuses_a_short_buffer(self) -> None:" in text
	assert "`header` needs 9 bytes; 8 must refuse." in text
	assert "with self.assertRaises(situ_runtime.BoundsError):" in text
	# **All nine kinds are emitted now, so there is no declined list.**
	# This assertion went stale three times on its way here -- "The seven",
	# "The six", "The five" -- each time because a kind landed and the
	# sentence was a second copy of a number nothing compared. It reads
	# `DONE` now, and the zero case says something different rather than
	# filling a number in: "The no `--target c` also emits" is what a count
	# word gives for an empty list.
	from situc.codegen.python.checks import C_KINDS, DONE

	assert DONE == len(C_KINDS), "a kind was added or removed"
	assert "All nine, so nothing is left out at the level of KINDS." in text
	assert "also emits and this does not" not in text
	# The finer claim is the one with content left: a kind emitted for some
	# members and not others says so per member.
	assert "a byte-aligned field decodes a known encoding" in text


def test_gen_checks_holds_a_field_to_its_claimed_bytes(
	tmp_path: Path,
) -> None:
	"""The second of the nine kinds, and the heart of the artifact: the map
	is a claim about which bytes a value comes from, and this is the only
	check that reads that claim back.

	Each claimed byte must be able to reach the value and nothing else may,
	tested by flipping every byte of the buffer in turn -- from outside, so
	it is independent of how the accessor was emitted.

	Watched discriminating: changing `header.length`'s getter to read bytes
	5..6 where the map claims 3..4 fails exactly that field's check with
	`AssertionError: False is not true : no claimed byte reaches length`.
	"""
	assert main(["gen-checks", HEADER, "--target", "python",
	             "--out", str(tmp_path)]) == 0
	text = (tmp_path / "header_checks.py").read_text(encoding="ascii")

	assert "def test_header_length_occupies_its_claimed_bytes" in text
	assert "The map claims bytes 3..4 of `header` for `length`." in text
	# Both halves: some claimed byte reaches it, and no other byte does.
	assert 'self.assertTrue(noticed, "no claimed byte reaches length")' in text
	assert "must not reach length" in text
	assert "raw[i] ^= 0xFF" in text


def test_gen_checks_holds_a_writable_field_to_its_own_bytes(
	tmp_path: Path,
) -> None:
	"""The third kind, and the first to assert MUTATE where the two before
	it assert OFFSET and SIZE.

	Write through the setter, read back through a FRESH view, and require
	every byte outside the field's claim unchanged. The fresh view is not
	caution: `InPlaceFixed` says writing moves no bytes, not that a view
	taken before the write survives it -- `test/schema/shared`'s `len`
	drives another member's extent, so writing it bumps the generation and
	the old view is correctly refused with `StaleViewError`. That is
	section 12.3's typestate working, and whether bytes MOVED is asked of
	the buffer, which no generation affects.

	Watched discriminating: a setter writing three bytes where the map
	claims two fails exactly that field's check.
	"""
	assert main(["gen-checks", HEADER, "--target", "python",
	             "--out", str(tmp_path)]) == 0
	text = (tmp_path / "header_checks.py").read_text(encoding="ascii")

	assert "def test_header_length_round_trips_in_place" in text
	assert "view.length = 1" in text
	assert "# Read back through a FRESH view." in text
	assert "writing length moved byte" in text


def test_gen_checks_skips_a_covered_field_with_no_setter(
	tmp_path: Path,
) -> None:
	"""The gate is two axes, not one, and the second cost five schemas.

	`mutate = InPlaceFixed` says writing the field moves no bytes;
	`auth = Covered` says writing it leaves an authentication tag stale, and
	the backend withholds the plain setter for that reason (section 14.2).
	So a field can be writable in place and have no setter at all --
	`tcp_header.urgent` and `usb.token.address` are both, and both raised
	`AttributeError: property 'urgent' of 'tcp_header' object has no
	setter`.
	"""
	schema = tmp_path / "unit.situ"
	schema.write_text(
		"codec sum16 {\n\tkernel = ones_complement(width = 16, complement);\n"
		"}\nimpl sum16 derived;\n\nendian big;\n\nstruct s {\n"
		"\tauthenticated body {\n\t\tu16 covered;\n\t}\n"
		"\tchecksum u8 sum[2] covers(body) is sum16;\n"
		"\tu16 plain;\n}\n", encoding="ascii")

	assert main(["gen-checks", str(schema), "--target", "python",
	             "--out", str(tmp_path)]) == 0
	text = (tmp_path / "unit_checks.py").read_text(encoding="ascii")

	# The uncovered field round-trips; the covered one is not asked to.
	assert "test_s_plain_round_trips_in_place" in text
	assert "test_s_covered_round_trips_in_place" not in text


def test_gen_checks_skips_a_field_with_no_fixed_claim(
	tmp_path: Path,
) -> None:
	"""A field whose extent is not fixed has no definite claimed range.

	`udp_header.payload` is `[remaining]`, so at the struct's minimum it is
	zero bytes long and flipping its range changes nothing. The check
	asserted that some claimed byte reaches the value, and 22 of the
	corpus's 42 schemas said otherwise -- every one of them correctly. The
	map claims a byte range for a field at a static offset with a fixed
	extent, and for no other.
	"""
	schema = tmp_path / "unit.situ"
	schema.write_text(
		"endian big;\n\nstruct s {\n\tu16 fixed;\n"
		"\tu8 rest[remaining];\n}\n", encoding="ascii")

	assert main(["gen-checks", str(schema), "--target", "python",
	             "--out", str(tmp_path)]) == 0
	text = (tmp_path / "unit_checks.py").read_text(encoding="ascii")

	assert "test_s_fixed_occupies_its_claimed_bytes" in text
	assert "test_s_rest_occupies_its_claimed_bytes" not in text


def test_gen_checks_skips_a_register_and_a_zero_minimum(
	tmp_path: Path,
) -> None:
	"""Two exclusions, both of which cost a failing run before they existed.

	A register is a bus transaction rather than bytes off a wire, so its
	accessors take a device handle and there is no `at` to refuse anything:
	`example/register` raised `AttributeError: type object 'dma_status' has
	no attribute 'at'`. And a zero-byte minimum has no short buffer at all.

	Where that leaves nothing, the module says so instead of defining an
	empty class -- which is an `IndentationError`, and is how
	`example/protobuf` failed. A module that imports and defines nothing
	reads as a suite that passed.
	"""
	schema = tmp_path / "unit.situ"
	schema.write_text(
		"target mmio;\nendian little;\nbit_order lsb_first;\n\n"
		"register ctrl @ 0x00 {\n\twidth        = 32;\n"
		"\taccess_width = 32;\n\n\tbit enable [rw];\n}\n",
		encoding="ascii")

	assert main(["gen-checks", str(schema), "--target", "python",
	             "--out", str(tmp_path)]) == 0
	text = (tmp_path / "unit_checks.py").read_text(encoding="ascii")

	assert "refuses_a_short_buffer" not in text
	# A register has checks of its own kind since 26.1276, so the
	# placeholder is for a schema with neither.
	assert "test_ctrl_enable_composes_and_decodes" in text
	assert "test_nothing_here_has_a_minimum" not in text


def test_gen_checks_holds_a_field_to_a_known_encoding(
	tmp_path: Path,
) -> None:
	"""The fourth kind, and the first to ask what the bytes MEAN.

	The three before it ask where a value lives and whether writing it
	disturbs anything; none of them reads the byte order, the width or the
	signedness, which is the part of the map a reader most takes on trust.

	**Measured, because the claim is about what the other kinds miss**:
	inverting the emitter's byte order (`_order`, which returns the `big=`
	argument) fails 129 checks over 26 of the corpus's 42 schemas, and every
	one of the 129 is this kind. The other three stay green, being
	structurally blind to it.

	The expectation is computed with `int.from_bytes` at generation time --
	the standard library, not the rule the accessor reads with -- so an
	emitter with the order backwards cannot produce a getter and an
	expectation that agree.
	"""
	assert main(["gen-checks", HEADER, "--target", "python",
	             "--out", str(tmp_path)]) == 0
	text = (tmp_path / "header_checks.py").read_text(encoding="ascii")

	assert "def test_header_length_decodes_a_known_encoding" in text
	# `header.length` is 16 bits, big-endian, at bit 24. The pattern is
	# `PROBE_BYTES`, shared with `--target c` so the two backends ask one
	# question: 0x8123 = 33059.
	assert 'bytes.fromhex("8123")' in text
	assert "self.assertEqual(view.length, 33059," in text
	assert "# computed by `int.from_bytes` -- the standard library," in text


def test_gen_checks_declines_an_encoding_it_cannot_decode_itself(
	tmp_path: Path,
) -> None:
	"""Two exclusions, both of which the corpus found by failing.

	**BCD.** `int.from_bytes` is the independent implementation only of a
	plain integer. `example/rtc` holds its year as packed decimal, so the
	byte 0x81 means 81 -- the getter said 81, this check demanded 129, and
	the getter was right. The test is a whitelist of `UINT` and `SINT` with
	no fractional bits rather than a list of kinds to skip, so a scalar kind
	added later declines until somebody writes its decoder.

	**A byte order resolved at run time.** `example/tiff`'s first two bytes
	say which order the rest of the file uses, so the resolved placement
	carries `endian=None` and the order is a value the accessor computes.
	The first version of this asked `"big" if endian is BIG else "little"`
	-- true of the two cases that motivated it, and it absorbed that third
	state into the `little` arm, so the check failed against an accessor
	reading correctly. Asked positively now: anything but `BIG` or `LITTLE`
	declines.

	That the sabotage above leaves `tiff` green is the same fact from the
	other side -- its order never passes through `_order`.
	"""
	schema = tmp_path / "unit.situ"
	schema.write_text(
		"target buffer;\nendian big;\nbit_order msb_first;\n\n"
		"struct s {\n\tu16   plain;\n\tbcd2  digits;\n}\n",
		encoding="ascii")

	assert main(["gen-checks", str(schema), "--target", "python",
	             "--out", str(tmp_path)]) == 0
	text = (tmp_path / "unit_checks.py").read_text(encoding="ascii")

	assert "test_s_plain_decodes_a_known_encoding" in text
	assert "test_s_digits_decodes_a_known_encoding" not in text


def test_gen_checks_locates_a_nested_member_in_its_parent(
	tmp_path: Path,
) -> None:
	"""The fifth kind, and it closes a hole found by mutation testing.

	A nested struct's interior is checked thoroughly -- but under its own
	struct's section, against a buffer where it begins at zero. That says
	nothing about where the parent puts it, and moving every nested member
	one byte late passed the whole `--target c` suite, because each nested
	field still agreed with every other nested field.

	**Measured here too**: making the Python emitter's fixed-size nested
	accessor start one byte late fails 20 checks across 12 of the corpus's
	42 schemas, and every one of the 20 is this kind. The four before it
	catch none of it.

	`_at` is the view's absolute offset, so the subtraction is the
	parent-relative start -- the quantity `--target c` reads as
	`inner.base - view.base`. One assertion rather than a re-derivation,
	because recomputing the offset from the parent would be asking the
	emitter what it thinks twice.

	This kind needed no exclusion the corpus had to find, which breaks the
	run of the four before it for a reason worth knowing: the exclusions
	were copied from `--target c`, which had already paid for every one of
	them.
	"""
	assert main(["gen-checks", HEADER, "--target", "python",
	             "--out", str(tmp_path)]) == 0
	text = (tmp_path / "header_checks.py").read_text(encoding="ascii")

	assert "_starts_where_the_map_says" in text
	assert "inner._at - view._at" in text
	assert "# The map's offset, measured from the parent rather than" in text


def test_gen_checks_locates_nothing_it_has_no_sub_view_for(
	tmp_path: Path,
) -> None:
	"""A scalar member is not a nested struct, and a run is not one either
	however few elements it has.

	The run case is the one worth a test: it reaches its elements through an
	`_at` of its own rather than a property, so there is nothing to locate
	and the two kinds above already hold its bytes. `--target c` excluded it
	for the wrong reason first -- a false `array_count = 1` -- and this
	carries the right one.
	"""
	schema = tmp_path / "unit.situ"
	schema.write_text(
		"target buffer;\nendian big;\nbit_order msb_first;\n\n"
		"struct inner {\n\tu16  v;\n}\n\n"
		"struct outer {\n\tu8     n [max = 4];\n"
		"\tinner  one;\n\tinner  many[n];\n}\n",
		encoding="ascii")

	assert main(["gen-checks", str(schema), "--target", "python",
	             "--out", str(tmp_path)]) == 0
	text = (tmp_path / "unit_checks.py").read_text(encoding="ascii")

	assert "test_outer_one_starts_where_the_map_says" in text
	assert "test_outer_many_starts_where_the_map_says" not in text
	assert "test_outer_n_starts_where_the_map_says" not in text

	# **And a decline past the scalar test is NAMED.** 35 of the corpus's 72
	# nested members can be located and 37 cannot, so a suite that said
	# nothing would have a reader take the 35 for all of them -- which is
	# the argument the preamble already makes about the four kinds this
	# backend does not emit, applied inside a kind.
	# `many[n]` is driven by `n`, so the reason given is its extent rather
	# than its arrayness -- the more specific of the two branches, and the
	# one a reader needs.
	assert ("# Not located: `outer.many`, because its extent is driven by"
	        " another member") in text
	# A scalar member is not a nested struct and gets no line, since there
	# is nothing a reader could mistake for a located nested struct.
	assert "Not located: `outer.n`" not in text


def test_gen_checks_enforces_a_reserved_policy(tmp_path: Path) -> None:
	"""The sixth kind, and the first that needs a BASELINE.

	A constraint check that only breaks a field proves nothing: for
	`must_be_one` a zeroed buffer already breaks the policy, so the check
	would pass against a validator that did nothing. `view.validate()` has
	to succeed over a buffer satisfying every OTHER constraint first, and
	that buffer is what `_baseline` builds -- ported from `--target c` on
	top of the six helpers moved into `situc/codegen` for the purpose.

	**Measured, so the kind's value is a number**: making the emitter's
	bit-level reserved check unreachable fails 41 of the 43 checks over 12
	of the corpus's schemas, and every one of the 41 is this kind. The five
	before it catch none of it. (The two that stay green are byte-run
	reserved fields, which the emitter enforces at a second site.)

	The generated arithmetic is the same as `--target c`'s, byte for byte,
	because both now read it from the shared helpers rather than each
	computing it: for `example/rtc`'s `wall_clock.<reserved0>` both write
	`3, 4, 5 |= 0x01` as the baseline and both break bit 7 of byte 1.
	"""
	schema = tmp_path / "unit.situ"
	schema.write_text(
		"target buffer;\nendian big;\nbit_order msb_first;\n\n"
		"struct s {\n\tu8        v [min = 1];\n"
		"\treserved  u8 [must_be_zero];\n}\n",
		encoding="ascii")

	assert main(["gen-checks", str(schema), "--target", "python",
	             "--out", str(tmp_path)]) == 0
	text = (tmp_path / "unit_checks.py").read_text(encoding="ascii")

	assert "_must_be_zero_is_enforced" in text
	# The baseline first: `[min = 1]` on `v` must be satisfied, or the
	# refusal below could be about `v` rather than the reserved field.
	assert "# Every constraint satisfied, so the refusal below is about" in text
	assert "raw[0] |= 0x01" in text
	assert "\t\tview.validate()\n" in text
	assert "with self.assertRaises(situ_runtime.ConstraintError):" in text


def test_gen_checks_checks_an_anonymous_arm_member(
	tmp_path: Path,
) -> None:
	"""An arm whose member is anonymous is CHECKED, not declined.

	This test asserted the opposite for part of a day, and the history is
	the point. For

	    case 1:  reserved u8 [must_be_zero];

	the layout recorded the arm's member as `s.body.arm` while the
	placement it created was `s.body.<reserved0>`, so `arm_members` looked
	the first up among the placements, found nothing, and `enclosing_arm`
	reported no arm at all. Both backends then emitted a check that broke
	the field in a message whose zeroed discriminant selects the OTHER arm
	-- and `validate` accepted it, correctly.

	The first answer was to decline, through
	`traverse.inside_an_unresolved_arm`, which separates "in no arm" from
	"in one that cannot be matched". That was right as far as it went and
	26.839 recorded the name mismatch as a layout decision left unfixed.

	**What changed the calculus was the third consumer.** A refusal message
	named `arm_holder.body.arm` to the author -- a diagnostic citing a
	member the struct does not have, which is the one instance a user
	meets. `_arm_name`'s own docstring had called the fallback "a
	placeholder reaching a user-facing artifact". So the layout names an
	anonymous arm member from the placement it created (26.848), and the
	arm is selectable like any other.
	"""
	schema = tmp_path / "unit.situ"
	schema.write_text(
		"target buffer;\nendian big;\nbit_order msb_first;\n\n"
		"struct s {\n\tu8  kind;\n"
		"\tvariant body switch (kind) {\n"
		"\t\tcase 1:  reserved u8 [must_be_zero];\n"
		"\t\tdefault: u8  other;\n\t}\n}\n",
		encoding="ascii")

	assert main(["gen-checks", str(schema), "--target", "python",
	             "--out", str(tmp_path)]) == 0
	text = (tmp_path / "unit_checks.py").read_text(encoding="ascii")

	assert "_must_be_zero_is_enforced" in text
	assert "# Select the arm this member is in: kind = 1." in text
	assert "cannot name" not in text


def test_gen_checks_selects_an_arm_it_can_name(tmp_path: Path) -> None:
	"""And where the arm CAN be named, it is selected rather than declined.

	Both arms of the question, because a backend that declined every arm
	would pass the test above on its own. The member is a named struct
	here, so `arm_members` resolves it and `_select_arm` writes the
	discriminant that puts it in the message -- cleared and written rather
	than OR-ed, since the baseline may already have left a value there and
	OR-ing over a 0x01 selects arm three.
	"""
	schema = tmp_path / "unit.situ"
	schema.write_text(
		"target buffer;\nendian big;\nbit_order msb_first;\n\n"
		"struct held {\n\treserved  u8 [must_be_zero];\n}\n\n"
		"struct s {\n\tu8  kind;\n"
		"\tvariant body switch (kind) {\n"
		"\t\tcase 1:  held  one;\n"
		"\t\tdefault: u8    other;\n\t}\n}\n",
		encoding="ascii")

	assert main(["gen-checks", str(schema), "--target", "python",
	             "--out", str(tmp_path)]) == 0
	text = (tmp_path / "unit_checks.py").read_text(encoding="ascii")

	assert "# Select the arm this member is in: kind = 1." in text
	assert "raw[0] = 0x01" in text
	assert "_must_be_zero_is_enforced" in text


def test_gen_checks_enforces_a_pinned_value(tmp_path: Path) -> None:
	"""The seventh kind: a pinned value must be refused when it is wrong.

	The wrong value is the demanded one plus one, masked to the member's
	own width, which differs from the pin at every width above zero. That
	matters because `--target c` once wrote a single byte and silently
	skipped every member wider than one, so `bmp.signature`,
	`sqlite.magic` and `image_header.format_version` were all pinned and
	none was tested -- which is why this goes through `_break_to` rather
	than writing a byte.

	**Measured**: making the emitter skip `must_eq` entirely fails 38 of
	the 40 checks across 19 of the corpus's schemas, and every one of the
	38 is this kind. The two that stay green are worth knowing rather than
	rounding away -- a pin another constraint also refuses does not need
	this check to notice.

	The control inside each check is the baseline: `view.validate()` has to
	succeed before the pin is broken, or a refusal afterwards could be
	about a buffer the schema already refused.
	"""
	schema = tmp_path / "unit.situ"
	schema.write_text(
		"target buffer;\nendian big;\nbit_order msb_first;\n\n"
		"struct s {\n\tu16  magic [must_eq = 42];\n\tu8  rest;\n}\n",
		encoding="ascii")

	assert main(["gen-checks", str(schema), "--target", "python",
	             "--out", str(tmp_path)]) == 0
	text = (tmp_path / "unit_checks.py").read_text(encoding="ascii")

	assert "def test_s_magic_must_eq_is_enforced" in text
	# 42 pinned, 43 written: both bytes of a u16, not just the low one.
	assert "# s.magic is pinned to 42; 43 is not it." in text
	assert "raw[0] = (raw[0] & 0x00) | 0x00" in text
	assert "raw[1] = (raw[1] & 0x00) | 0x2b" in text
	assert "\t\tview.validate()\n" in text
	assert "with self.assertRaises(situ_runtime.ConstraintError):" in text


def test_gen_checks_breaks_a_pinned_run_by_construction(
	tmp_path: Path,
) -> None:
	"""A pin on a byte RUN is broken by a byte that begins none of its
	alternatives, not by adding one to anything.

	`[must_eq = "BM"]` has no integer to increment, and a schema admitting
	several needs a byte outside every one of them -- so the first byte of
	every admitted pin is collected and a byte beginning none of them is
	written at the run's start. Wrong for every pin the schema admits, and
	still wrong for one nobody has written yet.

	`--target c` records why that beats writing all-ones: all-ones is right
	for `\r\n` by luck and vacuous for a preamble pinned to 0xffff.

    This target declined 18 of the corpus's 67 pins until it landed, so a
	reader of 40 checks had 67 pins in mind. 11 of the 18 are checked now
	and the rest are declined by name -- an arm this cannot select, a
	schema admitting every first byte, or no satisfiable baseline.

	**Measured**: neutralising the emitter's pinned-run check fails exactly
	those 11 across 7 schemas, and nothing else.
	"""
	schema = tmp_path / "unit.situ"
	schema.write_text(
		"target buffer;\nendian big;\nbit_order msb_first;\n\n"
		'struct s {\n\tu8  sig[2] [must_eq = "BM"];\n\tu8  rest;\n}\n',
		encoding="ascii")

	assert main(["gen-checks", str(schema), "--target", "python",
	             "--out", str(tmp_path)]) == 0
	text = (tmp_path / "unit_checks.py").read_text(encoding="ascii")

	assert "def test_s_sig_must_eq_is_enforced" in text
	# "BM" begins with 0x42, so 0x00 begins none of the pins.
	assert "# s.sig is pinned to 424d; the byte below" in text
	assert "raw[0] = 0x00" in text
	assert "with self.assertRaises(situ_runtime.ConstraintError):" in text


def test_gen_checks_rejects_a_value_no_enum_member_names(
	tmp_path: Path,
) -> None:
	"""The eighth kind: an enum admits its members and nothing else.

	Section 8.7 says so and every backend emitted it as a comment until
	three of them were compared.

	**The value written is the lowest the MEMBER's own width can hold that
	names no member, not the lowest byte.** In `--target c` the range was
	256 whatever the field held, beside a gate that skipped anything wider
	than a byte -- so `ethernet.ethertype`, `mqtt.packet.kind` and
	twenty-one others declared their members and nobody checked that a
	value outside them was refused.
	"""
	schema = tmp_path / "unit.situ"
	schema.write_text(
		"target buffer;\nendian big;\nbit_order msb_first;\n\n"
		"enum kind : u8 {\n\tone = 0,\n\ttwo = 1,\n"
		"\tdefault = error,\n}\n\n"
		"struct s {\n\tkind  k;\n\tu8  rest;\n}\n",
		encoding="ascii")

	assert main(["gen-checks", str(schema), "--target", "python",
	             "--out", str(tmp_path)]) == 0
	text = (tmp_path / "unit_checks.py").read_text(encoding="ascii")

	assert "def test_s_k_rejects_a_value_no_member_names" in text
	# 0 and 1 are named, so 2 is the lowest that is not.
	assert "# 2 names no member of `kind`." in text
	assert "with self.assertRaises(situ_runtime.ConstraintError):" in text


def test_gen_checks_leaves_an_enum_that_passes_unknowns_alone(
	tmp_path: Path,
) -> None:
	"""`default = pass` means there is nothing to reject.

	Section 8.7 offers it deliberately: IANA keeps assigning numbers, and a
	receiver refusing tomorrow's would refuse tomorrow's traffic.
	`--target c` emitted the rejection check regardless of the policy, so a
	schema using the escape hatch failed a test asserting it had not.

	No check and no decline either -- the schema is not saying "this cannot
	be asked", it is saying there is no such value. A decline would read as
	a gap.
	"""
	schema = tmp_path / "unit.situ"
	schema.write_text(
		"target buffer;\nendian big;\nbit_order msb_first;\n\n"
		"enum kind : u8 {\n\tone = 0,\n\ttwo = 1,\n"
		"\tdefault = pass,\n}\n\n"
		"struct s {\n\tkind  k;\n\tu8  rest;\n}\n",
		encoding="ascii")

	assert main(["gen-checks", str(schema), "--target", "python",
	             "--out", str(tmp_path)]) == 0
	text = (tmp_path / "unit_checks.py").read_text(encoding="ascii")

	assert "rejects_a_value_no_member_names" not in text
	assert "Not enforced here: `s.k`" not in text


def test_gen_checks_frames_a_stream_at_every_boundary(
	tmp_path: Path,
) -> None:
	"""The ninth kind, which completes the nine.

	Two checks per framed struct, and **the pair is what discriminates**: a
	reader announcing a message on every push would satisfy "two whole
	messages arrive" and fail the stream a byte short, and one announcing
	nothing would pass the short case and fail the whole one.

	The loop is bounded by the ANSWER rather than by the reader -- a reader
	announcing a message every time would otherwise spin for ever, and a
	test that hangs is worse than one that fails, so the third message
	being impossible makes seeing it the failure.

	**The controls, which took three attempts and the first two are the
	instructive ones.** Making `advance()` a no-op fails all 50 reassemble
	checks over 31 schemas and leaves the partial arm green -- the pair
	separating exactly as designed. Neutering the reader's own
	`if need > len(self._buf)` fails NOTHING, and so does neutering
	`required`'s floor: the two refuse the same condition, so each is the
	other's backup and no single mutation can show that arm live. Breaking
	both fails all 50 partial checks. A redundant guard makes a mutation
	score read low for a check that is perfectly alive.

	The frame module is imported only where a framing check was emitted:
	the frame layer is a separate artifact (`build --layer frame`), so
	importing it always would make every suite depend on a file the caller
	may not have asked for. `--target c` appends its header the same way.
	"""
	assert main(["gen-checks", HEADER, "--target", "python",
	             "--out", str(tmp_path)]) == 0
	text = (tmp_path / "header_checks.py").read_text(encoding="ascii")

	assert "import header_frame" in text
	assert "def test_header_reader_reassembles_across_every_boundary(" in text
	assert "def test_header_reader_yields_nothing_from_a_partial_message(" in text
	assert "reader = header_frame.header_reader()" in text
	# Bounded by the answer: `seen <= 2` and not by what the reader says.
	assert "while seen <= 2:" in text
	assert "with self.assertRaises(situ_runtime.TruncatedError):" in text


def test_gen_checks_imports_no_frame_module_it_does_not_use(
	tmp_path: Path,
) -> None:
	"""A schema with nothing framable imports no frame module.

	`register` structs are bus transactions rather than bytes off a wire,
	so `framed_structs` yields none and the suite would otherwise import a
	module the caller never generated -- failing on import rather than on
	a check, which is the worst place for a suite to fail.
	"""
	assert main(["gen-checks", "example/register/register.situ",
	             "--target", "python", "--out", str(tmp_path)]) == 0
	text = (tmp_path / "register_checks.py").read_text(encoding="ascii")

	assert "_frame" not in text
	assert "reader_reassembles" not in text


def test_gen_checks_writes_a_cpp_suite(tmp_path: Path) -> None:
	"""`gen-checks --target cpp`: the third language, and the cheapest.

	Eight of the nine kinds, and the port was the statement vocabulary
	rather than the logic -- which value a member must hold, where its
	bytes land, which arm a message carries and what a probe pattern is
	all live in `situc/codegen` now, shared with the other two backends.
	26.838 and 26.842 are where those moved, and this is what they bought.

	**A plain `main` counting failures rather than a framework**, which is
	`cpp/vectors.py`'s decision and for its reason: the C suite uses cmocka
	and C++ has no dependency to spend here.

	Measured: inverting the C++ emitter's byte order fails 129 decode
	checks across 27 of the corpus's schemas -- the same 129 the Python
	backend gives, which is what two backends asking ONE question looks
	like from outside. 33 further failures are the constraint kinds' own
	control arm firing: "the baseline does not validate", said rather than
	a refusal mis-asserted about the wrong thing.
	"""
	assert main(["gen-checks", HEADER, "--target", "cpp",
	             "--out", str(tmp_path)]) == 0
	text = (tmp_path / "header_checks.cpp").read_text(encoding="ascii")

	assert "static int situ_failures = 0;" in text
	assert "int main(void)" in text
	assert "check(s) failed" in text
	assert "static void check_header_refuses_a_short_buffer(void)" in text
	assert "check_header_length_decodes_a_known_encoding" in text
	# The frame header only where a framing check was emitted, as the
	# Python suite imports its frame module only then.
	assert '#include "header_frame.hpp"' in text


def test_gen_checks_cpp_asks_the_same_question_as_python(
	tmp_path: Path,
) -> None:
	"""The two backends write the same arithmetic, because they read it
	from the same place.

	Not because one was written from the other: `PROBE_BYTES`,
	`placed_bytes`, `required_pattern`, `digit_pattern`, `required_run`,
	`selected_arms`, `reserved_policy` and `passes_unknown` are all in
	`situc/codegen`. Two backends agreeing is evidence only when they are
	not each computing the answer, which is the distinction
	`situc/codegen/differ` exists for one level down.

	`header.length` is 16 bits big-endian at bit 24, so the probe is
	`0x81 0x23` and the value 33059 in both.
	"""
	for target, suffix in (("python", "py"), ("cpp", "cpp")):
		assert main(["gen-checks", HEADER, "--target", target,
		             "--out", str(tmp_path)]) == 0
		text = (tmp_path / f"header_checks.{suffix}").read_text(
			encoding="ascii")
		assert "33059" in text, target
		assert "0x81" in text.replace('"8123"', "0x81 0x23"), target


def test_gen_checks_writes_a_rust_suite(tmp_path: Path) -> None:
	"""`gen-checks --target rust`: the fourth backend, section 1's fourth
	language, and every kind but one.

	A test crate root with `#[test]` functions, which is what
	`rust/vectors.py` emits and for its reason: `rustc --test` compiles it
	with no dependency to declare.

	**One the target declines, named in the generated file.** A nested
	member's START cannot be asked -- a Rust view holds a private slice,
	so nothing can read a sub-view's offset to compare against the map.
	The framing kind, once deferred with it, is checked since 26.1313.

	Measured: inverting the Rust emitter's byte order fails 129 decode
	checks across 27 of the corpus's schemas, which is the same 129 the
	C++ and Python backends give for the same sabotage of their own
	emitters. Three backends, one number: that is what reading the
	arithmetic from `situc/codegen` rather than each computing it buys.
	120 round-trip checks fail with them, the write going through the
	correct order and the read-back through the wrong one.
	"""
	assert main(["gen-checks", HEADER, "--target", "rust",
	             "--out", str(tmp_path)]) == 0
	text = (tmp_path / "header_checks.rs").read_text(encoding="ascii")

	assert "mod situ_rt;" in text
	assert "mod header;" in text
	assert "#[cfg(test)]" in text
	assert "fn header_refuses_a_short_buffer()" in text
	assert "fn header_length_decodes_a_known_encoding()" in text
	# The one it declines, with its reason, so the rest is not read as all.
	assert "a nested member starts where the map says:" in text
	assert "a private slice" in text
	assert "a framing reader reassembles across every boundary:" not in text


def test_gen_checks_rust_escapes_a_whole_setter_name(
	tmp_path: Path,
) -> None:
	"""`_ident` applies to the whole identifier, not to a part of it.

	`set_` + `_ident("type")` is `set_r#type`, which rustc rejects with
	"prefix `set_r` is unknown": the raw-identifier escape belongs in front
	of the name it escapes, and `set_type` is not a keyword so it needs
	none. `test/schema/lenient` is the corpus schema that caught it, and
	the vectors port made the mirror of this mistake -- `c_name` where
	`_ident` was wanted (26.829).
	"""
	schema = tmp_path / "unit.situ"
	schema.write_text(
		"target buffer;\nendian big;\nbit_order msb_first;\n\n"
		"struct s {\n\tu8  type;\n\tu8  rest;\n}\n",
		encoding="ascii")

	assert main(["gen-checks", str(schema), "--target", "rust",
	             "--out", str(tmp_path)]) == 0
	text = (tmp_path / "unit_checks.rs").read_text(encoding="ascii")

	assert "set_r#type" not in text
	assert "view.set_type(1);" in text
	# And the getter DOES need the escape, `type` being a keyword.
	assert "view.r#type()" in text


def test_gen_fuzz_writes_a_python_harness(tmp_path: Path) -> None:
	"""`gen-fuzz --target python`: the third of section 1's four languages
	for the second half of "test scaffolding".

	**It takes no dependency, and that is the design rather than a
	shortfall.** The target was parked once on the reading that `atheris`
	is third party and section 24 forbids one -- which it does not,
	decision 0001 constraining what `situc` IMPORTS and saying nothing
	about what a generated file expects of the consumer, `--target c`
	already emitting a libFuzzer entry point `situc` does not depend on
	(26.846).

	The better answer did not need the dependency. `one_input` is the
	entry point and a stdin `main` drives it, which is `--target c`'s
	`SITU_FUZZ_STANDALONE` split -- so the harness runs under this
	repository's own gates instead of skipping, and an engine wraps
	`one_input` in two lines.

	The first byte selects a struct, so one corpus drives every parser in
	the schema rather than needing a harness each, which is again the C
	target's arrangement.
	"""
	assert main(["gen-fuzz", HEADER, "--target", "python",
	             "--out", str(tmp_path)]) == 0
	text = (tmp_path / "header_fuzz.py").read_text(encoding="ascii")

	assert "def one_input(data: bytes) -> int:" in text
	assert "def fuzz_header(data: bytes) -> None:" in text
	assert "def sink(value: object) -> None:" in text
	# Validation on arbitrary bytes, then every field READ.
	assert "\t\tview.validate()" in text
	assert "sink(view.length)" in text
	# The stdin driver, which is what makes it runnable with no engine.
	assert "sys.exit(one_input(sys.stdin.buffer.read()))" in text
	# And no import of a fuzzer.
	assert "atheris" not in text.split('"""')[2] if len(
		text.split('"""')) > 2 else True


def test_the_preamble_counts_its_own_kinds(tmp_path: Path) -> None:
	"""The sentence naming how many kinds this backend emits, and the list
	it counts, were two values with nothing comparing them -- and they had
	already disagreed: "Two of the nine kinds" over a list of three.

	Derived from `DONE` now, and this holds the derivation to the lists: the
	count word, the number of bullets above the divider, and the number of
	kinds named as declined.
	"""
	from situc.codegen.python.checks import C_KINDS, DONE, _COUNT_WORD

	assert main(["gen-checks", HEADER, "--target", "python",
	             "--out", str(tmp_path)]) == 0
	text = (tmp_path / "header_checks.py").read_text(encoding="ascii")

	assert (f"**{_COUNT_WORD[DONE]} of the "
	        f"{_COUNT_WORD[len(C_KINDS)].lower()} kinds") in text
	# With nothing declined there is no divider to split on, so the count
	# is taken from the bullet list that remains -- and it must still be
	# one bullet per kind.
	preamble = text.split('"""')[1]
	assert preamble.count("\n  - ") == DONE, preamble
	if DONE < len(C_KINDS):
		_, declined = text.split("`--target c` also emits and this does not")
		for kind in C_KINDS[DONE:]:
			assert kind in declined


def test_gen_tests_writes_a_rust_vector_suite(
	tmp_path: Path, capsys: pytest.CaptureFixture[str],
) -> None:
	"""Section 1 names four languages and four artifacts, and this artifact
	reached one language: `gen-tests` took no `--target` at all, so a user
	who generated Rust accessors had no golden-vector suite for them
	(26.829).

	A test crate root rather than a module, which is what `rustc --test`
	compiles: `mod situ_rt;` and `mod <name>;` beside it, and the cases in a
	`#[cfg(test)] mod vectors`.
	"""
	vectors = str(Path(HEADER).with_suffix(".vectors"))
	assert main(["gen-tests", HEADER, vectors, "--target", "rust",
	             "--out", str(tmp_path)]) == 0

	text = (tmp_path / "header_vectors.rs").read_text(encoding="ascii")
	assert "mod situ_rt;" in text
	assert "mod header;" in text
	assert "#[cfg(test)]" in text
	assert "#[test]" in text
	# The type name is the Rust backend's own rule, not a second copy of it.
	assert "crate::header::Header::new(&BYTES)" in text
	assert "4 vectors" in capsys.readouterr().err


def test_gen_tests_writes_a_python_vector_suite(
	tmp_path: Path, capsys: pytest.CaptureFixture[str],
) -> None:
	"""The language where this matters most, because Python has no compiler:
	a generated accessor fails at the call, not at the build, so a vector
	suite is the first time it runs at all (26.829).

	`unittest` rather than pytest, since section 24 requires `situc` to run
	from a bare interpreter and a suite handed to a user should ask no more.
	"""
	vectors = str(Path(HEADER).with_suffix(".vectors"))
	assert main(["gen-tests", HEADER, vectors, "--target", "python",
	             "--out", str(tmp_path)]) == 0

	text = (tmp_path / "header_vectors.py").read_text(encoding="ascii")
	assert "import unittest" in text
	assert "class Vectors(unittest.TestCase):" in text
	assert "situ_runtime.Message(raw)" in text
	# The class is the Python backend's own `py_name`, not a second copy.
	assert "header.header.at(msg, 0)" in text
	assert "4 vectors" in capsys.readouterr().err


def test_a_python_vector_suite_passes_a_length_where_at_needs_one(
	tmp_path: Path,
) -> None:
	"""A variable struct's `at` takes the message length and a fixed one's
	does not, which is the Python backend's own branch on
	`layout.is_fixed_size`.

	Getting it wrong is 26.36 in another language. The first version called
	`at(msg, 0)` for every struct, and 13 of the corpus's 27 vector files
	raised `TypeError: at() missing 1 required positional argument:
	'length'` -- caught by running the generated suites rather than by any
	check, which is the whole argument for this target existing.
	"""
	schema = tmp_path / "unit.situ"
	schema.write_text(
		"endian big;\n\nstruct fixed {\n\tu16 a;\n}\n\n"
		"struct varying {\n\tu8 n [max = 4];\n\tu8 body[n];\n}\n",
		encoding="ascii")
	vectors = tmp_path / "unit.vectors"
	vectors.write_text("fixed one 00 01\nvarying two 02 AA BB\n",
	                   encoding="ascii")

	assert main(["gen-tests", str(schema), str(vectors), "--target", "python",
	             "--out", str(tmp_path)]) == 0
	text = (tmp_path / "unit_vectors.py").read_text(encoding="ascii")

	assert "unit.fixed.at(msg, 0)" in text
	assert "unit.varying.at(msg, 0, len(raw))" in text


def test_gen_tests_writes_a_cpp_vector_suite(
	tmp_path: Path, capsys: pytest.CaptureFixture[str],
) -> None:
	"""The last of the four, which makes `gen-tests` the first of section
	1's four artifacts to reach all four of the languages section 1 names
	(26.829).

	A standalone `main` rather than a framework: the C suite uses cmocka and
	the C++ fuzz harness uses libFuzzer, and neither is a thing to ask a
	consumer for. Section 24's no-third-party rule is about what situ asks
	of the people who use it as much as of itself.
	"""
	vectors = str(Path(HEADER).with_suffix(".vectors"))
	assert main(["gen-tests", HEADER, vectors, "--target", "cpp",
	             "--out", str(tmp_path)]) == 0

	text = (tmp_path / "header_vectors.cpp").read_text(encoding="ascii")
	assert "::situ::rt::message msg(bytes, length);" in text
	assert "::situ::header::at(msg, 0, view)" in text
	assert "view.validate() != ::situ::rt::err::ok" in text
	# It reports rather than aborts, and the exit code is the verdict.
	assert "return situ_failures == 0 ? 0 : 1;" in text
	assert "4 vectors" in capsys.readouterr().err


def test_every_vector_target_asks_the_same_question(
	tmp_path: Path,
) -> None:
	"""Four languages, one vector file, and every case named in each.

	What this catches is a target that never mentions a case -- a `continue`
	for a construct it cannot express -- which would leave four suites that
	look alike and ask different questions about one schema.

	**What it does NOT catch is a target that drops a case's BODY**, and that
	is worth stating rather than leaving to be discovered. Tried: with the
	C++ emitter cut to one case, every symbol still appeared, because `main`
	dispatches to all of them and this test cannot tell a call from a
	definition. What catches that is the compiler --

	    error: 'header_minimum' was not declared in this scope

	-- so the generate-compile-run sweep is the gate for it, and this one is
	the gate for the case nobody emitted at all. Keyed on the case SYMBOL,
	which every emitter names its body after, rather than on a per-language
	marker: the first version keyed on four of those and two were wrong about
	their own language, which is a count inheriting its detector.
	"""
	from situc.codegen.c.vectors import _symbol, parse_vectors
	from situc.diagnostics import Source

	path = Path(HEADER).with_suffix(".vectors")
	cases = parse_vectors(Source(str(path), path.read_text(encoding="ascii")))
	assert len(cases) == 4, len(cases)

	# Keyed on the case SYMBOL, which every emitter names its body after,
	# rather than on a per-language marker. Counting `static void` or
	# `#[test]` is a detector per target, and a count inherits its detector:
	# the first version of this test keyed on four of them and two were
	# wrong about their own language.
	suffix = {"c": "c", "cpp": "cpp", "rust": "rs", "python": "py"}
	for target, ending in suffix.items():
		out = tmp_path / target
		assert main(["gen-tests", HEADER, str(path), "--target", target,
		             "--out", str(out)]) == 0
		text = (out / f"header_vectors.{ending}").read_text(encoding="ascii")

		missing = [_symbol(case) for case in cases if _symbol(case) not in text]
		assert not missing, f"{target} skips {missing}"


def test_a_rust_vector_suite_says_what_it_does_not_compare(
	tmp_path: Path,
) -> None:
	"""The counts, both halves of them.

	The Rust body compares a plain scalar against an integer and declines
	four classes from the shared classifier plus one of its own -- an
	enum-typed field, whose getter returns `Option<T>`. A suite that checks
	fewer things than its input states, and does not say which, reads as
	coverage of the input, so the module prints what it compared as well as
	what it did not and why.
	"""
	schema = tmp_path / "unit.situ"
	schema.write_text(
		"endian big;\n\nenum kind : u8 { one = 1, two = 2, }\n\n"
		"struct s {\n\tu16 a;\n\tkind k;\n\tu8 run[2];\n}\n",
		encoding="ascii")
	vectors = tmp_path / "unit.vectors"
	vectors.write_text(
		"s one 00 01 01 03 04\n\ta = 1\n\tk = 1\n\trun = 03:04\n",
		encoding="ascii")

	assert main(["gen-tests", str(schema), str(vectors), "--target", "rust",
	             "--out", str(tmp_path)]) == 0
	text = (tmp_path / "unit_vectors.rs").read_text(encoding="ascii")

	# All three compared now: the scalar, the byte run, and the enum field
	# against its variant rather than its number. The assertions moved with
	# the behaviour, which is the third time in this run these fixtures have
	# had to -- each time because a class stopped being declined.
	assert "3 field expectation(s) are compared" in text
	assert 'assert_eq!(view.a(), 1, "a");' in text
	assert 'assert_eq!(view.run(), &[0x03, 0x04][..], "run");' in text
	assert 'assert_eq!(view.k(), Some(crate::unit::Kind::One), "k");' in text
	assert "NOT compared" not in text


def test_a_python_vector_suite_compares_a_scalar_expectation(
	tmp_path: Path,
) -> None:
	"""72 per cent of the corpus's expectations are a plain scalar against
	an integer, and those are compared.

	The C integer suffix is stripped rather than refused: `0xDEADBEEFu` is
	in `test/schema/header.vectors` and is the same number without it.
	Watched discriminating -- `length = 1501` against bytes that say 1500
	fails with `AssertionError: 1500 != 1501 : length` -- which is what
	`test/generated/Makefile` did for the C target and says so.
	"""
	vectors = str(Path(HEADER).with_suffix(".vectors"))
	assert main(["gen-tests", HEADER, vectors, "--target", "python",
	             "--out", str(tmp_path)]) == 0
	text = (tmp_path / "header_vectors.py").read_text(encoding="ascii")

	assert 'self.assertEqual(view.version, 1, "version")' in text
	assert 'self.assertEqual(view.length, 1500, "length")' in text
	assert 'self.assertEqual(view.seq, 0xDEADBEEF, "seq")' in text
	# Every one of header.vectors' expectations is comparable now -- the
	# integers, and the C enum constants resolved to their numbers -- so the
	# module declines nothing and says only what it compared. Thirteen
	# across its four cases, not the three in the first one.
	assert "13 field expectation(s) are compared" in text
	assert "NOT compared" not in text


def test_a_vector_suite_resolves_a_c_enum_constant_to_its_number(
	tmp_path: Path,
) -> None:
	"""`SITU_KIND_TWO` is the C backend's spelling and no other language's,
	so it cannot be spliced -- but the schema knows the number, and that is
	what the four languages agree on.

	18 of the corpus's 197 expectations were this shape and were the largest
	class no target could compare. Resolving them took Python and C++ from
	142 to 159. Rust gained none AT THE TIME, every one of the 18 being on an
	enum-typed field whose getter returns `Option<T>`; it compares them now
	against the variant the number names, which is the commit after this
	one's.

	The mapping is built by asking `names.macro` for each member's constant
	rather than by taking the constant apart. Guessing at `SITU_` plus an
	underscore split breaks on an enum or member whose own name contains one
	-- `leap_indicator`, `last_minute_61` -- which is most of them.
	"""
	schema = tmp_path / "unit.situ"
	schema.write_text(
		"endian big;\n\nenum kind : u8 { one = 1, two = 2, }\n\n"
		"struct s {\n\tu8 plain;\n\tkind k;\n}\n", encoding="ascii")
	vectors = tmp_path / "unit.vectors"
	vectors.write_text(
		"s one 07 02\n\tplain = 7\n\tk = SITU_KIND_TWO\n", encoding="ascii")

	assert main(["gen-tests", str(schema), str(vectors), "--target", "python",
	             "--out", str(tmp_path)]) == 0
	text = (tmp_path / "unit_vectors.py").read_text(encoding="ascii")

	# The number, not the name: `SITU_KIND_TWO` means nothing in Python.
	assert 'self.assertEqual(view.k, 2, "k")' in text
	assert "SITU_KIND_TWO" not in text
	assert "2 field expectation(s) are compared" in text

	# And Rust compares it too, against the variant the number names: the
	# getter returns `Option<T>`, so the number tells us WHICH variant
	# rather than being the right-hand side itself.
	assert main(["gen-tests", str(schema), str(vectors), "--target", "rust",
	             "--out", str(tmp_path)]) == 0
	rust = (tmp_path / "unit_vectors.rs").read_text(encoding="ascii")
	assert 'assert_eq!(view.plain(), 7, "plain")' in rust
	assert 'Some(crate::unit::Kind::Two)' in rust
	assert "SITU_KIND_TWO" not in rust


def test_a_vector_suite_compares_a_byte_run(tmp_path: Path) -> None:
	"""11 of the corpus's 197 expectations are a byte run, and they are the
	class that made `example/arp` -- twenty of its twenty-eight bytes
	addresses -- unable to state almost anything about itself before the C
	emitter grew the form (26.35).

	One shape, three spellings: `memoryview` in Python, `&[u8]` in Rust,
	`::situ::rt::bytes` in C++. `bytes(...)` around the Python getter is not
	for the comparison -- a memoryview already compares equal to bytes -- but
	so that a FAILURE prints the bytes instead of `<memory at 0x...>`.
	"""
	schema = tmp_path / "unit.situ"
	schema.write_text("endian big;\n\nstruct s {\n\tu8 mac[6];\n\tu16 t;\n}\n",
	                  encoding="ascii")
	vectors = tmp_path / "unit.vectors"
	vectors.write_text(
		"s one 00 1A 2B 3C 4D 5E 00 07\n\tmac = 00:1A:2B:3C:4D:5E\n"
		"\tt = 7\n", encoding="ascii")

	for target, ending, expected in (
		("python", "py",
		 'self.assertEqual(bytes(view.mac), bytes.fromhex("001a2b3c4d5e"), "mac")'),
		("rust", "rs",
		 'assert_eq!(view.mac(), &[0x00, 0x1A, 0x2B, 0x3C, 0x4D, 0x5E][..], "mac");'),
		("cpp", "cpp",
		 "static const std::uint8_t want[] = "
		 "{0x00, 0x1A, 0x2B, 0x3C, 0x4D, 0x5E};"),
	):
		out = tmp_path / target
		assert main(["gen-tests", str(schema), str(vectors), "--target",
		             target, "--out", str(out)]) == 0
		text = (out / f"unit_vectors.{ending}").read_text(encoding="ascii")
		assert expected in text, target
		# And the scalar beside it, so the two forms coexist in one case.
		assert "7" in text


def test_python_reaches_a_nested_field_by_chaining(tmp_path: Path) -> None:
	"""22 of the corpus's 197 expectations name a field inside a nested
	struct, and they were the largest class left.

	A nested struct's Python accessor is a property returning its own view,
	so the dotted path a vector writes IS the attribute chain. That is why
	Python compares these and the other two do not yet: Rust's accessor
	returns a `Result` and C++'s takes an out-parameter, and each needs a
	block rather than a chain.

	Both leaf kinds, because a nested byte run and a nested scalar take
	different right-hand sides and the chain is the same.
	"""
	schema = tmp_path / "unit.situ"
	schema.write_text(
		"endian big;\n\nstruct inner {\n\tu8 magic[2];\n\tu16 x;\n}\n\n"
		"struct s {\n\tinner head;\n\tu16 t;\n}\n", encoding="ascii")
	vectors = tmp_path / "unit.vectors"
	vectors.write_text(
		"s one 07 07 00 05 00 09\n\thead.magic = 07:07\n\thead.x = 5\n"
		"\tt = 9\n", encoding="ascii")

	assert main(["gen-tests", str(schema), str(vectors), "--target", "python",
	             "--out", str(tmp_path)]) == 0
	text = (tmp_path / "unit_vectors.py").read_text(encoding="ascii")

	assert ('self.assertEqual(bytes(view.head.magic), '
	        'bytes.fromhex("0707"), "head.magic")') in text
	assert 'self.assertEqual(view.head.x, 5, "head.x")' in text
	assert "3 field expectation(s) are compared" in text

	# Rust reaches them too now, through the accessor's `Result`. What
	# neither does is flatten the path into a name nothing defines.
	assert main(["gen-tests", str(schema), str(vectors), "--target", "rust",
	             "--out", str(tmp_path)]) == 0
	rust = (tmp_path / "unit_vectors.rs").read_text(encoding="ascii")
	assert "head_magic" not in rust
	assert 'view.head().expect("`s.head` must be reachable").magic()' in rust


def test_every_target_reaches_a_nested_field_its_own_way(
	tmp_path: Path,
) -> None:
	"""One question, three shapes, and the shapes are the generated APIs.

	Python chains a property, Rust chains the accessor's `Result` through
	`expect`, and C++ declares a view and passes it to an out-parameter.
	None of those is a choice: each is what that backend emits for a nested
	struct, which is why this class was the last to land and why it landed
	three different ways.

	The failure message names the LEVEL rather than the case in the two that
	can fail reaching it, because a vector whose bytes take a view can still
	fail to reach a nested one -- a bounds check per level is what section
	12.3 asks for -- and "`one` failed" would not say which.
	"""
	schema = tmp_path / "unit.situ"
	schema.write_text(
		"endian big;\n\nstruct inner {\n\tu16 x;\n}\n\n"
		"struct s {\n\tinner head;\n\tu16 t;\n}\n", encoding="ascii")
	vectors = tmp_path / "unit.vectors"
	vectors.write_text("s one 00 05 00 09\n\thead.x = 5\n\tt = 9\n",
	                   encoding="ascii")

	wanted = {
		"python": ('self.assertEqual(view.head.x, 5, "head.x")', "py"),
		"rust": ('view.head().expect("`s.head` must be reachable").x()', "rs"),
		"cpp": ("::situ::inner sub0;", "cpp"),
	}
	for target, (expected, ending) in wanted.items():
		out = tmp_path / target
		assert main(["gen-tests", str(schema), str(vectors), "--target",
		             target, "--out", str(out)]) == 0
		text = (out / f"unit_vectors.{ending}").read_text(encoding="ascii")
		assert expected in text, target
		assert "2 field expectation(s) are compared" in text, target

	# And C++ names the level it could not reach, not the case.
	cpp = (tmp_path / "cpp" / "unit_vectors.cpp").read_text(encoding="ascii")
	assert "head is not reachable" in cpp


def test_a_nested_byte_run_is_not_named_as_a_flat_one(tmp_path: Path) -> None:
	"""Nested is asked before byte run wherever a backend cannot chain.

	A byte run inside a nested struct reads through that struct's own view,
	so the dotted path is not a method name. Asking the byte-run question
	first emitted `view.header_magic()` for `example/cpio`'s
	`cpio_entry.header.magic` and nothing defines it.

	Caught by a count that did not match -- 13 comparisons where the
	byte-run class measured 11 -- rather than by the compiler, which is the
	cheaper of the two places to catch it.
	"""
	schema = tmp_path / "unit.situ"
	schema.write_text(
		"endian big;\n\nstruct inner {\n\tu8 magic[2];\n}\n\n"
		"struct s {\n\tinner head;\n\tu8 tail[2];\n}\n", encoding="ascii")
	vectors = tmp_path / "unit.vectors"
	vectors.write_text(
		"s one 07 07 01 02\n\thead.magic = 07:07\n\ttail = 01:02\n",
		encoding="ascii")

	assert main(["gen-tests", str(schema), str(vectors), "--target", "cpp",
	             "--out", str(tmp_path)]) == 0
	text = (tmp_path / "unit_vectors.cpp").read_text(encoding="ascii")

	# The flat one reads from the view and the nested one through a sub-view
	# it declares. What neither does is flatten the path into a name nothing
	# defines, which is what asking the byte-run question first produced.
	assert "view.tail()" in text
	assert "head_magic" not in text
	assert "::situ::inner sub0;" in text
	assert "sub0.magic()" in text


def test_rust_compares_an_enum_field_against_its_variant(
	tmp_path: Path,
) -> None:
	"""An enum-typed field's Rust getter returns `Option<T>`, so the number
	is not the right-hand side -- the variant is, and the number is how we
	find which. 18 of the corpus's 197 expectations.

	Two things the corpus gate caught that nothing else could, both from
	compiling the output:

	- the type needs qualifying by its module. Unqualified gave
	  `error[E0433]: use of undeclared type PacketId` for eight schemas,
	  the cases living in `mod vectors` with the generated module a sibling.
	- the accessor needs the Rust backend's own `_ident`, not `c_name`. A
	  field called `type` is a keyword and its accessor is `r#type`, which
	  `test/schema/header` has and which was the last schema this broke.
	"""
	schema = tmp_path / "unit.situ"
	schema.write_text(
		"endian big;\n\nenum kind : u8 { setup = 45, out = 225, }\n\n"
		"struct s {\n\tkind type;\n\tu8 n;\n}\n", encoding="ascii")
	vectors = tmp_path / "unit.vectors"
	vectors.write_text("s one 2D 07\n\ttype = 0x2D\n\tn = 7\n",
	                   encoding="ascii")

	assert main(["gen-tests", str(schema), str(vectors), "--target", "rust",
	             "--out", str(tmp_path)]) == 0
	text = (tmp_path / "unit_vectors.rs").read_text(encoding="ascii")

	# Qualified, and through the raw identifier a keyword needs.
	assert ('assert_eq!(view.r#type(), Some(crate::unit::Kind::Setup), '
	        '"type");') in text
	assert "2 field expectation(s) are compared" in text


def test_rust_compares_an_enum_value_that_names_no_variant(
	tmp_path: Path,
) -> None:
	"""Where the value names no variant the getter returns `None`, which a
	wrong vector and an unknown value look like alike. So the bits behind
	the field are compared: it was declined until a corpus vector was one."""
	schema = tmp_path / "unit.situ"
	schema.write_text(
		"endian big;\n\nenum kind : u8 { setup = 45, default = pass, }\n\n"
		"struct s {\n\tkind k;\n}\n", encoding="ascii")
	vectors = tmp_path / "unit.vectors"
	vectors.write_text("s one 63\n\tk = 0x63\n", encoding="ascii")

	assert main(["gen-tests", str(schema), str(vectors), "--target", "rust",
	             "--out", str(tmp_path)]) == 0
	text = (tmp_path / "unit_vectors.rs").read_text(encoding="ascii")

	assert "view.k()" not in text
	assert 'assert_eq!(view.k_bits(), 0x63, "k");' in text


def test_cpp_compares_a_text_number_through_its_out_parameter(
	tmp_path: Path,
) -> None:
	"""The last expectation class, and the one whose cost was not in the
	emitter.

	A text number's C++ getter is fallible as in C: an out-parameter and an
	error code, where every other getter returns the value. So it needs its
	own block AND the out-parameter's type -- which is `cpp/emit.py`'s
	`ctype`, extracted from a method to a module function for this rather
	than written a second time. Nineteen `self._ctype(...)` call sites
	delegate and are unchanged.

	The parse failing is reported as its own finding rather than as a
	mismatch: a vector whose digits are not digits is claiming something
	the bytes do not say, which is a different fault from claiming the
	wrong number.
	"""
	schema = tmp_path / "unit.situ"
	schema.write_text(
		'endian big;\n\nstruct s {\n\tdecimal u32 count until ",";\n'
		"\tu8 n;\n}\n", encoding="ascii")
	vectors = tmp_path / "unit.vectors"
	vectors.write_text("s one 31 35 30 30 2C 07\n\tcount = 1500\n\tn = 7\n",
	                   encoding="ascii")

	assert main(["gen-tests", str(schema), str(vectors), "--target", "cpp",
	             "--out", str(tmp_path)]) == 0
	text = (tmp_path / "unit_vectors.cpp").read_text(encoding="ascii")

	# The out-parameter, named by the backend's own type rule.
	assert "std::uint32_t got{};" in text
	assert "view.count(got) != ::situ::rt::err::ok" in text
	assert "count does not parse" in text
	assert "2 field expectation(s) are compared" in text


def test_python_compares_a_text_number_and_a_negative(
	tmp_path: Path,
) -> None:
	"""The last two classes, and the last expectation in the corpus.

	A text number's getter is fallible, and what that costs differs by
	backend: C takes an out-parameter and returns a code, so calling it as a
	plain getter does not compile; Python makes it the one property that can
	RAISE, which for a golden vector's valid digits is simply the number. So
	`text` is a backend saying it can read one, the same shape as `nested`.

	And the sign. `example/ntp`'s `precision = -23` is an `i8` and was the
	LAST of the corpus's 197 expectations that nothing compared -- found by
	asking which one remained rather than by assuming the tail was empty,
	which is how the other four classes were found too.
	"""
	schema = tmp_path / "unit.situ"
	schema.write_text(
		'endian big;\n\nstruct s {\n\tdecimal u32 count until ",";\n'
		"\ti8 precision;\n}\n", encoding="ascii")
	vectors = tmp_path / "unit.vectors"
	vectors.write_text(
		"s one 31 35 30 30 2C E9\n\tcount = 1500\n\tprecision = -23\n",
		encoding="ascii")

	assert main(["gen-tests", str(schema), str(vectors), "--target", "python",
	             "--out", str(tmp_path)]) == 0
	text = (tmp_path / "unit_vectors.py").read_text(encoding="ascii")

	assert 'self.assertEqual(view.count, 1500, "count")' in text
	assert 'self.assertEqual(view.precision, -23, "precision")' in text
	assert "2 field expectation(s) are compared" in text
	assert "NOT compared" not in text


def test_python_reaches_a_scalar_a_nested_one_and_a_byte_run(
	tmp_path: Path,
) -> None:
	"""The three forms Python compares, in one case.

	It declined all but the first when this test was written, and the
	assertions moved with the behaviour rather than being worked around.
	What has not changed is the rule they were written for: where a class IS
	declined the module says how many and why, because a suite that
	compares part of its input and does not say so reads as coverage of all
	of it.
	"""
	schema = tmp_path / "unit.situ"
	schema.write_text(
		"endian big;\n\nstruct inner {\n\tu8 x;\n}\n\n"
		"struct s {\n\tu8 plain;\n\tinner nest;\n\tu8 run[2];\n}\n",
		encoding="ascii")
	vectors = tmp_path / "unit.vectors"
	vectors.write_text(
		"s one 01 02 03 04\n\tplain = 1\n\tnest.x = 2\n"
		"\trun = 03:04\n", encoding="ascii")

	assert main(["gen-tests", str(schema), str(vectors), "--target",
	             "python", "--out", str(tmp_path)]) == 0
	text = (tmp_path / "unit_vectors.py").read_text(encoding="ascii")

	# Python reaches all three now -- the scalar, the nested scalar by
	# chaining, and the byte run -- so this fixture no longer declines
	# anything, and the test says what it does rather than what it did.
	assert 'self.assertEqual(view.plain, 1, "plain")' in text
	assert 'self.assertEqual(view.nest.x, 2, "nest.x")' in text
	assert ('self.assertEqual(bytes(view.run), bytes.fromhex("0304"), "run")'
	        in text)
	assert "3 field expectation(s) are compared" in text
	assert "NOT compared" not in text


def test_a_rust_vector_suite_refuses_a_schema_that_takes_an_argument(
	tmp_path: Path, capsys: pytest.CaptureFixture[str],
) -> None:
	"""The `refuse_parameters` bargain is the whole family's, and a new
	member of it that did not call it would be the defect the family was
	named for."""
	schema = tmp_path / "arg.situ"
	schema.write_text(
		"endian big;\n\nstruct s {\n\tparameter u8 block [stream];\n"
		"\tu8 body[block];\n}\n", encoding="ascii")
	vectors = tmp_path / "arg.vectors"
	vectors.write_text("s one 00\n", encoding="ascii")

	assert main(["gen-tests", str(schema), str(vectors), "--target", "rust",
	             "--out", str(tmp_path)]) != 0
	assert not (tmp_path / "arg_vectors.rs").exists()


def test_gen_tests_refuses_a_schema_that_takes_an_argument(
	tmp_path: Path, capsys: pytest.CaptureFixture[str],
) -> None:
	"""The fifth generator in the `refuse_parameters` family, which was the
	one not calling it.

	`codegen/__init__.py` says what that family is: the generators that
	emit a SECOND artifact over a schema and build calls of their own.
	`c/fuzz.py`, `c/tamper.py` and `c/checks.py` all call it; `c/vectors.py`
	did not, so a vectors file over a struct with a `parameter` produced C
	that cannot be compiled --

	    assert_int_equal(situ_s_validate(view), SITU_OK);
	    situ_s_blk_set(&msg, view, situ_s_blk_get(view));

	    error: too few arguments to function 'situ_s_validate'

	-- `validate` taking the argument tail, and `_get`/`_set` being
	accessors the backend deliberately does not emit for a parameter, since
	it occupies no bytes and they would read the member after it.

	Invisible until now because no `.vectors` file in the tree sits beside a
	schema that declares one: `test/schema/edges.situ` has the only
	`parameter` and has no vectors.
	"""
	schema = tmp_path / "takes.situ"
	schema.write_text("endian little;\n"
	                  "struct s { parameter u8 blk [stream];\n"
	                  "\tu8 payload[blk];\n"
	                  "\tu16 checksum; }\n", encoding="ascii")
	vectors = tmp_path / "takes.vectors"
	vectors.write_text("s one 02 11 22 33 44\n", encoding="ascii")

	assert main(["gen-tests", str(schema), str(vectors),
	             "--out", str(tmp_path)]) == 1

	said = capsys.readouterr().err
	assert "parameter blk" in said
	assert "decision 0050" in said
	assert not (tmp_path / "takes_vectors.c").exists(), (
		"the refusal must come before anything is written")


def test_gen_tests_still_writes_a_suite_for_a_schema_without_one(
	tmp_path: Path, capsys: pytest.CaptureFixture[str],
) -> None:
	"""The control for the refusal above, which would otherwise pass just as
	happily if `gen-tests` refused everything."""
	vectors = str(Path(HEADER).with_suffix(".vectors"))
	assert main(["gen-tests", HEADER, vectors, "--out", str(tmp_path)]) == 0
	assert (tmp_path / "header_vectors.c").exists()
	assert "4 vectors" in capsys.readouterr().err


def test_gen_tests_reports_a_stale_vector(
	tmp_path: Path, capsys: pytest.CaptureFixture[str],
) -> None:
	bad = tmp_path / "bad.vectors"
	bad.write_text("header short 01 02\n", encoding="ascii")

	assert main(["gen-tests", HEADER, str(bad), "--out", str(tmp_path)]) == 1
	assert "is 2 bytes, but `header` is 9" in capsys.readouterr().err


def test_build_writes_the_generated_pair(
	tmp_path: Path, capsys: pytest.CaptureFixture[str],
) -> None:
	assert main(["build", HEADER, "--out", str(tmp_path)]) == 0

	header = (tmp_path / "header.h").read_text(encoding="ascii")
	source = (tmp_path / "header.c").read_text(encoding="ascii")
	assert "#define SITU_HEADER_SIZE_FIXED 9u" in header
	assert '#include "header.h"' in source
	assert "wrote" in capsys.readouterr().err


# -- `--define`, decision 0050 ----------------------------------------------

DEFINED = """target buffer;
endian big;

const block = 4096;

struct volume {
	u32  magic;
	u8   payload[block];
	u16  trailer;
}
"""


def _defined(tmp_path: Path) -> str:
	path = tmp_path / "blocks.situ"
	path.write_text(DEFINED, encoding="ascii")
	return str(path)


def test_a_define_moves_the_layout(tmp_path: Path,
		capsys: pytest.CaptureFixture[str]) -> None:
	"""The cheap half of 0050: a deployment constant fixed before the code is
	generated. `const` has parsed and scoped since the beginning with no way
	to set one from outside, so even this case had no spelling.

	The layout is as static afterwards as it was before -- `trailer` keeps an
	absolute offset either way, and only the number moves. That is what makes
	this the half with no lattice change behind it.
	"""
	schema = _defined(tmp_path)

	assert main(["map", schema]) == 0
	assert "AbsoluteStatic(0x1004)" in capsys.readouterr().out

	assert main(["map", "--define", "block=8192", schema]) == 0
	assert "AbsoluteStatic(0x2004)" in capsys.readouterr().out


def test_a_define_reaches_the_generated_code(tmp_path: Path) -> None:
	"""Not only the map. Every command re-parses its source -- `build` alone
	does it several times, for the backends and the relation and frame
	layers -- so this is applied to the SOURCE, by splicing at the const
	value's own span. A tree rewritten once would have been thrown away by
	the next `parse(source)`, leaving a resolved schema and a generated
	module that disagree about a constant.
	"""
	schema = _defined(tmp_path)
	out    = tmp_path / "out"
	out.mkdir()

	assert main(["build", "--target", "c", "--define", "block=64",
	             "--out", str(out), schema]) == 0
	header = (out / "blocks.h").read_text(encoding="ascii")
	assert "#define SITU_VOLUME_SIZE_FIXED 70u" in header	# 4 + 64 + 2


def test_a_define_naming_no_const_is_refused(tmp_path: Path) -> None:
	"""Refused rather than ignored. A define nobody reads is a deployment
	that thinks it configured something, and the message lists what the
	schema does declare so the typo is visible."""
	with pytest.raises(SystemExit) as caught:
		main(["map", "--define", "nosuch=1", _defined(tmp_path)])
	assert "declares no `const` by that name" in str(caught.value)
	assert "it declares: block" in str(caught.value)


def test_a_define_that_is_not_a_number_is_refused(tmp_path: Path) -> None:
	with pytest.raises(SystemExit) as caught:
		main(["map", "--define", "block=wibble", _defined(tmp_path)])
	assert "not an integer literal" in str(caught.value)


def test_a_define_without_a_value_is_refused(tmp_path: Path) -> None:
	with pytest.raises(SystemExit) as caught:
		main(["map", "--define", "block", _defined(tmp_path)])
	assert "wants `name=value`" in str(caught.value)


def test_a_define_takes_any_integer_spelling(tmp_path: Path,
		capsys: pytest.CaptureFixture[str]) -> None:
	"""`0x1000` is 4096, which is what `int(text, 0)` buys and what a
	deployment constant is as likely to be written as."""
	assert main(["map", "--define", "block=0x1000", _defined(tmp_path)]) == 0
	assert "AbsoluteStatic(0x1004)" in capsys.readouterr().out


def test_every_command_that_reads_a_schema_takes_a_define() -> None:
	"""The quantifier, derived rather than listed.

	A flag that half the commands honour is worse than one none of them do:
	`situc map` and `situc build` disagreeing about a constant would put a
	committed artifact out of step with the code generated beside it, and
	nothing would say why. So the population is every subparser with a
	`schema` positional, taken from the parser itself -- a command added
	later joins it without anybody remembering.
	"""
	parser  = build_parser()
	actions = [action for action in parser._actions
	           if isinstance(action, argparse._SubParsersAction)]
	assert actions, "the parser grew no subcommands"

	wanted  = {}
	for name, sub in actions[0].choices.items():
		options = {opt for action in sub._actions for opt in action.option_strings}
		takes   = any(action.dest == "schema" and not action.option_strings
		              for action in sub._actions)
		if takes:
			wanted[name] = "--define" in options

	assert wanted, "no subcommand takes a schema, so this checked nothing"
	missing = sorted(name for name, has in wanted.items() if not has)
	assert not missing, (
		f"{len(wanted)} command(s) read a schema and these do not take "
		f"`--define`: {missing}")


def test_map_command_emits_the_map(capsys: pytest.CaptureFixture[str]) -> None:
	assert main(["map", HEADER]) == 0
	assert capsys.readouterr().out.startswith("# situ capability map")


def test_map_summary_format(capsys: pytest.CaptureFixture[str]) -> None:
	assert main(["map", "--format=summary", HEADER]) == 0
	assert "header: 9 bytes" in capsys.readouterr().out


def test_unknown_command_is_an_argparse_error() -> None:
	with pytest.raises(SystemExit):
		main(["nonsense", HEADER])


# -- the advisor (phase 9) --------------------------------------------------


BADLY_ORDERED = ("endian big;\n"
	"struct bad { u16 n [max = 8]; u8 opts[n]; u32 seq; }\n")


def test_advise_prints_ranked_suggestions(
	tmp_path: Path, capsys: pytest.CaptureFixture[str],
) -> None:
	schema = tmp_path / "bad.situ"
	schema.write_text(BADLY_ORDERED, encoding="ascii")

	assert main(["advise", str(schema)]) == 0

	out = capsys.readouterr().out
	assert "highest-yield class first" in out
	assert "bad.opts: move this variable-length member after the fixed ones" in out
	assert "cost: nothing" in out


def test_the_readme_advise_sample_is_what_the_advisor_prints(
	capsys: pytest.CaptureFixture[str],
) -> None:
	"""The README shows `advise` output. It was hand-maintained, and drifted
	three ways at once: the heading it quoted no longer existed, the cost line
	still read "and every deployed peer" from before that caveat was moved
	after "but", and the yield still read "1 member return ... their
	accessors" from before the verb agreed.

	Every one was a change to the advisor that nobody carried into the
	document, and nothing could have said so: the sample is program output
	pasted into prose, which is a copy that cannot be told from a current one
	by reading it. `test_examples` already holds the README's *counts* to what
	the tree contains, on the same ground.

	Compared with whitespace flattened, since the README wraps the cost line
	to fit its column and the terminal does not.
	"""
	assert main(["advise", str(ROOT / "example/http/http.situ")]) == 0
	printed = capsys.readouterr().out

	readme = (ROOT / "README.md").read_text(encoding="ascii").splitlines()
	start  = next(i for i, line in enumerate(readme)
	              if " suggestion(s), highest-yield class first." in line)
	end    = next(i for i, line in enumerate(readme[start:], start)
	              if line.startswith("```"))

	def flat(text: str) -> str:
		return " ".join(text.split())

	assert flat(printed).startswith(flat("\n".join(readme[start:end]))), (
		"the README's advise sample is not what the advisor prints")


#: A README block quoting a tool's output: the argv that produces it, the
#: exact line it opens with, and whether its lines can be matched one for
#: one. `explain`'s cannot -- its blame text runs past the page and the
#: README hard-wraps it -- so that one is held to containment, which cannot
#: see an omitted line. The two that are lists are held line for line, which
#: can, and that is where an omission would matter.
QUOTED_OUTPUT = [
	(["explain", "example/http/http.situ", "request_line.version"],
	 "$ situc explain example/http/http.situ request_line.version", False),
	# A prefix, not the whole line: the rest of it is what the check is for.
	(["map", "example/udp/udp.situ"], "struct udp_header size=", True),
	(["doc", "example/udp/udp.situ"],
	 "struct udp_header", True),
]


def readme_block(first: str) -> list[str]:
	"""The fenced block opened by `first`: that line exactly, or, where no
	block opens with exactly it, the one block that opens with it as a
	prefix.

	Both, because neither alone works. `struct udp_header` opens two blocks
	-- the capability map and the `doc` diagram -- so a prefix match takes
	whichever comes first; and an exact anchor is a *copy of the line it is
	checking*, so changing that line breaks the anchor instead of reporting
	the drift. It did: the map's struct line grew its size range and this
	stopped finding the block rather than saying the sample was stale.

	Exact wins where it matches, which is what keeps `struct udp_header`
	pointing at the shorter of the two.
	"""
	lines = (ROOT / "README.md").read_text(encoding="ascii").splitlines()
	opens = [i for i, line in enumerate(lines)
	         if i and lines[i - 1].startswith("```")]

	start = [i for i in opens if lines[i] == first]
	if not start:
		start = [i for i in opens if lines[i].startswith(first)]
	assert len(start) == 1, (
		f"{len(start)} README blocks open with {first!r}; the anchor has to "
		f"name exactly one")

	end = next(i for i, line in enumerate(lines[start[0]:], start[0])
	           if line.startswith("```"))
	return lines[start[0]:end]


def flat(text: str) -> str:
	"""Whitespace collapsed, and a table rule reduced to a token.

	The README narrows its columns to fit the page, so the same row carries
	different padding and the `doc` table's rule is twenty dashes where the
	tool prints forty. Neither is content. What the columns hold is, and
	that is compared as it stands.
	"""
	return re.sub(r"-{3,}", "---", " ".join(text.split()))


@pytest.mark.parametrize("argv,first,line_for_line", QUOTED_OUTPUT,
                         ids=[argv[0] for argv, _, _ in QUOTED_OUTPUT])
def test_a_quoted_output_block_is_what_the_tool_prints(
	argv: list[str], first: str, line_for_line: bool,
	capsys: pytest.CaptureFixture[str],
) -> None:
	"""What a README block shows has to be what the tool prints, and what it
	leaves out has to say so.

	These are program output pasted into prose, and a stale copy cannot be
	told from a current one by reading it -- 26.166, where the `advise`
	sample had drifted three ways at once. Two more had, in the other
	direction: they elided without marking it. The capability map's struct
	line dropped `mutate`, `atomic` and `auth` while the field lines under
	it marked their own cut with `...`, and the `doc` field table dropped
	`destination_port`, which the diagram directly above it draws.

	An unmarked cut is the worse of the two, because a reader takes a
	complete-looking line for a complete one. So the two marks mean two
	different things and are checked differently:

	    `...` alone on a line   lines are omitted here
	    a trailing `..`         this line is cut short, and the next line
	                            shown is the next line printed

	The first version of this test flattened the block and looked for each
	piece in order, which passes a block with a row deleted: containment
	cannot see an absence. Found by sabotage -- deleting `destination_port`
	again left it green -- which is the whole reason the marks are now told
	apart.
	"""
	assert main(argv) == 0
	printed = [flat(line) for line in capsys.readouterr().out.splitlines()]
	printed = [line for line in printed if line]

	shown = [line for line in readme_block(first) if not line.startswith("$ ")]

	if not line_for_line:
		joined, at = " ".join(printed), 0
		for chunk in " \n".join(shown).split("..."):
			text = flat(chunk)
			if not text:
				continue
			found = joined.find(text, at)
			assert found >= 0, f"{argv[0]} does not print:\n{text}"
			at = found + len(text)
		return

	# Line for line, from where the block starts in the real output. The
	# opening line may itself be cut, so it is located by the same rule.
	head  = flat(shown[0])
	head  = head.rstrip(".").rstrip() if head.endswith("..") else head
	start = [i for i, line in enumerate(printed) if line.startswith(head)]
	assert start, f"{argv[0]} prints no line opening the README's block: {head}"
	at    = start[0]
	skip = False
	for line in shown:
		text = flat(line)
		if not text:
			continue
		if text == "...":
			skip = True
			continue

		# A cut is spelled with two dots or three; strip whichever, and do
		# not mistake a sentence's full stop for one.
		cut  = text.endswith("..")
		want = text.rstrip(".").rstrip() if cut else text
		while skip and at < len(printed) and not printed[at].startswith(want):
			at += 1
		skip = False

		assert at < len(printed), f"{argv[0]} stops before the README does: {want}"
		got = printed[at]
		assert got.startswith(want) if cut else got == want, (
			f"the README shows a line {argv[0]} does not print here.\n"
			f"  README: {text}\n  {argv[0]:<7}: {got}\n"
			f"mark an omission with `...` on its own line, and a cut line "
			f"with a trailing `..`")
		at += 1


def test_advise_never_fails_the_build(
	tmp_path: Path, capsys: pytest.CaptureFixture[str],
) -> None:
	"""A suggestion is advice about a design, not a verdict on one.

	A build that failed on advice would teach people to stop reading it.
	"""
	schema = tmp_path / "bad.situ"
	schema.write_text(BADLY_ORDERED, encoding="ascii")

	assert main(["advise", str(schema)]) == 0
	capsys.readouterr()


def test_advise_emits_json(
	tmp_path: Path, capsys: pytest.CaptureFixture[str],
) -> None:
	schema = tmp_path / "bad.situ"
	schema.write_text(BADLY_ORDERED, encoding="ascii")

	assert main(["advise", str(schema), "--format=json"]) == 0

	payload = json.loads(capsys.readouterr().out)
	first   = payload["suggestions"][0]
	assert first["rule"] == "move-dynamic-to-tail"
	assert first["cost"]["worst"] == 0


def test_advise_says_so_when_there_is_nothing_to_say(
	tmp_path: Path, capsys: pytest.CaptureFixture[str],
) -> None:
	schema = tmp_path / "fine.situ"
	schema.write_text("endian big;\nstruct fine { u32 a; u16 b; }\n", encoding="ascii")

	assert main(["advise", str(schema)]) == 0
	assert "No suggestions" in capsys.readouterr().out


# -- map --check (section 18.1) ---------------------------------------------


def _with_map(tmp_path: Path, body: str) -> Path:
	schema = tmp_path / "s.situ"
	schema.write_text(body, encoding="ascii")
	main(["map", str(schema)])
	return schema


def test_map_check_passes_on_a_current_map(
	tmp_path: Path, capsys: pytest.CaptureFixture[str],
) -> None:
	schema = _with_map(tmp_path, "endian big;\nstruct s { u32 a; }\n")
	(tmp_path / "s.situ.map").write_text(capsys.readouterr().out, encoding="ascii")

	assert main(["map", str(schema), "--check"]) == 0
	assert "is current" in capsys.readouterr().err


def test_map_check_fails_on_an_uncommitted_capability_change(
	tmp_path: Path, capsys: pytest.CaptureFixture[str],
) -> None:
	"""The point of committing the map: a regression is a reviewable diff at
	the moment of editing rather than a surprise months later."""
	schema = _with_map(tmp_path, "endian big;\nstruct s { u32 a; }\n")
	(tmp_path / "s.situ.map").write_text(capsys.readouterr().out, encoding="ascii")

	schema.write_text("endian big;\nstruct s { u32 a; u16 b; }\n", encoding="ascii")

	assert main(["map", str(schema), "--check"]) == 1

	captured = capsys.readouterr()
	assert "the capability map of s.situ has changed" in captured.err
	assert "+  s.b " in captured.out or "+  s.b" in captured.out


def test_map_check_says_what_to_do_when_no_map_is_committed(
	tmp_path: Path, capsys: pytest.CaptureFixture[str],
) -> None:
	schema = tmp_path / "s.situ"
	schema.write_text("endian big;\nstruct s { u32 a; }\n", encoding="ascii")

	assert main(["map", str(schema), "--check"]) == 1
	assert "no committed map" in capsys.readouterr().err


# -- diff (section 18.3) ----------------------------------------------------


def test_diff_exits_non_zero_on_a_regression(
	tmp_path: Path, capsys: pytest.CaptureFixture[str],
) -> None:
	old = tmp_path / "old.situ"
	new = tmp_path / "new.situ"
	old.write_text("endian big;\nstruct r { u16 n [max = 8]; u8 body[8]; }\n",
	               encoding="ascii")
	new.write_text("endian big;\nstruct r { u16 n [max = 8]; u8 body[n]; }\n",
	               encoding="ascii")

	assert main(["diff", str(old), str(new)]) == 1
	assert "mutate InPlaceFixed -> Shifting" in capsys.readouterr().out


def test_diff_exits_zero_when_nothing_regressed(
	tmp_path: Path, capsys: pytest.CaptureFixture[str],
) -> None:
	old = tmp_path / "old.situ"
	new = tmp_path / "new.situ"
	old.write_text("endian big;\nstruct r { u32 a; }\n", encoding="ascii")
	new.write_text("endian big;\nstruct r { u32 a; u32 b; }\n", encoding="ascii")

	assert main(["diff", str(old), str(new)]) == 0
	capsys.readouterr()


def test_diff_describes_a_revision_whose_budget_is_blown(
	tmp_path: Path, capsys: pytest.CaptureFixture[str],
) -> None:
	"""Requirements are not discharged for a diff.

	A revision that broke its budget is exactly the one worth diffing, and
	refusing to describe it would withhold the explanation when it is wanted.
	"""
	old = tmp_path / "old.situ"
	new = tmp_path / "new.situ"
	old.write_text("endian big;\nstruct r { u32 a; }\nrequire size(r) == 4;\n",
	               encoding="ascii")
	new.write_text("endian big;\nstruct r { u32 a; u16 b; }\nrequire size(r) == 4;\n",
	               encoding="ascii")

	assert main(["diff", str(old), str(new)]) == 0
	assert "+ r.b" in capsys.readouterr().out


def test_doc_writes_a_file(tmp_path: Path) -> None:
	"""`--out` names a directory; the format decides the suffix."""
	schema = ROOT / "example" / "udp" / "udp.situ"

	assert main(["doc", str(schema), "--out", str(tmp_path)]) == 0
	assert (tmp_path / "udp.txt").read_text(encoding="ascii").count("+-+-+") > 0

	assert main(["doc", str(schema), "--out", str(tmp_path),
	             "--format", "markdown"]) == 0
	assert (tmp_path / "udp.md").read_text(encoding="ascii").startswith("# udp.situ")


def test_every_planned_command_has_landed() -> None:
	"""Section 21 named the CLI surface up front. Nothing on it is pending."""
	from situc.cli import FUTURE_COMMANDS

	assert FUTURE_COMMANDS == {}


def test_gen_dissector_writes_lua(tmp_path: Path) -> None:
	schema = ROOT / "example" / "udp" / "udp.situ"

	assert main(["gen-dissector", str(schema), "--out", str(tmp_path)]) == 0
	lua = (tmp_path / "udp.lua").read_text(encoding="ascii")

	assert 'Proto("situ_udp_udp_header"' in lua
	assert "ProtoField.uint16" in lua


# -- the CLI section of the specification (21) ------------------------------

SPEC = ROOT / "project.md"


def spec_block() -> str:
	text = SPEC.read_text(encoding="utf-8")
	section = text[text.index("## 21. CLI surface"):text.index("## 22.")]
	# From after the opening fence to the closing one. Searching from index 4
	# found the opening fence again, and the block came out empty -- a test
	# that compared nothing to everything and failed for the right reason by
	# luck rather than by design.
	start = section.index("```") + 3
	return section[start:section.index("```", start)]


def test_the_readme_lists_every_requirement_predicate() -> None:
	"""A table of the language's vocabulary, held to the vocabulary.

	The README's predicate table is generated prose: it says what each
	`require` demands and which axis it reads, and nothing stopped a
	predicate arriving without a row. That is the shape 26.166 found in the
	`advise` sample and 26.172 in the `map` block -- a stale copy of
	program-derived content cannot be told from a current one by reading it.

	Names and axes rather than the summaries. The summaries are one wording
	of the same fact and the README is free to wrap them; which predicates
	exist, and which axis each reads, is not free.
	"""
	from situc.requirements import DEFERRED_PREDICATES, PREDICATES

	readme = (ROOT / "README.md").read_text(encoding="ascii")

	for name, predicate in PREDICATES.items():
		row = f"| `{name}` | {predicate.axis.value} |"
		assert row in readme, f"the README's predicate table has no row for {name}"

	for name in DEFERRED_PREDICATES:
		assert f"| `{name}` |" in readme, \
			f"the README does not say {name} is undecided by this build"


def test_the_readme_lists_every_placed_attribute() -> None:
	"""The same, for the attribute vocabulary.

	`PLACED_ATTRS` is the one source of truth for what may appear in
	brackets, kept that way so a name moving out of `UNPLACED_ATTRS` fails a
	test rather than opening a silent gap. The README documents that
	vocabulary, and six of it were missing when this was written.

	Containment, not a table: some attributes are named in prose and some in
	a table, and which is right depends on the attribute rather than on a
	rule worth enforcing. What must not happen is one going unmentioned.
	"""
	from situc.wellformed import PLACED_ATTRS

	readme  = (ROOT / "README.md").read_text(encoding="ascii")
	missing = sorted(name for name in PLACED_ATTRS if name not in readme)

	assert not missing, f"the README does not mention {', '.join(missing)}"


def test_the_cli_section_lists_every_command() -> None:
	"""Section 21 is what a reader types from, and it had drifted: it named a
	`--strict` that never existed and called three per-subcommand flags
	global. The 11.3 table had drifted the same way for the same reason --
	nothing was checking."""
	listed = {line.split()[1] for line in spec_block().splitlines()
	          if line.startswith("situc ") and len(line.split()) > 1}

	actions = [action for action in build_parser()._actions
	           if isinstance(action, argparse._SubParsersAction)]
	assert actions, "the parser has subcommands"

	assert listed == set(actions[0].choices)


def test_the_version_names_the_copyright_holder(
	capsys: pytest.CaptureFixture[str],
) -> None:
	"""`harmonization.md`: every private project names the holder in its
	`--version`, its About window, and its README. situ has two of the three.

	On two lines, which needed a custom action: argparse's own `version`
	action hands the string to `HelpFormatter`, which wraps it and folds
	whitespace, so `situc 1.0\nCopyright ...` printed as one line with a
	space. It looked close enough to pass a glance.

	Attribution rather than licensing: this test keeps the *name* present.
	The licence is in LICENSE and LICENSE-EXCEPTION.
	"""
	with pytest.raises(SystemExit) as exit_:
		main(["--version"])
	assert exit_.value.code == 0

	printed = capsys.readouterr().out.splitlines()
	assert printed[0] == f"situc {situc.__version__}", printed
	assert printed[1] == COPYRIGHT, printed
	assert "Nabeel Sowan <nabeel@vibes.se>" in COPYRIGHT

	# The README is the other surface, and the same line.
	readme = (Path(__file__).resolve().parents[2] / "README.md").read_text(
		encoding="utf-8")
	assert COPYRIGHT in readme, "the README does not name the holder"


def test_print_std_dir_names_a_directory_that_is_there(
	capsys: pytest.CaptureFixture[str],
) -> None:
	"""`import std "..."` is the answer inside a schema; this is the answer
	outside one, for a Makefile that wants to depend on a shipped schema or
	hand it to a tool that is not situc.

	It asserts the directory exists and holds a schema, not just that a line
	was printed: a path that is wrong prints exactly as readily as one that
	is right, and a shell would use either.
	"""
	with pytest.raises(SystemExit) as exit_:
		main(["--print-std-dir"])
	assert exit_.value.code == 0

	printed = capsys.readouterr().out.splitlines()
	assert len(printed) == 1, printed
	root = Path(printed[0])
	assert root.is_dir(), root
	# The root HOLDS the schema directories rather than being one, so that an
	# installed prefix mirrors the source tree entry for entry. Asserted
	# through a file the mirror must contain, not through a glob of the root
	# itself -- which finds nothing here and would have passed silently if
	# the root ever moved somewhere empty.
	assert (root / "std" / "kernels.situ").is_file(), root
	assert (root / "example").is_dir(), root


def test_it_names_only_the_flags_that_are_global() -> None:
	"""`--out` and `--target` read like global options and are not; a reader
	who believes the old line writes `situc --target=rust build` and gets a
	usage error.

	`--version` is global and is listed, because a packaged tool that cannot
	say which version it is cannot be evaluated. So is `--print-std-dir`,
	which answers outside a schema what `import std "..."` answers inside
	one -- and this assertion is what caught it arriving without the section
	being updated, which is the population rule working: a set stated in one
	place and walked from another cannot grow on one side."""
	globals_ = {option
	            for action in build_parser()._actions
	            for option in action.option_strings
	            if option.startswith("--")}
	text = SPEC.read_text(encoding="utf-8")
	section = text[text.index("## 21. CLI surface"):text.index("## 22.")]
	# Anchored on the word rather than the count, which changes: "Two global
	# flags" became "Three" when `--print-std-dir` arrived, and the test then
	# failed on a `ValueError` from this line rather than on its assertion --
	# a true failure reported through the wrong half of itself.
	claimed = section[section.index("global flags"):]

	# `--help` is argparse's, not situ's, and the section does not list it.
	assert globals_ - {"--help"} == {"--diagnostics", "--version",
	                                 "--print-std-dir", "--log-level"}
	assert "--diagnostics" in claimed
	assert "--log-level" in claimed
	assert "--version" in claimed
	assert "--print-std-dir" in claimed
	for local in ("--out", "--target", "--prefix"):
		assert f"`{local}" in claimed or f"`{local}=" in claimed


# -- every subcommand, over every schema (26.35) ----------------------------

#: The subcommands that take a schema and produce a document. Split from the
#: ones below only by whether they write into a directory.
READS  = ("map", "advise", "wire", "doc", "dump-ast")
WRITES = ("gen-fuzz", "gen-checks", "gen-dissector", "gen-derived",
	"gen-codec-tests", "build", "gen-tamper")

#: `pack` alone means a *file* by `--out`, where the eight above mean a
#: directory. Adding it to `WRITES` failed on every schema with
#: `IsADirectoryError`, which is how the difference was found: one flag
#: spelled the same way in nine subcommands and meaning two things.
WRITES_A_FILE = ("pack",)

#: Subcommands this sweep cannot drive from a schema alone, and what each
#: needs instead. Named rather than absent, because the list above claimed
#: "every subcommand" while covering ten of the parser's nineteen -- and
#: three of the nine it left out took a schema and nothing else.
#:
#: `build` was one of them. It is the primary surface of the whole compiler,
#: and the sweep written to stop a subcommand going unexercised had never run
#: it. `pack` and `gen-tamper` were the other two.
#:
#: Their absence cost nothing measurable: all three run clean over every
#: schema in the tree, and `build` does so on all four targets. That is the
#: point rather than a reprieve -- nothing here knew that, and the test whose
#: name says otherwise was the reason nobody looked.
NEEDS_MORE_THAN_A_SCHEMA = {
	"gen-tests":    "takes a vectors file as well as a schema",
	"verify":       "takes a vectors file as well as a schema",
	"explain":      "takes a path expression as well as a schema",
	"diff":         "takes two schemas, an old and a new",
	"import-proto": "takes a `.proto`, which is not a schema",
	"import-svd":   "takes an SVD file, which is not a schema; "
	                "test_an_svd_file_imports_as_registers runs it",
	"import-ksy":   "takes a Kaitai `.ksy`, which is not a schema; "
	                "test_a_kaitai_struct_description_imports runs it",
	"gen-svd":      "describes registers, which most corpus schemas have "
	                "none of, and an SVD with no peripheral is not one; "
	                "test_an_svd_file_imports_as_registers runs it",
	"lsp":          "takes no schema: it serves a protocol on stdin",
	"identify":     "takes its schemas by `-s`, and the files it judges; "
	                "test_a_format_says_how_it_is_recognised runs it",
}


def test_a_short_out_flag_marks_a_file() -> None:
	"""`--out` means a directory in nine subcommands and a file in three.

	Section 21 said `--out=DIR` flatly, and it is how adding `pack` to the
	sweep above failed on all 37 schemas with `IsADirectoryError`: one flag,
	spelled the same everywhere, meaning two things and documented as one.

	The parser already told them apart and nobody had noticed. `pack` and
	`import-proto` each produce a single artifact rather than a set, and they
	are exactly the two that also accept `-o` (and `import-svd`, 26.1266,
	the third, and `import-ksy`, 26.1320). Asserting the correlation is
	what turns an accident into a convention: a subcommand that starts
	writing a file without offering `-o`, or offers `-o` while writing into a
	directory, fails here rather than surprising somebody at a prompt.
	"""
	actions = [action for action in build_parser()._actions
	           if isinstance(action, argparse._SubParsersAction)]
	assert actions, "the parser has subcommands"

	short: set[str] = set()
	takes_out: set[str] = set()
	for name, parser in actions[0].choices.items():
		for action in parser._actions:
			if "--out" not in action.option_strings:
				continue
			takes_out.add(name)
			if "-o" in action.option_strings:
				short.add(name)

	assert takes_out, "no subcommand takes --out, so this checks nothing"
	assert short == set(WRITES_A_FILE) | {"import-proto", "import-svd",
	                                      "import-ksy"}, (
		f"`-o` is offered by {sorted(short)}; the subcommands that write a "
		f"single file are `pack` and the three importers. One has "
		f"moved, and section 21 describes the pairing")


def test_every_subcommand_is_swept_or_excused() -> None:
	"""The sweep's population comes from the parser, not from this file.

	`READS + WRITES` was ten names typed here, under a test called
	`test_every_subcommand_runs_on_every_schema`. The parser has nineteen.
	Three of the nine missing needed only a schema and were simply absent,
	`build` among them.

	A twentieth subcommand now fails here until it is swept or excused, which
	is the property the name was already claiming.
	"""
	actions = [action for action in build_parser()._actions
	           if isinstance(action, argparse._SubParsersAction)]
	assert actions, "the parser has subcommands"
	available = set(actions[0].choices)

	classified = (set(READS) | set(WRITES) | set(WRITES_A_FILE)
	              | set(NEEDS_MORE_THAN_A_SCHEMA))
	assert classified == available, (
		f"unclassified: {sorted(available - classified)}; "
		f"named but absent from the parser: {sorted(classified - available)}")


@pytest.mark.parametrize("schema", ALL_SCHEMAS, ids=ids(ALL_SCHEMAS))
@pytest.mark.parametrize("command", READS + WRITES + WRITES_A_FILE)
def test_every_subcommand_runs_on_every_schema(
		command: str, schema: Path, tmp_path: Path) -> None:
	"""A subcommand is a product surface, and a schema is what it is for.
	Every pair had been exercised by *some* test on *some* schema, which is
	not the same claim.

	It found `situc dump-ast` dying with a Python traceback -- `TypeError:
	cannot dump Invariant` -- on any schema carrying an invariant.
	`test/schema/edges.situ` has carried one since invariants landed, and
	the phase 1 deliverable had never been pointed at it (26.35).

	This asks only that the command succeeds. What each one *says* is the
	business of the tests above; a crash is the failure that makes those
	moot.
	"""
	argv = [command, str(schema)]
	if command in WRITES:
		argv += ["--out", str(tmp_path)]
	elif command in WRITES_A_FILE:
		argv += ["--out", str(tmp_path / "packed.bin")]

	assert main(argv) == 0


#: A relation that is validated, carried in the committed contract, and
#: generates nothing: two arrays ordered with `>=`, where a key answers only
#: equality. This is the shape `suggestion/fuzznet.md` walked into twice.
UNGENERATED = """target buffer;
endian big;

struct msg {
	u8  tag[8];
	u16 seq;
}

relation answers(query: msg, reply: msg) {
	must reply.tag >= query.tag;
}
"""


def test_map_and_build_agree_about_a_schema_being_valid(tmp_path: Path) -> None:
	"""They did not, and the map is the artefact review reads.

	`u16 signature [must_eq = "BM"]` exited 0 from `situc map` and 1 from
	`situc build`. `layout.constrain` evaluates an attribute's value and
	swallows `SituError` -- right for a value that is not a compile-time
	constant, since `[max = n]` naming a sibling is read elsewhere, and
	wrong for a string, of which no reading is an integer. So the map was
	produced with the constraint silently dropped, and `situc map --check`
	would have passed a schema that cannot be built (26.233).

	Asserted as *agreement* rather than as one refusal, because either
	command alone can be right while the pair is not -- which is the state
	this was in.
	"""
	schema = tmp_path / "m.situ"
	schema.write_text(
		"target buffer;\nendian little;\nbit_order msb_first;\n\n"
		'struct h { u16 signature [must_eq = "BM"]; u8 rest[2]; }\n',
		encoding="ascii")

	assert main(["map", str(schema)]) != 0
	assert main(["build", str(schema), "--target", "c",
	             "--out", str(tmp_path / "out")]) != 0

	# And a number is accepted by both, so the refusal is about the text.
	schema.write_text(
		"target buffer;\nendian little;\nbit_order msb_first;\n\n"
		"struct h { u16 signature [must_eq = 0x4D42]; u8 rest[2]; }\n",
		encoding="ascii")

	assert main(["map", str(schema)]) == 0
	assert main(["build", str(schema), "--target", "c",
	             "--out", str(tmp_path / "out")]) == 0


#: A schema whose codec expands without a bound, which is 0031's case E: the
#: measure pass *is* the work, so rung 1 has nowhere to put the output.
#:
#: **No committed schema has one.** `layers.floor` returns "view" for every
#: one of the tree's schemas, so its `edit` branch, `allocating()` returning
#: non-empty, and `allocates()` answering True had never run -- and neither
#: had the refusal below, which is the gate that makes the ladder mean
#: anything (26.221).
ALLOCATING = """target buffer;
endian big;
bit_order msb_first;

codec squash {
	expansion = unbounded;
	granularity = stream;
	not seekable;
	invertible;
}

impl squash extern "my_squash";

struct payload {
	u8  n;
	coded body(squash) {
		u8 content[n];
	}
	u8  trailer;
}
"""


def test_the_lowest_rung_refuses_what_it_cannot_put_anywhere(
		tmp_path: Path) -> None:
	"""The ladder's one enforcement, produced for the first time.

	`--layer view` is rung 1 and emits no storage. A region behind a codec
	with unbounded expansion has an extent nothing knows until the transform
	has run, so rung 1 cannot hold the result -- which is the whole reason
	decision 0032 has a second rung.

	The diagnostic is asserted rather than only the exit, because this one
	had never been produced: it names the member, why the rung cannot take
	it, and which rung can. A refusal nobody has read is a sentence nobody
	has checked.
	"""
	schema = tmp_path / "a.situ"
	schema.write_text(ALLOCATING, encoding="ascii")

	with pytest.raises(SystemExit) as refused:
		main(["build", str(schema), "--target", "c", "--layer", "view",
		      "--out", str(tmp_path / "out")])

	said = str(refused.value)
	assert "--layer view cannot emit `payload.body`" in said
	assert "expands without a bound" in said
	assert "--layer edit" in said


def test_the_lowest_rung_refuses_such_a_region_inside_a_variant_arm(
		tmp_path: Path) -> None:
	"""The same refusal, reached through a `case` (26.434).

	`layers._walk` recursed on `members`, and `Variant` alone spells the
	field `arms`, so a region behind an unbounded codec was invisible when
	it sat in an arm. The consequence was not a wrong set but an accepted
	BUILD: the member form above was refused and this one emitted a rung-1
	description of a schema situ had itself decided rung 1 cannot express.

	Asserted at the CLI rather than only on `allocating()`, because a
	correct helper is not a working refusal -- what was broken here is
	whether the front door asks.
	"""
	schema = tmp_path / "a.situ"
	schema.write_text(ALLOCATING.replace(
		"\tcoded body(squash) {\n\t\tu8 content[n];\n\t}",
		"\tu8 pick;\n"
		"\tvariant held switch (pick) {\n"
		"\t\tcase 1:  coded body(squash) { u8 content[n]; }\n"
		"\t\tcase 2:  u8 fixed[3];\n"
		"\t\tdefault: error;\n"
		"\t}"), encoding="ascii")

	with pytest.raises(SystemExit) as refused:
		main(["build", str(schema), "--target", "c", "--layer", "view",
		      "--out", str(tmp_path / "out")])

	said = str(refused.value)
	assert "--layer view cannot emit `payload.body`" in said
	assert "--layer edit" in said


def test_the_rung_above_it_takes_the_same_schema(tmp_path: Path) -> None:
	"""The other half, without which the refusal could be unconditional.

	A gate that refused at every rung would pass the test above and be
	useless, which is 154's shape: two states rendered alike.
	"""
	schema = tmp_path / "a.situ"
	schema.write_text(ALLOCATING, encoding="ascii")
	out = tmp_path / "out"

	assert main(["build", str(schema), "--target", "c", "--layer", "edit",
	             "--out", str(out)]) == 0
	assert (out / "a.h").exists()


def test_the_floor_is_the_rung_the_schema_needs() -> None:
	"""`floor` and `allocating` themselves, since the CLI is one caller of
	three -- `capmap` prints the answer and `require no_alloc(X)` is
	discharged from it, and a wrong answer there is silent.

	`allocates` is asked about a member, its struct, and two paths that are
	neither. The prefix match answers the first two without the caller
	saying which it meant; `payload.bod` is what holds it to a *path* prefix
	rather than a string one, and it is the case that discriminates.
	Sabotaged: replacing `one == path or one.startswith(f"{path}.")` with a
	plain `one.startswith(path)` leaves `payload.trailer` answering
	correctly and only `payload.bod` goes wrong, so a test without it passes
	over the defect it was written for.
	"""
	schema = parse_text(ALLOCATING)

	assert layers.unbounded_codecs(schema) == {"squash"}
	assert layers.allocating(schema) == {"payload.body"}
	assert layers.floor(schema) == "edit"

	resolved = resolve(schema, solve(schema))
	assert layers.allocates(schema, resolved, "payload.body") == "payload.body"
	assert layers.allocates(schema, resolved, "payload") == "payload.body"
	assert layers.allocates(schema, resolved, "payload.trailer") is None
	assert layers.allocates(schema, resolved, "payload.bod") is None


def test_an_ungenerated_relation_is_a_notice_by_default(
		tmp_path: Path) -> None:
	"""The default does not move. Such a schema is not wrong -- refusing it
	would stop one that is otherwise fine -- so it stays a notice and a
	zero exit, which is what the asker explicitly did not want changed."""
	schema = tmp_path / "u.situ"
	schema.write_text(UNGENERATED, encoding="ascii")

	assert main(["build", str(schema), "--target", "c", "--layer", "relate",
	             "--out", str(tmp_path / "out")]) == 0


def test_refuse_ungenerated_fails_on_a_relation_that_emits_nothing(
		tmp_path: Path) -> None:
	"""And with the flag it is a failure, naming the relation.

	A declaration that is validated, appears in the contract and compiles to
	nothing leaves its only evidence on stdout during a build, which is how
	one consumer shipped past it twice.
	"""
	schema = tmp_path / "u.situ"
	schema.write_text(UNGENERATED, encoding="ascii")

	out = tmp_path / "out"
	with pytest.raises(SystemExit) as refused:
		main(["build", str(schema), "--target", "c", "--layer", "relate",
		      "--refuse-ungenerated", "--out", str(out)])

	assert "answers" in str(refused.value)
	assert "no predicate" in str(refused.value)
	# Nothing on disk: a build that is going to fail must not leave half an
	# answer behind for the next reader to trust.
	assert not out.exists() or not list(out.iterdir())


@pytest.mark.parametrize("schema", ["example/packet/packet.situ",
                                    "test/schema/edges.situ"])
def test_refuse_ungenerated_does_not_refuse_a_shape_that_has_no_owned_form(
		schema: str, tmp_path: Path) -> None:
	"""The discriminating case, and the one a naive flag gets wrong.

	`packet` reports one refusal and `edges` eight, all of them "no owned
	form for X" -- a fact about a shape the data decides, where the schema
	declared nothing that then vanished. Folding those into the flag would
	refuse two schemas that are entirely fine, so what it counts is
	relations only: no predicate, no conversation table, no driver.
	"""
	assert main(["build", str(ROOT / schema), "--target", "c",
	             "--layer", "drive", "--refuse-ungenerated",
	             "--out", str(tmp_path / "out")]) == 0


def test_a_file_that_is_not_text_is_said_to_be_so(tmp_path: Path) -> None:
	"""Handed a capture where a schema or a vectors file goes -- `verify`
	reads message bytes written as hex -- situc ended in a Python
	traceback, `UnicodeDecodeError`, with no word of its own."""
	capture = tmp_path / "capture.bin"
	capture.write_bytes(b"\x00\x00\x01\xa2\x03\x96")
	schema = tmp_path / "unit.situ"
	schema.write_text("target buffer;\nstruct s { u8 a; }\n", encoding="ascii")
	for argv in (["verify", str(schema), str(capture)],
	             ["build", "--target", "c", "--out", str(tmp_path),
	              str(capture)]):
		with pytest.raises(SystemExit) as raised:
			main(argv)
		assert "is not UTF-8 text: byte 0xa2 at offset 3" in str(
			raised.value.code), argv


def test_an_import_that_is_not_text_is_a_diagnostic(tmp_path: Path) -> None:
	from situc.cli import analyse
	from situc.diagnostics import SituError
	(tmp_path / "capture.bin").write_bytes(b"\x00\x00\x01\xa2")
	schema = tmp_path / "unit.situ"
	schema.write_text('target buffer;\nimport "capture.bin";\n'
	                  "struct s { u8 a; }\n", encoding="ascii")
	with pytest.raises(SituError) as raised:
		analyse(schema)
	assert "is not UTF-8 text" in raised.value.diagnostic.message


@pytest.mark.parametrize("command", ["wire", "map"])
def test_a_committed_file_situc_did_not_write_is_said_to_be_so(
		tmp_path: Path, command: str) -> None:
	"""A committed signature or map is ASCII situc wrote; one holding any
	other byte ended `--check` in a traceback."""
	schema = tmp_path / "unit.situ"
	schema.write_text("target buffer;\nstruct s { u8 a; }\n", encoding="ascii")
	(tmp_path / f"unit.situ.{command}").write_bytes(b"\xff\xfe")
	with pytest.raises(SystemExit) as raised:
		main([command, "--check", str(schema)])
	assert "is not what situc writes: byte 0xff at offset 0" in str(
		raised.value.code)


@pytest.mark.parametrize("target", ["python", "rust"])
@pytest.mark.parametrize("stem", ["my-proto", "while", "3com"])
def test_a_schema_no_module_can_be_named_after(tmp_path: Path, target: str,
		stem: str) -> None:
	"""A rung past the first imports the first by the file's name: refused
	in words, where Python's emitter raised a SyntaxError and Rust's wrote
	`crate::my-proto`. One file alone can be placed under any name."""
	schema = tmp_path / f"{stem}.situ"
	schema.write_text("target buffer;\nendian big;\nstruct s { u8 a; }\n",
	                  encoding="ascii")
	build = ["build", str(schema), "--target", target, "--out",
	         str(tmp_path / "out")]
	with pytest.raises(SystemExit) as refused:
		main([*build, "--layer", "edit"])
	assert "is no module's name" in str(refused.value)
	assert main(build) == 0


@pytest.mark.parametrize("said, meant", [
	(["decode", "p.situ", "capture.bin"], "`situ-edit SCHEMA FILE`"),
	(["p.situ"], "`situc map p.situ`"),
	(["check", "p.situ"], "`situc verify SCHEMA VECTORS`"),
	(["help"], "`situc --help`"),
])
def test_a_command_somebody_tries_first_is_answered(said: list[str],
		meant: str, capsys: pytest.CaptureFixture[str]) -> None:
	with pytest.raises(SystemExit) as left:
		main(said)
	assert left.value.code == 2
	assert meant in capsys.readouterr().err


def test_no_command_is_answered_as_if_it_were_none() -> None:
	"""One that exists is not among the guesses, now or later."""
	from situc.cli import MEANT
	usage = build_parser().format_help()
	named = usage[usage.index("{"):usage.index("}", usage.index("dump-ast"))]
	assert "gen-dissector" in named
	assert not set(MEANT) & set(named.strip("{").split(","))


def test_a_message_given_for_its_vectors_is_told_apart(tmp_path: Path,
		capsys: pytest.CaptureFixture[str]) -> None:
	schema = tmp_path / "p.situ"
	schema.write_text("target buffer;\nendian big;\nstruct p { u16 x; }\n")
	(tmp_path / "ok.bin").write_bytes(b"\x00\x01")
	assert main(["verify", str(schema), str(tmp_path / "ok.bin")]) != 0
	assert "`situ-edit SCHEMA FILE`" in capsys.readouterr().err
