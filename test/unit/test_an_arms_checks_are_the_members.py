"""26.1843: a check in an arm, or on a member behind one of no fixed size, is
the check a member at a fixed place gets, in the four languages and both
walkers.

A float's bounds compared its bits, Rust read a float in an arm by them, and
the digits and the reserved bytes an arm's length counts were asked by nobody.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import fourway								# noqa: E402

from situc.cli import analyse						# noqa: E402
from situc.diagnostics import SituError					# noqa: E402
from situc.pack import pack						# noqa: E402
from situc.parser import parse						# noqa: E402
from test_walker_c import VERDICT, _build_driver, c_verdict		# noqa: E402
from walker import report						# noqa: E402
from walker.image import load						# noqa: E402

pytestmark = pytest.mark.skipif(not fourway.COMPLETE,
                                reason="a backend is missing")


def arm(members: str) -> str:
	return ("u8 n; u8 k[n]; u8 o; variant v switch (o) { "
	        f"{members} default: u8 g; }} u8 z;")


#: The members of `r`, and each message with its verdict: 0 OK, 1 out of the
#: frame, 2 refused.
CASES: dict[str, tuple[str, list[tuple[str, int]]]] = {
	"a float": ("f32 w [max = 5];", [
		("40a00000", 0), ("40a00001", 2), ("31320000", 0),
		("c0a00000", 0), ("7fc00000", 0)]),
	"a float to a field": (
		"u8 n; f32 x [max = n]; f64 z [min = n]; u8 q;", [
		("05409000004014000000000000aa", 0),
		("05409000004013ffffffffffffaa", 2),
		("0540b000004014000000000000aa", 2),
		("057fc000007ff8000000000000aa", 0)]),
	"an equal float": ("f64 e [must_eq = 3];", [
		("4008000000000000", 0), ("4008000000000001", 2),
		("7ff8000000000000", 2)]),
	"past a float's whole numbers": ("f32 e [max = 16777217];", [
		("4b800000", 0), ("4b800001", 2)]),
	"a float behind a run": ("u8 n; u8 k[n]; f32 x [max = 5];", [
		("01aa31320000", 0), ("01aa40b00000", 2)]),
	"a float in an arm": (arm("case 4: f32 x [max = 5];"), [
		("000431320000aa", 0), ("000440b00000aa", 2)]),
	"a terminator behind a run": (
		"u8 n; u8 k[n]; u8 x[3] [nul_terminated]; u8 z;", [
		("01aa61006200", 0), ("01aa61626300", 2)]),
	"a terminator in an arm": (arm("case 4: u8 x[3] [nul_terminated];"), [
		("01aa0461006200", 0), ("01aa0461626300", 2), ("000100ff", 0)]),
	"reserved bytes in an arm": (arm("case 4: reserved u8[2];"), [
		("0004000000", 0), ("0004000100", 2), ("000109aa", 0)]),
	"counted reserved bytes in an arm": (arm("case 4: reserved u8[n];"), [
		("02aabb0400000a", 0), ("02aabb0400010a", 2), ("00040a", 0),
		("02aabb0400", 1)]),
	"counted digits in an arm": (arm(
		"case 4: decimal u32 x[n]; "
		"case 5: decimal u32 y[n] [minimal, max = 50];"), [
		("02aabb0431320a", 0), ("02aabb0431410a", 2), ("02aabb0431", 1),
		("02aabb0533370a", 0), ("02aabb0530370a", 2),
		("02aabb0537370a", 2)]),
	"packed decimal in an arm": (arm("case 4: bcd2 x [max = 50];"), [
		("0004450a", 0), ("0004510a", 2), ("00044a0a", 2)]),
}


def _verdict(text: str) -> int:
	found = re.search(r"validate (\d+)", text.split("-- r\n")[1])
	assert found is not None, text
	return int(found.group(1))


@pytest.mark.parametrize("name", CASES)
def test_six_readers_say_the_same(tmp_path: Path, name: str) -> None:
	members, asked = CASES[name]
	schema = tmp_path / "unit.situ"
	schema.write_text(f"target buffer;\nendian big;\nstruct r {{ {members} }}\n")
	source, resolved, _ = analyse(schema)
	blob   = pack(parse(source), resolved, metadata=True)[0]
	image  = load(blob)
	built  = fourway.build(tmp_path, schema)
	(tmp_path / "walk").mkdir()
	drive  = _build_driver(tmp_path / "walk", blob, VERDICT)
	for message, want in asked:
		packet = bytes.fromhex(message)
		said = {lang: _verdict(fourway.answers(argv, packet, tmp_path))
		        for lang, argv in built.items()}
		said["walk.py"] = _verdict(report.listing(image, packet))
		said["situ_walk.c"] = int(c_verdict(tmp_path / "walk", blob, packet,
		                                    drive=drive))
		assert set(said.values()) == {want}, (message, said)


def test_a_float_in_an_arm_is_read_as_a_member_is(tmp_path: Path) -> None:
	"""1.5 and 45, not 1069547520.0 and 69, which is what Rust answered."""
	from situc.codegen.rust.emit import generate

	schema = tmp_path / "unit.situ"
	schema.write_text("endian big;\nstruct r { u8 o; variant v switch (o) {"
	                  " case 1: f32 x; case 2: bcd2 d; default: u8 g; } }\n")
	source, resolved, _ = analyse(schema)
	text = str(generate(parse(source), resolved, "unit"))
	assert "Ok(f32::from_bits(" in text
	assert "Ok(situ_rt::bcd_decode(" in text


@pytest.mark.parametrize("members,why", [
	("f32 a; u8 n [max = a];", "is bounded by `a`, a floating-point number"),
	("f16 a [max = 3];", "is an `f16`, which has no `[max]`"),
	# What a first version has no member to ask (26.1860).
	("u8 a [max = n]; u8 n [since = 2];",
	 "is bounded by `n`, which a later version brings"),
	("num n [since = 2]; u8 a [since = 2, max = n];",
	 "is bounded by `n`, of a member that is not in every version"),
	("indexed(offset_type = u8, count = v - 1) { one x[]; }",
	 "an offset table's count may be negative"),	# 26.1862
	# A name is one member's, of whatever kind (26.1861).
	("authenticated a { u8 x; } tag u8[2] covers(a);"
	 " authenticated b { u8 y; } tag u8[2] covers(b);",
	 "member `tag` is declared more than once"),
	("u8 x; variant x switch (v) { case 1: u8 a; default: u8 b; }",
	 "member `x` is declared more than once"),
	("u8 x; authenticated x { u8 a; } tag u8[2] covers(x);",
	 "member `x` is declared more than once"),
])
def test_a_bound_or_a_name_nothing_could_read_is_refused(tmp_path: Path,
		members: str, why: str) -> None:
	schema = tmp_path / "unit.situ"
	schema.write_text(
		"endian big;\nvarint_type num { encoding = leb128; max_bits = 32; }\n"
		"struct one { u8 a; }\n"
		f"struct r [version = v] {{ u8 v; {members} }}\n")
	with pytest.raises(SituError, match=re.escape(why)):
		analyse(schema)


@pytest.mark.parametrize("target", ["c", "cpp", "rust", "python"])
def test_a_varint_of_sixty_four_bits_is_held_to_no_field(tmp_path: Path,
		capsys: pytest.CaptureFixture[str], target: str) -> None:
	"""C, C++ and Rust compared it signed, so one past 2^63 was under any
	bound; a `u64` was refused already (26.1860)."""
	from situc.cli import main

	schema = tmp_path / "unit.situ"
	schema.write_text(
		"endian big;\nvarint_type num { encoding = leb128; max_bits = 64; }\n"
		"struct r { u16 n; num a [max = n]; }\n")
	assert main(["build", "--target", target, "--out", str(tmp_path),
	             str(schema)]) != 0
	assert "compares a 64-bit unsigned value" in capsys.readouterr().err
