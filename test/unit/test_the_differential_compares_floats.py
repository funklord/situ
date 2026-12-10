"""The differential compares a float, in all four and the walker (26.1352).

No driver printed an `f32` or `f64`, so C and C++ reading 1.5 as 4.6e18
(26.1349) sat beside Rust and Python's bit patterns with nothing comparing
them. Each driver prints the bit pattern as an unsigned integer now: exact,
and the form the walkers print, their image having no float -- so the
walker is a witness for floats too.
"""
from __future__ import annotations

import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "test" / "unit"))

import pytest							# noqa: E402

import fourway							# noqa: E402
from test_walker import packed					# noqa: E402
from walker import report					# noqa: E402
from walker.image import load					# noqa: E402

SCHEMA = """target buffer;
endian big;
struct s {
	f64 a;
	f32 b;
	u8  n;
}
"""

#: 1.5 and -2.25, as their bit patterns read unsigned.
WANT = ["a 4609434218613702656", "b 3222274048"]


def _floats(said: str) -> list[str]:
	return [line for line in said.splitlines()
	        if line.split(" ", 1)[0] in ("a", "b")]


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs all four toolchains")
def test_four_backends_and_the_walker_print_the_bits(tmp_path: Path) -> None:
	schema = tmp_path / "floats.situ"
	schema.write_text(SCHEMA, encoding="ascii")
	command = fourway.build(tmp_path, schema)
	assert set(command) == {"c", "cpp", "rust", "python"}, command
	raw = struct.pack(">d", 1.5) + struct.pack(">f", -2.25) + bytes([7])
	for name, argv in command.items():
		assert _floats(fourway.answers(argv, raw, tmp_path)) == WANT, name
	walked = report.listing(load(packed(SCHEMA)), raw)
	assert _floats(walked) == WANT, walked


#: Fixed point and `f16`, the raw integer in every reader (26.1358).
RAW = """target buffer;
endian big;
struct r {
	uq8_8 a;
	q8_8  b;
	f16   h;
}
"""


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs all four toolchains")
def test_fixed_point_and_half_floats_are_compared(tmp_path: Path) -> None:
	"""A name list held them out: it could not hold `q8_8`'s
	family, so the drivers printed none and nothing compared the four."""
	schema = tmp_path / "raw.situ"
	schema.write_text(RAW, encoding="ascii")
	command = fourway.build(tmp_path, schema)
	raw = bytes([0x81, 0x80, 0xFF, 0x40, 0x3C, 0x00])
	want = ["a 33152", "b -192", "h 15360"]
	for name, argv in command.items():
		read = fourway.answers(argv, raw, tmp_path).split("-- write")[0]
		said = [line for line in read.splitlines()
		        if line.split(" ", 1)[0] in ("a", "b", "h")]
		assert said == want, (name, said)
	walked = [line for line in report.listing(load(packed(RAW)), raw)
	          .splitlines() if line.split(" ", 1)[0] in ("a", "b", "h")]
	assert walked == want, walked


#: Enum-typed members, open, closed and signed, and two in a variant's
#: arms (26.1371).
ENUMS = """target buffer;
endian little;
enum k : u8 { a = 1, b = 2, default = pass, }
enum e : i16 { x = -7, y = 3, default = error, }
struct none { }
struct t {
	u8 tag;
	k  kind;
	e  code;
	variant v switch (tag) { case 1: k one; case 2: e two; default: none n; }
}
"""

ENUM_CASES = (
	(bytes([1, 2, 0xF9, 0xFF, 9]),
	 ["kind 2", "code -7", "v_one ok=1 value=9", "v_two ok=0 value=0"]),
	# -7 through the unsigned form every arm prints.
	(bytes([2, 9, 3, 0, 0xF9, 0xFF]),
	 ["kind 9", "code 3", "v_one ok=0 value=0",
	  "v_two ok=1 value=18446744073709551609"]),
)


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs all four toolchains")
def test_enum_members_are_compared_by_their_number(tmp_path: Path) -> None:
	"""Each language's enum is its own type, so no driver printed one and
	no enum in the corpus was compared. The raw number is printed, which
	both walkers print too."""
	schema = tmp_path / "enums.situ"
	schema.write_text(ENUMS, encoding="ascii")
	command = fourway.build(tmp_path, schema)

	def enums(text: str) -> list[str]:
		read = text.split("-- write")[0].splitlines()
		return [line for line in read if line.split(" ", 1)[0]
		        in ("kind", "code", "v_one", "v_two")]

	for raw, want in ENUM_CASES:
		for name, argv in command.items():
			assert enums(fourway.answers(argv, raw, tmp_path)) == want, name
		assert enums(report.listing(load(packed(ENUMS)), raw)) == want


#: Every spelling of a small integer, and the same in an arm (26.1372).
SMALL = """target buffer;
endian little;
bit_order msb_first;
struct none { }
struct f {
	bit  one;
	bool two;
	u1   three;
	u5   rest;
	byte four;
	variant v switch (four) { case 7: byte held; default: none n; }
}
"""


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs all four toolchains")
def test_every_small_integer_is_compared(tmp_path: Path) -> None:
	"""The probe's list of names began its `u{n}` at two, and held neither
	`bool` nor `byte`: no flag spelled `u1` in the corpus was compared. It
	asks the type table now."""
	schema = tmp_path / "small.situ"
	schema.write_text(SMALL, encoding="ascii")
	command = fourway.build(tmp_path, schema)
	want = ["one 1", "two 0", "three 1", "rest 6", "four 7",
	        "v_held ok=1 value=9"]
	names = [line.split()[0] for line in want]
	raw = bytes([0b10100110, 7, 9])

	def small(text: str) -> list[str]:
		return [line for line in text.split("-- write")[0].splitlines()
		        if line.split(" ", 1)[0] in names]

	for name, argv in command.items():
		assert small(fourway.answers(argv, raw, tmp_path)) == want, name
	assert small(report.listing(load(packed(SMALL)), raw)) == want
