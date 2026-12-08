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
	"""A name list held them out: `_SCALAR_TYPES` cannot list `q8_8`'s
	family, so the drivers printed none and nothing compared the four."""
	schema = tmp_path / "raw.situ"
	schema.write_text(RAW, encoding="ascii")
	command = fourway.build(tmp_path, schema)
	raw = bytes([0x81, 0x80, 0xFF, 0x40, 0x3C, 0x00])
	want = ["a 33152", "b -192", "h 15360"]
	for name, argv in command.items():
		said = [line for line in fourway.answers(argv, raw, tmp_path)
		        .splitlines() if line.split(" ", 1)[0] in ("a", "b", "h")]
		assert said == want, (name, said)
	walked = [line for line in report.listing(load(packed(RAW)), raw)
	          .splitlines() if line.split(" ", 1)[0] in ("a", "b", "h")]
	assert walked == want, walked
