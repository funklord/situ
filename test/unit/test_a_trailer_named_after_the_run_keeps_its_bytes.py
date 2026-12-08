"""A member named after a `[remaining]` run keeps its bytes (26.1322).

A run to the end of its frame leaves the fixed members after it their
bytes, and the layout found those members by path, skipping the run's own
rows with a bare prefix: `g.body_crc32` starts with `g.body`, so a trailer
named after the run dropped out of the tail. gzip's `body` then took four
bytes of its CRC, in every reader alike, and the CRC and length were read
from the wrong place. Found importing Kaitai's `gzip.ksy` and holding a
real file to it. The run's rows are `body.x` and `body[]`.
"""

from __future__ import annotations

from pathlib import Path

import pytest

import fourway
from test_walker_c import (COMPILER, c_verdict, packed_text, python_verdict,
                           shape_named_text)

SCHEMA = """target buffer;
endian little;
struct g {
	u8  f;
	u8  body[remaining];
	u32 body_crc32;
	u32 bodyx;
}
"""

PACKET = bytes([0, 0xAA, 0xBB, 1, 0, 0, 0, 2, 0, 0, 0])


def test_all_four_leave_the_trailer_its_bytes(tmp_path: Path) -> None:
	schema = tmp_path / "unit.situ"
	schema.write_text(SCHEMA, encoding="ascii")
	command = fourway.build(tmp_path, schema)
	for name, argv in command.items():
		lines = fourway.answers(argv, PACKET, tmp_path).splitlines()
		assert "body len=2 first=170" in lines, (name, lines)
		assert "body_crc32 1" in lines, (name, lines)
		assert "bodyx 2" in lines, (name, lines)


@pytest.mark.skipif(COMPILER is None, reason="no C compiler")
def test_both_walkers_take_it(tmp_path: Path) -> None:
	blob  = packed_text(SCHEMA)
	shape = shape_named_text(SCHEMA, "g")
	assert python_verdict(blob, PACKET, shape) == "0"
	assert c_verdict(tmp_path, blob, PACKET, shape) == "0"
	# One byte short of the trailer itself, which no shorter body helps.
	short = PACKET[:8]
	assert python_verdict(blob, short, shape) \
		== c_verdict(tmp_path, blob, short, shape) != "0"
