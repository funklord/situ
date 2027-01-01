"""A size that multiplies what a message says does not wrap (26.2023).

`u64 samples[width * height]` held each read to 2^31 - 1, and two such and the
eight bytes of an element pass 64 bits all the same. So an image that says it
is 2^31 by 2^31 had a run of next to nothing, and what follows was read from
inside it: the multiplication every format with two dimensions invites.
"""

from __future__ import annotations

from pathlib import Path

import pytest

import fourway
from situc.cli import main
from test_drawn_schemas_are_read_alike import HEAD, _read_alike
from test_walker_c import image_for, python_verdict

ONE  = bytes((0, 0, 0, 1))
HALF = bytes((0x80, 0, 0, 0))
FULL = b"\xff" * 4
REST = b"12345"

#: Each with a frame it takes, which its numbers of one say, and the rest of
#: what it is asked: numbers whose product is no size a frame can have.
SHAPES = {
	"two and a width": (
		"struct s { u32 w; u32 h; u64 d[w * h]; u8 z; }",
		ONE * 2 + b"12345678" + b"z", (HALF * 2, FULL * 2)),
	"two and a wide struct": (
		"struct p { u8 a[300]; }\nstruct s { u32 w; u32 h; p d[w * h]; u8 z; }",
		ONE * 2 + b"p" * 300 + b"z", (HALF * 2, FULL * 2)),
	"three": (
		"struct s { u32 w; u32 h; u32 n; u8 d[w * h * n]; u8 z; }",
		ONE * 3 + b"dz", (HALF * 3, FULL * 3, HALF * 2 + b"\0\0\0\4")),
	"three and a width": (
		"struct s { u32 w; u32 h; u16 n; u16 d[w * h * n]; u8 z; }",
		ONE * 2 + b"\0\1" + b"ddz", (HALF * 2 + b"\0\4", FULL * 2 + b"\xff\xff")),
	"a run of nibbles": (
		"struct s { u32 w; u32 h; u4 d[w * h * 2]; u8 z; }",
		ONE * 2 + b"dz", (HALF * 2, FULL * 2)),
	"products added": (
		"struct s { u32 a; u32 b; u32 c; u8 d[a * b + b * c + a * c]; u8 z; }",
		ONE * 3 + b"dddz", (HALF * 3, FULL * 3)),
	"divided after": (
		"struct s { u32 w; u32 h; u32 n; u8 d[(w * h * n + 7) / 8]; u8 z; }",
		ONE * 3 + b"dz", (HALF * 3, FULL * 3)),
	"a wide number of the schema's": (
		"struct s { u32 n; u8 d[n * 1099511627776]; u8 z; }",
		bytes(4) + b"z", (ONE, HALF, FULL)),
	"two of 64 bits": (
		"struct s { u64 w; u64 h; u16 d[w * h]; u8 z; }",
		(bytes(4) + ONE) * 2 + b"ddz", (HALF * 4, FULL * 4)),
	"an arm's": (
		"struct s { u32 w; u32 h; u8 k; variant v switch (k) {\n"
		"	case 1: u64 a[w * h]; default: u8 q[w * h * w]; } u8 z; }",
		ONE * 2 + b"\1" + b"12345678" + b"z",
		(HALF * 2 + b"\1", HALF * 2 + b"\2")),
	"a variant's": (
		"struct s { u32 w; u32 h; u32 n; u8 k; variant v[w * h * n]\n"
		"	switch (k) { case 1: u8 a[remaining]; default: opaque; } u8 z; }",
		ONE * 3 + b"\1" + b"az", (HALF * 3 + b"\1", HALF * 3 + b"\2")),
}


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs gcc, g++ and rustc")
@pytest.mark.parametrize("what", SHAPES)
def test_six_readers_find_no_room_for_it(what: str, tmp_path: Path) -> None:
	text, taken, claims = SHAPES[what]
	asked = [taken, *(claim + REST for claim in claims),
	         *(claim + bytes(32) for claim in claims)]
	assert _read_alike(text, asked, tmp_path) >= len(asked)
	schema = tmp_path / "walked.situ"
	schema.write_text(HEAD + text, encoding="ascii")
	image = image_for(schema)
	index = text.count("struct ") - 1
	assert python_verdict(image, taken, index) == "0"
	assert all(python_verdict(image, one, index) != "0" for one in asked[1:])


def test_the_dissector_holds_it_too(tmp_path: Path) -> None:
	"""Lua's integers wrap as C's do, and its floats lose the last digits."""
	schema = tmp_path / "unit.situ"
	schema.write_text(HEAD + SHAPES["two and a width"][0], encoding="ascii")
	assert main(["gen-dissector", str(schema), "--out", str(tmp_path)]) == 0
	text = (tmp_path / "unit.lua").read_text(encoding="utf-8")
	assert "math.min(situ_uint(tvb, 0, 4, false), 2147483647)" in text
