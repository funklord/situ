"""`legacy legacy;`: a member with the name of its own type (26.2070).

`legacy.place` is then a path from the struct that holds the member and a path
from the root, and a packed image had the second: the place read as far into
the message as `place` is into `legacy`.
"""

from __future__ import annotations

import random
from pathlib import Path

import pytest

import fourway
from test_drawn_schemas_are_read_alike import _read_alike

from situc.layout import solve
from situc.pack import pack
from situc.parser import parse_text
from situc.resolve import resolve
from walker.image import load
from walker.walk import View, offset_bits

#: `held` stands at 2, and behind a run in `t`, where its place is the
#: message's to say.
TEXT = """
struct held { u8 a; u8 z; }
struct row  { u8 b; }
struct s {
	u8   lead;
	u8   more;
	held held;
	u8   at_z at held.z;
	row  row at held.a;
	u8   many[held.a & 1];
	variant v switch (held.z) { case 7: u8 seven; default: u16 other; }
}
struct t {
	u8   n [max = 3];
	u8   skip[n];
	held held;
	u8   at_z at held.z;
}
"""
HEAD = "target buffer;\nendian big;\nbit_order msb_first;\n"


def _places(message: bytes, struct: str) -> dict[str, int]:
	"""The byte each member of `struct` starts at, as the walker finds it."""
	parsed   = parse_text(HEAD + TEXT)
	resolved = resolve(parsed, solve(parsed))
	image    = load(pack(parsed, resolved, metadata=True)[0])
	index    = list(resolved.structs).index(struct)
	view     = View(image, message, index, 0, len(message))
	return {image.name_of(held).partition(".")[2]:
	        offset_bits(view, held) // 8
	        for held in image.members(image.structs[index])}


def test_its_fields_are_read_where_it_stands() -> None:
	message = bytes((1, 9, 5, 7, 0x22, 0x33, 0x44, 0x55, 0x66))
	found   = _places(message, "s")		# held = 5, 7
	assert (found["at_z"], found["row"]) == (7, 5)
	assert found["v"] == found["many"] + 1
	assert _places(message[1:2] + message[1:], "s")["at_z"] == 7
	behind = _places(bytes((2, 9, 9, 5, 6, 0, 0)), "t")
	assert (behind["held"], behind["at_z"]) == (3, 6)


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs gcc, g++ and rustc")
def test_every_reader_reads_it_there(tmp_path: Path) -> None:
	assert _read_alike(TEXT, [
		bytes((lead, more, a, z, *range(0x20, 0x29)))[:most]
		for lead in (0, 1, 2) for more in (0, 9) for a in (1, 4, 6, 40)
		for z in (5, 7) for most in (6, 9, 13)], tmp_path) > 200


#: A field named as its enum (26.2072). The condition was refused, the field
#: having been taken for a step to another.
LABELS = """
enum kind : u8 { one = 1, two = 2, default = pass }
enum size : u16 { small = 1, large = 300, default = pass }
struct rec { kind kind; u8 n[2]; }
struct s {
	kind kind;
	size size;
	u8   a[(kind == kind.one) + 1];
	variant v switch (kind) { case kind.one: u8 x; case kind.two: u16 y;
	                          default: u32 z; }
	variant w switch (size) { case size.large: u8 p; default: u16 q; }
	rec  rec[] while (kind != kind.two) max 4;
}
when s.kind == kind.one && s.size == size.large refuse both "both";
when any(e in s.rec: e.kind == kind.one) refuse some "some";
"""


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs gcc, g++ and rustc")
def test_a_label_of_an_enum_its_field_is_named_as(tmp_path: Path) -> None:
	draw = random.Random(2)
	assert _read_alike(LABELS, [
		bytes([draw.choice((1, 2, 3))]) + draw.choice((b"\0\1", b"\1\x2c"))
		+ bytes(draw.choice((0, 1, 2, 3)) for _ in range(draw.randrange(3, 22)))
		for _ in range(40)], tmp_path) >= 40
