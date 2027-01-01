"""`0x7f` in an expression names nothing (26.2030).

The names an expression uses decide what may be read ahead of the bytes it
measures, and `x7f` was taken for one: `required` in C, C++ and Rust then
said one byte more than had arrived, where Python said the whole need.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from situc import traverse
from test_drawn_schemas_are_read_alike import _read_alike

SHAPES = {
	"a length": "struct t { u8 k; u16 w; u8 d[w & 0x1f]; }\n"
	"struct s { u8 n; variant v switch (n & 0x3) {\n"
	"\tcase 0: u8 a[n & 0x1f]; case 0x1: t held; default: u16 wide; } }\n",
	"an arm by a range": "struct t { u8 k; u8 d[k & 0xf]; }\n"
	"struct s { u8 n; variant v switch (n) {\n"
	"\tcase 0 .. 0x7f: u8 a[n & 0xf]; case 0x80 .. 0x8f: t held;\n"
	"\tdefault: error; } }\n",
	# A literal shifted, which Rust took for an `i32`.
	"an argument": "struct p { parameter u32 size [stream]; u8 d[size]; }\n"
	"struct s { u8 n; p(size = 1 << (n & 0x7)) of; u8 after; }\n",
}


def test_a_number_is_no_name() -> None:
	assert traverse.names_written("(a.b & 0x7f) + LOW * 0XFF - c2") \
		== ["a.b", "LOW", "c2"]


@pytest.mark.parametrize("name", SHAPES)
def test_six_readers_need_as_much(name: str, tmp_path: Path) -> None:
	_read_alike(SHAPES[name],
	            [bytes([first, second, *range(length)])
	             for first in (0, 1, 2, 4, 7, 9, 0x1c, 0x7f, 0x81, 0x8f, 0xff)
	             for second in (0, 3) for length in (0, 1, 2, 9, 40, 130)],
	            tmp_path)
