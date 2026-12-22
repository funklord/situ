"""What the dissector shows of a place or a count the message puts out of
reach (26.1619). Drawn holder schemas read against the walker found three
shapes, each a Lua error in Wireshark or a row nobody wrote:

- a `[remaining]` run placed past the message: the rest of the message was
  a negative length, and `at + n <= tvb:len()` held all the same;
- a u64 place, read as a float above 2^53: no range takes it;
- a u64 count of nine-byte elements: the product wraps past 2^63 as a
  Lua integer, and the walk after it read before the frame.
"""

from __future__ import annotations

import struct
from pathlib import Path

import pytest

from situc.dissector import generate
from situc.layout import solve
from situc.parser import parse_text
from situc.resolve import resolve
from test_dissector import LUA, read_back

HEAD = "target buffer;\nendian big;\n"


def _rows(tmp_path: Path, text: str, proto: str,
		message: bytes) -> list[tuple[str, int, int, str]]:
	parsed = parse_text(HEAD + text)
	lua = tmp_path / "unit.lua"
	lua.write_text(generate(parsed, resolve(parsed, solve(parsed)), "unit"),
	               encoding="ascii")
	return read_back(lua, proto, message)[1]


@pytest.mark.skipif(LUA is None, reason="no Lua interpreter")
def test_a_run_placed_past_the_message_is_not_shown(tmp_path: Path) -> None:
	rows = _rows(tmp_path, "struct s { u8 at_; u8 rest[remaining] at at_; }\n",
	             "s", bytes([40, 1, 2, 3]))
	assert [row for row in rows if row[0] == "s.rest"] == [], rows
	rows = _rows(tmp_path, "struct s { u8 at_; u8 rest[remaining] at at_; }\n",
	             "s", bytes([2, 1, 2, 3]))
	assert ("s.rest", 2, 2, "0203") in rows, rows


@pytest.mark.skipif(LUA is None, reason="no Lua interpreter")
def test_a_place_past_what_a_float_holds_is_not_shown(tmp_path: Path) -> None:
	rows = _rows(tmp_path, "struct s { u64 off; u8 rest[remaining] at off; }\n",
	             "s", struct.pack(">Q", 0xF000000000000000) + b"\1\2")
	assert [row for row in rows if row[0] == "s.rest"] == [], rows


@pytest.mark.skipif(LUA is None, reason="no Lua interpreter")
def test_a_wide_count_does_not_wrap(tmp_path: Path) -> None:
	"""`2^63 / 9` and a little elements of nine bytes: the extent of `x` is
	past any frame, so nothing after it is placed, and no walk reads
	before the frame."""
	text = ("struct e { u64 a; u8 b; }\n"
	        "struct x { u64 n; e items[n]; u8 last[] until \";\"; }\n"
	        "struct top { x one; u8 tail; }\n")
	count = (1 << 63) // 9 + 7
	rows = _rows(tmp_path, text, "top",
	             struct.pack(">Q", count) + bytes(20) + b";\x55")
	assert [row for row in rows if row[0] == "top.tail"] == [], rows
