"""A struct's minimum stops at its own version 1 and nobody else's (26.1399).

`[since]` members are absent from an older message, so a struct's minimum
leaves its own out. The search for them met those of a struct it HOLDS as
well, and took where that one's version 1 ends for where this one's does.
All four backends are given the number, so all four agreed.
"""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "test" / "unit"))

import fourway							# noqa: E402
from situc.layout import solve					# noqa: E402
from situc.parser import parse_text				# noqa: E402
from situc.resolve import resolve				# noqa: E402

HEAD = """target buffer;
endian little;
struct inner [version = ver] { u8 ver; u8 n; u8 x [since = 2]; u16 y [since = 3]; }
"""


@pytest.mark.parametrize("text, least", [
	# `inner` is two bytes in version 1 and holds no part of what follows.
	("struct p { u8 c; inner held; u32 z; }", 7),
	("struct p { inner held; u8 z; }", 3),
	("struct p { u8 c; u8 d[c]; inner held; u8 z; }", 4),
	("struct p { u8 c; inner held[2]; u8 z; }", 6),
	("struct p { u8 c; variant v switch (c) { case 1: inner held;"
	 " default: u32 o; } u8 z; }", 4),
	# Placed elsewhere, it takes no room here.
	("struct p { u8 c; inner held at c; }", 1),
	# Its own version still ends where it says, and an arm is its own: one a
	# version 1 message lacks is no bytes.
	("struct p [version = ver] { u8 ver; inner held; u8 b [since = 2]; }", 3),
	("struct p [version = ver] { u8 ver; u8 k; variant v switch (k) {"
	 " case 1: u32 a; default: u16 b [since = 2]; } }", 2),
	("struct p [version = ver] { u8 ver; u8 n; u8 d[n]; variant v switch (n) {"
	 " case 1: u32 a; default: u16 b [since = 2]; } }", 2),
	("struct p [version = ver] { u8 ver; u8 n; u8 d[n]; inner held;"
	 " u8 b [since = 2]; }", 4),
])
def test_the_minimum(text: str, least: int) -> None:
	parsed = parse_text(HEAD + text + "\n")
	assert resolve(parsed, solve(parsed)).structs["p"].layout.size_bytes \
		== least


@pytest.mark.skipif(not fourway.COMPLETE, reason="a backend is missing")
def test_the_whole_of_a_short_message_is_taken(tmp_path: Path) -> None:
	"""`held` at offset zero: two bytes, all of both structs."""
	schema = tmp_path / "unit.situ"
	schema.write_text(HEAD + "struct p { u8 c; inner held at c; }\n",
	                  encoding="ascii")
	for name, command in fourway.build(tmp_path, schema).items():
		text = fourway.answers(command, bytes(2), tmp_path)
		inside = text.split("-- p\n", 1)[1]
		assert "no-view" not in inside, name
		assert "validate 0" in inside, (name, inside)
