"""Nothing nests in a frame too short for the struct (26.1901).

`validate` asks a struct's least size before how deep it nests, and an element
the frame cuts below that size is BOUNDS. C and C++ counted no level under
such an element. Rust and Python did: they read its first byte as a count,
found the message nesting past its `[depth]` in bytes that hold no element, and
said CONSTRAINT. Each answer below is worked out by hand from the bytes.
"""
from __future__ import annotations

from pathlib import Path

import pytest

import fourway

SCHEMA = """target buffer;
endian big;
struct rec { u8 k; u8 d[k]; }
struct tree [depth = 3] {
	u8 c;
	tree kids[c];
	u8 v;
	u8 n;
	variant b switch (v) { case 1: rec x; default: u8 z; }
	u8 m;
	u8 tail[m];
}
struct held { u8 c; tree kids[c]; }
"""


def _nested(levels: int) -> bytes:
	"""A tree with a kid in a kid, so many of them, all of them whole."""
	return b"\1" * levels + b"\0\0\0\0\0" + b"\0\0\0\0" * levels


#: struct, message, verdict: 0 clean, 1 outside the frame, 2 a constraint.
CASES = [
	("tree", _nested(0), "0"),
	("tree", _nested(3), "0"),
	# A fourth level that is there.
	("tree", _nested(4), "2"),
	# Two kids at the third level, the second of three bytes, `ff` first. A
	# tree is five at least: this is no tree, and nothing is in it.
	("tree", bytes.fromhex("01010200030302020200ff0302"), "1"),
	# The one kid of the third level, cut the same way.
	("tree", bytes.fromhex("010101ff0302"), "1"),
	# From a struct that is no part of the cycle, and there the count of a
	# tree with nothing behind it.
	("held", bytes.fromhex("01010101ff"), "1"),
	("held", b"\1" + _nested(3), "0"),
	("held", b"\1" + _nested(4), "2"),
	("held", bytes.fromhex("01010101ff0302"), "1"),
]


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs all four toolchains")
def test_four_languages_count_only_what_is_there(tmp_path: Path) -> None:
	path = tmp_path / "unit.situ"
	path.write_text(SCHEMA, encoding="ascii")
	command = fourway.build(tmp_path, path)
	wrong   = []
	for name, data, want in CASES:
		for one, argv in command.items():
			listed = fourway.answers(argv, data, tmp_path) \
				.split(f"-- {name}\n")[1].split("\n-- ")[0].splitlines()
			if f"validate {want}" not in listed:
				wrong.append(f"{name} {data.hex()}: {one} says"
				             f" {[x for x in listed if 'validate' in x]},"
				             f" not {want}")
	assert not wrong, "\n".join(wrong)
