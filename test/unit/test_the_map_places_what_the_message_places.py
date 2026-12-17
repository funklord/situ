"""The map's offsets inside a struct that `at` places (26.1541).

Its members were given the offset of whatever follows the struct where it was
written; and the elements of a run inside any nested struct had the struct's
own offset added, though each is measured from its element.
"""
from __future__ import annotations

from situc.layout import solve
from situc.parser import parse_text
from situc.resolve import resolve

SCHEMA = """target buffer;
endian big;
bit_order msb_first;
struct tos { u3 precedence; u5 rest; }
struct rec { u16 a; u16 b; }
struct run { u8 n; rec r[n]; }
struct outer {
	u32 first;
	tos fixed at 1;
	rec chosen at first;
	run held;
	u8  tail;
}
"""


def test_a_member_is_where_its_struct_is() -> None:
	parsed = parse_text(SCHEMA)
	resolved = resolve(parsed, solve(parsed))
	placed = {one.placement.path: one.placement
	          for one in resolved.structs["outer"].entries}
	for path, bits in (("outer.fixed.precedence", 0), ("outer.fixed.rest", 3),
	                   ("outer.chosen.a", 0), ("outer.chosen.b", 16),
	                   ("outer.held.r[].a", 0), ("outer.held.r[].b", 16)):
		assert placed[path].offset_bits == bits, path
		assert placed[path].frame_relative, path
	assert placed["outer.held.n"].offset_bits == 32
	assert not placed["outer.held.n"].frame_relative
