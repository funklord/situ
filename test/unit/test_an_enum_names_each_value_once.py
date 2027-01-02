"""An enum's value is one its type holds, with one name (26.2122).

`enum e : u8 { a = 300 }` was accepted: C++ and Rust did not compile, and C
wrote 44 for it. So was `a = 1, b = 1`, which compiled in none of the three.
"""

from __future__ import annotations

import pytest

from situc.diagnostics import SituError
from situc.layout import solve
from situc.parser import parse_text

HEAD = "target buffer;\nendian big;\nbit_order msb_first;\n"


@pytest.mark.parametrize("held, low, high", [
	("u8", 0, 255), ("i8", -128, 127), ("u4", 0, 15), ("i4", -8, 7),
	("u1", 0, 1), ("u16", 0, 65535), ("i64", -(1 << 63), (1 << 63) - 1),
	("u64", 0, (1 << 64) - 1),
])
def test_a_value_is_one_the_type_holds(held: str, low: int, high: int) -> None:
	ends = f"enum e : {held} {{ least = {low}, most = {high} }}"
	solve(parse_text(HEAD + ends))
	for past in (low - 1, high + 1):
		with pytest.raises(SituError) as refused:
			solve(parse_text(HEAD + f"enum e : {held} {{ a = {past} }}"))
		assert f"which no `{held}` holds" in str(refused.value)


def test_a_value_has_one_name() -> None:
	with pytest.raises(SituError) as refused:
		solve(parse_text(HEAD + "const one = 1;\n"
		                 "enum e : u8 { a = 1, b = 2, c = one }"))
	assert "`e.c` and `e.a` are both 1" in str(refused.value)
	# What the note says to write instead.
	solve(parse_text(HEAD + "enum e : u8 { a = 1, b = 2 }\nconst c = e.a;\n"
	                 "struct s { e x [must_eq = c]; }"))
