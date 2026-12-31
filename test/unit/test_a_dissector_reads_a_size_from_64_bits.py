"""A size worked out of a `u64` in the dissector: exact, whatever Lua holds
the number as. `situ_wide` is a float past 2^63, so `w % 10` of all ones was 6
and not 5, and a shift of 48 or more was not spelled at all, so the member
took the rest of the frame and nothing after it was shown (26.1935).
"""

from __future__ import annotations

import sys
from collections.abc import Callable
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

from situc.cli import analyse			# noqa: E402
from situc.dissector import generate		# noqa: E402
from situc.parser import parse			# noqa: E402
from test_dissector import LUA, read_back	# noqa: E402

pytestmark = pytest.mark.skipif(LUA is None, reason="no Lua here")

VALUES = (0, 7, 2 ** 53 + 9, 2 ** 62 + 9, 2 ** 63 - 1, 2 ** 63,
          12345678901234567890, 2 ** 64 - 1)

#: Each size as the schema spells it, and the same worked out here.
SIZES: dict[str, Callable[[int], int]] = {
	"(w % 10) & 7": lambda w: w % 10 & 7,
	"w % 7 + 1":    lambda w: w % 7 + 1,
	"w >> 62":      lambda w: w >> 62,
	"w >> 63":      lambda w: w >> 63,
	"(w >> 54) & 3": lambda w: w >> 54 & 3,
	"(w >> 3) & 7": lambda w: w >> 3 & 7,
	"(w >> 32) & 7": lambda w: w >> 32 & 7,
	"(w & 0xC000000000000000) >> 61": lambda w: w >> 62 << 1,
	"(w & 0x70) >> 4":  lambda w: w >> 4 & 7,
	"w & 7":        lambda w: w & 7,
	"w / 0x100000000 % 5": lambda w: (w >> 32) % 5,
	"align_up(w >> 60, 8)": lambda w: (w >> 60) + 7 & ~7,	# (26.1936)
	"align_up(w & 7, 4)": lambda w: (w & 7) + 3 & ~3,
}


@pytest.mark.parametrize("order", ("big", "little"))
def test_a_size_from_a_wide_field_is_exact(order: str, tmp_path: Path) -> None:
	schema = tmp_path / "wide.situ"
	schema.write_text(f"target buffer;\nendian {order};\n" + "".join(
		f"struct s{n} {{ u64 w; u8 a[{size}]; u8 z; }}\n"
		for n, size in enumerate(SIZES)), encoding="ascii")
	source, resolved, _ = analyse(schema)
	lua = tmp_path / "wide.lua"
	lua.write_text(generate(parse(source), resolved, "wide"), encoding="ascii")
	for n, (size, of) in enumerate(SIZES.items()):
		for value in VALUES:
			count = of(value)
			packet = value.to_bytes(8, "big" if order == "big" else "little") \
				+ bytes(count) + b"\x5a"
			rows = read_back(lua, f"s{n}", packet)[1]
			assert [row[1:3] for row in rows if row[0].endswith((".a", ".z"))] \
				== [(8, count)] * bool(count or len(rows) > 2) \
				+ [(8 + count, 1)], (size, value, rows)
