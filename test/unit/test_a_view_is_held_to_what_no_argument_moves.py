"""A view of a struct is held to the least its fixed members take, where
something below it takes an argument (26.1928).

`cmap_subtable` of OpenType is two bytes and an arm, one of whose arms holds a
struct counted from it. Over a format no arm has, the four readers hand out a
view of those two bytes and `validate` refuses the format. The Python walker
held the view to the smallest arm, which was told no argument, and said there
was none: it did not look for the argument among a variant's arms, and asked of
a nested member the plain minimum.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "test" / "unit"))

import pytest						# noqa: E402

import fourway						# noqa: E402
from every_schema import load_schema			# noqa: E402
from situc import pack as packer			# noqa: E402
from situc.layout import solve				# noqa: E402
from situc.resolve import resolve			# noqa: E402
from walker import report				# noqa: E402
from walker.image import load				# noqa: E402

SCHEMA = """target buffer;
endian big;
struct four { u8 a[4]; }
struct leaf { u8 v; }
struct far  { u8 n; u8 b[5]; leaf t at n from sub; }
struct sub  {
	u16  f;
	variant b switch (f) { case 0: four x; case 1: far y; default: error; }
}
struct rec  { u8 q; sub s; u8 z; }
struct arms { u8 k; variant v switch (k) { case 0: sub p; default: leaf o; } }
struct top  { u8 where; sub s at where; }
struct hold { u8 z; rec r; }
"""

#: A message, and what each reader says of one struct's member over it.
SAID = [
	("01010100",           "top",  "s ok=1 extent=2"),
	("00000200",           "arms", "v_p ok=1 extent=2"),
	("010001020304050607", "hold", "r ok=1 extent=4"),
]


def _line(listing: str, struct: str, member: str) -> str:
	lines = listing.split("\n")
	at    = next(index for index, line in enumerate(lines)
	             if line in (f"-- {struct}", f"-- argued {struct}"))
	return next((line for line in lines[at + 1:]
	             if line.startswith(member + " ")), "no line")


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs gcc, g++ and rustc")
def test_a_view_is_held_to_what_no_argument_moves(tmp_path: Path) -> None:
	schema = tmp_path / "floors.situ"
	schema.write_text(SCHEMA, encoding="ascii")
	parsed  = load_schema(schema)
	image   = load(packer.pack(parsed, resolve(parsed, solve(parsed)),
	                           metadata=True)[0])
	command = fourway.build(tmp_path, schema)
	for message, struct, want in SAID:
		data   = bytes.fromhex(message)
		member = want.split()[0]
		said   = {target: _line(fourway.answers(run, data, tmp_path),
		                        struct, member)
		          for target, run in command.items()}
		said["walker"] = _line(report.listing(image, data), struct, member)
		assert set(said.values()) == {want}, (message, said)
