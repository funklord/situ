"""A builder of one arm whose choice the caller's values make (26.1987).

Where a field alone chooses an arm its builder writes the field. Where an
expression does, a number inside a member handed over whole, or the frame's
length, nothing writes the choice: `build_item_short` handed a `first` that
chooses another arm built a message that is that other arm's, cut short or
with bytes behind it, and reported its length.

What each builder may write is worked out here by hand, over every value, and
all four are held to it.
"""
from __future__ import annotations

import sys
from collections.abc import Callable
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "test" / "unit"))

import pytest							# noqa: E402

import fourway							# noqa: E402
from every_schema import load_schema				# noqa: E402
from situc.codegen import plain_build				# noqa: E402
from situc.codegen.c.build import CHOSEN			# noqa: E402
from situc.codegen.plain_build import Unit			# noqa: E402
from situc.layout import solve					# noqa: E402
from situc.resolve import resolve				# noqa: E402
from situc.versions import described				# noqa: E402
from test_the_four_builders_agree import (			# noqa: E402
	Given, _combinations, _flat, _given, _picked, four_say)

SCHEMA = """target buffer;
endian big;
struct none { }
struct head { u8 kind; u8 flags; }
struct item {
	u8  first;
	let u8 kind = (first >= 22) + (first >= 28);
	variant held switch (kind) {
	case 0: none operator;
	case 1: u16  short;
	case 2: u8   one;
	}
}
struct masked {
	u8  first;
	variant held switch (first & 3) {
	case 0:  u8  zero;
	case 1:  u8  one;
	default: u8  more;
	}
	u8  last;
}
struct nested {
	head  hdr;
	variant held switch (hdr.kind) {
	case 1:  u16  one;
	case 2:  u16  two;
	default: u16  other;
	}
}
struct framed {
	u8  first;
	variant tail switch (remaining) {
	case 2:  head  two;
	case 4:  u32   four;
	default: u8    any[remaining];
	}
}
struct behind {
	u8  n;
	u8  before[n];
	u8  first;
	variant v switch (first & 1) {
	case 0: u8  s;
	case 1: u8  u;
	}
	variant w switch (first >> 7) {
	case 0: u8  p;
	case 1: u8  q;
	}
}
struct digits {
	decimal u8  first[2] [padded];
	variant v switch (first & 1) {
	case 0: u8  s;
	default: u8 u;
	}
}
struct both {
	u8  first;
	variant a switch (first & 1) {
	case 0: none  no;
	case 1: u16   yes;
	}
	variant b switch (first >> 6) {
	case 1:  u16   two;
	case 2:  u16   three;
	default: none  neither;
	}
	u8  last;
}
"""

#: The arms a message may be of, by the value of its `first` or `hdr` and the
#: length of what an arm of a run is handed.
CHOOSES: dict[str, Callable[[int, int], set[str]]] = {
	"item":   lambda first, _: {("operator", "short", "one")[
		(first >= 22) + (first >= 28)]},
	"masked": lambda first, _: {("zero", "one", "more", "more")[first & 3]},
	"nested": lambda first, _: {{1: "one", 2: "two"}.get(first, "other")},
	"framed": lambda _, size: {{2: "two", 4: "four"}.get(size, "any")},
	"digits": lambda first, _: {"su"[first & 1]} if first < 100 else set(),
	"behind": lambda first, _: {"su"[first & 1], "pq"[first >> 7]},
	"both":   lambda first, _: {
		("no", "yes")[first & 1],
		{1: "two", 2: "three"}.get(first >> 6, "neither")}}

VALUES = (0, 1, 2, 3, 21, 22, 27, 28, 64, 65, 128, 129, 192, 255)


def _tried(unit: Unit) -> list[tuple[Unit, Given, bool]]:
	"""Each first member there is to hand it, and whether it may build."""
	name = unit.struct.name
	arms = {arm.name for arm in _picked(unit).values()} \
		or {part.placement.path.rsplit(".", 1)[1] for part in unit.parts
		    if part.chosen_by is not None and part.role != CHOSEN}
	found = []
	for value in VALUES:
		for size in range(6) if arms == {"any"} else (0,):
			given = _given(_flat(unit), {"head": [b"\x05\x00"],
			                             "none": [b""]})
			for at, (part, held) in enumerate(given):
				if part.placement.name in ("first", "hdr"):
					given[at] = (part, bytes([value, 9])
					             if isinstance(held, bytes) else value)
				elif part.placement.name == "any":
					given[at] = (part, bytes(range(size)))
			stated = {"two": 2, "four": 4}.get(next(iter(arms), ""), size)
			found.append((unit, given,
			              CHOOSES[name](value, stated) == arms))
	return found


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs gcc, g++ and rustc")
def test_what_chooses_another_arm_is_refused(tmp_path: Path) -> None:
	schema = tmp_path / "unit.situ"
	schema.write_text(SCHEMA, encoding="ascii")
	parsed = load_schema(schema)
	parsed, resolved = described(parsed, resolve(parsed, solve(parsed)))
	units  = [unit for unit in _combinations(plain_build.units(
		resolved, plain_build.shape(parsed, resolved)))
	          if unit.struct.name in CHOOSES]
	tried  = [one for unit in units for one in _tried(unit)]
	out    = tmp_path / "out"
	out.mkdir()
	said   = four_say(schema, out, [],
	                  [(unit, given) for unit, given, _ in tried])
	built  = [line.rsplit(" ", 1)[1] != "refused"
	          for line in said.splitlines()]
	wrong  = [(line, given[0][1], may) for line, did, (_, given, may)
	          in zip(said.splitlines(), built, tried, strict=True)
	          if did != may]
	assert not wrong, wrong[:6]
	assert {unit.struct.name for unit, _, may in tried if may} == set(CHOOSES)
	assert 100 < sum(built) < len(built) - 100
