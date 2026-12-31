"""A pad is as many bytes as the frame has of it, however it is measured
(26.1902).

A struct that ends in `pad_to(4)` and whose last pad bytes were dropped is
there, and ends where the frame does (26.578, 26.928); `required` alone asks
for the whole pad. The four languages measure a struct in one of two ways, and
the one that walks it member by member counted the pad to its end, so the
struct ran past the frame and was not there. Each answer below is worked out
by hand from the bytes.
"""
from __future__ import annotations

from pathlib import Path

import pytest

import fourway
from every_schema import load_schema
from situc.layout import solve
from situc.resolve import resolve
from test_walker_c import COMPILER, VERDICT, _build_driver, c_verdict, image_for
from walker import report
from walker.image import load

SCHEMA = """target buffer;
endian big;
struct rec { u8 k; u8 d[k]; }
struct tree [depth = 40] {
	u8 kc;
	tree kids[kc];
	u8 a;
	rec p[a];
	u8 v;
	u8 n;
	variant b switch (v) { case 1: rec x; default: u8 z[n]; }
	decimal u16 count until ",";
	pad_to(4);
	let u8 low = n & 3;
}
struct held { tree one; u8 e; }
struct many { u8 n; tree one[n]; }
"""

#: struct, message, verdict, and how long `one` is where `held` has one.
CASES: "list[tuple[str, str, str, int | None]]" = [
	# kc, a, v, n, "12,": seven bytes, and one of pad.
	("tree", "00 00 02 00 31 32 2c 00",       "0", None),
	("tree", "00 00 02 00 31 32 2c",          "0", None),
	("tree", "00 00 02 00 31 32 2c 07",       "2", None),
	("held", "00 00 02 00 31 32 2c 00 05",    "0", 8),
	# The pad is there and `e` is not, then neither is.
	("held", "00 00 02 00 31 32 2c 00",       "1", 8),
	("held", "00 00 02 00 31 32 2c",          "1", 7),
	# The report's: nine bytes of twelve, its `count` no digits.
	("held", "00 00 2c 00 01 01 00 01 2c",    "2", 9),
	# The last of a run, its pad dropped.
	("many", "01 00 00 02 00 31 32 2c",       "0", None),
	("many", "02 00 00 02 00 31 32 2c 00 00 00 02 00 31 32 2c", "0", None),
	("many", "02 00 00 02 00 31 32 2c",       "1", None),
]


@pytest.mark.skipif(not fourway.COMPLETE or COMPILER is None,
                    reason="needs all four toolchains")
def test_six_readers_end_it_with_the_frame(tmp_path: Path) -> None:
	path = tmp_path / "unit.situ"
	path.write_text(SCHEMA, encoding="ascii")
	parsed  = load_schema(path)
	order   = list(resolve(parsed, solve(parsed)).structs)
	blob    = image_for(path)
	drive   = _build_driver(tmp_path, blob, VERDICT)
	command = fourway.build(tmp_path, path)
	wrong   = []
	for name, shown, want, extent in CASES:
		data  = bytes.fromhex(shown)
		shape = order.index(name)
		said  = {one: fourway.answers(argv, data, tmp_path)
		         .split(f"-- {name}\n")[1].split("\n-- ")[0].splitlines()
		         for one, argv in command.items()}
		said["walk.py"] = report.listing_of(load(blob), data, shape)
		for one, lines in said.items():
			if f"validate {want}" not in lines or extent is not None \
					and not any(line.endswith(f" ok=1 extent={extent}")
					            for line in lines):
				wrong.append(f"{name} {shown}: {one} says {lines},"
				             f" not {want} and {extent}")
		walked = c_verdict(tmp_path, blob, data, shape, drive)
		if walked != want:
			wrong.append(f"{name} {shown}: situ_walk.c says {walked}")
	assert not wrong, "\n".join(wrong)
