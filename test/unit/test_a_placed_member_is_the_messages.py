"""A member placed by `at` belongs to the message, wherever its struct is.

Its offset is counted from the message's start and its bytes run to the
message's end (9.8). The four backends read one so; held to a hand-worked
answer, and nested, it was otherwise elsewhere (26.1385):

- both walkers bounded a scalar by the struct that names it, so one nested
  a level down was refused in a message that held it;
- `[max]`, `[min]` and `[must_eq]` on one were asked of a plain integer of 8,
  16, 32 or 64 bits with a stated order, and of nothing else: a `u24`'s, a
  packed decimal's and a marker-ordered member's bound was enforced by the
  walkers alone;
- a position before the message was a slice from its far end in Python.
"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "test" / "unit"))

import pytest							# noqa: E402

import fourway							# noqa: E402
from situc import pack as packer				# noqa: E402
from situc.layout import solve					# noqa: E402
from situc.parser import parse_text				# noqa: E402
from situc.resolve import resolve				# noqa: E402
from test_walker_c import COMPILER, c_verdict			# noqa: E402
from walker import report					# noqa: E402
from walker.image import load					# noqa: E402

SCHEMA = """target buffer;
endian little;
endian_marker order : u16 { little = 0x0101, big = 0x0202, }
enum kind : u8 { a = 1, b = 2, c = 3, }
struct plain  { u8 n; u8 w at n [max = 9]; }
struct nested { u8 k; plain held; }
struct named  { u8 n; kind w at n; }
struct wide   { u8 n; u24 w at n [max = 0x010000]; }
struct minus  { u8 n; i24 w at n [min = -2]; }
struct digits { u8 n; bcd2 w at n; }
struct turned [endian = from(order)] {
	endian_marker order;
	u8  n;
	u16 w at n [max = 0x0100];
}
struct before { u8 n; u8 w at n - 2; }
"""

SAID = [
	("plain",  "02ff09",         "0"),
	("plain",  "02ff0a",         "2"),
	("plain",  "03ff09",         "1"),
	# `held` is at byte one, and its `w` at the message's third.
	("nested", "000309" "09",    "0"),
	("nested", "000309" "0a",    "2"),
	("nested", "000409" "09",    "1"),
	("nested", "0000",           "0"),
	("named",  "02ff03",         "0"),
	("named",  "02ff04",         "2"),
	("wide",   "01" "000001",    "0"),
	("wide",   "01" "010001",    "2"),
	("wide",   "01" "0000",      "1"),
	("minus",  "01" "feffff",    "0"),
	("minus",  "01" "fdffff",    "2"),
	("digits", "01" "99",        "0"),
	("digits", "01" "9a",        "2"),
	("digits", "02" "99",        "1"),
	("turned", "0101" "03" "0001", "0"),
	("turned", "0101" "03" "0101", "2"),
	("turned", "0202" "03" "0100", "0"),
	("turned", "0202" "03" "0101", "2"),
]


def _section(said: str, struct: str) -> list[str]:
	inside, found = False, []
	for line in said.split("-- write ")[0].splitlines():
		if line.startswith("-- "):
			inside = line[3:] == struct
		elif inside:
			found.append(line)
	return found


@pytest.mark.skipif(not fourway.COMPLETE, reason="a backend is missing")
def test_each_reader_by_hand(tmp_path: Path) -> None:
	schema = tmp_path / "placed.situ"
	schema.write_text(SCHEMA, encoding="ascii")
	command = fourway.build(tmp_path, schema)
	parsed  = parse_text(SCHEMA)
	image   = load(packer.pack(parsed, resolve(parsed, solve(parsed)),
	                           metadata=True)[0])
	for struct, text, verdict in SAID:
		raw  = bytes.fromhex(text)
		said = {name: fourway.answers(argv, raw, tmp_path)
		        for name, argv in command.items()}
		said["walker"] = report.listing(image, raw)
		for name, lines in said.items():
			held = _section(lines, struct)
			assert f"validate {verdict}" in held, (name, struct, text, held)

	# One before the message, and one at its start.
	for text, want in (("01aabb", "w_value ok=0 value=0"),
	                   ("02aabb", "w_value ok=1 value=2")):
		for name, argv in command.items():
			held = _section(fourway.answers(argv, bytes.fromhex(text),
			                                tmp_path), "before")
			assert want in held, (name, text, held)


@pytest.mark.skipif(COMPILER is None, reason="no C compiler")
@pytest.mark.parametrize("struct, text, verdict", SAID)
def test_the_c_walker_too(tmp_path: Path, struct: str, text: str,
		verdict: str) -> None:
	parsed   = parse_text(SCHEMA)
	resolved = resolve(parsed, solve(parsed))
	assert c_verdict(tmp_path, packer.pack(parsed, resolved)[0],
	                 bytes.fromhex(text),
	                 list(resolved.structs).index(struct)) == verdict
