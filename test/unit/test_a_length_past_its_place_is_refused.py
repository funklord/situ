"""Lengths and offsets that name bytes a member does not have.

- `[size = N]` gives a member N bytes whatever its length field says
  (0039). The four backends refuse a longer length and both walkers took
  it, its reads being clamped; and behind a member the data sizes both
  placed what follows a SHORTER one inside the N bytes (26.1380). And all N
  have to be there: a message ending inside them, behind a member the data
  sizes, was taken by all six, and `rest` began past its end (26.1417).
- An index table's entry pointing past the frame was refused where its
  element had a constraint and clean where it had none (26.1380).
- A struct holding a region with such a table was framed at the table, and
  a message called whole before what the entries reach had come (26.1381).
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
from situc.codegen.c.frame import framed_structs		# noqa: E402
from situc.layout import solve					# noqa: E402
from situc.parser import parse_text				# noqa: E402
from situc.resolve import resolve				# noqa: E402
from test_walker_c import (COMPILER, c_offsets, c_verdict,	# noqa: E402
                           python_offsets)
from walker import report					# noqa: E402
from walker.image import load					# noqa: E402

SCHEMA = """target buffer;
endian little;
struct pair { u8 x; u8 y; }
struct plain { u8 n; u8 d[n] [size = 3]; u8 z; }
struct moved { u8 n; u8 pre[n]; u8 k; u8 d[k] [size = 2]; u8 z; }
struct kept { u8 n; u8 pre[n]; u8 k; u8 d[k] [size = 4]; u8 rest[remaining]; }
struct bare { u8 n; u8 pre[n]; u8 k; pair d[k] [size = 4]; }
struct armed {
	u8 n;
	u8 pre[n];
	variant v switch (n) { case 1: u8 b[n] [size = 2]; default: pair o; }
	u8 z;
}
struct summed {
	u8 n;
	u8 pre[n];
	authenticated body { u8 k; u8 d[k] [size = 2]; }
	checksum u8 s[2] covers(body);
}
struct table {
	u8 n [max = 4];
	u8 base;
	indexed(offset_type = u8, count = n, base = base) { pair cells[]; }
}
struct holder { table inside; }
"""

SAID = [
	("plain", "03" "010203" "09", ["d len=3 first=1", "z 9", "validate 0"]),
	("plain", "02" "010203" "09", ["d len=2 first=1", "z 9", "validate 0"]),
	("plain", "05" "010203" "0900", ["validate 1"]),
	("moved", "01aa" "01" "0102" "09", ["d len=1 first=1", "z 9", "validate 0"]),
	("moved", "01aa" "02" "0102" "09", ["d len=2 first=1", "z 9", "validate 0"]),
	("moved", "01aa" "03" "0102" "09ff", ["validate 1"]),
	("kept", "01aa" "01" "01000000", ["d len=1 first=1", "validate 0"]),
	("kept", "01aa" "01" "010000", ["validate 1"]),
	("kept", "03aabbcc" "00" "0000", ["validate 1"]),
	("bare", "01aa" "01" "01020000", ["validate 0"]),
	("bare", "01aa" "01" "010200", ["validate 1"]),
	("armed", "01aa" "0102" "09", ["z 9", "validate 0"]),
	("summed", "01aa" "01" "0102" "0000", ["s.covered 2+3", "validate 0"]),
	("summed", "01aa" "03" "0102" "0000ff", ["s.covered refused",
	                                         "validate 1"]),
	# Entries from `base`, at one: the pair at three, then one past the end.
	("table", "01" "00" "02" "0708", ["validate 0"]),
	("table", "01" "00" "03" "0708", ["validate 1"]),
	("holder", "01" "00" "03" "0708", ["validate 1"]),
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
	schema = tmp_path / "place.situ"
	schema.write_text(SCHEMA, encoding="ascii")
	command = fourway.build(tmp_path, schema)
	parsed  = parse_text(SCHEMA)
	image   = load(packer.pack(parsed, resolve(parsed, solve(parsed)),
	                           metadata=True)[0])
	for struct, text, wanted in SAID:
		raw  = bytes.fromhex(text)
		said = {name: fourway.answers(argv, raw, tmp_path)
		        for name, argv in command.items()}
		said["walker"] = report.listing(image, raw)
		for name, lines in said.items():
			held = _section(lines, struct)
			assert [one for one in wanted if one not in held] == [], \
				(name, struct, text, held)


@pytest.mark.skipif(COMPILER is None, reason="no C compiler")
@pytest.mark.parametrize("struct, text, verdict", [
	(struct, text, want[-1].split()[1]) for struct, text, want in SAID])
def test_the_c_walker_too(tmp_path: Path, struct: str, text: str,
		verdict: str) -> None:
	parsed   = parse_text(SCHEMA)
	resolved = resolve(parsed, solve(parsed))
	blob     = packer.pack(parsed, resolved)[0]
	shape    = list(resolved.structs).index(struct)
	raw      = bytes.fromhex(text)
	assert c_verdict(tmp_path, blob, raw, shape) == verdict
	assert c_offsets(tmp_path, blob, raw, shape) \
		== python_offsets(blob, raw, shape)


def test_a_holder_is_framed_no_better_than_what_it_holds() -> None:
	parsed = parse_text(SCHEMA)
	framed = {struct.name
	          for struct in framed_structs(resolve(parsed, solve(parsed)))}
	assert "moved" in framed
	assert not framed & {"table", "holder"}


NESTS = """target buffer;
struct nest [limit = 2] { u8 n; nest kids[n / 200]; u8 end; }
struct nests { nest root; u8 after; }
"""


def test_a_run_of_itself_ends_by_its_count() -> None:
	"""Asking a counted run's element whether it can be framed (26.1377)
	must not answer no for the struct being asked about."""
	parsed = parse_text(NESTS)
	framed = {struct.name
	          for struct in framed_structs(resolve(parsed, solve(parsed)))}
	assert framed == {"nest", "nests"}
