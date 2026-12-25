"""A run of fixed-size records the frame cuts short leaves nothing after
it (26.1698).

`message`'s `recs[hdr.rec_count]` in a frame holding fewer records stopped
the dissector's cursor after the last whole one, and `trailer[remaining]`
was shown from there: a record's first bytes as the trailer, where the
walker places the trailer past the records and finds nothing. A run of
bytes the frame cuts short has always taken the cursor to the frame's end;
a run of fixed-size records does now. A run of records each saying how
long it is is walked by every reader, and the walker places what follows
where its walk stopped, as the dissector still does. Both are held to the
walker over short frames, each member's value and each run's length
compared.
"""

from __future__ import annotations

import random
from pathlib import Path

import pytest

from situc import pack as packer
from situc.cli import analyse
from situc.dissector import generate
from situc.parser import parse
from test_dissector import LUA, PROTOFIELD, _shown, _walked, read_back
from walker.image import load

ROOT = Path(__file__).resolve().parents[2]

SCHEMA = """target buffer;
endian big;
bit_order msb_first;
struct pair  { u16 a; u16 b; }
struct sized { u8 length; u8 data[length]; }
struct fixed { u8 n; pair recs[n]; u8 trailer[remaining]; }
struct each  { u8 n; sized items[n]; u8 trailer[remaining]; }
"""


@pytest.mark.skipif(LUA is None, reason="no Lua interpreter")
def test_nothing_is_placed_after_a_run_cut_short(tmp_path: Path) -> None:
	schema = tmp_path / "cut.situ"
	schema.write_text(SCHEMA, encoding="ascii")
	source, resolved, _ = analyse(schema)
	parsed = parse(source)
	text   = generate(parsed, resolved, "cut")
	lua    = tmp_path / "cut.lua"
	lua.write_text(text, encoding="ascii")
	image  = load(packer.pack(parsed, resolved, metadata=True)[0])
	kinds  = {abbrev: (kind, base)
	          for kind, abbrev, base in PROTOFIELD.findall(text)}

	rng = random.Random(20261225)
	compared = 0
	wrong: list[str] = []
	for name in ("fixed", "each"):
		for _ in range(60):
			data = bytes([rng.randrange(4)]) + bytes(
				rng.randrange(1, 4) for _ in range(rng.randrange(12)))
			_, rows = read_back(lua, name, data)
			_, said = _shown(rows, name, kinds)
			_, read = _walked(image, name, data)
			for member in said.keys() & read.keys():
				compared += 1
				if said[member] != read[member]:
					wrong.append(f"{name} {data.hex()}: {member} is"
					             f" {said[member]} to the dissector and"
					             f" {read[member]} to the walker")
	assert not wrong, "\n".join(wrong[:20])
	assert compared >= 170		# 191 when written


@pytest.mark.skipif(LUA is None, reason="no Lua interpreter")
def test_messages_trailer_is_not_a_records_bytes(tmp_path: Path) -> None:
	"""`message` with two records declared and one byte for them."""
	path = ROOT / "example" / "message" / "message.situ"
	source, resolved, _ = analyse(path)
	lua = tmp_path / "message.lua"
	lua.write_text(generate(parse(source), resolved, "message"),
	               encoding="ascii")
	_, rows = read_back(lua, "message",
	                    bytes.fromhex("0102a80003000201020304aabbcc00"))
	assert [row for row in rows if row[0] == "message.trailer"] == []
	assert any(row[0] == "message.opts" for row in rows)
