"""A run of records, one of which may run to the frame's end, is walked
(26.1762).

ISO-BMFF's `box` has three forms, one of them `to_end[remaining]`: the last
box of a file. That arm had no length in the dissector, so a box had no
extent and `box boxes[remaining]` was one raw row, with no box shown and
nothing said of one the frame cuts. A run to the frame's end is as long as
the frame is from there, as the walkers measure it.

Asked of tshark over the shapes that end so -- an arm, a member, one with a
tail behind it -- whole and cut, against the walker's verdict; and of the Lua
harness over a file of many boxes, which has to stay linear.
"""
from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from situc.cli import analyse
from situc.dissector import generate
from situc.parser import parse
from test_a_dissector_holds_a_value_to_its_check import (
	shown_by_tshark, walker_says)
from test_dissector import LUA, read_back
from walker import report

ROOT      = Path(__file__).resolve().parents[2]
ISOBMFF   = ROOT / "example" / "isobmff" / "isobmff.situ"
TSHARK    = shutil.which("tshark")
TEXT2PCAP = shutil.which("text2pcap")

SCHEMA = """target buffer;
endian big;
struct piece {
	u8 size;
	variant body switch (size) {
		case 0:  u8 to_end[remaining];
		default: u8 data[size];
	}
}
struct file { piece pieces[remaining]; }
struct open { u8 n; u8 lead[n]; u8 rest[remaining]; }
struct holder { u8 k; open one; }
struct pick {
	u8 k;
	variant body switch (k) {
		case 1:  opened one;
		default: u16 two;
	}
}
struct opened { u32 id; u8 rest[remaining]; }
struct pair {
	u8 size;
	variant body switch (size) {
		case 0:  u16 wide[remaining];
		default: u8 data[size];
	}
}
struct pairs { pair all[remaining]; }
"""

#: (struct, frame, the expert, or None where the frame holds every record).
CASES: list[tuple[str, str, str | None]] = [
	("file",   "02 aabb 01 cc", None),
	("file",   "02 aabb 00 ccdd", None),
	("file",   "02 aabb 00", None),
	("file",   "02 aabb 03 cc", "situ.file.pieces_fits_frame"),
	("file",   "02 aa", "situ.file.pieces_fits_frame"),
	("holder", "09 01 aa bbcc", None),
	("holder", "09 01 aa", None),
	("holder", "09 02 aa", "situ.holder.one_fits_frame"),
	("pick",   "01 00000001", None),
	("pick",   "01 000000", "situ.pick.body_fits_frame"),
	("pairs",  "01 aa 00 0001 0002", None),
	("pairs",  "02 aa", "situ.pairs.all_fits_frame"),
]


@pytest.mark.skipif(TSHARK is None or TEXT2PCAP is None,
                    reason="needs tshark and text2pcap")
def test_a_record_cut_short_is_malformed_to_tshark(tmp_path: Path) -> None:
	said, image = shown_by_tshark(tmp_path, SCHEMA, CASES)
	wrong = []
	for (struct, frame, want), experts in zip(CASES, said):
		if experts != ({want} if want else set()):
			wrong.append(f"{struct} {frame}: tshark says {sorted(experts)},"
			             f" wanted {want}")
		walked = walker_says(image, struct, bytes.fromhex(frame))
		if (walked == report.CLEAN) != (want is None):
			wrong.append(f"{struct} {frame}: the walker says {walked}")
	assert not wrong, "\n".join(wrong)


@pytest.mark.skipif(LUA is None, reason="no Lua interpreter")
def test_every_box_of_a_file_is_shown(tmp_path: Path) -> None:
	text, resolved, _ = analyse(ISOBMFF)
	lua = tmp_path / "isobmff.lua"
	lua.write_text(generate(parse(text), resolved, "isobmff"),
	               encoding="ascii")
	many = 5_000
	free = bytes.fromhex("00000009 66726565 5a")
	last = bytes.fromhex("00000000 6d646174 0102")
	consumed, rows = read_back(lua, "file", free * many + last)
	assert consumed == len(free) * many + len(last)
	assert sum(row[0] == "box.size" for row in rows) == many + 1
	assert rows[-1][3] == "0102"
