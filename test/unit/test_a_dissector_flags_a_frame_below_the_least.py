"""A frame shorter than a struct's least size is malformed to the dissector
(26.1760).

Every reader refuses one before it places a member, BOUNDS. The dissector
returned 0, which is `not mine` to Wireshark: the frame was shown as `Data`,
and a struct nested in an arm that runs to the frame's end was not shown at
all, with no word about either. It raises `<struct>_size_min` now and claims
the frame.

Asked of tshark, each frame one byte short of the least and at it, and held
to the walker's verdict on the same bytes.
"""
from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from test_a_dissector_holds_a_value_to_its_check import (
	shown_by_tshark, walker_says)
from test_dissector import LUA, _read_all
from situc.cli import analyse
from situc.dissector import generate
from situc.parser import parse
from walker import report
from walker.image import Image
from walker.walk import Refused

TSHARK    = shutil.which("tshark")
TEXT2PCAP = shutil.which("text2pcap")

SCHEMA = """target buffer;
endian big;
struct whole { u16 a; u16 b; }
struct counted { u16 n; u8 body[n]; }
struct open { u32 id; u8 rest[remaining]; }
struct pick {
	u8 k;
	variant body switch (k) {
		case 1:  open one;
		case 2:  u8 three;
		default: whole two;
	}
}
namespace wire { struct framed { u16 a; } }
struct loose { u8 rest[remaining]; }
struct dated [version = ver] { u8 ver; u8 a; u8 b [since = 2]; }
"""

#: (struct, frame, the struct below its least, or None where none is).
CASES: list[tuple[str, str, str | None]] = [
	("whole",   "0001 0002", None),
	("whole",   "0001 00", "whole"),
	("whole",   "00", "whole"),
	("counted", "0000", None),
	("counted", "00", "counted"),
	("open",    "00000001", None),
	("open",    "000000", "open"),
	("pick",    "01 00000001", None),
	("loose",   "00", None),
	# The least is the oldest version's.
	("dated",   "01 02", None),
	("dated",   "01", "dated"),
]


@pytest.mark.skipif(TSHARK is None or TEXT2PCAP is None,
                    reason="needs tshark and text2pcap")
def test_a_frame_below_the_least_is_malformed_to_tshark(
		tmp_path: Path) -> None:
	said, image = shown_by_tshark(tmp_path, SCHEMA, CASES)
	wrong = []
	for (struct, frame, short), experts in zip(CASES, said):
		want = set() if short is None \
			else {f"situ.{short}.{short}_size_min"}
		if experts != want:
			wrong.append(f"{struct} {frame}: tshark says {sorted(experts)},"
			             f" wanted {sorted(want)}")
		walked = _accepted(image, struct, frame)
		if walked != (short is None):
			wrong.append(f"{struct} {frame}: the walker accepts it: {walked}")
	assert not wrong, "\n".join(wrong)


def _accepted(image: Image, struct: str, frame: str) -> bool:
	"""Whether the walker accepts the frame; a fixed struct it does not hold
	is refused before there is a view to validate."""
	try:
		return walker_says(image, struct,
		                   bytes.fromhex(frame)) == report.CLEAN
	except Refused:
		return False


@pytest.mark.skipif(LUA is None, reason="no Lua interpreter")
def test_the_frame_is_claimed(tmp_path: Path) -> None:
	"""A 0 would hand the frame on to whatever is asked next, which could
	then dissect it beside this one's remark."""
	source = tmp_path / "held.situ"
	source.write_text(SCHEMA, encoding="ascii")
	text, resolved, _ = analyse(source)
	lua = tmp_path / "held.lua"
	lua.write_text(generate(parse(text), resolved, "held"),
	               encoding="ascii")
	consumed, _, experts = _read_all(lua, "whole", b"\0\1\0")
	assert consumed == 3
	assert [one[0] for one in experts] == ["whole.whole_size_min"]
