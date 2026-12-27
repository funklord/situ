"""A run to the frame's end is held to whole elements and to its max, and a
`[since]` member to the frame (26.1766).

The readers refuse a part of an element at the end (26.736), a run longer
than its `max` (0059), and a member the message's version has and the frame
does not hold. The dissector showed the first two as they were and skipped
the third.

Asked of tshark, against the walker's verdict on the same bytes.
"""
from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from test_a_dissector_holds_a_value_to_its_check import (
	shown_by_tshark, walker_says)
from walker import report
from walker.image import Image
from walker.walk import Refused

TSHARK    = shutil.which("tshark")
TEXT2PCAP = shutil.which("text2pcap")

SCHEMA = """target buffer;
endian big;
struct wide { u16 all[remaining]; }
struct behind { u8 n; u8 lead[n]; u32 all[remaining]; }
struct picked {
	u8 k;
	variant body switch (k) {
		case 0:  u16 wide[remaining];
		default: u8 one;
	}
}
struct digits { decimal u32 all[remaining]; }
struct capped { u8 all[remaining] max 3; }
struct moved { u8 n; u8 lead[n]; u16 all[remaining] max 2; }
struct trio { u8 r; u8 g; u8 b; }
struct palette { trio all[remaining] max 2; }
struct dated [version = ver] {
	u8  ver;
	u8  a;
	u16 b [since = 2];
}
"""

#: (struct, frame, the expert, or None where every reader accepts it).
CASES: list[tuple[str, str, str | None]] = [
	("wide",    "0001 0002", None),
	("wide",    "0001 00", "wide.all_fits_frame"),
	("behind",  "01 aa 00000001", None),
	("behind",  "01 aa", None),
	("behind",  "01 aa 00000001 00", "behind.all_fits_frame"),
	("picked",  "00 0001", None),
	("picked",  "00", None),
	("picked",  "00 0001 00", "picked.body_fits_frame"),
	# A digit is a byte, whatever number they spell.
	("digits",  "33", None),
	("capped",  "010203", None),
	("capped",  "01020304", "capped.all_past_max"),
	("moved",   "01 aa 0001 0002", None),
	("moved",   "01 aa 0001 0002 0003", "moved.all_past_max"),
	("palette", "010203 040506", None),
	("palette", "010203 040506 070809", "palette.all_past_max"),
	("dated",   "01 02", None),
	("dated",   "02 02 0003", None),
	("dated",   "02 02", "dated.b_fits_frame"),
	("dated",   "02 02 00", "dated.b_fits_frame"),
]


def accepted(image: Image, struct: str, frame: str) -> bool:
	"""Whether the walker accepts the frame, one it takes no view of not."""
	try:
		return walker_says(image, struct,
		                   bytes.fromhex(frame)) == report.CLEAN
	except Refused:
		return False


@pytest.mark.skipif(TSHARK is None or TEXT2PCAP is None,
                    reason="needs tshark and text2pcap")
def test_a_run_past_what_it_holds_is_malformed_to_tshark(
		tmp_path: Path) -> None:
	said, image = shown_by_tshark(tmp_path, SCHEMA, CASES)
	wrong = []
	for (struct, frame, want), experts in zip(CASES, said):
		if experts != ({f"situ.{want}"} if want else set()):
			wrong.append(f"{struct} {frame}: tshark says {sorted(experts)},"
			             f" wanted {want}")
		if accepted(image, struct, frame) != (want is None):
			wrong.append(f"{struct} {frame}: the walker disagrees")
	assert not wrong, "\n".join(wrong)


@pytest.mark.skipif(TSHARK is None or TEXT2PCAP is None,
                    reason="needs tshark and text2pcap")
def test_a_max_of_nibbles_is_counted_from_the_byte_they_start_in(
		tmp_path: Path) -> None:
	"""Three nibbles behind a nibble are two bytes, and three alone reach
	into a second: both were `past_max` at their most (26.1804)."""
	cases = [("after", "0000", None), ("after", "000000", "after.all_past_max"),
	         ("alone", "0000", None), ("alone", "000000", "alone.all_past_max")]
	said, image = shown_by_tshark(
		tmp_path, "target buffer;\nendian big;\nbit_order msb_first;\n"
		"struct after { u4 a; u4 all[remaining] max 3; }\n"
		"struct alone { u4 all[remaining] max 3; }\n", cases)
	assert said == [{f"situ.{want}"} if want else set()
	                for _, _, want in cases]
	assert accepted(image, "after", "0000")
	assert not accepted(image, "after", "000000")
