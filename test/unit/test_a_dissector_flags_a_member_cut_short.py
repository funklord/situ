"""A member the frame cuts short is malformed to the dissector (26.1702).

The walker refuses a frame holding less of a member than the message says
there is, BOUNDS, and the dissector showed the part the frame held -- a
run clamped to the frame's end, a record run stopped at its last whole
element -- or nothing at all for a nested struct or a field past the end,
and said nothing either way. It raises `<member>_fits_frame` now, where
the walk stopped short, and still shows what is there.

Asked of tshark over each shape whole and cut, and held to the walker's
verdict on the same bytes.
"""
from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from test_a_dissector_holds_a_value_to_its_check import (
	shown_by_tshark, walker_says)
from walker import report

TSHARK    = shutil.which("tshark")
TEXT2PCAP = shutil.which("text2pcap")

SCHEMA = """target buffer;
endian big;
struct rec { u16 v; }
struct inner { u16 a; u16 b; }
struct cut { u8 n; u8 body[n]; }
struct recs { u8 n; rec items[n]; }
struct nest { u8 n; u8 pad[n]; inner i; }
struct late { u8 n; u8 pad[n]; u32 v; }
struct tail { u8 n; u8 pad[n]; u16 m; u8 rest[m]; }
varint_type vl { encoding = leb128; max_bits = 32; }
struct num { u8 k; vl v; u8 last; }
struct pick {
	u8 k;
	variant body switch (k) {
		case 1:  inner one;
		case 2:  rec two;
		default: error;
	}
}
"""

#: (struct, frame, the member cut short, or None where the frame holds it).
CASES: list[tuple[str, str, str | None]] = [
	("cut",  "03 aaaaaa", None),
	("cut",  "03 aa", "body"),
	("recs", "02 0001 0002", None),
	("recs", "02 0001 00", "items"),
	("nest", "01 ee 0001 0002", None),
	("nest", "01 ee 0001 00", "i"),
	("late", "01 ee 00010203", None),
	("late", "01 ee 000102", "v"),
	("tail", "01 ee 0002 aabb", None),
	("tail", "01 ee 0003 aabb", "rest"),
	("tail", "01 ee 00", "m"),
	("num",  "01 8001 02", None),
	("num",  "01 8080", "v"),
	("pick", "01 0001 0002", None),
	("pick", "01 0001 00", "body"),
	("pick", "02 0001", None),
]


@pytest.mark.skipif(TSHARK is None or TEXT2PCAP is None,
                    reason="needs tshark and text2pcap")
def test_a_member_cut_short_is_malformed_to_tshark(tmp_path: Path) -> None:
	said, image = shown_by_tshark(tmp_path, SCHEMA, CASES)
	wrong = []
	for (struct, frame, member), experts in zip(CASES, said):
		want = set() if member is None \
			else {f"situ.{struct}.{member}_fits_frame"}
		# Only the first: a member after one cut short is cut too.
		if member is not None and want - experts \
				or member is None and experts:
			wrong.append(f"{struct} {frame}: tshark says {sorted(experts)},"
			             f" wanted {sorted(want)}")
		walked = walker_says(image, struct, bytes.fromhex(frame))
		if (walked == report.CLEAN) != (member is None):
			wrong.append(f"{struct} {frame}: the walker says {walked}")
	assert not wrong, "\n".join(wrong)
