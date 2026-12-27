"""Packed decimal holding a nibble over nine is malformed (26.1768).

`situ_bcd` takes such a nibble as it stands, so a clock's seconds of `4f`
were 55 and within `[max = 59]`, while every reader refuses them (26.1138).

Asked of tshark over every byte a clock's fields can hold, against the
walker's verdict.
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
bit_order msb_first;
struct plain  { bcd2 year; }
struct packed { u1 halt; bcd2 seconds [bits = 7, max = 59]; }
struct wide   { bcd4 count; }
"""

CASES = [
	*(("plain", f"{one:02x}", None) for one in range(256)),
	*(("packed", f"{one:02x}", None) for one in range(256)),
	*(("wide", frame, None)
	  for frame in ("0000", "9999", "a000", "0b00", "00c0", "000d")),
]


@pytest.mark.skipif(TSHARK is None or TEXT2PCAP is None,
                    reason="needs tshark and text2pcap")
def test_a_nibble_over_nine_is_malformed_to_tshark(tmp_path: Path) -> None:
	said, image = shown_by_tshark(tmp_path, SCHEMA, CASES)
	wrong = []
	refused = 0
	for (struct, frame, _), experts in zip(CASES, said):
		walked = walker_says(image, struct, bytes.fromhex(frame))
		refused += walked != report.CLEAN
		if bool(experts) != (walked != report.CLEAN):
			wrong.append(f"{struct} {frame}: tshark says {sorted(experts)},"
			             f" the walker {walked}")
	assert not wrong, "\n".join(wrong)
	assert refused == 156 + 136 + 4
