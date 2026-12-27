"""A tlv region that stops at an item it cannot take says so (26.1764).

A value past the frame was malformed already (26.1702); an item whose tag's
extension, length or self-sized value the frame cuts ended the walk without a
word, and so did one no rule admits. The first is cut short, BOUNDS to the
readers; the second breaks the grammar, a constraint.

Asked of tshark, against the walker's verdict on the same bytes.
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
varint_type leb { encoding = leb128; max_bits = 32; }
struct message {
	tlv fields (
		tag_type     = leb,
		tag_decode   = { number = tag >> 3, wire = tag & 0x07 },
		tag_identity = number,
		value_size   = switch (wire) {
			case 0:  self_delimiting,
			case 2:  prefixed(leb),
			case 5:  4,
			default: error
		},
		duplicate_tags = allowed,
	);
}
"""

#: (frame, the expert, or None where every item is whole and admitted).
CASES: list[tuple[str, str | None]] = [
	("08 96 01", None),
	("12 02 aabb", None),
	("0d 01020304", None),
	("08 01 12 01 cc", None),
	("08 96", "situ.message.fields_fits_frame"),
	("08", "situ.message.fields_fits_frame"),
	("12 82", "situ.message.fields_fits_frame"),
	("12", "situ.message.fields_fits_frame"),
	("12 02 aa", "situ.message.fields_fits_frame"),
	("0d 010203", "situ.message.fields_fits_frame"),
	("0b", "situ.message.fields_arm_selected"),
	("08 01 0f 00", "situ.message.fields_arm_selected"),
]


@pytest.mark.skipif(TSHARK is None or TEXT2PCAP is None,
                    reason="needs tshark and text2pcap")
def test_a_region_that_stops_is_malformed_to_tshark(tmp_path: Path) -> None:
	said, image = shown_by_tshark(
		tmp_path, SCHEMA, [("message", *one) for one in CASES])
	wrong = []
	for (frame, want), experts in zip(CASES, said):
		if experts != ({want} if want else set()):
			wrong.append(f"{frame}: tshark says {sorted(experts)},"
			             f" wanted {want}")
		walked = walker_says(image, "message", bytes.fromhex(frame))
		if (walked == report.CLEAN) != (want is None):
			wrong.append(f"{frame}: the walker says {walked}")
	assert not wrong, "\n".join(wrong)
