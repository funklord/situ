"""A run stopped at an element that measures nothing is malformed, unless its
elements can be empty (26.1765).

A number the frame cuts is no bytes wide, so an element holding one measured
none and the run ended there as though it were whole: Matroska's elements,
HPACK's fields, QUIC's settings. A length the message puts below the bytes it
counts measured less than none, which walked a run backwards. And a nested
struct of no bytes at the frame's end was handed a range Wireshark refuses,
a Lua error in place of the message. Bytes that hold a struct and are none
were not handed to its dissector, which says what they lack.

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
struct element { leb id; leb size; u8 data[size]; }
struct elements { element all[remaining]; }
struct some { u8 n; element all[n]; }
struct numbers { leb all[remaining]; }
struct counted { u8 n; leb all[n]; }
struct option { u8 length [min = 3]; u8 data[length - 3]; u8 last; }
struct options { option all[remaining]; }
struct head { u8 length [min = 8]; u8 data[length - 8]; }
struct heads { head all[remaining]; }
struct text { u8 rest[remaining]; }
struct member { u8 colon; text held; }
struct word { u8 letters[] before ";" max 9; }
struct pair { u8 a; u8 b; }
struct carrier { u8 n; u8 body[n] [holds = pair]; u8 after; }
struct words { u8 n; word all[n]; u8 after; }
"""

#: (struct, frame, whether every reader accepts it).
CASES: list[tuple[str, str, bool]] = [
	("elements", "01 02 aabb 02 00", True),
	("elements", "01 02 aabb 82", False),
	("elements", "01 02 aabb 02 80", False),
	("elements", "80", False),
	("some",     "01 01 01 aa", True),
	("some",     "02 01 01 aa 81", False),
	("numbers",  "01 8101", True),
	("numbers",  "01 81", False),
	("counted",  "02 01 8101", True),
	("counted",  "02 01 81", False),
	("counted",  "02 01", False),
	("options",  "04 aa 01 03 02", True),
	("options",  "03 01 00 02", False),
	("heads",    "09 aa 08", True),
	("heads",    "0a aabb 00 00 00", False),
	("member",   "3a 01", True),
	("member",   "3a", True),
	("carrier",  "02 aabb 01", True),
	("carrier",  "00 01", False),
	("carrier",  "01 aa 01", False),
	# A word can be empty, so two of none are two words.
	("words",    "02 3b", True),
	("words",    "01 61 3b", True),
]


@pytest.mark.skipif(TSHARK is None or TEXT2PCAP is None,
                    reason="needs tshark and text2pcap")
def test_an_element_of_no_size_is_malformed_to_tshark(
		tmp_path: Path) -> None:
	said, image = shown_by_tshark(tmp_path, SCHEMA, CASES)
	wrong = []
	for (struct, frame, whole), experts in zip(CASES, said):
		if bool(experts) == whole:
			wrong.append(f"{struct} {frame}: tshark says {sorted(experts)}")
		walked = walker_says(image, struct, bytes.fromhex(frame))
		if (walked == report.CLEAN) != whole:
			wrong.append(f"{struct} {frame}: the walker says {walked}")
	assert not wrong, "\n".join(wrong)
