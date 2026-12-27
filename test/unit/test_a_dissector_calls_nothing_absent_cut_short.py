"""The dissector calls nothing cut short that the message does not have: a
number inside a sealed region is no length, and an arm its version lacks is
no bytes (26.1769).

A region's bytes are ciphertext on the wire, so a varint read there is a number no
sender wrote. The dissector sized the region by it, at the wrong byte
besides, and called the tag after it cut short in messages every reader
takes: a false expert. A region that runs to the frame's end less its tag is
placed, and one byte short is short.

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

ROOT      = Path(__file__).resolve().parents[2]
EDGES     = ROOT / "test" / "schema" / "edges.situ"
TSHARK    = shutil.which("tshark")
TEXT2PCAP = shutil.which("text2pcap")

#: (struct, frame).
CASES = [
	*(("sealed_self_sized", f"01{first:02x}" + "11" * more, None)
	  for first in (0x00, 0x05, 0x7F, 0x80, 0xFF)
	  for more in (17, 18, 19, 40)),
	*(("sealed_tail", "aabbccdd" + "22" * more, None)
	  for more in (15, 16, 17, 30)),
	# Its second arm is there from version 2.
	*(("versioned_arm", frame, None)
	  for frame in ("0002", "0102", "010205", "0202", "020209")),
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
def test_nothing_absent_is_cut_short(tmp_path: Path) -> None:
	said, image = shown_by_tshark(
		tmp_path, EDGES.read_text(encoding="ascii"), CASES)
	taken = [accepted(image, struct, frame) for struct, frame, _ in CASES]
	assert any(taken) and not all(taken)
	wrong = [f"{struct} {frame}: tshark says {sorted(experts)}"
	         for (struct, frame, _), experts, whole
	         in zip(CASES, said, taken) if bool(experts) == whole]
	assert not wrong, "\n".join(wrong)
