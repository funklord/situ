"""A dissector checks a delimited run's bytes, and a run's encoding
(26.1733).

26.1485 held a run of the struct's own to its `[chars]` and `[matches]`,
counted, sized or to the end, and left a delimited one: its `at` is past
its delimiter. And no run was held to its `[encoding]`. A tshark sweep
found 101 frames the walker refuses for one of the three shown as well
formed: HTTP's method and target, SMTP's verb, SSH's software version,
MQTT's topics. A delimited run is checked now over its content, from
where it starts to its delimiter, untrimmed, as `_span_bytes` reads it;
and a run with a count, one the data sizes, or a delimited one is held
to its encoding where the packer writes the row (`ENCODING_CODE`),
`<run>_encoding`, as Python's strict decoder holds it for the walker.

Asked of tshark, and each frame's experts held to the walker's verdict
and the check it names.
"""
from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from test_a_dissector_holds_a_value_to_its_check import shown_by_tshark, \
	walker_says
from walker import report

TSHARK    = shutil.which("tshark")
TEXT2PCAP = shutil.which("text2pcap")

SCHEMA = """target buffer;
endian big;
grammar word = "[a-z]+(-[a-z]+)*";
struct line {
	u8  head[] until " " [chars = "a-z"];
	u8  name[] until ";" [matches = word];
	u8  text[] until "\\n" [encoding = utf8];
}
struct sized {
	u8   n;
	u8   text[n] [encoding = utf8];
	u8   m;
	u16  wide[m] [encoding = utf16le];
	u8   rest[2] [encoding = ascii];
}
"""

#: (struct, frame, the member refused and the walker's check, or None).
CASES: list[tuple[str, str, tuple[str, str] | None]] = [
	("line", "6162 20 63642d6566 3b c3a9 0a", None),
	("line", "20 61 3b 0a", None),
	("line", "6162 20 61 3b f09f9880 0a", None),
	("line", "6141 20 61 3b 0a", ("head", "chars")),
	("line", "6162 20 63642d 3b 0a", ("name", "matches")),
	("line", "6162 20 3b 0a", ("name", "matches")),
	("line", "6162 20 61 3b e08080 0a", ("text", "encoding")),
	("line", "6162 20 61 3b eda080 0a", ("text", "encoding")),
	("line", "6162 20 61 3b c3 0a", ("text", "encoding")),
	("line", "6162 20 61 3b f4908080 0a", ("text", "encoding")),
	("sized", "02 c3a9 02 3dd800de 4142", None),
	("sized", "00 00 4142", None),
	("sized", "02 c0af 00 4142", ("text", "encoding")),
	("sized", "00 01 3dd8 4142", ("wide", "encoding")),
	("sized", "00 01 00de 4142", ("wide", "encoding")),
	("sized", "00 00 41c2", ("rest", "encoding")),
]


@pytest.mark.skipif(TSHARK is None or TEXT2PCAP is None,
                    reason="needs tshark and text2pcap")
def test_a_delimited_runs_bytes_and_an_encoding_are_checked(
		tmp_path: Path) -> None:
	said, image = shown_by_tshark(tmp_path, SCHEMA, CASES)
	wrong = []
	for (struct, frame, wanted), experts in zip(CASES, said):
		want = set() if wanted is None \
			else {f"situ.{struct}.{wanted[0]}_{wanted[1]}"}
		if experts != want:
			wrong.append(f"{struct} {frame}: tshark says {sorted(experts)},"
			             f" wanted {sorted(want)}")
		walked = walker_says(image, struct, bytes.fromhex(frame))
		if walked != (report.CLEAN if wanted is None else wanted):
			wrong.append(f"{struct} {frame}: the walker says {walked}")
	assert not wrong, "\n".join(wrong)
	assert {one[2][1] for one in CASES if one[2] is not None} \
		== {"chars", "matches", "encoding"}
