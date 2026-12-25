"""A dissector checks the selected arm's bytes (26.1734).

26.1485 held a run of the struct's own to its `[chars]` and `[matches]`
and left an arm's member. Every reader asks the arm the discriminant
selects what it asks a member -- its class, its grammar, its delimiter,
its encoding, a text number's digits (`_arm_selects`) -- and the
dissector asked none of them. Each is MALFORMED now, named for the arm's
member and the check, over the arm's span; a delimited arm's content is
what its scan finds.

The walker names the variant for a refusal inside an arm, with no check,
so each frame is held to its verdict alone, and tshark's experts to the
check the frame breaks.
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
struct picked {
	u8 pick;
	u8 n;
	variant held switch (pick) {
		case 1:  u8           line[] until "\\n" [encoding = utf8];
		case 2:  u8           tag[n] [chars = "a-z"];
		case 3:  u8           name[n] [matches = word];
		case 4:  decimal u16  count[3];
		case 5:  u8           text[n] [encoding = ascii];
		case 6:  decimal u16  code until " " max 4 [minimal];
		default: error;
	}
}
"""

#: (struct, frame, refused by the walker, the expert tshark raises).
CASES: list[tuple[str, str, bool, str | None]] = [
	("picked", "01 00 c3a9 0a", False, None),
	("picked", "01 00 e08080 0a", True, "held.line_encoding"),
	("picked", "01 00 6162", True, "held.line_terminated"),
	("picked", "02 03 616263", False, None),
	("picked", "02 03 614263", True, "held.tag_chars"),
	("picked", "03 05 61622d6364", False, None),
	("picked", "03 03 61622d", True, "held.name_matches"),
	("picked", "04 00 393939", False, None),
	("picked", "04 00 39 3a 39", True, "held.count_digits"),
	("picked", "05 02 4142", False, None),
	("picked", "05 02 41c2", True, "held.text_encoding"),
	("picked", "06 00 323030 20", False, None),
	("picked", "06 00 303230 20", True, "held.code_digits_minimal"),
	("picked", "06 00 327830 20", True, "held.code_digits"),
]


@pytest.mark.skipif(TSHARK is None or TEXT2PCAP is None,
                    reason="needs tshark and text2pcap")
def test_the_selected_arms_bytes_are_checked(tmp_path: Path) -> None:
	said, image = shown_by_tshark(tmp_path, SCHEMA,
	                              [one[:3] for one in CASES])
	wrong = []
	for (struct, frame, refused, wanted), experts in zip(CASES, said):
		want = set() if wanted is None else {f"situ.{struct}.{wanted}"}
		if experts != want:
			wrong.append(f"{struct} {frame}: tshark says {sorted(experts)},"
			             f" wanted {sorted(want)}")
		walked = walker_says(image, struct, bytes.fromhex(frame))
		if (walked != report.CLEAN) != refused:
			wrong.append(f"{struct} {frame}: the walker says {walked}")
	assert not wrong, "\n".join(wrong)
