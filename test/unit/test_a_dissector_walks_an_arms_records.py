"""A run of records in a variant arm is walked, each record to its own
dissector (26.1763).

The bytes were stepped over: DTLS's handshake fragments reached Wireshark as
nothing, and an arm whose records the frame cuts without a word. An arm of no
records was called cut short, though every reader takes one.

An arm that is `opaque` left the cursor
where it was, so what follows its variant was read from inside it.

Asked of tshark over the four ways a run in an arm ends -- its window, its
count, its rule and its terminator -- whole, cut and empty, against the
walker's verdict; and of the Lua harness for the rows, which are the records'
own.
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

TSHARK    = shutil.which("tshark")
TEXT2PCAP = shutil.which("text2pcap")

SCHEMA = """target buffer;
endian big;
struct item { u8 size; u8 data[size]; }
struct windowed {
	u8 kind;
	u8 length;
	variant body[length] switch (kind) {
		case 1:  item items[remaining];
		default: u8 raw[remaining];
	}
	u8 after;
}
struct counted {
	u8 kind;
	u8 n;
	variant body switch (kind) {
		case 1:  item items[n];
		default: u8 raw[2];
	}
	u8 after;
}
struct ruled {
	u8 kind;
	variant body switch (kind) {
		case 1:  item items[] while (size != 0) max 9;
		default: u8 raw[2];
	}
	u8 after;
}
struct ended {
	u8 kind;
	variant body switch (kind) {
		case 1:  item items[] until "\\xFF" max 9;
		default: u8 raw[2];
	}
	u8 after;
}
struct sealed_off {
	u8 kind;
	u8 length;
	variant body[length] switch (kind) {
		case 0:  u8 raw[remaining];
		default: opaque;
	}
	u8 after [must_eq = 0x7E];
}
"""

#: (struct, frame, whether every reader accepts it).
CASES: list[tuple[str, str, bool]] = [
	("windowed", "01 05 02aabb 01cc 99", True),
	("windowed", "01 00 99", True),
	("windowed", "01 04 02aabb 01 99", False),
	("windowed", "01 05 02aabb 01", False),
	("counted",  "01 02 02aabb 01cc 99", True),
	("counted",  "01 00 99", True),
	("counted",  "01 03 02aabb 01cc", False),
	("counted",  "01 02 02aabb 05cc 99", False),
	("ruled",    "01 02aabb 00 99", True),
	("ruled",    "01 00 99", True),
	("ruled",    "01 02aabb 05cc", False),
	("ended",    "01 02aabb ff 99", True),
	("ended",    "01 ff 99", True),
	("ended",    "01 02aabb 05cc", False),
	# An arm nothing describes is as long as its variant says.
	("sealed_off", "05 02 aabb 7e", True),
	("sealed_off", "05 00 7e", True),
	("sealed_off", "05 05 aa 7e", False),
]


@pytest.mark.skipif(TSHARK is None or TEXT2PCAP is None,
                    reason="needs tshark and text2pcap")
def test_an_arms_record_cut_short_is_malformed_to_tshark(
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


@pytest.mark.skipif(LUA is None, reason="no Lua interpreter")
@pytest.mark.parametrize("struct, frame", [
	("windowed", "01 05 02aabb 01cc 99"),
	("counted",  "01 02 02aabb 01cc 99"),
	("ruled",    "01 02aabb 01cc 00 99"),
	("ended",    "01 02aabb 01cc ff 99"),
])
def test_each_record_is_shown_and_what_follows_it(
		tmp_path: Path, struct: str, frame: str) -> None:
	source = tmp_path / "held.situ"
	source.write_text(SCHEMA, encoding="ascii")
	text, resolved, _ = analyse(source)
	lua = tmp_path / "held.lua"
	lua.write_text(generate(parse(text), resolved, "held"), encoding="ascii")
	whole = bytes.fromhex(frame)
	consumed, rows = read_back(lua, struct, whole)
	assert consumed == len(whole)
	assert [row[3] for row in rows if row[0] == "item.data"
	        and row[2]] == ["aabb", "cc"]
	assert rows[-1][0] == f"{struct}.after"
	assert rows[-1][3] == "153"
