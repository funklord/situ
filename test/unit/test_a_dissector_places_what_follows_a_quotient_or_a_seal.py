"""A run counted by a quotient of what remains, and a sealed region sized by
a field the walk places, have lengths in the dissector (26.1767).

A pack index's `large_offsets[max(remaining, 40) / 8 - 5]` was shown raw to
the end, over the two checksums after it; keystore's sealed body, whose
`length` stands behind a variant, was not shown and neither was its tag. So
nothing said that a frame cuts either.

Asked of tshark over the examples' own vectors, whole and cut, against the
walker's verdict; and of the Lua harness for what is placed after them.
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

ROOT      = Path(__file__).resolve().parents[2]
TSHARK    = shutil.which("tshark")
TEXT2PCAP = shutil.which("text2pcap")

QUOTIENT = """target buffer;
endian big;
struct table {
	u8  id;
	u16 pairs[max(remaining, 4) / 2 - 2];
	u8  first[2];
	u8  second[2];
}
"""


def vector(example: str, struct: str) -> bytes:
	"""The first message of `struct` in an example's vectors."""
	text = (ROOT / "example" / example / f"{example}.vectors") \
		.read_text(encoding="utf-8")
	return next(bytes.fromhex("".join(line.split()[2:]))
	            for line in text.splitlines()
	            if line.split()[:1] == [struct])


def wrongly_said(tmp_path: Path, schema: str,
		cases: list[tuple[str, str, bool]]) -> list[str]:
	"""Each frame tshark flags and the walker takes, or the reverse."""
	said, image = shown_by_tshark(tmp_path, schema, cases)
	wrong = []
	for (struct, frame, whole), experts in zip(cases, said):
		if bool(experts) == whole:
			wrong.append(f"{struct} {len(frame) // 2} bytes: tshark says"
			             f" {sorted(experts)}")
		walked = walker_says(image, struct, bytes.fromhex(frame))
		if (walked == report.CLEAN) != whole:
			wrong.append(f"{struct} {len(frame) // 2} bytes: the walker"
			             f" says {walked}")
	return wrong


@pytest.mark.skipif(TSHARK is None or TEXT2PCAP is None,
                    reason="needs tshark and text2pcap")
def test_a_run_counted_by_a_quotient(tmp_path: Path) -> None:
	assert not wrongly_said(tmp_path, QUOTIENT, [
		("table", "01 0001 aabb ccdd".replace(" ", ""), True),
		("table", "01 aabb ccdd".replace(" ", ""), True),
		("table", "01 aabb cc".replace(" ", ""), False),
		("table", "01 aabb".replace(" ", ""), False),
	])


@pytest.mark.skipif(TSHARK is None or TEXT2PCAP is None,
                    reason="needs tshark and text2pcap")
@pytest.mark.parametrize("example, struct, last", [
	("gitidx",   "pack_index", 40),
	("keystore", "keystore",   20),
])
def test_a_tail_the_frame_cuts(tmp_path: Path, example: str, struct: str,
		last: int) -> None:
	schema = (ROOT / "example" / example / f"{example}.situ") \
		.read_text(encoding="ascii")
	whole = vector(example, struct)
	# git checks a pack index's trailers by hashing, which no reader does.
	assert not wrongly_said(tmp_path, schema, [
		(struct, whole.hex(), True),
		*((struct, whole[:-less].hex(), False)
		  for less in (1, last // 2, last)),
	])


@pytest.mark.skipif(LUA is None, reason="no Lua interpreter")
def test_the_tag_is_shown_where_it_stands(tmp_path: Path) -> None:
	text, resolved, _ = analyse(ROOT / "example/keystore/keystore.situ")
	lua = tmp_path / "keystore.lua"
	lua.write_text(generate(parse(text), resolved, "keystore"),
	               encoding="ascii")
	whole = vector("keystore", "keystore")
	consumed, rows = read_back(lua, "keystore", whole)
	assert consumed == len(whole)
	assert rows[-1] == ("keystore.tag", len(whole) - 16, 16,
	                    whole[-16:].hex())
