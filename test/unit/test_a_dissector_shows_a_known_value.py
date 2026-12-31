"""Wireshark shows a known item's value, not its bytes alone (26.1958).

A row of a tlv region named its item, and what it carries stood there as
bytes: `fields: 08e907 (user_id)`, a protobuf varint for the reader to work
out by hand, where 26.1954 reads it in the four languages. The values here
are worked by hand, and read out of tshark itself.
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

from situc.cli import analyse
from situc.dissector import generate
from situc.parser import parse

ROOT = Path(__file__).resolve().parents[2]

SCHEMA = """target buffer;
endian little;
varint_type tag64 { encoding = leb128; max_bits = 64; }
varint_type zz { encoding = leb128; max_bits = 64; transform = zigzag; }
enum color : i32 { red = 0, green = 1, none = -1, default = pass, }
struct pair { u8 a; u8 b [max = 9]; }
struct m [limit = 3] {
	tlv f (
		tag_type       = tag64,
		tag_decode     = { field = tag >> 3, wire = tag & 0x7 },
		tag_identity   = field,
		value_size     = switch (wire) {
			case 0: self_delimiting,
			case 1: 8,
			case 2: prefixed(tag64),
			case 5: 4,
			default: error,
		},
		duplicate_tags = allowed,
		unknown        = skip,
		known          = {
			1 : { name = narrow, wire = 0, type = i32 },
			2 : { name = wide, wire = 0, type = tag64 },
			3 : { name = signed, wire = 0, type = zz },
			4 : { name = shade, wire = 0, type = color },
			5 : { name = single, wire = 5, type = f32 },
			6 : { name = double, wire = 1, type = f64 },
			7 : { name = many, wire = 0, type = tag64[] },
			8 : { name = fixed, wire = 2, type = u32[], form = run },
			9 : { name = pairs, wire = 2, type = pair[] },
			10 : { name = long, wire = 0, type = i64 },
			11 : { name = eight, wire = 1, type = i64 },
			12 : { name = own, wire = 2, type = m },
		},
	);
}
"""

ONES = "ffffffffffffffffff01"

#: An item, and what its row says after its bytes.
ITEMS = [
	(f"08{ONES}", "(narrow): -1"),
	("08feffffff0f", "(narrow): -2"),
	(f"10{ONES}", "(wide): 18446744073709551615"),
	("1803", "(signed): -2"),
	("1804", "(signed): 2"),
	("2001", "(shade): green (1)"),
	(f"20{ONES}", "(shade): none (-1)"),
	("2007", "(shade): Unknown (7)"),
	("2dcdcccc3d", "(single): 0.1"),
	("31000000000000f83f", "(double): 1.5"),
	("3805", "(many): 5"),
	("3a0301ac02", "(many): 1, 300"),
	("3a0901010101010101010a", "(many): 1, 1, 1, 1, 1, 1, 1, 1, ..."),
	("42080100000002000000", "(fixed): 1, 2"),
	(f"50{ONES}", "(long): -1"),
	("59feffffffffffffff", "(eight): -2"),
	# On another wire, and a run that ends inside a number: no value of the
	# type, and the bytes as they were.
	("0a0105", "(narrow)"),
	("3a0180", "(many)"),
	("4206010000000200", "(fixed)"),
]

needs_tshark = pytest.mark.skipif(
	shutil.which("tshark") is None or shutil.which("text2pcap") is None,
	reason="needs tshark and text2pcap")


def _shown(tmp_path: Path, schema: Path, struct: str, packet: str) -> list[str]:
	"""The lines tshark shows of `packet` under `struct`."""
	source, resolved, _ = analyse(schema)
	script = tmp_path / "unit.lua"
	script.write_text(generate(parse(source), resolved, "unit")
	                  + 'DissectorTable.get("wtap_encap")'
	                  f":add(wtap.USER0, {struct})\n", encoding="ascii")
	held = bytes.fromhex(packet.replace(" ", ""))
	dump = tmp_path / "p.hex"
	dump.write_text(f"000000 {held.hex(' ')}\n", encoding="ascii")
	capture = tmp_path / "p.pcap"
	subprocess.run(["text2pcap", "-q", "-l", "147", str(dump), str(capture)],
	               check=True, capture_output=True)
	shown = subprocess.run(["tshark", "-r", str(capture),
	                        "-X", f"lua_script:{script}", "-V"],
	                       capture_output=True, text=True, timeout=120)
	said = shown.stdout + shown.stderr
	assert "Lua Error" not in said and "Dissector bug" not in said, said
	lines = [line.strip() for line in shown.stdout.splitlines()]
	return lines[lines.index(f"unit.{struct} (situ)") + 1:]


@needs_tshark
def test_each_value_is_what_its_type_says(tmp_path: Path) -> None:
	schema = tmp_path / "unit.situ"
	schema.write_text(SCHEMA, encoding="ascii")
	lines = _shown(tmp_path, schema, "m", "".join(item for item, _ in ITEMS))
	assert [line for line in lines if line] == [
		f"f: {item} {said}" for item, said in ITEMS]


@needs_tshark
def test_a_run_of_structs_is_each_of_them(tmp_path: Path) -> None:
	schema = tmp_path / "unit.situ"
	schema.write_text(SCHEMA, encoding="ascii")
	lines = _shown(tmp_path, schema, "m", "4a04 0102 030b")
	assert lines[:7] == ["f: 4a040102030b (pairs)", "unit.pair (situ)",
	                     "a: 1", "b: 2", "unit.pair (situ)", "a: 3", "b: 11"]
	assert any("`b` is above its [max] of 9" in line for line in lines)


@needs_tshark
def test_what_holds_itself_stops_where_the_readers_stop(tmp_path: Path) -> None:
	schema = tmp_path / "unit.situ"
	schema.write_text(SCHEMA, encoding="ascii")
	three = _shown(tmp_path, schema, "m", "6206 6204 6202 0801")
	assert "f: 0801 (narrow): 1" in three
	assert not any("nested more than" in line for line in three)
	four = _shown(tmp_path, schema, "m", "6208 6206 6204 6202 0801")
	assert "f: 0801 (narrow): 1" not in four
	assert any("`f` is nested more than 3 deep" in line for line in four)


@needs_tshark
def test_an_option_of_coap_is_its_number(tmp_path: Path) -> None:
	"""RFC 7252 3.2: an unsigned integer in as many bytes as it needs, and
	none of them for 0."""
	lines = _shown(tmp_path, ROOT / "example/coap/coap.situ", "coap",
	               "40011234 c132 20 320640 d021 03616263")
	assert [line for line in lines if line.startswith("options: ")] == [
		"options: c132 (content_format): 50",
		"options: 20 (max_age): 0",
		"options: 320640 (accept): 1600",
		# 17 and 46 more is one the schema has no name for, whose raw tag
		# is another option's number.
		"options: d021", "options: 03616263"]
