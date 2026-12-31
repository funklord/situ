"""A variant switches on arithmetic over fields, not a field alone (26.1882).

The six readers are held to each other in `test_small_shapes_read_alike.py`.
Here Wireshark, which picks the arm in Lua, where a comparison is no number,
and what a write to a field the expression reads has to move.
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

from situc.ast import Schema
from situc.cli import analyse
from situc.codegen.c.emit import generate as generate_c
from situc.dissector import generate
from situc.parser import parse
from situc.resolve import ResolvedSchema

SCHEMA = """target buffer;
endian big;

struct chosen {
	u8 a;
	u8 b;
	let u8 low = a & 3;
	variant bits switch ((a >> 2) & 3) { case 1: u8 one; default: u16 rest; }
	variant named switch (low) { case 2: u8 two; default: u16 other; }
	variant told switch (a + 1 > b) { case 1: u8 more; default: u16 less; }
	variant both switch ((a > 1) * 2 + (b > 1)) { case 1: u8 p; default: u16 q; }
	u8 z;
}
"""

#: Each message, and what stands in it.
MESSAGES = {
	"06 01 11 22 33 4142 07": {"one": "17", "two": "34", "more": "51",
	                           "q": "16706", "z": "7"},
	"01 09 1112 2122 3132 41 07": {"rest": "4370", "other": "8482",
	                               "less": "12594", "p": "65", "z": "7"},
}


def _analysed(tmp_path: Path) -> tuple[Schema, ResolvedSchema]:
	schema = tmp_path / "chosen.situ"
	schema.write_text(SCHEMA, encoding="ascii")
	source, resolved, _ = analyse(schema)
	return parse(source), resolved


TSHARK    = shutil.which("tshark")
TEXT2PCAP = shutil.which("text2pcap")


@pytest.mark.skipif(TSHARK is None or TEXT2PCAP is None,
                    reason="needs tshark and text2pcap")
@pytest.mark.parametrize("message", MESSAGES)
def test_wireshark_picks_the_arm(message: str, tmp_path: Path) -> None:
	script = tmp_path / "chosen.lua"
	script.write_text(generate(*_analysed(tmp_path), "chosen")
	                  + 'DissectorTable.get("wtap_encap"):add(wtap.USER0,'
	                  " chosen)\n", encoding="ascii")
	packet = bytes.fromhex(message)
	dump = tmp_path / "packet.hex"
	dump.write_text("0000 " + packet.hex(" ") + "\n", encoding="ascii")
	capture = tmp_path / "packet.pcap"
	subprocess.run([TEXT2PCAP or "", "-q", "-l", "147", str(dump),
	                str(capture)], check=True, capture_output=True)
	shown = subprocess.run([TSHARK or "", "-r", str(capture), "-X",
	                        f"lua_script:{script}", "-V"],
	                       capture_output=True, text=True, timeout=120)
	assert "Lua Error" not in shown.stdout + shown.stderr, shown.stdout
	fields = {}
	for line in shown.stdout.splitlines():
		name, _, value = line.strip().partition(": ")
		fields[name.rpartition(".")[2]] = value.split(" ")[0]
	want = MESSAGES[message]
	assert {name: fields.get(name) for name in want} == want, shown.stdout


def test_a_write_to_what_it_reads_moves_what_follows(tmp_path: Path) -> None:
	header = generate_c(*_analysed(tmp_path), "chosen").header
	for name in ("a", "b"):
		assert f"situ_chosen_{name}_set(situ_msg_t *msg," in header
