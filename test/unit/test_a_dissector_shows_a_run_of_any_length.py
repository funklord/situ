"""A run of more than 500 records is shown to its end in tshark (26.1761).

Each nested struct's dissector was called through `Dissector.get(...):call`,
which makes it a protocol layer of the packet's, and Wireshark holds a packet
to `gui.max_tree_depth` layers, 500: the next element was a Lua error and
nothing after it was shown. The nested dissector is a function of the file's
and is called as one.

Only tshark can say so: the Lua harness keeps no layers.
"""
from __future__ import annotations

import shutil
import subprocess
from pathlib import Path
from struct import pack as pack_bytes

import pytest

from situc.cli import analyse
from situc.dissector import generate
from situc.parser import parse

SCHEMA = """target buffer;
endian big;
struct pair { u8 a; u8 b; }
struct each { u8 n; u8 body[n]; }
struct list { u16 n; pair pairs[n]; each rest[remaining]; }
"""


@pytest.mark.skipif(shutil.which("tshark") is None, reason="no tshark")
def test_every_record_of_a_long_run_is_shown(tmp_path: Path) -> None:
	source = tmp_path / "held.situ"
	source.write_text(SCHEMA, encoding="ascii")
	text, resolved, _ = analyse(source)
	script = tmp_path / "held.lua"
	script.write_text(generate(parse(text), resolved, "held")
	                  + 'DissectorTable.get("wtap_encap")'
	                  ":add(wtap.USER0, list)\n", encoding="ascii")
	many   = 1200
	packet = many.to_bytes(2, "big") + b"\1\2" * many + b"\1\7" * many
	(tmp_path / "held.pcap").write_bytes(
		pack_bytes("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 147)
		+ pack_bytes("<IIII", 0, 0, len(packet), len(packet)) + packet)
	shown = subprocess.run(
		["tshark", "-r", str(tmp_path / "held.pcap"),
		 "-X", f"lua_script:{script}", "-T", "fields",
		 "-e", "situ.pair.b", "-e", "situ.each.body", "-e", "_ws.lua.text"],
		capture_output=True, text=True, timeout=120)
	assert "failed assertion" not in shown.stderr, shown.stderr[-600:]
	pairs, bodies, *_ = shown.stdout.rstrip("\n").split("\t")
	assert pairs.split(",") == ["2"] * many
	assert bodies.split(",") == ["07"] * many
