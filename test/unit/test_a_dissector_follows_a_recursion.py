"""The dissector follows a struct that contains itself, to its depth (26.936).

A struct in a recursion cycle had no extent here, "this file carries no
depth", so CBOR showed the first array's head and stopped, and so did JSON
and the s-expressions. The cycle's extent functions are declared ahead of
each other now, and each counts how deep it is and measures nothing past
its struct's `[limit]` or `[depth]`, which ends the walk as any element of
no extent does.
"""

from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path
from struct import pack

import pytest

from test_dissector import LUA, dissect

ROOT  = Path(__file__).resolve().parents[2]
CBOR  = ROOT / "example" / "cbor" / "cbor.situ"


@pytest.mark.skipif(LUA is None, reason="no Lua interpreter")
def test_nesting_is_followed_to_the_depth_and_no_further(
		tmp_path: Path) -> None:
	"""`item` is `[depth = 64]`: sixty arrays around a 7 are shown to the
	7, and a hundred stop at the sixty-fourth array, with no error."""
	_, rows = dissect(tmp_path, CBOR, "item", bytes([0x81]) * 60 + b"\x07")
	assert sum(row[0] == "any_array.lead" for row in rows) == 60
	assert ("unsigned_integer.value", 60, 1, "7") in rows

	_, rows = dissect(tmp_path, CBOR, "item", bytes([0x81]) * 100 + b"\x07")
	assert sum(row[0] == "any_array.lead" for row in rows) == 64
	assert not any(row[0] == "unsigned_integer.value" for row in rows)


@pytest.mark.skipif(shutil.which("tshark") is None, reason="no tshark")
def test_wireshark_shows_a_nested_array_and_a_map(tmp_path: Path) -> None:
	"""`nested_array` and `mixed_map` from `cbor.vectors`: [1, [2, 3],
	[4, 5]] and {"a": 1, "b": [2, 3]}, every value and key shown."""
	subprocess.run([sys.executable, "-m", "situc", "gen-dissector",
	                str(CBOR), "--out", str(tmp_path)],
	               check=True, cwd=ROOT, capture_output=True)
	frames = [bytes.fromhex("8301820203820405"),
	          bytes.fromhex("a26161016162820203")]
	(tmp_path / "cbor.pcap").write_bytes(
		pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 147)
		+ b"".join(pack("<IIII", 0, 0, len(one), len(one)) + one
		           for one in frames))
	ran = subprocess.run(
		["tshark", "-X", f"lua_script:{tmp_path / 'cbor.lua'}", "-o",
		 'uat:user_dlts:"User 0 (DLT=147)","situ_cbor_item","0","","0",""',
		 "-r", str(tmp_path / "cbor.pcap"), "-T", "fields",
		 "-e", "situ.unsigned_integer.value", "-e", "situ.text_string.text"],
		check=True, capture_output=True, text=True, timeout=120)
	# The numbers, not their bytes: a varint is shown as what it spells
	# (26.941), and Wireshark takes the 64-bit value the dissector builds.
	assert ran.stdout.splitlines() == ["1,2,3,4,5\t", "1,2,3\t61,62"]


#: A place counted from the message, in a struct carried three bytes in.
PLACED = """target buffer;
endian big;
struct inner { u8 off; u8 v at off; }
struct outer { u8 pad[3]; inner i; }
"""


def _chain(links: int) -> bytes:
	"""`edges.linked_list`'s links two bytes apart, each `next` the place
	of the one after it in the message, the last 0."""
	return b"".join(bytes([2 * (at + 1) if at < links - 1 else 0, 0x10 + at])
	                for at in range(links))


@pytest.mark.skipif(LUA is None, reason="no Lua interpreter")
def test_a_place_from_the_message_is_read_there(tmp_path: Path) -> None:
	"""A bare `at E` counts from the message, and a struct carried in
	another is handed a sub-tvb whose offset 0 is its own: `v` was read
	at 3 + `off` (situ/43, 26.1612). And a chain of them, which the
	dissector stepped over in an arm, follows each link to where it is,
	as deep as `[limit = 4]` lets Python's `validate` go and no further,
	a cycle included."""
	from situc.dissector import generate
	from situc.layout import solve
	from situc.parser import parse_text
	from situc.resolve import resolve
	from test_dissector import read_back
	parsed = parse_text(PLACED)
	lua = tmp_path / "placed.lua"
	lua.write_text(generate(parsed, resolve(parsed, solve(parsed)), "placed"),
	               encoding="ascii")
	_, rows = read_back(lua, "outer", bytes([0xEE, 0xEE, 0xEE, 1, 0x55]))
	assert [row for row in rows if row[0] == "inner.v"] \
		== [("inner.v", 1, 1, "238")], rows

	edges = dissect(tmp_path, ROOT / "test" / "schema" / "edges.situ",
	                "linked_list", _chain(3))[1]
	assert [value for field, _, _, value in edges
	        if field == "linked_list.value"] == ["16", "17", "18"], edges
	for links, shown in ((5, 5), (6, 5)):
		rows = dissect(tmp_path, ROOT / "test" / "schema" / "edges.situ",
		               "linked_list", _chain(links))[1]
		assert len([row for row in rows if row[0] == "linked_list.value"]) \
			== shown, (links, rows)
	cycle = dissect(tmp_path, ROOT / "test" / "schema" / "edges.situ",
	                "linked_list", bytes([2, 0x10, 2, 0x11]))[1]
	assert [value for field, _, _, value in cycle
	        if field == "linked_list.value"] == ["16"] + ["17"] * 4, cycle
