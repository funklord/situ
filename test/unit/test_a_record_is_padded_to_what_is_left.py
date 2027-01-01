"""`padding[min(align_up(n, 4) - n, remaining)]` has a length (26.2074).

SCTP pads each chunk to four bytes, and the last may go without. The
dissector had no length for a member sized by `remaining` and more, nor for a
variant that switches on it, so a run of such records was one raw row, and a
checksum over the run had a verdict where the readers refuse the sum of a run
that does not fit.
"""

from __future__ import annotations

import random
from pathlib import Path

import pytest

from test_dissector import LUA, _read_all

from situc.dissector import generate
from situc.layout import solve
from situc.pack import pack
from situc.parser import parse_text
from situc.resolve import resolve
from walker import report
from walker.image import Image, load

TEXT = """target buffer;
endian big;
codec plain { kernel = byte_sum(width = 8); }
impl plain derived;
struct record {
	u8 kind;
	u8 n [min = 2];
	u8 body[n - 2];
	u8 padding[min(align_up(n, 4) - n, remaining)];
}
struct tail { u8 a[2]; variant v switch (remaining) {
	case 0: nothing none; case 1: u8 x; default: u8 rest[remaining]; } }
struct nothing { }
struct s {
	authenticated whole {
		u8 lead;
		checksum u8 sum[1] covers(whole) is plain [self_as = 0];
		record records[remaining];
	}
}
struct t { tail tails[remaining]; }
varint_type uvar { encoding = leb128; max_bits = 32; }
struct some { u8 k; record held[min(k, remaining)]; }
struct more { u8 k; uvar held[min(k, remaining)]; }
struct v { some first; u8 z; }
struct w { more first; u8 z; }
"""


def _readers(tmp_path: Path) -> tuple[Path, Image]:
	parsed   = parse_text(TEXT)
	resolved = resolve(parsed, solve(parsed))
	lua      = tmp_path / "padded.lua"
	lua.write_text(generate(parsed, resolved, "padded"), encoding="ascii")
	return lua, load(pack(parsed, resolved, metadata=True)[0])


def _drawn(draw: random.Random) -> bytes:
	"""Records, some with a length past the end or less than its own two
	bytes, and the last with its padding or without."""
	held = bytes((7, 0))
	for _ in range(draw.randrange(5)):
		n     = draw.choice((2, 3, 4, 5, 6, 9))
		held += bytes((1, n)) + bytes(n - 2) + bytes(-n % 4)
	least = draw.choice((0, 0, 1, 2, 3, 4))
	return held[:len(held) - least] if len(held) > 2 + least else held


@pytest.mark.skipif(LUA is None, reason="no Lua")
def test_the_dissector_walks_them_as_the_readers_do(tmp_path: Path) -> None:
	lua, image = _readers(tmp_path)
	draw = random.Random(3)
	told: dict[bool, int] = {True: 0, False: 0}
	for _ in range(60):
		message = _drawn(draw)
		_, rows, _ = _read_all(lua, "s", message)
		said = dict(line.split(" ", 1) for line in report.listing(
			image, message).split("-- s\n")[1].split("-- ")[0].splitlines()
			if " " in line)
		shown = sum(row[0].endswith("record.kind") for row in rows)
		assert shown == int(said["records"].split("count=")[1].split()[0]), (
			message.hex(), rows)
		judged = any(row[0].endswith("sum.status") for row in rows)
		assert judged == (said["sum.sum"] != "refused"), message.hex()
		told[judged] += 1
	assert min(told.values()) > 8, told


@pytest.mark.skipif(LUA is None, reason="no Lua")
def test_a_header_cut_short_is_no_whole_record(tmp_path: Path) -> None:
	"""One byte of a `tail` is less than its two, and what is left behind it
	is none, not one less than none that makes the whole fit."""
	lua, _ = _readers(tmp_path)
	for message, tails, cut in ((b"\1\2", 1, False), (b"\1\2\3", 1, False),
	                            (b"\1", 0, True), (b"\1\2\3\4\5", 1, False)):
		_, rows, experts = _read_all(lua, "t", message)
		assert sum(row[0].endswith("tail.a") for row in rows) == tails, rows
		assert bool(experts) == cut, (message, experts)


@pytest.mark.skipif(LUA is None, reason="no Lua")
@pytest.mark.parametrize(("struct", "message", "last"), [
	("v", b"\2\1\3\0\0\1\2\0\0\x77", 9), ("v", b"\0\x77", 1),
	("w", b"\3\1\x81\1\5\x77", 5), ("w", b"\0\x77", 1),
])
def test_what_stands_behind_a_count_of_them(struct: str, message: bytes,
		last: int, tmp_path: Path) -> None:
	lua, image = _readers(tmp_path)
	said = report.listing(image, message).split(f"-- {struct}\n")[1]
	assert f"z {0x77}" in said.split("-- ")[0].splitlines(), said
	_, rows, _ = _read_all(lua, struct, message)
	assert [row[1] for row in rows if row[0].endswith(f"{struct}.z")] \
		== [last], rows
