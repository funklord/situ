"""A checksum over a struct holding a number no reader can read is not
checked (26.1699).

flac's `frame_header` sums `frame_fields`, which holds a UTF-8 coded
number. Where its first byte is 0xFF there is no number, the struct has no
extent, and both walkers refuse the sum; the dissector measured the struct
as the four bytes before the number and said `Bad, should be ...`. Its
verdict -- whether it shows one at all, and the sum it wants -- is held to
the walker's over messages that are mostly numbers and often not.
"""

from __future__ import annotations

import random
from pathlib import Path

import pytest

from situc import pack as packer
from situc.cli import analyse
from situc.dissector import generate
from situc.parser import parse
from test_dissector import LUA, PROTOFIELD, _shown, _walked, read_back
from walker.image import load

ROOT = Path(__file__).resolve().parents[2]

SCHEMA = """target buffer;
endian big;
bit_order msb_first;
varint_type utf { encoding = utf8; max_bits = 36; }
varint_type leb { encoding = leb128; max_bits = 14; max_bytes = 2; }
codec crc8_smbus { kernel = polynomial(width = 8, poly = 0x07); }
impl crc8_smbus derived;
struct coded_fields { u8 sync; utf number; u8 after; }
struct leb_fields   { u8 sync; leb number; u8 after; }
struct coded_frame {
	authenticated summed { coded_fields fields; }
	checksum u8 crc[1] covers(summed) is crc8_smbus;
}
struct leb_frame {
	authenticated summed { leb_fields fields; }
	checksum u8 crc[1] covers(summed) is crc8_smbus;
}
"""


@pytest.mark.skipif(LUA is None, reason="no Lua interpreter")
def test_the_verdict_is_the_walkers(tmp_path: Path) -> None:
	schema = tmp_path / "summed.situ"
	schema.write_text(SCHEMA, encoding="ascii")
	source, resolved, _ = analyse(schema)
	parsed = parse(source)
	text   = generate(parsed, resolved, "summed")
	lua    = tmp_path / "summed.lua"
	lua.write_text(text, encoding="ascii")
	image  = load(packer.pack(parsed, resolved, metadata=True)[0])
	kinds  = {abbrev: (kind, base)
	          for kind, abbrev, base in PROTOFIELD.findall(text)}

	rng = random.Random(20261225)
	refused = compared = 0
	wrong: list[str] = []
	for name in ("coded_frame", "leb_frame"):
		for _ in range(80):
			data = bytes(rng.choice((0x00, 0x41, 0x80, 0xBF, 0xC3, 0xE2,
			                         0xFF, rng.randrange(256)))
			             for _ in range(rng.randrange(3, 9)))
			_, rows = read_back(lua, name, data)
			_, said = _shown(rows, name, kinds)
			_, read = _walked(image, name, data)
			refused += read.get("crc.sum#shown") == 0
			# Whether a verdict is shown at all, absent being none where the
			# frame was dissected; and the sum it wants, where it says one
			# -- `Good` says no number. Below its minimum a frame is
			# declined whole, and says nothing either way.
			if any(row[0].startswith(f"{name}.") for row in rows):
				said.setdefault("crc.sum#shown", 0)
			for member in ("crc.sum#shown", "crc.sum"):
				if member not in read or member not in said:
					continue
				compared += 1
				if said[member] != read[member]:
					wrong.append(f"{name} {data.hex()}: {member} is"
					             f" {said.get(member)} to the dissector"
					             f" and {read[member]} to the walker")
	assert not wrong, "\n".join(wrong[:20])
	assert refused >= 20 and compared >= 150, (refused, compared)


@pytest.mark.skipif(LUA is None, reason="no Lua interpreter")
def test_flacs_header_with_no_number_is_not_checked(tmp_path: Path) -> None:
	path = ROOT / "example" / "flac" / "flac.situ"
	source, resolved, _ = analyse(path)
	lua = tmp_path / "flac.lua"
	lua.write_text(generate(parse(source), resolved, "flac"), encoding="ascii")
	_, rows = read_back(lua, "frame_header", bytes.fromhex("ffffffffffffce"))
	assert [row for row in rows if row[0].endswith(".status")] == []
