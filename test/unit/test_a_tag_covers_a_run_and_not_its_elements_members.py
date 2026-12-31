"""A checksum over a run of structs whose numbers are `minimal` (26.1991).

XZ's index: a count and that many records of two numbers, one CRC over it.
What a tag covers was asked for the spelling of a number inside a record, by
a name the struct holding the run does not have.
"""

from __future__ import annotations

import importlib
import sys
import zlib
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "test" / "unit"))

import fourway							# noqa: E402
from situc.cli import main					# noqa: E402
from situc.layout import solve					# noqa: E402
from situc.parser import parse_text				# noqa: E402
from situc.resolve import resolve				# noqa: E402
from situc.traverse import covered_members			# noqa: E402
from test_drawn_schemas_are_read_alike import _read_alike	# noqa: E402

HEAD = "target buffer;\nendian big;\n"

SCHEMA = """codec crc32 {
	kernel = polynomial(width = 32, poly = 0x04C11DB7, init = 0xFFFFFFFF,
	                    xorout = 0xFFFFFFFF, reflect);
}
impl crc32 derived;
varint_type vli { encoding = leb128; max_bits = 63; minimal; }
struct record { vli packed; vli plain; }
struct table {
	authenticated whole {
		vli    count;
		record records[count];
	}
	checksum u8 crc[4] covers(whole) is crc32;
}
"""

WHOLE = b"\x02\x05\x81\x01\x80\x02\x00"
MESSAGES = [WHOLE + b"abcd", b"\x00abcd", b"\x01\x05\x81\x00abcd",
            b"\x81\x00\x05\x05abcd", WHOLE + b"abc", WHOLE[:4], b"\x01\x05"]


def test_the_run_is_covered_as_one() -> None:
	schema = parse_text(HEAD + SCHEMA)
	table  = resolve(schema, solve(schema)).structs["table"]
	tag    = next(entry.placement for entry in table.entries
	              if entry.placement.path == "table.crc")
	assert [one.path for one in covered_members(table, tag)] \
		== ["table.count", "table.records"]


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs all four toolchains")
def test_six_readers_read_it(tmp_path: Path) -> None:
	assert _read_alike(SCHEMA, MESSAGES, tmp_path) >= len(MESSAGES)


def test_python_checks_it(tmp_path: Path,
		monkeypatch: pytest.MonkeyPatch) -> None:
	schema = tmp_path / "covered_table.situ"
	schema.write_text(HEAD + SCHEMA, encoding="ascii")
	assert main(["build", str(schema), "--target", "python", "--out",
	             str(tmp_path)]) == 0
	monkeypatch.syspath_prepend(str(ROOT / "runtime" / "python"))
	monkeypatch.syspath_prepend(str(tmp_path))
	made = importlib.import_module("covered_table")
	data = WHOLE + zlib.crc32(WHOLE).to_bytes(4, "big")
	view = made.table.at(made.Message(bytearray(data)), 0, len(data))
	view.validate()
	view.crc_check()
	assert view.crc_covered() == (0, len(WHOLE))
	view = made.table.at(made.Message(bytearray(data[:-1] + b"?")), 0, len(data))
	with pytest.raises(made.ChecksumError):
		view.crc_check()
