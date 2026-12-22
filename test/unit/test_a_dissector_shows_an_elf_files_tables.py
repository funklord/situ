"""ELF64's program and section headers in the dissector, held to readelf.

`programs at phoff` and `sections at shoff` are placed by u64 fields, and
the dissector placed a member only by one field of at most four bytes, so
ELF64's tables were never shown: a comment said it could not read them
(26.1614). The place is an expression over the struct's fields now, as a
size is, read in the message.
"""

from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path

import pytest

from situc.cli import analyse
from situc.dissector import generate
from situc.parser import parse
from test_dissector import LUA, _read_all

ROOT   = Path(__file__).resolve().parents[2]
BINARY = Path("/bin/true")


def _readelf(*flags: str) -> str:
	return subprocess.run(["readelf", "-W", *flags, str(BINARY)],
	                      capture_output=True, text=True, check=True,
	                      timeout=60).stdout


def _theirs() -> tuple[list[int], list[int]]:
	"""Each program header's file offset, and each section's, as readelf
	reads them, in order."""
	programs = [int(found[1], 16) for found in re.finditer(
		r"(?m)^\s+[A-Z_]+\s+0x([0-9a-f]+) 0x", _readelf("-l"))]
	sections = [int(found[1], 16) for found in re.finditer(
		r"(?m)^\s+\[\s*\d+\] \S*\s+\S+\s+[0-9a-f]+ ([0-9a-f]+) ",
		_readelf("-S"))]
	return programs, sections


def _lua(tmp_path: Path) -> Path:
	source, resolved, _ = analyse(ROOT / "example" / "elf" / "elf.situ")
	lua = tmp_path / "elf.lua"
	lua.write_text(generate(parse(source), resolved, "elf"), encoding="ascii")
	return lua


@pytest.mark.skipif(LUA is None or shutil.which("readelf") is None
                    or not BINARY.is_file()
                    or BINARY.read_bytes()[4:5] != b"\x02",
                    reason="needs Lua, readelf and an ELF64 /bin/true")
def test_the_tables_are_readelfs(tmp_path: Path) -> None:
	programs, sections = _theirs()
	assert programs and sections
	_, rows, _ = _read_all(_lua(tmp_path), "elf64", BINARY.read_bytes())
	assert [int(value) for field, _, _, value in rows
	        if field == "program_header.offset"] == programs
	assert [int(value) for field, _, _, value in rows
	        if field == "section_header.offset"] == sections


@pytest.mark.skipif(shutil.which("tshark") is None
                    or shutil.which("text2pcap") is None
                    or shutil.which("readelf") is None
                    or not BINARY.is_file() or BINARY.stat().st_size > 60000
                    or BINARY.read_bytes()[4:5] != b"\x02",
                    reason="needs tshark, readelf and a small ELF64 /bin/true")
def test_wireshark_shows_the_tables(tmp_path: Path) -> None:
	"""In Wireshark, the file carried in UDP: its tvb starts 42 bytes into
	the frame, so a table placed from the frame would be 42 bytes early."""
	programs, sections = _theirs()
	script = tmp_path / "bound.lua"
	script.write_text(_lua(tmp_path).read_text(encoding="ascii")
	                  + 'DissectorTable.get("udp.port"):add(9999, elf64)\n',
	                  encoding="ascii")
	data = BINARY.read_bytes()
	dump = tmp_path / "elf.hex"
	dump.write_text("".join(f"{at:06x} {data[at:at + 16].hex(' ')}\n"
	                        for at in range(0, len(data), 16)),
	                encoding="ascii")
	capture = tmp_path / "elf.pcap"
	subprocess.run(["text2pcap", "-q", "-u", "1000,9999", str(dump),
	                str(capture)], check=True, capture_output=True)
	shown = subprocess.run(["tshark", "-r", str(capture), "-X",
	                        f"lua_script:{script}", "-T", "fields", "-e",
	                        "situ.program_header.offset", "-e",
	                        "situ.section_header.offset"],
	                       capture_output=True, text=True, timeout=120)
	assert "Lua: Error" not in shown.stderr, shown.stderr
	line = shown.stdout.strip().splitlines()[-1].split("\t")
	assert [int(one) for one in line[0].split(",")] == programs
	assert [int(one) for one in line[1].split(",")] == sections
