"""`example/smbios`: tables drawn at random and one that QEMU made, and what
dmidecode says of them.

Each structure is drawn as long as some revision of the standard makes it, or
a few bytes longer, and its numbers are whatever they are. Compared are the
strings, each found by its number, and the numbers dmidecode prints as such;
a name it has for a number is its own table's.
"""

from __future__ import annotations

import importlib.util
import os
import random
import re
import shutil
import struct
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
DMIDECODE = shutil.which("dmidecode",
                         path=os.environ.get("PATH", "") + ":/usr/sbin:/sbin")

#: The bytes of each kind by the revisions that changed it, and where its
#: string numbers stand in it, counted from the structure's start.
KINDS: dict[int, tuple[tuple[int, ...], tuple[int, ...]]] = {
	0:  ((18, 19, 20, 24, 26), (4, 5, 8)),
	1:  ((8, 25, 27), (4, 5, 6, 7, 25, 26)),
	2:  ((8, 9, 15), (4, 5, 6, 7, 8, 10)),
	3:  ((9, 13, 17, 21), (4, 6, 7, 8)),
	4:  ((26, 32, 35, 40, 42, 48), (4, 7, 16, 32, 33, 34)),
	7:  ((15, 19, 27), (4,)),
	11: ((5,), ()),
	16: ((15, 23), ()),
	17: ((21, 23, 27, 28, 34, 40), (16, 17, 23, 24, 25, 26)),
	19: ((15, 31), ()),
}


def structure(draw: random.Random, kind: int, handle: int) -> bytes:
	lengths, named = KINDS[kind]
	length  = draw.choice(lengths)
	strings = [draw.choice(("Acme", "x", "a b", "Rev. 2", "0123456789"))
	           + str(draw.randrange(99)) for _ in range(draw.randrange(5))]
	body = bytearray((kind, length, *struct.pack("<H", handle),
	                  *draw.randbytes(length - 4)))
	if length > lengths[0] and draw.random() < .3:
		for at in range(4, length):
			body[at] = draw.choice((0, 0xFF))
	for at in named:
		if at < length:
			body[at] = draw.randrange(len(strings) + 1)
	if kind == 2 and length == 15:
		body[14] = draw.randrange(4)
		body    += draw.randbytes(2 * body[14])
	if kind == 3 and length == 21:
		body[19], body[20] = draw.randrange(4), 3
		body += draw.randbytes(3 * body[19])
	if kind == 11:
		body[4] = len(strings)
	body[1] = len(body)
	return bytes(body) + (b"".join(one.encode() + b"\0" for one in strings)
	                      or b"\0") + b"\0"


def dumped(table: bytes, count: int, longest: int, wide: bool) -> bytes:
	"""What `dmidecode --dump-bin` writes of it: the entry point, then the
	table at 32."""
	if wide:
		head = bytearray(struct.pack("<5sBBBBBBBIQ", b"_SM3_", 0, 24, 3, 2, 0,
		                             1, 0, len(table), 32))
		head[5] = -sum(head) & 255
	else:
		half = bytearray(struct.pack("<5sBHIHB", b"_DMI_", 0, len(table), 32,
		                             count, 0x28))
		half[5] = -sum(half) & 255
		head = bytearray(struct.pack("<4sBBBBHB5s", b"_SM_", 0, 31, 2, 8,
		                             longest, 0, bytes(5)) + half)
		head[4] = -sum(head) & 255
	return bytes(head).ljust(32, b"\0") + table


def drawn(draw: random.Random, wide: bool) -> bytes:
	held = [structure(draw, draw.choice(list(KINDS)), 0x100 + at)
	        for at in range(12)]
	held.append(b"\x7F\x04\xFF\xFE\0\0")
	return dumped(b"".join(held), len(held), max(map(len, held)), wide)


def told_by_dmidecode(data: bytes, where: Path) -> dict[int, dict[str, Any]]:
	"""Each structure's lines, by its handle; a value with lines under it is
	the list of those."""
	assert DMIDECODE is not None
	(where / "dump").write_bytes(data)
	said = subprocess.run(
		[DMIDECODE, "--no-quirks", "--from-dump", str(where / "dump")],
		capture_output=True, text=True, timeout=60, check=True).stdout
	found: dict[int, dict[str, Any]] = {}
	held: dict[str, Any] = {}
	name = ""
	for line in said.splitlines():
		if start := re.match(r"Handle (0x\w+), DMI type (\d+)", line):
			held = found[int(start[1], 16)] = {"type": int(start[2])}
		elif line.startswith("\t\t"):
			if not isinstance(held[name], list):
				held[name] = []
			held[name].append(line.strip())
		elif line.startswith("\t"):
			name, _, value = line.strip().partition(":")
			held[name] = value.strip()
	return found


def told_by_situ(one: Any) -> dict[str, Any]:
	"""The same lines from the schema's reading."""
	number: int = one.length
	strings: list[str] = []
	if one.first:
		strings = [bytes(one.strings_each(at).said).decode()
		           for at in range(one.strings_each_count)]

	def text(at: int) -> str:
		return strings[at - 1] if 0 < at <= len(strings) else \
			"Not Specified" if at == 0 else "<BAD INDEX>"

	def handle(value: int) -> str:
		return f"0x{value:04X}"

	def unless(value: int, none: dict[int, str], shown: str) -> str:
		return none.get(value, shown)

	kind = int(one.type)
	held: dict[str, Any] = {"type": kind}
	if kind == 0:
		body = one.body_firmware
		held |= {"Vendor": text(body.vendor), "Version": text(body.version),
		         "Release Date": text(body.released)}
		if number >= 24:
			if body.major != 255 and body.minor != 255:
				held["BIOS Revision"] = f"{body.major}.{body.minor}"
			if body.embedded_major != 255 and body.embedded_minor != 255:
				held["Firmware Revision"] = \
					f"{body.embedded_major}.{body.embedded_minor}"
	elif kind == 1:
		body = one.body_system
		held |= {"Manufacturer": text(body.manufacturer),
		         "Product Name": text(body.product),
		         "Version": text(body.version),
		         "Serial Number": text(body.serial)}
		if number >= 27:
			held |= {"SKU Number": text(body.sku), "Family": text(body.family)}
	elif kind == 2:
		body = one.body_board
		held |= {"Manufacturer": text(body.manufacturer),
		         "Product Name": text(body.product),
		         "Version": text(body.version),
		         "Serial Number": text(body.serial)}
		if number >= 9:
			held["Asset Tag"] = text(body.asset)
		if number >= 15:
			held |= {"Location In Chassis": text(body.location),
			         "Chassis Handle": handle(body.chassis)}
			held["Contained Object Handles"] = [
				handle(body.held(at)) for at in range(body.held_count)] \
				or "0"
	elif kind == 3:
		body = one.body_chassis
		held |= {"Manufacturer": text(body.manufacturer),
		         "Lock": "Present" if body.lock else "Not Present",
		         "Version": text(body.version),
		         "Serial Number": text(body.serial),
		         "Asset Tag": text(body.asset)}
		if number >= 17:
			held["OEM Information"] = f"0x{body.vendor:08X}"
		if number >= 19:
			held |= {"Height": unless(body.height, {0: "Unspecified"},
			                          f"{body.height} U"),
			         "Number Of Power Cords": unless(
				         body.cords, {0: "Unspecified"}, str(body.cords))}
	elif kind == 4:
		body = one.body_processor
		held |= {"Socket Designation": text(body.socket),
		         "Manufacturer": text(body.manufacturer),
		         "Version": text(body.version),
		         "ID": struct.pack("<Q", body.identity).hex(" ").upper()}
		for name, value in (("External Clock", body.external_clock),
		                    ("Max Speed", body.most_speed),
		                    ("Current Speed", body.speed)):
			held[name] = unless(value, {0: "Unknown"}, f"{value} MHz")
		if number >= 35:
			held |= {"Serial Number": text(body.serial),
			         "Asset Tag": text(body.asset),
			         "Part Number": text(body.part)}
	elif kind == 7:
		held["Socket Designation"] = text(one.body_cache.socket)
	elif kind == 11:
		held |= {f"String {at}": text(at)
		         for at in range(1, one.body_vendor_strings.count + 1)}
	elif kind == 16:
		body = one.body_memory_array
		held |= {"Number Of Devices": str(body.device_count),
		         "Error Information Handle": unless(
			         body.error, {0xFFFE: "Not Provided", 0xFFFF: "No Error"},
			         handle(body.error))}
	elif kind == 17:
		body = one.body_memory_device
		held |= {"Array Handle": handle(body.array),
		         "Error Information Handle": unless(
			         body.error, {0xFFFE: "Not Provided", 0xFFFF: "No Error"},
			         handle(body.error)),
		         "Locator": text(body.locator),
		         "Bank Locator": text(body.bank)}
		for name, value in (("Total Width", body.total_width),
		                    ("Data Width", body.data_width)):
			held[name] = unless(value, {0xFFFF: "Unknown"}, f"{value} bits")
		held["Set"] = unless(body.set, {0: "None", 255: "Unknown"},
		                     str(body.set))
		if number >= 27:
			held |= {"Manufacturer": text(body.manufacturer),
			         "Serial Number": text(body.serial),
			         "Asset Tag": text(body.asset),
			         "Part Number": text(body.part)}
	elif kind == 19:
		body = one.body_memory_range
		held["Physical Array Handle"] = handle(body.array)
	return held


@pytest.fixture(scope="module")
def smbios(tmp_path_factory: pytest.TempPathFactory) -> Any:
	where = tmp_path_factory.mktemp("smbios")
	subprocess.run(
		[sys.executable, str(ROOT / "bin" / "situc"), "build",
		 str(ROOT / "example" / "smbios" / "smbios.situ"),
		 "--target", "python", "--out", str(where)],
		check=True, capture_output=True)
	sys.path.insert(0, str(ROOT / "runtime" / "python"))
	spec = importlib.util.spec_from_file_location("smbios_read",
	                                              where / "smbios.py")
	assert spec is not None and spec.loader is not None
	module = importlib.util.module_from_spec(spec)
	sys.modules[spec.name] = module
	spec.loader.exec_module(module)
	return module


@pytest.mark.skipif(DMIDECODE is None, reason="needs dmidecode")
def test_situ_reads_what_dmidecode_reads(smbios: Any, tmp_path: Path) -> None:
	draw = random.Random(17)
	seen: dict[tuple[int, str], int] = {}
	wrong = []
	for at in range(60):
		data = drawn(draw, wide=bool(at % 2))
		view = smbios.dump.at(smbios.Message(data), 0, len(data))
		view.validate()
		entry = view.entry_entry_64 if at % 2 else view.entry_entry_32
		entry.sum_check()
		theirs = told_by_dmidecode(data, tmp_path)
		table  = entry.table_view
		assert table.each_count == len(theirs) == 13
		for place in range(table.each_count):
			one  = table.each(place)
			said = theirs[one.handle]
			for name, value in told_by_situ(one).items():
				if said.get(name) != value:
					wrong.append((int(one.type), one.length, name,
					              said.get(name), value))
				key = (int(one.type), name)
				seen[key] = seen.get(key, 0) + 1
	assert not wrong, wrong[:12]
	assert len(seen) > 60 and sum(seen.values()) > 2500, (
		len(seen), sum(seen.values()))
