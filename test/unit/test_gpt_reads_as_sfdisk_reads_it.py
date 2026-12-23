"""example/gpt: partition tables sfdisk and sgdisk wrote, read as sfdisk reads
them (26.1576).

The vectors are the first three sectors of two disks; the commands in the
vectors file write them again, byte for byte, and the generated reader's
partitions are compared with `sfdisk --json`'s, as is a default 128-entry table
written here. Then what the rules refuse, each on a copy of a real table, and
the entries' CRC, which the header holds over bytes it does not and so is the
caller's to compare.
"""
from __future__ import annotations

import binascii
import importlib.util
import json
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

ROOT   = Path(__file__).resolve().parents[2]
SFDISK = shutil.which("sfdisk") or shutil.which("/usr/sbin/sfdisk")
SGDISK = shutil.which("sgdisk") or shutil.which("/usr/sbin/sgdisk")
SFDISK_SMALL = (
	"label: gpt\nlabel-id: 5E1F0A2B-0C3D-4E5F-8A9B-1C2D3E4F5A6B\n"
	"table-length: 4\nfirst-lba: 34\nunit: sectors\n"
	"start=34, size=990, type=U, uuid=11111111-2222-4333-8444-555555555555,"
	" name=\"EFI System\"\n"
	"start=1024, size=990, type=L, uuid=66666666-7777-4888-9999-AAAAAAAAAAAA,"
	" name=\"root \u00e5\"\n")
SGDISK_SMALL = ["-o", "-U", "0FA1B2C3-D4E5-46F7-8899-AABBCCDDEEFF",
                "--resize-table=4", "-n", "1:40:1023", "-t", "1:8300",
                "-u", "1:01234567-89AB-4CDE-8F01-23456789ABCD", "-c", "1:data"]


@pytest.fixture(scope="module")
def gpt(tmp_path_factory: pytest.TempPathFactory) -> Any:
	where = tmp_path_factory.mktemp("gpt")
	subprocess.run([sys.executable, str(ROOT / "bin" / "situc"), "build",
	                str(ROOT / "example/gpt/gpt.situ"), "--target", "python",
	                "--out", str(where)], check=True, capture_output=True,
	               timeout=300)
	sys.path.insert(0, str(ROOT / "runtime" / "python"))
	spec = importlib.util.spec_from_file_location("gpt_generated",
	                                              where / "gpt.py")
	assert spec is not None and spec.loader is not None
	module = importlib.util.module_from_spec(spec)
	spec.loader.exec_module(module)
	return module


def _vector(name: str) -> bytes:
	for line in (ROOT / "example/gpt/gpt.vectors").read_text().splitlines():
		words = line.split()
		if len(words) > 2 and words[1] == name:
			return bytes.fromhex("".join(words[2:]))
	raise AssertionError(name)


def _sfdisk(image: Path, script: str, size: int = 1 << 20) -> None:
	image.write_bytes(bytes(size))
	subprocess.run([SFDISK or "sfdisk", "-q", str(image)], input=script,
	               text=True, check=True, capture_output=True, timeout=60)


def _guid(view: Any) -> str:
	rest = bytes(view.rest)
	return (f"{view.first:08X}-{view.second:04X}-{view.third:04X}-"
	        f"{rest[:2].hex().upper()}-{rest[2:].hex().upper()}")


def _read(gpt: Any, data: bytes) -> "tuple[Any, list[dict[str, object]]]":
	"""The header, and each used entry as sfdisk's JSON says it."""
	disk = gpt.disk.at(gpt.Message(bytearray(data)), 0)
	disk.validate()
	disk.header.header_crc_check()
	table = disk.table_view
	table.validate()
	used = []
	for index in range(disk.header.entry_count):
		entry = table.entries(index)
		if _guid(entry.type) == "00000000-0000-0000-0000-000000000000":
			continue
		name = bytes(b for i in range(36)
		             for b in entry.name(i).to_bytes(2, "little"))
		used.append({"start": entry.first_lba,
		             "size":  entry.last_lba - entry.first_lba + 1,
		             "type":  _guid(entry.type),
		             "uuid":  _guid(entry.unique),
		             "name":  name.decode("utf-16-le").split("\0")[0]})
	return disk.header, used


def _compare(gpt: Any, image: Path) -> Any:
	data = image.read_bytes()
	header, used = _read(gpt, data)
	said = json.loads(subprocess.run(
		[SFDISK or "sfdisk", "--json", str(image)], check=True,
		capture_output=True, text=True, timeout=60).stdout)["partitiontable"]
	assert (header.first_usable, header.last_usable, _guid(header.disk_guid)) \
		== (said["firstlba"], said["lastlba"], said["id"])
	assert used == [{key: one.get(key, "") for key in
	                 ("start", "size", "type", "uuid", "name")}
	                for one in said["partitions"]]
	entries = data[header.entries_lba * 512:][:header.entry_count * 128]
	assert binascii.crc32(entries) == header.entries_crc
	return header


@pytest.mark.skipif(SFDISK is None, reason="no sfdisk")
def test_sfdisk_writes_the_vector_and_reads_it_as_we_do(gpt: Any,
		tmp_path: Path) -> None:
	image = tmp_path / "small.img"
	_sfdisk(image, SFDISK_SMALL)
	assert image.read_bytes()[:1536] == _vector("sfdisk_small")
	assert _compare(gpt, image).entry_count == 4


@pytest.mark.skipif(SFDISK is None or SGDISK is None, reason="no sgdisk")
def test_sgdisk_writes_the_vector_and_sfdisk_reads_it_as_we_do(gpt: Any,
		tmp_path: Path) -> None:
	image = tmp_path / "sg.img"
	image.write_bytes(bytes(1 << 20))
	subprocess.run([SGDISK or "sgdisk", *SGDISK_SMALL, str(image)],
	               check=True, capture_output=True, timeout=60)
	assert image.read_bytes()[:1536] == _vector("sgdisk_small")
	_compare(gpt, image)


@pytest.mark.skipif(SFDISK is None, reason="no sfdisk")
def test_a_default_table_of_128_entries(gpt: Any, tmp_path: Path) -> None:
	image = tmp_path / "default.img"
	_sfdisk(image, "label: gpt\nstart=2048, size=2048, type=L\n"
	               "start=4096, type=U, name=\"last\"\n", 4 << 20)
	header = _compare(gpt, image)
	assert (header.entry_count, header.entries_lba) == (128, 2)


def _changed(data: bytes, at: int, value: bytes) -> bytes:
	"""A copy with `value` at `at`, and the header's CRC made right again
	where the change is in the header, so that only the rule can refuse."""
	changed = bytearray(data)
	changed[at:at + len(value)] = value
	if 512 <= at < 512 + 92:
		changed[512 + 16:512 + 20] = bytes(4)
		changed[512 + 16:512 + 20] = binascii.crc32(
			bytes(changed[512:512 + 92])).to_bytes(4, "little")
	return bytes(changed)


@pytest.mark.parametrize("at, value, error, rule", [
	(446 + 4,     b"\x83",                         "ConstraintError",
	 "not_protective"),
	(510,         b"\x55\x55",                     "ConstraintError", None),
	(512 + 40,    (2046).to_bytes(8, "little"),    "ConstraintError", "no_room"),
	(512 + 40,    (1).to_bytes(8, "little"),       "ConstraintError",
	 "header_inside"),
	(512 + 40,    (2).to_bytes(8, "little"),       "ConstraintError",
	 "entries_inside"),
	(512 + 80,    (16385).to_bytes(4, "little"),   "ConstraintError", None),
	(512 + 84,    (256).to_bytes(4, "little"),     "ConstraintError", None),
	(1024 + 32,   (33).to_bytes(8, "little"),      "ConstraintError",
	 "outside"),
	(1024 + 40,   (2046).to_bytes(8, "little"),    "ConstraintError",
	 "outside"),
	(1024 + 40,   (33).to_bytes(8, "little"),      "ConstraintError",
	 "outside"),
])
def test_what_the_rules_refuse(gpt: Any, at: int, value: bytes, error: str,
		rule: "str | None") -> None:
	data = _changed(_vector("sfdisk_small"), at, value)
	with pytest.raises(getattr(gpt, error)) as raised:
		_read(gpt, data)
	if rule is not None:
		assert str(raised.value).endswith(rule)


def test_a_changed_header_fails_its_crc(gpt: Any) -> None:
	data = bytearray(_vector("sfdisk_small"))
	data[512 + 56] ^= 1
	with pytest.raises(gpt.ChecksumError):
		_read(gpt, bytes(data))


@pytest.mark.skipif(SFDISK is None, reason="no sfdisk")
def test_the_dissector_shows_the_table_sfdisk_wrote(tmp_path: Path) -> None:
	"""`table at header.entries_lba * sector` is a product, and the
	dissector placed a member only by one field: the table was a comment
	(26.1614). Each entry sfdisk wrote is shown where the header says."""
	from situc.cli import analyse
	from situc.dissector import generate
	from situc.parser import parse
	from test_dissector import LUA, _read_all
	if LUA is None:
		pytest.skip("no Lua interpreter")
	image = tmp_path / "small.img"
	_sfdisk(image, SFDISK_SMALL)
	source, resolved, _ = analyse(ROOT / "example" / "gpt" / "gpt.situ")
	lua = tmp_path / "gpt.lua"
	lua.write_text(generate(parse(source), resolved, "gpt"), encoding="ascii")
	_, rows, _ = _read_all(lua, "disk", image.read_bytes()[:4096])
	said = json.loads(subprocess.run(
		[SFDISK or "sfdisk", "--json", str(image)], check=True,
		capture_output=True, text=True, timeout=60).stdout)["partitiontable"]
	firsts = [int(value) for field, _, _, value in rows
	          if field == "partition_entry.first_lba"]
	lasts  = [int(value) for field, _, _, value in rows
	          if field == "partition_entry.last_lba"]
	shown  = [(first, last - first + 1) for first, last in zip(firsts, lasts)
	          if first]
	assert shown == [(one["start"], one["size"])
	                 for one in said["partitions"]], rows
	assert len(firsts) == 4			# table-length: 4


def _entry(at: int, first: int, last: int) -> "list[tuple[int, bytes]]":
	"""Entry `at`'s first and last sectors, as `_changed` takes them."""
	where = 1024 + 128 * at
	return [(where + 32, first.to_bytes(8, "little")),
	        (where + 40, last.to_bytes(8, "little"))]


def _usable(first: int, last: int) -> "list[tuple[int, bytes]]":
	return [(512 + 40, first.to_bytes(8, "little")),
	        (512 + 48, last.to_bytes(8, "little"))]


@pytest.mark.parametrize("changes, outside", [
	([],                                          False),
	(_entry(0, 33, 1023),                         True),	# before `first`
	(_entry(1, 1024, 2048),                       True),	# past `last`
	(_entry(1, 1500, 1400),                       True),	# backwards
	(_entry(2, 5, (1 << 64) - 1),                 False),	# a zero type
	# Past what a Lua number holds: 2^53 + 1 is a float's 2^53, and past
	# 2^63 the number handed is a float that is not the value (26.1644).
	(_usable(34, (1 << 53) + 1) + _entry(1, 1024, (1 << 53) + 1), False),
	(_usable(34, 1 << 53) + _entry(1, 1024, (1 << 53) + 1),       True),
	(_usable(34, (1 << 64) - 2) + _entry(1, 1024, (1 << 64) - 2), False),
	(_usable(34, (1 << 64) - 2) + _entry(1, 1024, (1 << 64) - 1), True),
	(_usable(34, (1 << 64) - 1)
	 + _entry(1, (1 << 64) - 1, (1 << 64) - 1),                    False),
], ids=["vector", "before", "past", "backwards", "unused", "2^53",
        "past-2^53", "2^64-2", "past-2^64-2", "2^64-1"])
def test_the_dissector_says_outside_where_the_reader_does(gpt: Any,
		tmp_path: Path, changes: "list[tuple[int, bytes]]",
		outside: bool) -> None:
	"""GPT's `outside` compares `u64` sectors with the usable range the
	table is handed, and the dissector wrote it as a comment (26.1644):
	in `UInt64` now, each element and both bounds whole."""
	from situc.cli import analyse
	from situc.dissector import generate
	from situc.parser import parse
	from test_dissector import LUA, read_back_experts
	if LUA is None:
		pytest.skip("no Lua interpreter")
	data = _vector("sfdisk_small")
	for at, value in changes:
		data = _changed(data, at, value)
	disk = gpt.disk.at(gpt.Message(bytearray(data)), 0)
	table = disk.table_view
	python = table.MSG_OUTSIDE in table.messages()
	# Each case asks what it was written to ask.
	assert python == outside
	source, resolved, _ = analyse(ROOT / "example" / "gpt" / "gpt.situ")
	lua = tmp_path / "gpt.lua"
	text = generate(parse(source), resolved, "gpt")
	assert "partition_table_e.outside)" in text
	lua.write_text(text, encoding="ascii")
	said = [abbrev for abbrev, _, _ in read_back_experts(lua, "disk", data)]
	assert ("partition_table.outside" in said) == python, said
