"""example/ext4: images mke2fs wrote, read as dumpe2fs reads them (26.1582).

mke2fs writes each image again, its start the committed vector byte for
byte, and the superblock's geometry and each group's bitmaps and inode
table are compared with dumpe2fs's reading of the whole image. Then
what the kernel refuses before it mounts, each on a copy, and a group count
whose divisor is zero, asked before `validate`.
"""
from __future__ import annotations

import importlib.util
import re
import shutil
import subprocess
import sys
import uuid
from pathlib import Path
from typing import Any

import pytest

ROOT     = Path(__file__).resolve().parents[2]
DUMPE2FS = shutil.which("dumpe2fs") or (
	"/usr/sbin/dumpe2fs" if Path("/usr/sbin/dumpe2fs").exists() else None)
MKE2FS   = shutil.which("mke2fs") or (
	"/usr/sbin/mke2fs" if Path("/usr/sbin/mke2fs").exists() else None)
SUPER    = 1024

#: How mke2fs wrote each vector, and on how many bytes.
MADE = {
	"ext4_1k": (["-t", "ext4", "-b", "1024", "-N", "64", "-T", "small", "-L",
	             "situ", "-U", "0e2f5a17-0000-4000-8000-000000000001", "-E",
	             "hash_seed=0e2f5a17-0000-4000-8000-000000000002"], 4 << 20),
	"ext2_4k": (["-t", "ext2", "-b", "4096",
	             "-U", "0e2f5a17-0000-4000-8000-000000000003", "-E",
	             "hash_seed=0e2f5a17-0000-4000-8000-000000000004"], 8 << 20),
}


@pytest.fixture(scope="module")
def ext4(tmp_path_factory: pytest.TempPathFactory) -> Any:
	where = tmp_path_factory.mktemp("ext4")
	subprocess.run([sys.executable, str(ROOT / "bin" / "situc"), "build",
	                str(ROOT / "example/ext4/ext4.situ"), "--target", "python",
	                "--out", str(where)], check=True, capture_output=True,
	               timeout=300)
	sys.path.insert(0, str(ROOT / "runtime" / "python"))
	spec = importlib.util.spec_from_file_location("ext4_generated",
	                                              where / "ext4.py")
	assert spec is not None and spec.loader is not None
	module = importlib.util.module_from_spec(spec)
	spec.loader.exec_module(module)
	return module


def _vectors() -> "list[tuple[str, bytes]]":
	found = []
	for line in (ROOT / "example/ext4/ext4.vectors").read_text().splitlines():
		words = line.split()
		if len(words) > 2 and words[0] == "ext4":
			found.append((words[1], bytes.fromhex("".join(words[2:]))))
	return found


def _view(ext4: Any, data: bytes) -> Any:
	return ext4.ext4.at(ext4.Message(bytearray(data)), 0)


def _said(ext4: Any, data: bytes) -> "dict[str, str]":
	"""What the schema reads, under dumpe2fs's labels."""
	view = _view(ext4, data)
	view.validate()
	sb = view.super
	block = 1024 << sb.log_block_size
	said = {
		"Inode count": str(sb.inodes_count),
		"Block count": str(sb.blocks_count_lo),
		"First block": str(sb.first_data_block),
		"Block size": str(block),
		"Blocks per group": str(sb.blocks_per_group),
		"Inodes per group": str(sb.inodes_per_group),
		"Inode size": str(sb.inode_size),
		"Filesystem UUID": str(uuid.UUID(bytes=bytes(sb.uuid))),
	}
	table = view.table_view
	for index in range(table.groups_count):
		group = table.groups(index)
		said[f"group {index} block bitmap"] = str(group.block_bitmap_lo)
		said[f"group {index} inode bitmap"] = str(group.inode_bitmap_lo)
		said[f"group {index} inode table"] = str(group.inode_table_lo)
	return said


def _dumped(image: Path) -> "dict[str, str]":
	text = subprocess.run([DUMPE2FS or "dumpe2fs", str(image)], check=True,
	                      capture_output=True, text=True, timeout=60).stdout
	said = {}
	for line in text.splitlines():
		key, colon, value = line.partition(":")
		if colon and not key.startswith(" "):
			said[key.strip()] = value.strip()
	group = -1
	for line in text.splitlines():
		found = re.match(r"Group (\d+):", line)
		if found:
			group = int(found.group(1))
		for label, key in (("Block bitmap at", "block bitmap"),
		                   ("Inode bitmap at", "inode bitmap"),
		                   ("Inode table at", "inode table")):
			held = re.match(rf"\s+{label} (\d+)", line)
			if held:
				said[f"group {group} {key}"] = held.group(1)
	return said


@pytest.mark.skipif(DUMPE2FS is None or MKE2FS is None, reason="no e2fsprogs")
@pytest.mark.parametrize("name", sorted(MADE))
def test_the_geometry_is_the_one_dumpe2fs_reads(ext4: Any, name: str,
		tmp_path: Path) -> None:
	options, size = MADE[name]
	image = tmp_path / "disk.img"
	image.write_bytes(bytes(size))
	subprocess.run([MKE2FS or "mke2fs", "-q", "-F", *options, str(image)],
	               check=True, capture_output=True, timeout=120,
	               env={"PATH": "/usr/sbin:/sbin:/usr/bin:/bin",
	                    "E2FSPROGS_FAKE_TIME": "1766275200"})
	data = dict(_vectors())[name]
	assert image.read_bytes()[:len(data)] == data
	mine, theirs = _said(ext4, data), _dumped(image)
	assert mine == {key: theirs[key] for key in mine}
	assert any(key.startswith("group ") for key in mine)


def _changed(data: bytes, at: int, value: bytes) -> bytes:
	changed = bytearray(data)
	changed[SUPER + at:SUPER + at + len(value)] = value
	return bytes(changed)


@pytest.mark.parametrize("at, value", [
	(56, b"\x54\xef"),				# the magic
	(24, (7).to_bytes(4, "little")),		# 128 KiB blocks
	(20, (0).to_bytes(4, "little")),		# 1 KiB blocks from block 0
	(32, (8193 * 8).to_bytes(4, "little")),	# more than a bitmap holds
	(88, (192).to_bytes(2, "little")),		# an inode of 192 bytes
	(254, (48).to_bytes(2, "little")),		# a 64-bit descriptor of 48
])
def test_what_the_kernel_refuses(ext4: Any, at: int, value: bytes) -> None:
	data = _changed(dict(_vectors())["ext4_1k"], at, value)
	with pytest.raises((ext4.ConstraintError, ext4.BoundsError)):
		_view(ext4, data).validate()


def test_a_group_count_divided_by_zero(ext4: Any) -> None:
	"""`blocks_per_group` zero, asked before `validate`: no group, rather
	than `ZeroDivisionError` (26.1581)."""
	data = _changed(dict(_vectors())["ext4_1k"], 32, bytes(4))
	view = _view(ext4, data)
	assert view.table_view.groups_count == 0
	with pytest.raises(ext4.ConstraintError):
		view.validate()


def _dissected_groups(data: bytes, tmp_path: Path) -> "list[tuple[str, ...]]":
	"""Each group descriptor's three blocks as the dissector shows them."""
	from test_dissector import LUA, read_back
	from situc.cli import analyse
	from situc.dissector import generate
	from situc.parser import parse
	if LUA is None:
		pytest.skip("no Lua interpreter")
	source, resolved, _ = analyse(ROOT / "example" / "ext4" / "ext4.situ")
	lua = tmp_path / "ext4.lua"
	lua.write_text(generate(parse(source), resolved, "ext4"), encoding="ascii")
	_, rows = read_back(lua, "ext4", data)
	shown = [value for field, _, _, value in rows
	         if field in ("group_descriptor.block_bitmap_lo",
	                      "group_descriptor.inode_bitmap_lo",
	                      "group_descriptor.inode_table_lo")]
	return [tuple(shown[at:at + 3]) for at in range(0, len(shown), 3)]


@pytest.mark.parametrize("name", [name for name, _ in _vectors()])
def test_the_dissector_shows_every_group(ext4: Any, name: str,
		tmp_path: Path) -> None:
	"""The group count divides by `blocks_per_group`, which the dissector
	did not spell in what it hands the table, so the table was a row of
	bytes (26.1626). Each group now, as Python reads it."""
	data = dict(_vectors())[name]
	table = _view(ext4, data).table_view
	read = [tuple(str(one) for one in (group.block_bitmap_lo,
	                                   group.inode_bitmap_lo,
	                                   group.inode_table_lo))
	        for group in (table.groups(index)
	                      for index in range(table.groups_count))]
	assert read
	assert _dissected_groups(data, tmp_path) == read


def test_the_dissector_divides_a_group_count_by_zero(tmp_path: Path) -> None:
	"""`blocks_per_group` zero is no group, as `situ_div0` answers: Lua's
	division by zero is infinite."""
	data = _changed(dict(_vectors())["ext4_1k"], 32, bytes(4))
	assert _dissected_groups(data, tmp_path) == []


@pytest.mark.parametrize("log", [64, 70, 2**32 - 1])
def test_a_table_placed_by_a_shift_past_63(ext4: Any, log: int) -> None:
	"""The table sits at `(first_data_block + 1) * (1024 << log_block_size)`,
	asked before `validate`, so past `[max = 6]`: Python built the number
	whole, a quarter of a gigabyte at 2^32 - 1, and refused where C, C++
	and Rust -- C undefined -- placed the table. A shift by 64 or more is 0
	in every layout expression now, as the walkers' programs shift it
	(26.1642): the table is at 0, and asked at once."""
	import time
	data = _changed(dict(_vectors())["ext4_1k"], 24, log.to_bytes(4, "little"))
	began = time.monotonic()
	assert _view(ext4, data).table_offset == 0
	assert time.monotonic() - began < 1


@pytest.mark.skipif(not __import__("fourway").COMPLETE,
                    reason="needs gcc, g++ and rustc")
def test_the_four_place_the_table_alike_past_63(tmp_path: Path) -> None:
	"""The same, asked of the four compiled and generated readers -- and
	below 64 too, where the result passes what C, C++ and Rust hold a leaf
	to: they wrapped it, and placed the table where Python and the walkers
	refused it past the message (26.1642)."""
	import fourway
	command = fourway.build(tmp_path, ROOT / "example" / "ext4" / "ext4.situ")
	for log in (21, 53, 60, 64, 2**32 - 1):
		data = _changed(dict(_vectors())["ext4_1k"], 24,
		                log.to_bytes(4, "little"))
		said = set()
		for argv in command.values():
			answer = fourway.answers(argv, data, tmp_path)
			section = answer[answer.index("-- ext4\n"):].split("\n-- ")[0]
			said.add(next(line for line in section.splitlines()
			              if line.startswith("table ")))
		assert len(said) == 1, (log, said)


def test_the_dissector_places_the_table_past_63(ext4: Any,
		tmp_path: Path) -> None:
	"""The dissector's own shift by a field was `2 ^ min(by, 64)`, so the
	table past the bound stood past the frame where the readers place it
	at 0 (26.1642). Its groups there are Python's."""
	data = _changed(dict(_vectors())["ext4_1k"], 24, (64).to_bytes(4, "little"))
	table = _view(ext4, data).table_view
	read = [tuple(str(one) for one in (group.block_bitmap_lo,
	                                   group.inode_bitmap_lo,
	                                   group.inode_table_lo))
	        for group in (table.groups(index)
	                      for index in range(table.groups_count))]
	assert read
	assert _dissected_groups(data, tmp_path) == read
