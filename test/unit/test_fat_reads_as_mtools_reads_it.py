"""example/fat: volumes mtools wrote, read as mtools reads them (26.1703).

mtools writes each volume again, its start the committed vector byte for
byte, and what the schema reads is compared with mtools' own reading of
the whole image: the boot sector as `minfo` prints it, the root
directory's names, long names, sizes, dates and times as `mdir` lists
them, and each file's clusters as `mshowfat` follows the allocation table
-- twelve bits an entry on one volume, sixteen on the other. Then what
the kernel and fatgen103 refuse, each on a copy, and the table's kind
moving with the cluster count.
"""
from __future__ import annotations

import importlib.util
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

ROOT  = Path(__file__).resolve().parents[2]
#: libfaketime itself. The `faketime` command names its shared memory by its
#: process id and may leave it there, so that one given an id used before
#: exits 1: five in 1500 where 170 were left (2026-12-31).
CLOCK = next((str(one) for one in
              Path("/usr/lib").glob("*/faketime/libfaketime.so.1")), None)
TOOLS = CLOCK is not None and all(shutil.which(tool) for tool in
            ("mformat", "mcopy", "mmd", "mdel", "minfo", "mdir", "mshowfat"))
NOW   = "2026-12-25 10:31:17"

#: The files each volume holds: name, content, modification time.
FILES = {
	"hello.txt": (b"hello, fat\n", "2025-03-04 05:06:08"),
	"gone.txt": (b"gone\n", "2024-02-29 12:00:00"),
	"big.dat": (b"x" * 1300, "1999-12-31 23:59:58"),
	"readme.txt": (b"sixteen\n", "2010-07-08 09:10:12"),
}

#: How mtools wrote each volume: its size, then each command after `-i`.
MADE = {
	"fat12": (64 << 10, [
		["mformat", "-T", "128", "-h", "2", "-s", "16", "-c", "1", "-r", "2",
		 "-N", "5175a012", "-v", "SITU12", "::"],
		["mcopy", "-m", "gone.txt", "hello.txt", "::"],
		["mmd", "::subdir"],
		["mcopy", "-m", "big.dat", "::"],
		["mcopy", "-m", "hello.txt", "::A long file name.txt"],
		["mdel", "::gone.txt"]]),
	"fat16": (4200 * 512, [
		["mformat", "-T", "4200", "-h", "2", "-s", "21", "-c", "1", "-r", "1",
		 "-d", "1", "-N", "5175a016", "-v", "SITU16", "::"],
		["mcopy", "-m", "readme.txt", "::Read me first.txt"]]),
	"fat32": (66 << 20, [
		["mformat", "-F", "-c", "1", "-N", "5175a032", "-v", "SITU32", "::"]]),
}


@pytest.fixture(scope="module")
def fat(tmp_path_factory: pytest.TempPathFactory) -> Any:
	where = tmp_path_factory.mktemp("fat")
	subprocess.run([sys.executable, str(ROOT / "bin" / "situc"), "build",
	                str(ROOT / "example/fat/fat.situ"), "--target", "python",
	                "--out", str(where)], check=True, capture_output=True,
	               timeout=300)
	sys.path.insert(0, str(ROOT / "runtime" / "python"))
	spec = importlib.util.spec_from_file_location("fat_generated",
	                                              where / "fat.py")
	assert spec is not None and spec.loader is not None
	module = importlib.util.module_from_spec(spec)
	spec.loader.exec_module(module)
	return module


def _vectors() -> "dict[tuple[str, str], bytes]":
	found = {}
	for line in (ROOT / "example/fat/fat.vectors").read_text().splitlines():
		words = line.split()
		if len(words) > 2 and not line[0].isspace() and words[0] != "#":
			found[(words[0], words[1])] = bytes.fromhex("".join(words[2:]))
	return found


def _environment() -> "dict[str, str]":
	return {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "TZ": "UTC0",
	        "MTOOLS_SKIP_CHECK": "1", "MTOOLSRC": "/dev/null",
	        "NO_FAKE_STAT": "1"}


def _made(name: str, where: Path) -> Path:
	"""The volume mtools writes, the clock held so that it writes the same
	bytes each time and each file keeping its own time."""
	size, commands = MADE[name]
	for file, (content, when) in FILES.items():
		(where / file).write_bytes(content)
		subprocess.run(["touch", "-d", when, file], cwd=where, check=True,
		               env=_environment(), timeout=30)
	image = where / f"{name}.img"
	with image.open("wb") as out:
		out.truncate(size)
	held = {**_environment(), "LD_PRELOAD": str(CLOCK), "FAKETIME": NOW,
	        "FAKETIME_DISABLE_SHM": "1"}
	for command in commands:
		subprocess.run([command[0], "-i", str(image), *command[1:]],
		               cwd=where, check=True, capture_output=True, env=held,
		               timeout=60)
	return image


def _tool(*argv: str) -> str:
	return subprocess.run(list(argv), check=True, capture_output=True,
	                      text=True, env=_environment(), timeout=60).stdout


def _minfo(image: Path) -> "dict[str, str]":
	said = {}
	for line in _tool("minfo", "-i", str(image), "::").splitlines():
		key, sign, value = line.partition(":" if ":" in line else "=")
		if "=" in line and (":" not in line or line.index("=") < line.index(":")):
			key, sign, value = line.partition("=")
		if sign:
			said[key.strip()] = value.strip().strip('"')
	return said


def _boot_said(boot: Any) -> "dict[str, str]":
	"""The boot sector under minfo's labels."""
	said = {
		"sector size": f"{boot.bytes_per_sector} bytes",
		"cluster size": f"{boot.sectors_per_cluster} sectors",
		"reserved (boot) sectors": str(boot.reserved_sectors),
		"fats": str(boot.fat_count),
		"max available root directory slots": str(boot.root_entries),
		"small size": f"{boot.total_sectors_16} sectors",
		"media descriptor byte": f"0x{boot.media:x}",
		"sectors per fat": str(boot.sectors_per_fat_16),
		"sectors per track": str(boot.sectors_per_track),
		"heads": str(boot.heads),
		"hidden sectors": str(boot.hidden_sectors),
	}
	if boot.total_sectors_32:
		said["big size"] = f"{boot.total_sectors_32} sectors"
	if boot.sectors_per_fat_16 == 0:
		ext = boot.extended_fat32
		said["Big fatlen"] = str(ext.sectors_per_fat_32)
		said["rootCluster"] = str(ext.root_cluster)
		said["infoSector location"] = str(ext.fsinfo_sector)
		said["backup boot sector"] = str(ext.backup_boot_sector)
	else:
		ext = boot.extended_fat16
	said["physical drive id"] = f"0x{ext.drive_number:x}"
	said["dos4"] = f"0x{ext.signature:x}"
	said["serial number"] = f"{ext.volume_id:08X}"
	said["disk label"] = bytes(ext.volume_label).decode("ascii")
	said["disk type"] = bytes(ext.fs_type).decode("ascii")
	return said


def _short_name(entry: Any) -> "tuple[str, str]":
	"""The 8.3 name as mdir prints it: base and extension apart, each in
	lower case where the entry's case byte says so."""
	raw = bytes([entry.first]) + bytes(entry.name)
	base, ext = raw[:8].decode("ascii"), raw[8:].decode("ascii")
	case = entry.rest_short_name.lowercase
	return ((base.lower() if case & 8 else base).rstrip(),
	        (ext.lower() if case & 16 else ext).rstrip())


def _slot_text(entry: Any) -> str:
	slot  = entry.rest_long_name
	units = [int.from_bytes(bytes(entry.name)[at:at + 2], "little")
	         for at in range(0, 10, 2)]
	units += [slot.name_middle(at) for at in range(6)]
	units += [slot.name_last(at) for at in range(2)]
	if 0 in units:
		units = units[:units.index(0)]
	return "".join(map(chr, units))


def _listed(fat: Any, data: bytes) -> "list[tuple[str, ...]]":
	"""The root directory as mdir lists it, from the schema's reading."""
	view = fat.volume.at(fat.Message(bytearray(data)), 0)
	view.validate()
	root = view.root_view
	listed: "list[tuple[str, ...]]" = []
	pieces: "list[str]" = []
	for index in range(root.entries_count):
		entry = root.entries(index)
		if entry.first == 0:
			break
		if entry.attributes == 0x0F:
			pieces.insert(0, _slot_text(entry))
			continue
		if entry.first == 0xE5 or entry.attributes & 0x08:
			pieces = []
			continue
		short = entry.rest_short_name
		base, ext = _short_name(entry)
		date, time = short.written_date, short.written_time
		listed.append((base, ext,
		               "<DIR>" if entry.attributes & 0x10 else str(short.size),
		               f"{1980 + date.year}-{date.month:02}-{date.day:02}",
		               f"{time.hour}:{time.minute:02}", "".join(pieces)))
		pieces = []
	return listed


def _mdir(image: Path) -> "list[tuple[str, ...]]":
	listed: "list[tuple[str, ...]]" = []
	for line in _tool("mdir", "-a", "-i", str(image), "::").splitlines():
		held = re.match(r"(.{8}) (.{3})\s+(\d+|<DIR>)\s+(\d{4}-\d\d-\d\d)"
		                r"\s+(\d+:\d\d) ?(.*)$", line)
		if held:
			listed.append((held.group(1).rstrip(), held.group(2).rstrip(),
			               held.group(3), held.group(4), held.group(5),
			               held.group(6).strip()))
	return listed


def _entry(table: Any, bits: int, cluster: int) -> int:
	if bits == 16:
		return int(table.entries_fat16(cluster))
	pair = table.entries_fat12.pairs(cluster // 2)
	return int(pair.odd if cluster & 1 else pair.even)


def _chains(fat: Any, data: bytes) -> "dict[str, list[int]]":
	"""Each file's clusters, followed through the first table."""
	view  = fat.volume.at(fat.Message(bytearray(data)), 0)
	table = view.table_view
	bits  = table.arg_bits
	last  = 0xFF8 if bits == 12 else 0xFFF8
	chains = {}
	for (base, ext, *_rest, long_name), index in zip(
			_listed(fat, data), _live(fat, data)):
		cluster = view.root_view.entries(index).rest_short_name.first_cluster
		chain: "list[int]" = []
		while 2 <= cluster < last and len(chain) < 4096:
			chain.append(cluster)
			cluster = _entry(table, bits, cluster)
		chains[long_name or (base + ("." + ext if ext else ""))] = chain
	return chains


def _live(fat: Any, data: bytes) -> "list[int]":
	view = fat.volume.at(fat.Message(bytearray(data)), 0)
	root = view.root_view
	found = []
	for index in range(root.entries_count):
		entry = root.entries(index)
		if entry.first == 0:
			break
		if entry.attributes == 0x0F or entry.first == 0xE5 \
				or entry.attributes & 0x08:
			continue
		found.append(index)
	return found


def _mshowfat(image: Path, names: "list[str]") -> "dict[str, list[int]]":
	chains = {}
	for name in names:
		said = _tool("mshowfat", "-i", str(image), f"::{name}").strip()
		ranges = said[said.index("<") + 1:said.index(">")]
		chain: list[int] = []
		for part in ranges.split(","):
			low, _, high = part.partition("-")
			chain += range(int(low), int(high or low) + 1)
		chains[name] = chain
	return chains


@pytest.mark.skipif(not TOOLS, reason="no mtools or faketime")
@pytest.mark.parametrize("name", sorted(MADE))
def test_mtools_writes_the_vector_again(name: str, tmp_path: Path) -> None:
	image = _made(name, tmp_path).read_bytes()
	if name == "fat32":
		assert image[:512] == _vectors()[("boot_sector", "fat32")]
		assert image[512:1024] == _vectors()[("fsinfo", "fat32")]
	else:
		data = _vectors()[("volume", name)]
		assert image[:len(data)] == data


@pytest.mark.skipif(not TOOLS, reason="no mtools or faketime")
@pytest.mark.parametrize("name", sorted(MADE))
def test_the_boot_sector_is_the_one_minfo_reads(fat: Any, name: str,
		tmp_path: Path) -> None:
	image = _made(name, tmp_path)
	data  = image.read_bytes()[:512]
	boot  = fat.boot_sector.at(fat.Message(bytearray(data)), 0)
	boot.validate()
	mine, theirs = _boot_said(boot), _minfo(image)
	assert mine == {key: theirs[key] for key in mine}
	assert len(mine) >= 16


@pytest.mark.skipif(not TOOLS, reason="no mtools or faketime")
def test_the_fsinfo_sector_is_the_one_minfo_reads(fat: Any,
		tmp_path: Path) -> None:
	image = _made("fat32", tmp_path)
	data  = image.read_bytes()[512:1024]
	info  = fat.fsinfo.at(fat.Message(bytearray(data)), 0)
	info.validate()
	theirs = _minfo(image)
	assert f"0x{info.signature1:08x}" == theirs["signature"]
	assert str(info.free_clusters) == theirs["free clusters"]
	assert str(info.next_cluster) == theirs["last allocated cluster"]


@pytest.mark.skipif(not TOOLS, reason="no mtools or faketime")
@pytest.mark.parametrize("name", ["fat12", "fat16"])
def test_the_root_directory_is_the_one_mdir_lists(fat: Any, name: str,
		tmp_path: Path) -> None:
	"""Names, long names, sizes and the time each file was written: the
	time and date are bit fields across a little-endian word's two bytes,
	the minute and the month the ones that cross."""
	image = _made(name, tmp_path)
	data  = _vectors()[("volume", name)]
	mine  = _listed(fat, data)
	assert mine == _mdir(image)
	assert any(row[5] for row in mine)


@pytest.mark.skipif(not TOOLS, reason="no mtools or faketime")
@pytest.mark.parametrize("name", ["fat12", "fat16"])
def test_each_chain_is_the_one_mshowfat_follows(fat: Any, name: str,
		tmp_path: Path) -> None:
	"""Twelve bits an entry on the first, two to three bytes, so the odd
	one of each pair begins in the middle of a byte; sixteen on the
	second."""
	image  = _made(name, tmp_path)
	data   = _vectors()[("volume", name)]
	mine   = _chains(fat, data)
	theirs = _mshowfat(image, [one for one in mine])
	assert mine == theirs
	assert any(len(chain) > 1 for chain in mine.values()) or name == "fat16"


def test_the_table_is_read_as_the_volumes_kind(fat: Any) -> None:
	"""No field says which kind a volume is: 4085 clusters or more is
	FAT16. The FAT12 volume's data starts at sector 5, after its boot
	sector, two tables of one sector and a root directory of two: made
	4085 clusters long it reads its table in sixteen bits, and one shorter
	in twelve."""
	data = bytearray(_vectors()[("volume", "fat12")])
	assert fat.volume.at(fat.Message(bytes(data)), 0).table_view.arg_bits == 12
	data[19:21] = (5 + 4085).to_bytes(2, "little")
	assert fat.volume.at(fat.Message(bytes(data)), 0).table_view.arg_bits == 16
	data[19:21] = (5 + 4084).to_bytes(2, "little")
	assert fat.volume.at(fat.Message(bytes(data)), 0).table_view.arg_bits == 12


def test_a_fat12_pair_crosses_its_middle_byte(fat: Any) -> None:
	data = _vectors()[("volume", "fat12")]
	table = fat.volume.at(fat.Message(data), 0).table_view.entries_fat12
	entries = [_entry_of(table, cluster) for cluster in range(10)]
	assert entries == [0xFF0, 0xFFF, 0, 0xFFF, 0xFFF, 6, 7, 0xFFF, 0xFFF, 0]


def _entry_of(table: Any, cluster: int) -> int:
	pair = table.pairs(cluster // 2)
	return int(pair.odd if cluster & 1 else pair.even)


def _changed(data: bytes, at: int, value: bytes) -> bytes:
	changed = bytearray(data)
	changed[at:at + len(value)] = value
	return bytes(changed)


@pytest.mark.parametrize("at, value", [
	(11, (768).to_bytes(2, "little")),		# a sector not a power of two
	(11, (256).to_bytes(2, "little")),		# below 512
	(11, (8192).to_bytes(2, "little")),		# above 4096
	(13, b"\x00"),					# no sectors to a cluster
	(13, b"\x03"),					# three
	(14, bytes(2)),					# no reserved sector
	(16, b"\x00"),					# no table
	(17, (17).to_bytes(2, "little")),		# a root directory of 544 bytes
	(19, bytes(2)),					# no sectors at all
	(19, (4).to_bytes(2, "little")),		# fewer than its tables
	(21, b"\xF1"),					# a media byte nothing writes
	(510, b"\x55\xAB"),				# not closed by 0xAA55
])
def test_what_a_volume_may_not_say(fat: Any, at: int, value: bytes) -> None:
	data = _changed(_vectors()[("volume", "fat12")], at, value)
	with pytest.raises((fat.ConstraintError, fat.BoundsError)):
		fat.volume.at(fat.Message(data), 0).validate()


def test_a_fat32_boot_sector_is_no_volume_here(fat: Any) -> None:
	"""Its root directory is a cluster chain, which this file does not
	follow; its boot sector reads, and a volume refuses it."""
	data = _vectors()[("boot_sector", "fat32")]
	fat.boot_sector.at(fat.Message(data), 0).validate()
	with pytest.raises((fat.ConstraintError, fat.BoundsError)):
		fat.volume.at(fat.Message(data + bytes(4096)), 0).validate()
