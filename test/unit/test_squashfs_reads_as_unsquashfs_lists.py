"""`example/squashfs`: images of mksquashfs, walked down to every path.

Python unpacks the metadata blocks and the generated reader says what is in
them: the superblock as `unsquashfs -s` has it, and each path's permissions,
owner, size, time, target and device as `unsquashfs -lln` lists it. A file's
blocks and its fragment are followed too, and hold what was put in.
"""

from __future__ import annotations

import importlib.util
import os
import re
import shutil
import subprocess
import sys
import zlib
from pathlib import Path
from typing import Any, Iterator

import pytest

ROOT = Path(__file__).resolve().parents[2]

pytestmark = pytest.mark.skipif(
	not shutil.which("mksquashfs") or not shutil.which("unsquashfs"),
	reason="no squashfs-tools")

#: What mksquashfs is asked for, by image.
IMAGES = {
	"packed":    ("-b", "131072"),
	"stored":    ("-b", "4096", "-noI", "-noD", "-noF", "-noId"),
	"no_tails":  ("-b", "4096", "-no-fragments", "-no-exports"),
	"all_tails": ("-b", "16384", "-always-use-fragments", "-no-xattrs"),
}


@pytest.fixture(scope="module")
def squashfs(tmp_path_factory: pytest.TempPathFactory) -> Any:
	out = tmp_path_factory.mktemp("squashfs")
	subprocess.run(
		[sys.executable, str(ROOT / "bin" / "situc"), "build", "--target",
		 "python", str(ROOT / "example" / "squashfs" / "squashfs.situ"),
		 "--out", str(out)], check=True, capture_output=True, timeout=300)
	sys.path.insert(0, str(ROOT / "runtime" / "python"))
	spec = importlib.util.spec_from_file_location(
		"read_squashfs", out / "squashfs.py")
	assert spec is not None and spec.loader is not None
	module = importlib.util.module_from_spec(spec)
	spec.loader.exec_module(module)
	return module


@pytest.fixture(scope="module")
def images(tmp_path_factory: pytest.TempPathFactory) -> Path:
	"""A tree with every inode an unprivileged user may make, a directory too
	long for one metadata block, and a file with a hole."""
	base = tmp_path_factory.mktemp("images")
	tree = base / "tree"
	(tree / "sub" / "deep").mkdir(parents=True)
	(tree / "many").mkdir()
	for at in range(700):
		(tree / "many" / f"a_file_with_quite_a_long_name_{at:04}").write_bytes(
			b"%d\n" % at * (at % 5))
	(tree / "hello.txt").write_bytes(b"hello\n")
	(tree / "mixed").write_bytes(
		b"text " * 9000 + bytes(70000) + os.urandom(50000) + b"end")
	(tree / "exact").write_bytes(b"0123456789abcdef" * 1024)
	with (tree / "holed").open("wb") as held:
		held.seek(300_000)
		held.write(b"after the hole")
	(tree / "link").symlink_to("sub/deep")
	os.link(tree / "hello.txt", tree / "sub" / "hard")
	os.mkfifo(tree / "pipe")
	(tree / "hello.txt").chmod(0o640)
	for name, how in IMAGES.items():
		subprocess.run(
			["mksquashfs", str(tree), str(base / f"{name}.sqfs"), "-noappend",
			 "-no-progress", "-quiet", "-all-time", "1700000000",
			 "-mkfs-time", "1700000001", "-p", "disc b 644 3 4 8 30",
			 "-p", "line c 600 5 6 4 64", *how],
			check=True, capture_output=True, timeout=120)
	return base


def _run(held: Any, name: str) -> Iterator[Any]:
	"""A run's elements: read by index where each is as long as the last."""
	each = getattr(held, name)
	if callable(each):
		return map(each, range(getattr(held, f"{name}_count")))
	return iter(each)


class Image:
	"""An image, by the generated reader; what it lacks is `zlib`."""

	def __init__(self, reader: Any, data: bytes) -> None:
		self.reader, self.data = reader, data
		self.top = reader.image.at(reader.Message(data))
		self.top.validate()
		self.super = self.top.super
		self.inodes, self.inode_at = self.unpack(
			self.super.inode_table, self.super.directory_table)
		ends = self.top.fragments_view.each(0) \
			if self.super.fragment_count else self.super.fragment_table
		self.listings, self.listing_at = self.unpack(
			self.super.directory_table, ends)
		self.ids = self.table(self.top.ids_view)
		self.tails: list[Any] = []
		if self.super.fragment_count:
			held = self.table(self.top.fragments_view)
			whole = reader.fragments.at(reader.Message(held), 0, len(held))
			whole.validate()
			self.tails = [(one.start, one.size.length, one.size.stored)
			              for one in _run(whole, "each")]

	def block(self, at: int) -> tuple[bytes, int]:
		data = self.data[at:at + 2 + 8192]
		need = self.reader.metadata_block.required(data)
		held = self.reader.metadata_block.at(
			self.reader.Message(data[:need]), 0, need)
		held.validate()
		data = bytes(held.data)
		return (data if held.stored else zlib.decompress(data)), \
			at + 2 + held.length

	def unpack(self, at: int, end: int) -> tuple[bytes, dict[int, int]]:
		"""Its metadata blocks put end to end, and where each starts."""
		whole, first, where = b"", at, {}
		while at < end:
			where[at - first] = len(whole)
			data, at = self.block(at)
			whole += data
		return whole, where

	def table(self, index: Any) -> bytes:
		return b"".join(self.block(one)[0]
		                for one in _run(index, "each"))

	def inode(self, block: int, offset: int) -> Any:
		data = self.inodes[self.inode_at[block] + offset:]
		reader = self.reader
		need = reader.inode.required(
			data, arg_block_size=self.super.block_size)
		held = reader.inode.at(
			reader.Message(data[:need]), 0, need,
			arg_block_size=self.super.block_size)
		held.validate()
		return held

	def owner(self, at: int) -> int:
		return int.from_bytes(self.ids[at * 4:at * 4 + 4], "little")

	def names(self, body: Any) -> Iterator[tuple[str, Any]]:
		size = body.size - 3
		if not size:
			return
		at   = self.listing_at[body.block] + body.offset
		data = self.listings[at:at + size]
		held = self.reader.listing.at(self.reader.Message(data), 0, len(data))
		held.validate()
		for run in _run(held, "each"):
			for one in _run(run, "entries"):
				found = self.inode(run.block, one.offset)
				assert found.number == run.number + one.number
				assert (found.kind - 1) % 7 == one.kind - 1
				yield bytes(one.name).decode(), found

	def content(self, body: Any) -> bytes:
		whole, at, size = b"", body.start, self.super.block_size
		for one in _run(body, "blocks"):
			data = self.data[at:at + one.length]
			at  += one.length
			whole += (bytes(min(size, body.size - len(whole))) if not one.length
			          else data if one.stored else zlib.decompress(data))
		if body.fragment != 0xFFFFFFFF:
			start, length, stored = self.tails[body.fragment]
			data = self.data[start:start + length]
			tail = data if stored else zlib.decompress(data)
			whole += tail[body.offset:body.offset + body.size - len(whole)]
		return whole


#: The arm an inode's kind is of, and the letter `ls` has for it.
ARMS = {1: ("directory", "d"), 2: ("file", "-"), 3: ("symlink", "l"),
        4: ("block", "b"), 5: ("character", "c"), 6: ("fifo", "p"),
        7: ("socket", "s")}


def _mode(letter: str, mode: int) -> str:
	return letter + "".join(
		"rwx"[2 - at % 3] if mode >> at & 1 else "-" for at in range(8, -1, -1))


def _listed(image: Image, path: str, node: Any) -> Iterator[tuple[str, ...]]:
	kind        = int(node.kind)
	arm, letter = ARMS[(kind - 1) % 7 + 1]
	body = getattr(node, f"body_{'long_' if kind > 7 else ''}{arm}")
	size = str(body.size) if letter in "d-l" else "0"
	if letter in "bc":
		# unsquashfs 4.6 takes the two apart at eight bits, and the kernel's
		# minor number has twelve more above the major: 30 and 64 are read
		# alike.
		device = body.device
		size = (f"{(device >> 8) & 0xFFF},"
		        f"{device & 0xFF | (device >> 12) & 0xFFF00}")
	target = bytes(body.target).decode() if letter == "l" else ""
	yield (_mode(letter, node.permissions),
	       f"{image.owner(node.owner)}/{image.owner(node.group)}",
	       size, str(node.modified), path, target)
	if letter == "d":
		for name, held in image.names(body):
			yield from _listed(image, f"{path}/{name}", held)


def _said(path: Path) -> list[tuple[str, ...]]:
	said = subprocess.run(
		["unsquashfs", "-lln", "-UTC", str(path)], check=True, text=True,
		capture_output=True, timeout=60).stdout
	found: list[tuple[str, ...]] = []
	for line in said.splitlines():
		held = re.fullmatch(r"(\S{10}) (\S+) +(\d+(?:, *\d+)?) (\S+ \S+) (.*?)"
		                    r"(?: -> (.*))?", line)
		if held is None:
			continue
		mode, owner, size, when, name, target = held.groups()
		assert when == "2023-11-14 22:13", line
		found.append((mode, owner, size.replace(" ", ""), "1700000000", name,
		              target or ""))
	return found


@pytest.mark.parametrize("name", IMAGES)
def test_every_path_is_what_unsquashfs_lists(squashfs: Any, images: Path,
		name: str) -> None:
	path  = images / f"{name}.sqfs"
	image = Image(squashfs, path.read_bytes())
	top   = image.super
	root  = image.inode(top.root_block, top.root_offset)
	mine  = sorted(_listed(image, "squashfs-root", root), key=lambda one: one[4])
	said  = sorted(_said(path), key=lambda one: one[4])
	assert len(said) > 700
	assert mine == said
	told = subprocess.run(["unsquashfs", "-s", str(path)], check=True, text=True,
	                      capture_output=True, timeout=60).stdout
	for what, held in (("Block size", top.block_size),
	                   ("Number of fragments", top.fragment_count),
	                   ("Number of inodes", top.inode_count),
	                   ("Number of ids", top.id_count),
	                   ("Filesystem size", top.bytes_used)):
		assert f"{what} {held}" in told, (what, held, told)


@pytest.mark.parametrize("name", IMAGES)
def test_a_files_blocks_hold_what_was_put_in(squashfs: Any, images: Path,
		name: str) -> None:
	image = Image(squashfs, (images / f"{name}.sqfs").read_bytes())
	top   = image.super
	root  = image.inode(top.root_block, top.root_offset)
	kinds = set()
	for found, node in image.names(root.body_directory if root.kind == 1
	                               else root.body_long_directory):
		if node.kind in (2, 9):
			body = node.body_file if node.kind == 2 else node.body_long_file
			assert image.content(body) == (images / "tree" / found).read_bytes()
			kinds.add(int(node.kind))
	assert kinds == {2, 9}


def test_a_file_past_two_gibibytes_has_all_its_blocks(
		squashfs: Any, tmp_path: Path) -> None:
	"""Its size over the block size, of which 2^31 - 1 was as much as any
	size read (26.2020). The file is a hole, and so is its copy."""
	(tmp_path / "tree").mkdir()
	with (tmp_path / "tree" / "disc").open("wb") as held:
		held.truncate((3 << 30) + 1)
	subprocess.run(
		["mksquashfs", str(tmp_path / "tree"), str(tmp_path / "a.sqfs"),
		 "-noappend", "-no-progress", "-quiet", "-b", "1M", "-no-fragments"],
		check=True, capture_output=True, timeout=300)
	image = Image(squashfs, (tmp_path / "a.sqfs").read_bytes())
	root  = image.inode(image.super.root_block, image.super.root_offset)
	(name, node), = image.names(root.body_directory)
	assert name == "disc" and node.body_long_file.size == (3 << 30) + 1
	assert node.body_long_file.blocks_count == 3073
	assert {one.length for one in _run(node.body_long_file, "blocks")} == {0}


def test_an_extended_attribute_is_found_by_its_id(
		squashfs: Any, tmp_path: Path) -> None:
	"""An inode's number, the id's entry, and the pairs that refers to."""
	(tmp_path / "tree").mkdir()
	for name in ("one", "two", "none"):
		(tmp_path / "tree" / name).write_bytes(b"x")
	given = {"one": {"user.colour": b"green", "security.label": b"a b"},
	         "two": {"user.colour": b"blue", "trusted.long": b"v" * 300}}
	made = subprocess.run(
		["mksquashfs", str(tmp_path / "tree"), str(tmp_path / "a.sqfs"),
		 "-noappend", "-no-progress", "-quiet",
		 *(word for name, pairs in given.items() for key, value in pairs.items()
		   for word in ("-p", f"{name} x {key}={value.decode()}"))],
		capture_output=True, text=True, timeout=60)
	assert made.returncode == 0, made.stderr
	image = Image(squashfs, (tmp_path / "a.sqfs").read_bytes())
	index = image.top.xattrs_some.index_view
	index.validate()
	entries = image.table(index)
	pairs, places = image.unpack(index.pairs, index.each(0))
	apart  = 0

	def kept(place: int) -> bytes:
		data = pairs[places[place >> 16] + (place & 0xFFFF):]
		need = squashfs.kept_value.required(data)
		held = squashfs.kept_value.at(squashfs.Message(data[:need]), 0, need)
		return bytes(held.bytes)

	prefix = {0: "user.", 1: "trusted.", 2: "security."}
	found: dict[str, dict[str, bytes]] = {}
	root = image.inode(image.super.root_block, image.super.root_offset)
	for name, node in image.names(root.body_directory):
		if node.kind != 9:
			continue
		at   = node.body_long_file.xattr * 16
		held = squashfs.xattr_id.at(squashfs.Message(entries), at)
		place = places[held.pairs >> 16] + (held.pairs & 0xFFFF)
		data = pairs[place:place + held.size + 4 * held.count]
		run  = squashfs.xattrs.at(squashfs.Message(data), 0, len(data))
		found[name] = {}
		for one, _ in zip(_run(run, "each"), range(held.count)):
			value = one.value_here if not one.elsewhere else kept(one.value_place)
			found[name][prefix[int(one.prefix)]
			            + bytes(one.name).decode()] = bytes(value)
			apart += one.elsewhere
	assert found == given
	assert apart


@pytest.mark.parametrize(("what", "at", "value"), (
	("two sizes", 22, 13), ("a version", 28, 3), ("no compressor", 20, 7),
	("the magic", 0, 0), ("a root past its block", 33, 0x20),
	("no ids", 26, 0)))
def test_what_is_refused(squashfs: Any, images: Path, what: str, at: int,
		value: int) -> None:
	data = bytearray((images / "packed.sqfs").read_bytes()[:96])
	squashfs.superblock.at(squashfs.Message(bytes(data)), 0).validate()
	data[at] = value
	with pytest.raises(squashfs.ConstraintError):
		squashfs.superblock.at(squashfs.Message(bytes(data)), 0).validate()
