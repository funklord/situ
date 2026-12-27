"""example/zstd: frames zstd wrote, read as libzstd reads them (26.1773).

What the schema reads of a frame's header is held to `ZSTD_getFrameHeader`,
its extent to `ZSTD_findFrameCompressedSize`, a stored or repeated block to
what the frame decompresses to, and a file's frames to what `zstd -lv` lists.
A coded block says how many literals and sequences it holds, and that is held
to the encoder: `ZSTD_generateSequences` returns the sequences it finds in
the same data under the same settings. Then what RFC 8878 says a frame may
not be, each refused by libzstd too.
"""
from __future__ import annotations

import ctypes
import ctypes.util
import importlib.util
import random
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

ROOT    = Path(__file__).resolve().parents[2]
ZSTD    = shutil.which("zstd")
LIBRARY = ctypes.util.find_library("zstd")
SIZE    = ctypes.c_size_t

#: libzstd's numbers for `ZSTD_CCtx_setParameter`, from zstd.h.
LEVEL, CHECKSUM = 100, 201
#: What `frameContentSize` is where the header states none.
UNKNOWN = 2 ** 64 - 1
MAGIC   = bytes.fromhex("28b52ffd")


class Header(ctypes.Structure):
	"""`ZSTD_FrameHeader` of zstd.h, 1.5."""
	_fields_ = [("content", ctypes.c_ulonglong), ("window", ctypes.c_ulonglong),
	            ("block_most", ctypes.c_uint), ("kind", ctypes.c_uint),
	            ("size", ctypes.c_uint), ("dictionary", ctypes.c_uint),
	            ("checksum", ctypes.c_uint), ("reserved_1", ctypes.c_uint),
	            ("reserved_2", ctypes.c_uint)]


class Sequence(ctypes.Structure):
	"""`ZSTD_Sequence` of zstd.h."""
	_fields_ = [("offset", ctypes.c_uint), ("literals", ctypes.c_uint),
	            ("match", ctypes.c_uint), ("repeat", ctypes.c_uint)]


@pytest.fixture(scope="module")
def zstd(tmp_path_factory: pytest.TempPathFactory) -> Any:
	where = tmp_path_factory.mktemp("zstd")
	subprocess.run([sys.executable, str(ROOT / "bin" / "situc"), "build",
	                str(ROOT / "example/zstd/zstd.situ"), "--target", "python",
	                "--out", str(where)], check=True, capture_output=True,
	               timeout=300)
	sys.path.insert(0, str(ROOT / "runtime" / "python"))
	spec = importlib.util.spec_from_file_location("zstd_generated",
	                                              where / "zstd.py")
	assert spec is not None and spec.loader is not None
	module = importlib.util.module_from_spec(spec)
	spec.loader.exec_module(module)
	return module


@pytest.fixture(scope="module")
def library() -> Any:
	if LIBRARY is None:
		pytest.skip("no libzstd")
	held = ctypes.CDLL(LIBRARY)
	for name in ("ZSTD_getFrameHeader", "ZSTD_generateSequences"):
		if not hasattr(held, name):
			pytest.skip(f"this libzstd exports no {name}")
	held.ZSTD_createCCtx.restype = ctypes.c_void_p
	for name in ("ZSTD_generateSequences", "ZSTD_compress2",
	             "ZSTD_CCtx_setParameter", "ZSTD_freeCCtx",
	             "ZSTD_getFrameHeader", "ZSTD_findFrameCompressedSize",
	             "ZSTD_decompress"):
		getattr(held, name).restype = SIZE
	return held


def _vectors() -> "dict[str, tuple[str, bytes]]":
	found = {}
	for line in (ROOT / "example/zstd/zstd.vectors").read_text().splitlines():
		words = line.split()
		if len(words) == 3 and words[0] in ("frame", "frames"):
			found[words[1]] = (words[0], bytes.fromhex(words[2]))
	return found


def _view(module: Any, kind: str, data: bytes) -> Any:
	view = getattr(module, kind).at(module.Message(bytearray(data)), 0,
	                                len(data))
	view.validate()
	return view


def _header(library: Any, data: bytes) -> Header:
	held = Header()
	assert library.ZSTD_getFrameHeader(ctypes.byref(held), data,
	                                   SIZE(len(data))) == 0
	return held


def _extent(library: Any, data: bytes) -> int:
	size = library.ZSTD_findFrameCompressedSize(data, SIZE(len(data)))
	assert not library.ZSTD_isError(SIZE(size))
	return int(size)


def _opened(library: Any, data: bytes, most: int) -> "bytes | None":
	"""What a frame decompresses to, None where libzstd refuses it."""
	held = ctypes.create_string_buffer(most + 1)
	size = library.ZSTD_decompress(held, SIZE(most), data, SIZE(len(data)))
	return None if library.ZSTD_isError(SIZE(size)) else held.raw[:size]


def _number(view: Any, width: int) -> "int | None":
	"""A header's number, the arm its width in bytes chose."""
	arm = {1: "value_one", 2: "value_two", 4: "value_four",
	       8: "value_eight"}.get(width)
	return None if arm is None else int(getattr(view, arm))


def _content_size(frame: Any) -> "int | None":
	width = 1 << frame.size_flag if frame.size_flag else frame.single_segment
	said  = _number(frame.content_size, width)
	return said + 256 if said is not None and width == 2 else said


def _dictionary(frame: Any) -> int:
	flag = frame.dictionary_flag
	return _number(frame.dictionary, 4 if flag == 3 else flag) or 0


def _agree(library: Any, frame: Any, data: bytes) -> None:
	"""One frame's header and extent, by the schema and by libzstd."""
	said  = _header(library, data)
	size  = _content_size(frame)
	block = frame.blocks(0)
	assert said.kind == 0
	assert said.content == (UNKNOWN if size is None else size)
	assert said.dictionary == _dictionary(frame)
	assert said.checksum == frame.checksum_flag
	assert said.window == (
		size if frame.single_segment else
		(8 + frame.window_stated.mantissa)
		<< (7 + frame.window_stated.exponent))
	# The header's own size is where the first block starts.
	assert data[said.size] == (
		block.last | int(block.kind) << 1 | (block.size & 31) << 3)
	length = said.size + 4 * frame.checksum_flag
	for at in range(frame.blocks_count):
		one     = frame.blocks(at)
		length += 3 + (1 if one.kind == 1 else one.size)
		assert one.last == (at == frame.blocks_count - 1)
	assert length == _extent(library, data)


def _literals(coded: Any) -> Any:
	"""A coded block's literals, whichever of the layouts they have."""
	return getattr(coded, "literals_" + {
		0: "raw_5", 8: "raw_5_odd", 4: "raw_12", 12: "raw_20",
		1: "rle_5", 9: "rle_5_odd", 5: "rle_12", 13: "rle_20",
		2: "coded_10", 6: "coded_10_four", 10: "coded_14", 14: "coded_18",
		3: "treeless_10", 7: "treeless_10_four", 11: "treeless_14",
		15: "treeless_18"}[coded.form])


def _sequences(coded: Any) -> int:
	"""How many sequences a coded block says it has (3.1.1.3.2.1)."""
	held  = coded.sequences
	first = held.count_first
	more  = bytes(held.count_more)
	if first < 128:
		return int(first)
	if first < 255:
		return int((first - 128 << 8) + more[0])
	return more[0] + (more[1] << 8) + 0x7F00


def test_a_committed_frame_is_read_as_libzstd_reads_it(zstd: Any,
		library: Any) -> None:
	seen = 0
	for kind, data in _vectors().values():
		if kind == "frame":
			_agree(library, _view(zstd, "frame", data), data)
			assert _extent(library, data) == len(data)
			seen += 1
	assert seen == 6


@pytest.mark.skipif(ZSTD is None, reason="no zstd")
def test_the_committed_file_is_the_one_zstd_lists(zstd: Any, library: Any,
		tmp_path: Path) -> None:
	data = _vectors()["file"][1]
	path = tmp_path / "file.zst"
	path.write_bytes(data)
	said = subprocess.run([ZSTD or "zstd", "-lv", str(path)], check=True,
	                      capture_output=True, text=True, timeout=60).stdout
	view, at, plain, skipped = _view(zstd, "frames", data), 0, 0, 0
	for each in range(view.all_count):
		one    = view.all(each)
		length = _extent(library, data[at:])
		if one.magic == 0xFD2FB528:
			_agree(library, one.frame_zstandard, data[at:at + length])
			plain += 1
		else:
			assert bytes(one.frame_skippable.data) == b"situ was here"
			assert length == 8 + one.frame_skippable.size
			skipped += 1
		at += length
	assert at == len(data)
	counted = {key: int(value) for key, value in re.findall(
		r"(Zstandard|Skippable) Frames: (\d+)", said)}
	assert counted == {"Zstandard": plain, "Skippable": skipped}
	assert _opened(library, data, 400000) == b"situ\n" + b"a" * 300000


@pytest.mark.skipif(ZSTD is None, reason="no zstd")
def test_the_dictionary_is_the_one_zstd_names(tmp_path: Path) -> None:
	path = tmp_path / "one.zst"
	path.write_bytes(_vectors()["dictionary"][1])
	said = subprocess.run([ZSTD or "zstd", "-lv", str(path)], check=True,
	                      capture_output=True, text=True, timeout=60).stdout
	assert "DictID: 513" in said and "78 B" in said


def _context(library: Any, level: int) -> ctypes.c_void_p:
	held = ctypes.c_void_p(library.ZSTD_createCCtx())
	for name, value in ((LEVEL, level), (CHECKSUM, 1)):
		library.ZSTD_CCtx_setParameter(held, name, value)
	return held


def _compressed(library: Any, data: bytes, level: int) -> bytes:
	context = _context(library, level)
	most    = len(data) + 4096
	held    = ctypes.create_string_buffer(most)
	size    = library.ZSTD_compress2(context, held, SIZE(most), data,
	                                 SIZE(len(data)))
	assert not library.ZSTD_isError(SIZE(size))
	library.ZSTD_freeCCtx(context)
	return held.raw[:size]


def _found(library: Any, data: bytes, level: int) -> "list[tuple[int, int, int]]":
	"""The encoder's own count of each block: its sequences, its literals and
	the bytes it stands for. A sequence matching nothing ends a block."""
	context = _context(library, level)
	most    = len(data) // 3 + 1024
	held    = (Sequence * most)()
	count   = library.ZSTD_generateSequences(context, held, SIZE(most), data,
	                                         SIZE(len(data)))
	assert not library.ZSTD_isError(SIZE(count))
	library.ZSTD_freeCCtx(context)
	blocks, number, literals, whole = [], 0, 0, 0
	for one in held[:count]:
		literals += one.literals
		whole    += one.literals + one.match
		if one.match:
			number += 1
			continue
		blocks.append((number, literals, whole))
		number = literals = whole = 0
	return blocks


def _texts() -> "dict[str, bytes]":
	pick    = random.Random(1)
	squares = b"".join(b"%d squared is %d\n" % (n, n * n)
	                   for n in range(12000))
	letters = bytes(pick.choice(b"abcdefgh") for _ in range(200000))
	return {
		"squares": squares, "letters": letters,
		"mixed": pick.randbytes(90000) + b"a" * 200000 + squares[:50000],
		"few": squares[:700], "fewer": letters[:220], "repeated": b"ab" * 60,
		"stored": b"incompressible",
	}


def test_a_coded_block_counts_what_the_encoder_found(zstd: Any,
		library: Any) -> None:
	"""Levels 1 to 4 end a block at 128 KB, as `generateSequences` does; a
	higher one splits a block after its sequences are found. What it finds
	after a block it did not code depends on the tables that block left, so
	the counts are compared up to the first such block."""
	forms, kinds = set(), set()
	for text in _texts().values():
		for level in (1, 3, 4):
			data  = _compressed(library, text, level)
			frame = _view(zstd, "frame", data)
			_agree(library, frame, data)
			found = _found(library, text, level)
			assert frame.blocks_count == len(found)
			at, coded_so_far = 0, True
			for each, (number, literals, whole) in enumerate(found):
				block = frame.blocks(each)
				kinds.add(int(block.kind))
				coded_so_far = coded_so_far and block.kind == 2
				if block.kind == 0:
					assert bytes(block.content_raw) == text[at:at + whole]
				elif block.kind == 1:
					assert (bytes([block.content_repeated]) * block.size
					        == text[at:at + whole])
				else:
					coded = block.content_compressed
					forms.add(int(coded.form))
				if coded_so_far:
					assert _sequences(coded) == number
					assert _literals(coded).regenerated_size == literals
				at += whole
	assert kinds == {0, 1, 2}
	assert forms >= {0, 2, 7, 10, 12, 14, 15}


def test_stored_literals_are_the_text_itself(zstd: Any) -> None:
	block = _view(zstd, "frame", _vectors()["raw_literals"][1]).blocks(0)
	held  = block.content_compressed.literals_raw_12
	assert bytes(held.content).startswith(b"0 squared is 0\n1")
	assert len(held.content) == held.regenerated_size


def test_four_streams_are_what_the_jump_table_leaves(zstd: Any) -> None:
	block = _view(zstd, "frame", _vectors()["four_streams"][1]).blocks(0)
	held  = block.content_compressed.literals_coded_14
	inner = held.content_fourfold
	tree  = inner.tree_description
	four  = inner.data_four
	assert len(four.stream_4) == (
		held.compressed_size - 1 - len(tree.weights) - 6
		- four.size_1 - four.size_2 - four.size_3)
	# Each stream ends on a bit that is set, above its padding (RFC 8878, 4.2.2).
	for one in (four.stream_1, four.stream_2, four.stream_3, four.stream_4):
		assert bytes(one)[-1] != 0
	assert held.regenerated_size <= 1200


#: The smallest frames: a descriptor, a window of 1 KB where one is stated,
#: and a last raw block of nothing.
LAST = bytes.fromhex("010000")


@pytest.mark.parametrize("data", [
	MAGIC + b"\x00\x00" + LAST,
	MAGIC + b"\x10\x00" + LAST,				# the unused bit
	MAGIC + b"\x20\x00" + LAST,				# one byte of size
	MAGIC + b"\x60\x05\x01" + LAST,			# two, and 256 more
	MAGIC + b"\xa0\0\0\0\0" + LAST,
	MAGIC + b"\xe0" + bytes(8) + LAST,
	MAGIC + b"\x01\x00\x05" + LAST,				# a dictionary
	MAGIC + b"\x02\x00\x05\x06" + LAST,
	MAGIC + b"\x03\x00\x05\x06\x07\x08" + LAST,
	MAGIC + b"\xc3\x00\x05\x06\x07\x08" + bytes(8) + LAST,
], ids=lambda data: data[4:12].hex())
def test_every_width_of_a_header_is_libzstds(zstd: Any, library: Any,
		data: bytes) -> None:
	_agree(library, _view(zstd, "frame", data), data)


@pytest.mark.parametrize("data", [
	b"\x29" + MAGIC[1:] + b"\x00\x00" + LAST,		# another magic
	MAGIC + b"\x08\x00" + LAST,				# 3.1.1.1.1.4
	MAGIC + b"\x00\x00" + b"\x07\0\0",			# the fourth block type
	MAGIC + b"\x00\x00" + b"\x00\0\0",			# no last block
	MAGIC + b"\x00\x00" + b"\x09\0\0",			# a byte short
	MAGIC + b"\x04\x00" + LAST + b"\0\0\0",			# its checksum cut
	# Two streams' sizes past the literals they lie in.
	MAGIC + b"\x00\x58" + b"\x75\0\0" + bytes.fromhex(
		"06800280" + "11" + "ff00ff000100" + "0000"),
], ids=lambda data: data[4:12].hex())
def test_what_a_frame_may_not_be(zstd: Any, library: Any,
		data: bytes) -> None:
	assert _opened(library, data, 1 << 20) is None
	with pytest.raises((zstd.ConstraintError, zstd.BoundsError)):
		_view(zstd, "frame", data)


@pytest.mark.skipif(ZSTD is None, reason="no zstd")
@pytest.mark.parametrize("block", [
	b"\x01\x00\x20" + b"a" * 262144, b"\x03\x00\x20a"],
	ids=["stored", "repeated"])
def test_a_block_past_the_most_one_may_be(zstd: Any, library: Any,
		block: bytes) -> None:
	"""3.1.1.2.4 holds a block's size and what it decompresses to to 128 KB.
	`zstd -d` refuses more, as the schema does; libzstd's one-shot decoder
	does not ask it of a block it only copies or repeats."""
	data = MAGIC + b"\x00\x58" + block
	assert _opened(library, data, 1 << 20) == b"a" * 262144
	assert subprocess.run([ZSTD or "zstd", "-dqc"], input=data, timeout=60,
	                      capture_output=True).returncode != 0
	with pytest.raises(zstd.ConstraintError):
		_view(zstd, "frame", data)
