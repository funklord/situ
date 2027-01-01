"""`example/xz`: what `xz` and liblzma write, read as `xz --list` lists it.

Stream by stream and block by block: where each stands, its sizes, its check,
its header's length, what the header states and its filters. The chunks of a
block are then handed to liblzma's raw decoder, whose bytes are the file's.
"""
from __future__ import annotations

import importlib.util
import lzma
import random
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
XZ   = shutil.which("xz")

pytestmark = pytest.mark.skipif(XZ is None, reason="xz is not installed")

TEXT   = b"hello world\n" * 9000
CHECKS = {"None": 0, "CRC32": 1, "CRC64": 4, "SHA-256": 10}
FILTERS = {3: "delta", 4: "x86", 5: "powerpc", 6: "ia64", 7: "arm",
           8: "armthumb", 9: "sparc", 10: "arm64", 11: "riscv", 0x21: "lzma2"}


@pytest.fixture(scope="module")
def generated(tmp_path_factory: pytest.TempPathFactory) -> Any:
	where = tmp_path_factory.mktemp("xz")
	subprocess.run([sys.executable, str(ROOT / "bin" / "situc"), "build",
	                str(ROOT / "example/xz/xz.situ"), "--target", "python",
	                "--out", str(where)], check=True, capture_output=True,
	               timeout=300)
	sys.path.insert(0, str(ROOT / "runtime" / "python"))
	spec = importlib.util.spec_from_file_location("xz_generated",
	                                              where / "xz.py")
	assert spec is not None and spec.loader is not None
	module = importlib.util.module_from_spec(spec)
	spec.loader.exec_module(module)
	return module


def _written(*arguments: str, data: bytes) -> bytes:
	return subprocess.run(["xz", "-c", *arguments], input=data,
	                      check=True, capture_output=True, timeout=60).stdout


def _files() -> dict[str, bytes]:
	noise = random.Random(1).randbytes(70000)
	files = {}
	for name, data in {"empty": b"", "one": b"a", "text": TEXT,
	                   "noise": noise, "both": noise + TEXT}.items():
		for check in (lzma.CHECK_NONE, lzma.CHECK_CRC32, lzma.CHECK_CRC64,
		              lzma.CHECK_SHA256):
			files[f"{name} {check}"] = lzma.compress(data, check=check)
	files["filters"] = _written("--x86", "--delta=dist=4", "--lzma2=preset=1",
	                            data=TEXT)
	files["blocks"] = _written("-T2", "--block-size=1000", data=noise + TEXT)
	files["joined"] = (files["one 1"] + bytes(8) + files["blocks"]
	                   + files["empty 10"] + bytes(4))
	return files


FILES = _files() if XZ else {}


def _view(module: Any, data: bytes) -> Any:
	view = module.xz_file.at(module.Message(bytearray(data)), 0, len(data))
	view.validate()
	return view


def _listed(path: Path) -> tuple[list[list[str]], list[list[str]]]:
	"""`xz --list`'s streams and blocks, column by column."""
	said = subprocess.run(["xz", "--list", "--robot", "-vv", str(path)],
	                      check=True, capture_output=True, text=True,
	                      timeout=60).stdout
	rows = [line.split("\t") for line in said.splitlines()]
	return ([one[1:] for one in rows if one[0] == "stream"],
	        [one[1:] for one in rows if one[0] == "block"])


def _varints(view: Any, run: str) -> list[int]:
	return [getattr(view, f"{run}_at")(k)
	        for k in range(getattr(view, f"{run}_count"))]


def _unpacked(block: Any) -> tuple[int, int]:
	"""What the chunks say they unpack to, and what they are long."""
	size = length = 0
	for one in (block.chunks(k) for k in range(block.chunks_count)):
		length += one._extent
		if one.kind == 1:
			size += one.held_plain.size_less_one + 1
		elif one.kind >= 3:
			held = one.held_continued if one.kind == 3 else one.held_renewed
			size += ((one.control & 31) << 16) + held.low + 1
			assert held.begun_count == int(one.control >= 0xC0)
	return size, length


@pytest.mark.parametrize("name", FILES)
def test_a_file_is_what_xz_lists(tmp_path: Path, generated: Any,
		name: str) -> None:
	data = FILES[name]
	path = tmp_path / "file.xz"
	path.write_bytes(data)
	streams, blocks = _listed(path)
	view = _view(generated, data)

	at = unpacked_at = padding = 0
	found: list[list[int]] = []
	seen = iter(blocks)
	for k in range(view.pieces_count):
		piece = view.pieces(k)
		if piece.first == 0:
			at += 4
			found[-1][-1] += 4
			continue
		stream = piece.held_one
		began, unpacked_began = at, unpacked_at
		check  = int(stream.head.flags.check)
		at    += 12
		assert stream.blocks_count == stream.listed.records_count
		for one in range(stream.blocks_count):
			block = stream.blocks(one)
			facts = block.head.facts_said
			row   = next(seen)
			size, length = _unpacked(block)
			record = stream.listed.records(one)
			assert [int(row[at_]) for at_ in (0, 1, 3, 4, 5, 6)] == [
				len(found) + 1, one + 1, at, unpacked_at, block._extent,
				size]
			assert row[8] in CHECKS and CHECKS[row[8]] == check
			if check:
				# xz writes a CRC as the number it is and a hash as its bytes.
				held = bytes(block.check)
				assert row[9] == (held if check == 10 else held[::-1]).hex()
			header = 4 * (block.head.size + 1)
			assert int(row[10]) == header and int(row[12]) == length
			assert row[11] == ("c" if facts.has_compressed else "-") \
				+ ("u" if facts.has_uncompressed else "-")
			assert _varints(facts, "compressed") in ([], [length])
			assert _varints(facts, "uncompressed") in ([], [size])
			assert record.unpadded == header + length + len(block.check)
			assert record.uncompressed == size
			chain = [facts.filters(n) for n in range(facts.filters_count)]
			assert [FILTERS[one.id] for one in chain] \
				== [one.lstrip("-").partition("=")[0]
				    for one in row[14].split()]
			# And liblzma unpacks the chunks as they stand here.
			begin = at + header
			raw = lzma.decompress(
				data[begin:begin + length], lzma.FORMAT_RAW,
				filters=[{"id": lzma.FILTER_LZMA2, "dict_size": 1 << 24}])
			assert len(raw) == size
			at += block._extent
			unpacked_at += size
		assert stream.listed._extent == 4 * (stream.foot.backward_size + 1)
		at += stream.listed._extent + 12
		found.append([len(found) + 1, stream.blocks_count, began,
		              unpacked_began, at - began, unpacked_at - unpacked_began,
		              check, 0])
	assert at == len(data) and next(seen, None) is None
	assert found == [[*(int(row[k]) for k in range(6)), CHECKS[row[7]],
	                  int(row[8])] for row in streams]


def test_what_is_refused_xz_refuses(tmp_path: Path, generated: Any) -> None:
	"""A damaged file the schema refuses is one xz refuses, and there are
	many: what stands in the way of a byte is a reserved bit, a CRC, a magic
	or a length nearly anywhere outside the packed data."""
	draw = random.Random(7)
	small = [one for one in FILES.values() if len(one) < 500]
	told  = 0
	for turn in range(600):
		data = bytearray(draw.choice(small))
		if turn % 4:
			data[draw.randrange(len(data))] ^= 1 << draw.randrange(8)
		else:
			del data[draw.randrange(len(data)):]
		try:
			_view(generated, bytes(data))
		except (generated.SituError, IndexError):
			told += 1
			path = tmp_path / "cut.xz"
			path.write_bytes(data)
			done = subprocess.run(["xz", "-t", str(path)],
			                      capture_output=True, timeout=60)
			assert done.returncode != 0, data.hex()
	assert told > 300


def test_each_rule_is_asked(generated: Any) -> None:
	"""One byte changed, past what a CRC would tell: the rule that names it."""
	data = bytearray(FILES["one 1"])

	def said(at: int, value: int, name: str) -> None:
		changed = bytearray(data)
		changed[at] = value
		stream = generated.stream.at(generated.Message(changed), 0,
		                             len(changed))
		with pytest.raises(generated.SituError) as why:
			stream.validate()
		assert name in str(why.value)

	assert data[12] == 2 and data[24] == 1
	said(24, 2, "no_dictionary")
	said(14, 4, "filter_chain")
	said(len(data) - 8, 2, "other_size")
	said(len(data) - 3, 4, "other_check")
