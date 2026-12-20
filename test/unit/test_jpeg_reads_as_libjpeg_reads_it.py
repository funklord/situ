"""example/jpeg: baseline files Pillow and ImageMagick wrote, read as
ImageMagick's identify and Pillow's libjpeg read them (26.1580).

Each file's size and its components' sampling factors against identify's,
and its quantisation tables against the ones libjpeg hands Pillow, which come
back in natural order where the file holds them in zigzag order (T.81 figure
A.6). Then what the schema refuses: a segment length below two, a frame
header whose count its length does not hold, a Huffman table promising more
values than a byte has, and a second start of image.
"""
from __future__ import annotations

import importlib.util
import io
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

ROOT     = Path(__file__).resolve().parents[2]
IDENTIFY = shutil.which("identify")

#: T.81 figure A.6: where each of the 64 coefficients in zigzag order sits
#: in the 8x8 block, row by row.
ZIGZAG = [
	0, 1, 8, 16, 9, 2, 3, 10, 17, 24, 32, 25, 18, 11, 4, 5,
	12, 19, 26, 33, 40, 48, 41, 34, 27, 20, 13, 6, 7, 14, 21, 28,
	35, 42, 49, 56, 57, 50, 43, 36, 29, 22, 15, 23, 30, 37, 44, 51,
	58, 59, 52, 45, 38, 31, 39, 46, 53, 60, 61, 54, 47, 55, 62, 63,
]


@pytest.fixture(scope="module")
def jpeg(tmp_path_factory: pytest.TempPathFactory) -> Any:
	where = tmp_path_factory.mktemp("jpeg")
	subprocess.run([sys.executable, str(ROOT / "bin" / "situc"), "build",
	                str(ROOT / "example/jpeg/jpeg.situ"), "--target", "python",
	                "--out", str(where)], check=True, capture_output=True,
	               timeout=300)
	sys.path.insert(0, str(ROOT / "runtime" / "python"))
	spec = importlib.util.spec_from_file_location("jpeg_generated",
	                                              where / "jpeg.py")
	assert spec is not None and spec.loader is not None
	module = importlib.util.module_from_spec(spec)
	spec.loader.exec_module(module)
	return module


def _vectors() -> "list[tuple[str, bytes]]":
	found = []
	for line in (ROOT / "example/jpeg/jpeg.vectors").read_text().splitlines():
		words = line.split()
		if len(words) > 2 and words[0] == "jpeg":
			found.append((words[1], bytes.fromhex("".join(words[2:]))))
	return found


def _view(jpeg: Any, data: bytes) -> Any:
	return jpeg.jpeg.at(jpeg.Message(bytearray(data)), 0, len(data))


def _read(jpeg: Any, data: bytes) -> "tuple[str, dict[int, list[int]]]":
	"""identify's `%w %h %[jpeg:sampling-factor]`, and each quantisation
	table in natural order by its id."""
	view = _view(jpeg, data)
	view.validate()
	frame, tables = "", {}
	for index in range(view.segments_count):
		segment = view.segments(index)
		if segment.kind not in (0xC0, 0xC4, 0xDB):
			continue
		body = segment.body_segment
		if segment.kind == 0xC0:
			header = body.body_baseline
			factors = ",".join(
				f"{header.components(at).horizontal}x"
				f"{header.components(at).vertical}"
				for at in range(header.components_count))
			frame = f"{header.width} {header.height} {factors}"
		if segment.kind == 0xDB:
			held = body.body_quantisation
			for at in range(held.tables_count):
				table = held.tables(at)
				zigzag = list(table.values_bytes if table.precision == 0
				              else [table.values_words(k) for k in range(64)])
				natural = [0] * 64
				for k, value in enumerate(zigzag):
					natural[ZIGZAG[k]] = value
				tables[table.id] = natural
	return frame, tables


@pytest.mark.skipif(IDENTIFY is None, reason="no ImageMagick")
@pytest.mark.parametrize("name", [name for name, _ in _vectors()])
def test_every_file_is_read_as_identify_and_libjpeg_read_it(jpeg: Any,
		name: str, tmp_path: Path) -> None:
	data = dict(_vectors())[name]
	(tmp_path / "one.jpg").write_bytes(data)
	said = subprocess.run(
		[IDENTIFY or "identify", "-format", "%w %h %[jpeg:sampling-factor]",
		 str(tmp_path / "one.jpg")], check=True, capture_output=True,
		text=True, timeout=60).stdout.strip()
	frame, tables = _read(jpeg, data)
	assert frame == said
	image = pytest.importorskip("PIL.Image")
	held = image.open(io.BytesIO(data)).quantization
	assert tables == {key: list(value) for key, value in held.items()}


def _pil() -> bytes:
	return dict(_vectors())["pil"]


def _segment(data: bytes, kind: int) -> int:
	"""Where the first segment of a kind starts, at its 0xFF."""
	return data.index(bytes((0xFF, kind)))


def test_what_the_schema_refuses(jpeg: Any) -> None:
	data = _pil()
	frame = _segment(data, 0xC0)
	huffman = _segment(data, 0xC4)
	for change in (
			# The first table's segment length below two.
			{_segment(data, 0xDB) + 2: 0, _segment(data, 0xDB) + 3: 1},
			# Three components, and two more said than the length holds.
			{frame + 9: 5},
	):
		changed = bytearray(data)
		for at, value in change.items():
			changed[at] = value
		with pytest.raises((jpeg.ConstraintError, jpeg.BoundsError)):
			_view(jpeg, bytes(changed)).validate()
	# A table of 512 values, framed rightly: the counts' rule alone refuses.
	table = bytes([0x00]) + bytes([32] * 16) + bytes(512)
	more = data[:huffman] + b"\xff\xc4" + (len(table) + 2).to_bytes(2, "big") \
		+ table + data[huffman:]
	with pytest.raises(jpeg.ConstraintError):
		_view(jpeg, more).validate()
	# The same at 256 values is a byte's every symbol, and held.
	table = bytes([0x00]) + bytes([16] * 16) + bytes(256)
	fits = data[:huffman] + b"\xff\xc4" + (len(table) + 2).to_bytes(2, "big") \
		+ table + data[huffman:]
	_view(jpeg, fits).validate()
	# A second start of image, as a segment of its own.
	twice = data[:2] + b"\xff\xd8" + data[2:]
	with pytest.raises(jpeg.ConstraintError):
		_view(jpeg, twice).validate()
