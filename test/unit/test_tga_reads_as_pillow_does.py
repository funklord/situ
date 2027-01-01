"""`example/tga`: Pillow's and ImageMagick's images, and the pixels of each.

Pillow writes the footer and its own run-length packets, ImageMagick writes
neither footer nor the same packets, and both are decoded here through the
generated reader and compared with what Pillow reads of them.
"""

from __future__ import annotations

import importlib.util
import io
import random
import shutil
import struct
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]

pillow = pytest.importorskip("PIL.Image")


@pytest.fixture(scope="module")
def tga(tmp_path_factory: pytest.TempPathFactory) -> Any:
	where = tmp_path_factory.mktemp("tga")
	subprocess.run([sys.executable, str(ROOT / "bin" / "situc"), "build",
	                "--target", "python", str(ROOT / "example/tga/tga.situ"),
	                "--out", str(where)], check=True, capture_output=True)
	shutil.copy(ROOT / "runtime/python/situ_runtime.py", where)
	sys.path.insert(0, str(where))
	try:
		spec = importlib.util.spec_from_file_location("tga_read", where / "tga.py")
		assert spec is not None and spec.loader is not None
		module = importlib.util.module_from_spec(spec)
		spec.loader.exec_module(module)
	finally:
		sys.path.remove(str(where))
	return module


def picture(mode: str, width: int = 37, height: int = 11) -> Any:
	"""Flat stretches and noise, so that both kinds of packet are written."""
	draw  = random.Random(width * height)
	image = pillow.new("RGBA", (width, height))
	now   = (0, 0, 0, 255)
	for y in range(height):
		for x in range(width):
			if draw.random() < (0.1 if y % 2 else 0.8):
				now = (draw.randrange(256), draw.randrange(256),
				       draw.randrange(256), draw.randrange(256))
			image.putpixel((x, y), now)
	return image.convert("RGB").quantize(16) if mode == "P" \
		else image.convert(mode)


def pixels(tga: Any, data: bytes) -> tuple[Any, bytes]:
	"""The header, and the pixels as the file has them."""
	image = tga.image.at(tga.Message(data), 0, len(data))
	image.validate()
	head = image.head
	if head.kind in (1, 2, 3):
		return head, bytes(image.pixels_plain)
	out    = b""
	run    = image.pixels_packed
	cursor = tga._situ_cursor()
	for _ in range(run.each_count):
		one  = run.each_next(cursor)
		out += bytes(one.pixels_one) * (one.more + 1) if one.repeated \
			else bytes(one.pixels_each)
	return head, out


def as_pillow(tga: Any, data: bytes) -> tuple[bytes, bytes]:
	"""What the reader makes of a file, as Pillow's bytes, and Pillow's."""
	head, held = pixels(tga, data)
	size  = (head.depth + 7) // 8
	width = head.width * size
	rows  = [held[at:at + width] for at in range(0, len(held), width)]
	assert len(rows) == head.height
	if not head.top_down:
		rows.reverse()
	read  = pillow.open(io.BytesIO(data))
	raw   = {1: "L", 3: "BGR", 4: "BGRA"}[size]
	theirs = read.tobytes() if size == 1 \
		else read.tobytes("raw", raw)
	return b"".join(rows), theirs


@pytest.mark.parametrize("packed", [None, "tga_rle"])
@pytest.mark.parametrize("mode", ["L", "P", "RGB", "RGBA"])
def test_what_pillow_wrote(tga: Any, mode: str, packed: str | None) -> None:
	out = io.BytesIO()
	picture(mode).save(out, "TGA", compression=packed, id_section=b"an id")
	data = out.getvalue()
	ours, theirs = as_pillow(tga, data)
	assert ours == theirs
	image = tga.image.at(tga.Message(data), 0, len(data))
	assert bytes(image.id) == b"an id"
	assert (image.head.kind > 8) == (packed is not None)
	footed = tga.footed.at(tga.Message(data), 0, len(data))
	footed.validate()
	assert footed.end.extension_at == 0


@pytest.mark.skipif(shutil.which("convert") is None, reason="needs ImageMagick")
@pytest.mark.parametrize("packed", ["none", "RLE"])
@pytest.mark.parametrize("kind", ["TrueColor", "TrueColorAlpha", "Palette",
                                  "Grayscale"])
def test_what_imagemagick_wrote(tga: Any, kind: str, packed: str,
		tmp_path: Path) -> None:
	picture("RGBA", 200, 5).save(tmp_path / "a.png")
	subprocess.run(["convert", str(tmp_path / "a.png"), "-compress", packed,
	                "-type", kind, str(tmp_path / "a.tga")],
	               check=True, capture_output=True, timeout=60)
	data = (tmp_path / "a.tga").read_bytes()
	ours, theirs = as_pillow(tga, data)
	assert ours == theirs


def test_a_size_no_file_has_is_refused(tga: Any) -> None:
	"""65535 by 65535 pixels of 4 bytes are 16 gigabytes."""
	out = io.BytesIO()
	picture("RGBA").save(out, "TGA", compression=None)
	data = bytearray(out.getvalue())
	data[12:16] = b"\xff" * 4
	with pytest.raises(tga.SituError):
		tga.image.at(tga.Message(bytes(data)), 0, len(data)).validate()


def test_the_extension_stands_where_the_footer_says(tga: Any) -> None:
	"""No program here writes one; the offsets are the specification's."""
	out = io.BytesIO()
	picture("RGB").save(out, "TGA", compression="tga_rle")
	data = out.getvalue()[:-26]
	more = bytearray(495)
	struct.pack_into("<H", more, 0, 495)
	more[2:10] = b"somebody"
	struct.pack_into("<6H", more, 367, 12, 31, 2026, 23, 59, 58)
	more[426:430] = b"situ"
	struct.pack_into("<HB", more, 467, 126, ord("b"))
	struct.pack_into("<2H", more, 478, 22, 10)
	more[494] = 3
	whole = data + bytes(more) + struct.pack("<2I", len(data), 0) \
		+ b"TRUEVISION-XFILE.\0"
	footed = tga.footed.at(tga.Message(whole), 0, len(whole))
	footed.validate()
	held = footed.details_more.read_view
	assert bytes(held.author).rstrip(b"\0") == b"somebody"
	assert (held.year, held.month, held.day, held.second) == (2026, 12, 31, 58)
	assert bytes(held.software).rstrip(b"\0") == b"situ"
	assert (held.version, held.version_letter) == (126, ord("b"))
	assert (held.gamma.over, held.gamma.under, held.attributes) == (22, 10, 3)
