"""An interlaced PNG's inflated bytes are its seven passes (26.1557).

Each pass is measured here by walking Adam7's grid of pixels -- which rows
and columns fall in it -- rather than by the closed forms the schema states,
so the two are independent. Every width and height to 20, and some past it,
at each pixel width: the exact size is taken, a byte more or fewer refused,
by the generated Python and both walkers. And libpng's own interlaced test
image, wherever it is installed.
"""
from __future__ import annotations

import importlib
import shutil
import struct
import sys
import zlib
from pathlib import Path

import pytest

from every_schema import ROOT, load_schema
from situc.codegen.python import generate
from situc.layout import solve
from situc.resolve import resolve
from test_walker_c import COMPILER, _build_driver, VERDICT, c_verdict, \
	image_for, python_verdict

PNG = ROOT / "example" / "png" / "png.situ"

#: (first row, first column, row step, column step) of each pass (8.2).
ADAM7 = [(0, 0, 8, 8), (0, 4, 8, 8), (4, 0, 8, 4), (0, 2, 4, 4),
         (2, 0, 4, 2), (0, 1, 2, 2), (1, 0, 2, 1)]

SIZES = [(width, height) for width in range(1, 21) for height in range(1, 21)] \
	+ [(33, 1), (1, 33), (100, 3), (257, 9), (64, 64)]


def _size(width: int, height: int, bits: int) -> int:
	total = 0
	for row, column, rows_step, columns_step in ADAM7:
		columns = len(range(column, width, columns_step))
		rows = len(range(row, height, rows_step))
		if columns:
			total += rows * (1 + (columns * bits + 7) // 8)
		# A pass with no column has no row, filter byte and all.
	return total


def _data(width: int, height: int, bits: int) -> bytes:
	"""As many rows as each pass has, each a valid filter byte."""
	out = bytearray()
	for row, column, rows_step, columns_step in ADAM7:
		columns = len(range(column, width, columns_step))
		if not columns:
			continue
		for _ in range(row, height, rows_step):
			out += bytes([len(out) % 5]) + bytes((columns * bits + 7) // 8)
	assert len(out) == _size(width, height, bits)
	return bytes(out)


@pytest.fixture(scope="module")
def png_module(tmp_path_factory: pytest.TempPathFactory) -> tuple[object, object]:
	where = tmp_path_factory.mktemp("png")
	parsed = load_schema(PNG)
	(where / "png.py").write_text(
		generate(parsed, resolve(parsed, solve(parsed)), "png").module,
		encoding="utf-8")
	shutil.copy(ROOT / "runtime" / "python" / "situ_runtime.py", where)
	sys.path.insert(0, str(where))
	try:
		for name in ("png", "situ_runtime"):
			sys.modules.pop(name, None)
		return (importlib.import_module("png"),
		        importlib.import_module("situ_runtime"))
	finally:
		sys.path.remove(str(where))
		for name in ("png", "situ_runtime"):
			sys.modules.pop(name, None)


def _python(modules: tuple[object, object], data: bytes, width: int,
		height: int, bits: int) -> str:
	png, runtime = modules
	view = png.interlaced_data.at(  # type: ignore[attr-defined]
		runtime.Message(bytearray(data)),  # type: ignore[attr-defined]
		0, len(data), arg_width=width, arg_height=height, arg_bits=bits)
	try:
		view.validate()
	except runtime.SituError:  # type: ignore[attr-defined]
		return "refused"
	return "0"


@pytest.mark.parametrize("bits", [1, 2, 8, 24, 48, 64])
def test_the_passes_are_the_grid(png_module: tuple[object, object],
		bits: int) -> None:
	for width, height in SIZES:
		data = _data(width, height, bits)
		assert _python(png_module, data, width, height, bits) == "0", \
			(width, height)
		assert _python(png_module, data[:-1], width, height, bits) \
			== "refused", (width, height)
		assert _python(png_module, data + b"\0", width, height, bits) \
			== "refused", (width, height)


def test_the_dissector_holds_the_passes_to_the_frame(tmp_path: Path) -> None:
	"""Each pass hands its scanlines `stride = ((width + 7) / 8 * bits + 7)
	/ 8`, which the dissector did not spell, so no pass was shown and the
	frame's end was nothing it could hold the data to (26.1626). A byte
	past the passes is `interlaced_data_bytes_after` now, and the passes
	whole are nothing; the dimensions are its preferences."""
	from test_dissector import LUA, _read_all
	from situc.cli import analyse
	from situc.dissector import generate as dissector
	from situc.parser import parse
	if LUA is None:
		pytest.skip("no Lua interpreter")
	source, resolved, _ = analyse(PNG)
	lua = tmp_path / "png.lua"
	lua.write_text(dissector(parse(source), resolved, "png"),
	               encoding="ascii")
	for width, height, bits in ((1, 1, 8), (3, 5, 1), (9, 2, 24),
	                            (17, 13, 48), (8, 8, 64)):
		data = _data(width, height, bits)
		pref = f"width={width},height={height},bits={bits}"
		for message, want in ((data, []),
		                      (data + b"\0",
		                       ["interlaced_data.interlaced_data_bytes_after"])):
			_, _, said = _read_all(lua, "interlaced_data", message, pref)
			assert [abbrev for abbrev, _, _ in said] == want, \
				(width, height, bits)


@pytest.mark.skipif(COMPILER is None, reason="no C compiler")
def test_both_walkers_take_the_passes(tmp_path: Path) -> None:
	parsed = load_schema(PNG)
	shape = list(resolve(parsed, solve(parsed)).structs).index(
		"interlaced_data")
	blob = image_for(PNG)
	drive = _build_driver(tmp_path, blob, VERDICT)
	for width, height, bits in ((1, 1, 8), (3, 5, 1), (9, 2, 24),
	                            (17, 13, 48), (8, 8, 64)):
		data = _data(width, height, bits)
		for message, want in ((data, "0"), (data[:-1], "1")):
			args = (width, height, bits)
			assert python_verdict(blob, message, shape, args) == want
			assert c_verdict(tmp_path, blob, message, shape, drive=drive,
			                 args=args) == want


def test_libpngs_own_interlaced_image(
		png_module: tuple[object, object]) -> None:
	found = [path for path in (
		Path("/usr/share/doc/libpng-dev/examples/pngtest.png"),
		ROOT / "test" / "fixture" / "pngtest.png") if path.exists()]
	if not found:
		pytest.skip("libpng's pngtest.png is not installed")
	data = found[0].read_bytes()
	at, idat, head = 8, b"", b""
	while at < len(data):
		size, = struct.unpack(">I", data[at:at + 4])
		kind, body = data[at + 4:at + 8], data[at + 8:at + 8 + size]
		head = body if kind == b"IHDR" else head
		idat += body if kind == b"IDAT" else b""
		at += 12 + size
	width, height, depth, colour, _, _, interlace = struct.unpack(
		">IIBBBBB", head)
	assert interlace == 1
	bits = depth * {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}[colour]
	raw = zlib.decompress(idat)
	assert _python(png_module, raw, width, height, bits) == "0"
	assert _python(png_module, raw[:-1], width, height, bits) == "refused"
