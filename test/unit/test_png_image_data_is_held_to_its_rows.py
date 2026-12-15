"""PNG's inflated image data is held to its rows and filters (26.1507).

Plan C's second step without a new construct: the IDAT bodies, joined in
order and inflated by the caller, are `image_data(rows, stride)` -- a
filter byte that is one of five and `stride` bytes per row, filling the
inflated bytes exactly. The images are PngSuite's non-interlaced basic set
(as matplotlib ships it), never written by situ; CPython's zlib inflates
them and the generated C and Python validate the result. A filter byte of
5, a stream one byte short and one byte over are each refused by both.
"""
from __future__ import annotations

import importlib.util
import shutil
import struct
import subprocess
import sys
import zlib
from pathlib import Path

import pytest

ROOT   = Path(__file__).resolve().parents[2]
SCHEMA = ROOT / "example" / "png" / "png.situ"
SUITE  = Path("/usr/lib/python3/dist-packages/matplotlib/tests/baseline_images"
              "/pngsuite")
CC     = shutil.which("gcc") or shutil.which("cc")
IMAGES = sorted(SUITE.glob("basn*.png")) if SUITE.is_dir() else []
#: Samples per pixel, by IHDR's colour type (11.2.2).
CHANNELS = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}

PROBE = r"""
#include <stdio.h>
#include <stdlib.h>
#include "png.h"
int main(int argc, char **argv)
{
	static uint8_t data[1 << 20];
	situ_msg_t  msg;
	situ_view_t view;
	FILE       *file = fopen(argv[1], "rb");
	size_t      have;

	if (file == NULL || argc != 4) {
		return 2;
	}
	have = fread(data, 1, sizeof data, file);
	fclose(file);
	situ_msg_init(&msg, data, (uint32_t)have);
	if (situ_image_data_view(&msg, 0, (uint32_t)have, &view) != SITU_OK) {
		printf("view\n");
		return 0;
	}
	printf("%d\n", (int)situ_image_data_validate(view,
		(uint32_t)strtoul(argv[2], NULL, 10),
		(uint32_t)strtoul(argv[3], NULL, 10)));
	return 0;
}
"""


def _decoded(path: Path) -> tuple[bytes, int, int]:
	"""The inflated image data, its rows and its stride."""
	data = path.read_bytes()
	at, idat, ihdr = 8, b"", b""
	while at + 8 <= len(data):
		length = struct.unpack(">I", data[at:at + 4])[0]
		kind   = data[at + 4:at + 8]
		body   = data[at + 8:at + 8 + length]
		if kind == b"IHDR":
			ihdr = body
		elif kind == b"IDAT":
			idat += body
		at += 12 + length
	width, height, depth, colour, _, _, interlace = struct.unpack(">IIBBBBB",
	                                                              ihdr)
	assert interlace == 0
	stride = (width * CHANNELS[colour] * depth + 7) // 8
	return zlib.decompress(idat), height, stride


@pytest.fixture(scope="module")
def probe(tmp_path_factory: pytest.TempPathFactory) -> Path:
	if CC is None:
		pytest.skip("no C compiler")
	where = tmp_path_factory.mktemp("png_rows")
	subprocess.run([sys.executable, str(ROOT / "bin" / "situc"), "build",
	                "--target", "c", str(SCHEMA), "--out", str(where)],
	               check=True, capture_output=True, timeout=300)
	(where / "probe.c").write_text(PROBE, encoding="ascii")
	runtime = ROOT / "runtime" / "c"
	built = subprocess.run(
		[CC or "cc", "-std=c11", "-Wall", "-Wextra", "-Werror", f"-I{runtime}",
		 f"-I{where}", "probe.c", "png.c", str(runtime / "situ.c"), "-o",
		 "probe"], cwd=where, capture_output=True, text=True, timeout=300)
	assert built.returncode == 0, built.stderr[-3000:]
	return where / "probe"


@pytest.fixture(scope="module")
def python(tmp_path_factory: pytest.TempPathFactory) -> object:
	where = tmp_path_factory.mktemp("png_rows_py")
	subprocess.run([sys.executable, str(ROOT / "bin" / "situc"), "build",
	                "--target", "python", str(SCHEMA), "--out", str(where)],
	               check=True, capture_output=True, timeout=300)
	sys.path.insert(0, str(ROOT / "runtime" / "python"))
	spec = importlib.util.spec_from_file_location("png_rows", where / "png.py")
	assert spec is not None and spec.loader is not None
	module = importlib.util.module_from_spec(spec)
	spec.loader.exec_module(module)
	return module


def _c(probe: Path, tmp_path: Path, data: bytes, rows: int,
		stride: int) -> str:
	(tmp_path / "rows").write_bytes(data)
	ran = subprocess.run([str(probe), str(tmp_path / "rows"), str(rows),
	                      str(stride)], capture_output=True, text=True,
	                     timeout=60)
	assert ran.returncode == 0, ran.stderr
	return ran.stdout.strip()


def _python(module: object, data: bytes, rows: int, stride: int) -> str:
	msg = module.Message(bytearray(data))			# type: ignore[attr-defined]
	try:
		view = module.image_data.at(msg, 0, len(data),	# type: ignore[attr-defined]
		                            arg_rows=rows, arg_stride=stride)
		view.validate()
	except Exception as refusal:				# noqa: BLE001
		return f"{type(refusal).__name__}: {refusal}"
	return "ok"


@pytest.mark.skipif(not IMAGES, reason="no PngSuite (matplotlib's tests)")
@pytest.mark.parametrize("image", IMAGES, ids=lambda p: p.stem)
def test_an_image_is_its_rows(image: Path, probe: Path, python: object,
		tmp_path: Path) -> None:
	data, rows, stride = _decoded(image)
	assert _c(probe, tmp_path, data, rows, stride) == "0"
	assert _python(python, data, rows, stride) == "ok"

	# A filter byte that is none of the five, in the last row: CONSTRAINT.
	bad = bytearray(data)
	bad[(rows - 1) * (stride + 1)] = 5
	assert _c(probe, tmp_path, bytes(bad), rows, stride) == "2"
	assert "scanline.filter is 5, not a filter_type" \
		in _python(python, bytes(bad), rows, stride)
	# One byte short of the header's rows, BOUNDS: the last row is not there.
	assert _c(probe, tmp_path, data[:-1], rows, stride) == "1"
	assert "the frame does not hold every declared element" \
		in _python(python, data[:-1], rows, stride)
	# One byte over, CONSTRAINT: `[fills_frame]` refuses a byte after.
	assert _c(probe, tmp_path, data + b"\0", rows, stride) == "2"
	assert "image_data_bytes_after" in _python(python, data + b"\0", rows,
	                                           stride)
