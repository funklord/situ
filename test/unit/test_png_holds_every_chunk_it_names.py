"""PNG's colour, size, palette and animation chunks are typed (26.1534).

What 26.1463 found missing, asked again: `sPLT`, `pCAL` and `cHRM` were
bytes, and libpng read past each or divided by it. A body as the format has
it, then one it forbids, in four languages; an animation ffmpeg wrote; and
libpng's own test file, as ImageMagick reads it.
"""
from __future__ import annotations

import re
import shutil
import struct
import subprocess
import sys
import zlib
from pathlib import Path

import pytest

import fourway

ROOT    = Path(__file__).resolve().parents[2]
SCHEMA  = ROOT / "example" / "png" / "png.situ"
PNGTEST = Path("/usr/share/doc/libpng-dev/examples/pngtest.png")
FRAME   = struct.pack(">IIIIIHHBB", 0, 4, 4, 0, 0, 1, 10, 0, 0)
PCAL    = b"depth\0" + struct.pack(">iiBB", -5, 65535, 0, 2) + b"mm\0" b"0\0" b"2.5"

#: kind -> (a body the format has, ones it forbids)
BODIES: dict[bytes, tuple[bytes, list[bytes]]] = {
	# The longer ones were taken, their last byte looked at by nobody.
	b"IHDR": (struct.pack(">IIBBBBB", 4, 4, 8, 2, 0, 0, 0),
	          [struct.pack(">IIBBBBBB", 4, 4, 8, 2, 0, 0, 0, 0)]),
	b"tIME": (struct.pack(">HBBBBB", 2026, 12, 17, 9, 30, 0),
	          [struct.pack(">HBBBBBB", 2026, 12, 17, 9, 30, 0, 0)]),
	b"PLTE": (bytes(6), [bytes(4), b"", bytes(771)]),
	b"hIST": (bytes(4), [bytes(3)]),
	b"gAMA": (struct.pack(">I", 45455),
	          [bytes(4), bytes(3), struct.pack(">IB", 45455, 0)]),
	b"cHRM": (struct.pack(">8I", 31270, 32900, 64000, 33000, 30000, 60000,
	                      15000, 6000),
	          [struct.pack(">8I", 31270, 0, 1, 1, 1, 1, 1, 1), bytes(31)]),
	b"sRGB": (b"\0", [b"\4", b"", b"\0\0"]),
	b"pHYs": (struct.pack(">IIB", 2835, 2835, 1),
	          [struct.pack(">IIB", 1, 1, 2), bytes(8)]),
	b"bKGD": (b"\1\0" b"\2\0" b"\3\0", [b"", b"\0\0\0", bytes(7)]),
	b"sPLT": (b"six\0\x08" + bytes(12),
	          [b"six\0\x08" + bytes(11), b"six\0\x10" + bytes(12),
	           b"six\0\x04" + bytes(12), b"\0\x08" + bytes(12),
	           b"x" * 80 + b"\0\x08"]),
	# No NUL after the last parameter, which libpng went looking for.
	b"pCAL": (PCAL, [PCAL[:-4], PCAL.replace(b"\0\x02mm", b"\3\2mm"),
	                 PCAL.replace(b"\0\x02mm", b"\0\3mm"),
	                 b"depth\0" + struct.pack(">iiBB", 7, 7, 0, 2)
	                 + b"mm\0" b"0\0" b"1", b"depth"]),
	b"acTL": (struct.pack(">II", 2, 0), [bytes(8), bytes(7)]),
	b"fcTL": (FRAME, [FRAME[:4] + bytes(4) + FRAME[8:], FRAME[:-1] + b"\2",
	                  FRAME[:-1], FRAME + b"\0"]),
	b"fdAT": (struct.pack(">I", 1) + b"data", [bytes(3)]),
}


def _chunk(kind: bytes, body: bytes) -> bytes:
	return (struct.pack(">I", len(body)) + kind + body
	        + struct.pack(">I", zlib.crc32(kind + body)))


def _verdict(said: str) -> str:
	section = said.split("-- chunk\n")[1].split("\n-- ")[0]
	return next(line for line in section.splitlines()
	            if line.startswith("validate "))


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs all four toolchains")
def test_each_body_is_held_to_its_format(tmp_path: Path) -> None:
	command = fourway.build(tmp_path, SCHEMA)
	for kind, (good, broken) in BODIES.items():
		for body, fine in [(good, True), *((one, False) for one in broken)]:
			given = {name: _verdict(fourway.answers(run, _chunk(kind, body),
			                                        tmp_path))
			         for name, run in command.items()}
			assert len(set(given.values())) == 1, (kind, body.hex(), given)
			assert (given["c"] == "validate 0") == fine, (kind, body.hex(),
			                                              given)


def _generated(tmp_path: Path) -> object:
	import importlib.util
	subprocess.run([sys.executable, str(ROOT / "bin" / "situc"), "build",
	                str(SCHEMA), "--target", "python", "--out", str(tmp_path)],
	               check=True, capture_output=True, timeout=300)
	sys.path.insert(0, str(ROOT / "runtime" / "python"))
	spec = importlib.util.spec_from_file_location("png_whole",
	                                              tmp_path / "png.py")
	assert spec is not None and spec.loader is not None
	module = importlib.util.module_from_spec(spec)
	spec.loader.exec_module(module)
	return module


def _chunks(module: object, data: bytes) -> dict[bytes, list[object]]:
	message = module.Message(bytearray(data))	# type: ignore[attr-defined]
	whole = module.png_file.at(message, 0, len(data))  # type: ignore[attr-defined]
	whole.validate()
	found: dict[bytes, list[object]] = {}
	for at in range(whole.chunks_count):
		one = whole.chunks(at)
		found.setdefault(bytes(data[one._at + 4:one._at + 8]), []).append(one)
	return found


@pytest.mark.skipif(shutil.which("ffmpeg") is None, reason="no ffmpeg")
def test_an_animation_is_the_one_ffmpeg_wrote(tmp_path: Path) -> None:
	made = tmp_path / "two.apng"
	subprocess.run(["ffmpeg", "-v", "error", "-f", "lavfi", "-i",
	                "testsrc=size=32x16:rate=5:duration=0.6", "-plays", "3",
	                str(made)], check=True, timeout=120)
	found = _chunks(_generated(tmp_path), made.read_bytes())
	head = found[b"acTL"][0].body_actl		# type: ignore[attr-defined]
	assert (head.frames, head.plays) == (3, 3)
	frames = [one.body_fctl for one in found[b"fcTL"]]  # type: ignore[attr-defined]
	assert len(frames) == 3
	assert (frames[0].width, frames[0].height) == (32, 16)
	for one in frames:
		assert one.delay * 5 == (one.per_second or 100)
		assert one.x + one.width <= 32 and one.y + one.height <= 16
	numbers = sorted([one.sequence for one in frames]
	                 + [one.body_fdat.sequence	# type: ignore[attr-defined]
	                    for one in found[b"fdAT"]])
	assert numbers == list(range(len(numbers)))


@pytest.mark.skipif(not PNGTEST.is_file() or shutil.which("identify") is None,
                    reason="no libpng examples or no ImageMagick")
def test_libpngs_own_file_reads_as_imagemagick_reads_it(tmp_path: Path
		) -> None:
	found = _chunks(_generated(tmp_path), PNGTEST.read_bytes())
	said = subprocess.run(["identify", "-verbose", str(PNGTEST)],
	                      capture_output=True, text=True, timeout=120).stdout
	gamma = re.search(r"gamma=([\d.]+)", said)
	assert gamma is not None, said
	one = found[b"gAMA"][0].body_gama		# type: ignore[attr-defined]
	assert one.gamma == round(float(gamma.group(1)) * 100000)
	white = re.search(r"white point: \(([\d.]+),([\d.]+)", said)
	assert white is not None, said
	point = found[b"cHRM"][0].body_chrm.white	# type: ignore[attr-defined]
	assert [point.x, point.y] == [round(float(part) * 100000)
	                              for part in white.groups()]
	size = re.search(r"pHYs: *x_res=(\d+), y_res=(\d+), units=(\d)", said)
	assert size is not None, said
	phys = found[b"pHYs"][0].body_phys		# type: ignore[attr-defined]
	assert [str(phys.x), str(phys.y), str(phys.per_metre)] \
		== list(size.groups())
	# ImageMagick says nothing of pCAL; the file was written with these.
	scale = found[b"pCAL"][0].body_pcal		# type: ignore[attr-defined]
	assert scale.count == 2 and len(
		[bytes(scale.parameters(at).text) for at in range(2)]) == 2
