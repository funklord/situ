"""`fletcher`: a sum of the bytes and a sum of that sum (26.2067).

zlib's Adler-32, Fletcher's own and a u-blox message's differ by a modulus and
by where the first sum starts. Adler-32 is held to Python's `zlib`, which is
somebody else's, and Fletcher-16 to its published values.
"""

from __future__ import annotations

import ctypes
import importlib
import random
import shutil
import subprocess
import sys
import zlib
from pathlib import Path

import pytest

from situc.diagnostics import SituError
from situc.parser import parse_text
from walker.derived import fletcher
from walker.image import KERNEL_FLETCHER, Kernel

ROOT = Path(__file__).resolve().parents[2]

CODECS = """target buffer;
endian little;
codec adler_32 { kernel = fletcher(width = 32, modulus = 65521, init = 1); }
impl adler_32 derived;
codec fletcher_16 { kernel = fletcher(width = 16, modulus = 255); }
impl fletcher_16 derived;
codec ubx_sum { kernel = fletcher(width = 16, modulus = 256); }
impl ubx_sum derived;
struct s {
	u8 n;
	authenticated body { u8 data[n]; }
	checksum u8 sum[4] covers(body) is adler_32;
}
"""

PUBLISHED = ((b"abcde", 0xC8F0), (b"abcdef", 0x2057), (b"abcdefgh", 0x0627))


def _by_hand(data: bytes, modulus: int, start: int, half: int) -> int:
	one, two = start, 0
	for byte in data:
		one = (one + byte) % modulus
		two = (two + one) % modulus
	return two << half | one


def _inputs() -> list[bytes]:
	choose = random.Random(3)
	return [b"", b"\0", b"\xff" * 300, b"Wikipedia",
	        *(one for one, _ in PUBLISHED),
	        *(choose.randbytes(choose.randrange(2000)) for _ in range(20))]


def _generated(tmp_path: Path, target: str) -> None:
	source = tmp_path / "fl.situ"
	source.write_text(CODECS, encoding="ascii")
	for command in ("gen-derived", "build"):
		subprocess.run([sys.executable, "-m", "situc", command, str(source),
		                "--target", target, "--out", str(tmp_path)],
		               check=True, capture_output=True, cwd=ROOT)


def _wanted(data: bytes) -> tuple[int, int, int]:
	return (zlib.adler32(data), _by_hand(data, 255, 0, 8),
	        _by_hand(data, 256, 0, 8))


def test_by_hand_gives_the_published_values() -> None:
	for data, want in PUBLISHED:
		assert _by_hand(data, 255, 0, 8) == want


def test_c_computes_them(tmp_path: Path) -> None:
	_generated(tmp_path, "c")
	library = tmp_path / "fl_sums.so"
	subprocess.run(["cc", "-shared", "-fPIC", "-Wall", "-Wextra", "-Werror",
	                "-Wconversion", "-Wshadow",
	                "-I", str(ROOT / "runtime" / "c"), "-I", str(tmp_path),
	                "-o", str(library), str(tmp_path / "fl_derived.c")],
	               check=True, capture_output=True)
	built = ctypes.CDLL(str(library))
	built.situ_adler_32_spans.restype = ctypes.c_uint32
	for name in ("situ_fletcher_16", "situ_ubx_sum"):
		getattr(built, name).restype = ctypes.c_uint16

	choose = random.Random(5)
	for data in _inputs():
		size = ctypes.c_uint32(len(data))
		cut  = choose.randrange(len(data) + 1)
		at   = choose.randrange(len(data) + 1)
		some = choose.randrange(9)
		said = built.situ_adler_32_spans(
			data[:cut], ctypes.c_uint32(cut), data[cut:],
			ctypes.c_uint32(len(data) - cut), ctypes.c_uint32(at),
			ctypes.c_uint32(some), ctypes.c_uint8(0xAA))
		holed = data[:at] + b"\xaa" * len(data[at:at + some]) + data[at + some:]
		assert said == zlib.adler32(holed), (len(data), cut, at, some)
		assert (built.situ_fletcher_16(data, size),
		        built.situ_ubx_sum(data, size)) == _wanted(data)[1:]


def test_the_division_waits_and_nothing_is_lost(tmp_path: Path) -> None:
	"""C and Rust divide once in 2^24 bytes; past it, over the largest bytes
	there are, the sums are the same."""
	data = b"\xff" * (0x1000000 * 2 + 77)
	_generated(tmp_path, "c")
	library = tmp_path / "fl_long.so"
	subprocess.run(["cc", "-O2", "-shared", "-fPIC",
	                "-I", str(ROOT / "runtime" / "c"), "-I", str(tmp_path),
	                "-o", str(library), str(tmp_path / "fl_derived.c")],
	               check=True, capture_output=True)
	function = ctypes.CDLL(str(library)).situ_adler_32
	function.restype = ctypes.c_uint32
	assert function(data, ctypes.c_uint32(len(data))) == zlib.adler32(data)


@pytest.mark.skipif(shutil.which("rustc") is None, reason="no rustc")
def test_rust_computes_them(tmp_path: Path) -> None:
	_generated(tmp_path, "rust")
	source = tmp_path / "fl_derived.rs"
	inputs = _inputs()
	source.write_text(source.read_text(encoding="ascii") + "fn main() {\n"
	                  + "".join(f"\tlet d: &[u8] = &{list(one)};\n"
	                            '\tprintln!("{} {} {} {}", adler_32(d),'
	                            " fletcher_16(d), ubx_sum(d),"
	                            " adler_32_spans(&d[..d.len() / 2],"
	                            " &d[d.len() / 2..], 3, 4, 7));\n"
	                            for one in inputs) + "}\n", encoding="ascii")
	binary = tmp_path / "fl_rust"
	subprocess.run(["rustc", "-A", "dead_code", "-D", "warnings", "-o",
	                str(binary), str(source)], check=True, capture_output=True)
	said = subprocess.run([str(binary)], check=True, capture_output=True,
	                      text=True).stdout.split("\n")
	for data, line in zip(inputs, said):
		holed = data[:3] + b"\7" * len(data[3:7]) + data[7:]
		assert tuple(map(int, line.split())) == (
			*_wanted(data), zlib.adler32(holed)), len(data)


def test_python_and_the_walker_compute_them(tmp_path: Path) -> None:
	_generated(tmp_path, "python")
	sys.path[:0] = [str(tmp_path), str(ROOT / "runtime" / "python")]
	try:
		sys.modules.pop("fl_derived", None)
		built = importlib.import_module("fl_derived")
	finally:
		del sys.path[:2]
		sys.modules.pop("fl_derived", None)
	for data in _inputs():
		want = _wanted(data)
		assert (built.adler_32(data), built.fletcher_16(data),
		        built.ubx_sum(data)) == want
		assert tuple(fletcher(Kernel(KERNEL_FLETCHER, width, start, modulus,
		                             0, 0, False), data)
		             for width, start, modulus in (
			             (32, 1, 65521), (16, 0, 255), (16, 0, 256))) == want


@pytest.mark.parametrize("args,why", [
	("width = 24, modulus = 255", "not 16 or 32 bits"),
	("width = 16, modulus = 257", "not from 2 to 256"),
	("width = 16, modulus = 1", "not from 2 to 256"),
	("width = 16, modulus = 255, init = 255", "`init` is a number below 255"),
])
def test_a_pair_nobody_can_store_is_refused(args: str, why: str) -> None:
	with pytest.raises(SituError) as caught:
		parse_text(f"codec odd {{ kernel = fletcher({args}); }}\n",
		           path="s.situ")
	assert why in caught.value.diagnostic.render()


def test_a_modulus_is_stated() -> None:
	with pytest.raises(SituError) as caught:
		parse_text("codec odd { kernel = fletcher(width = 16); }\n"
		           "impl odd derived;\n", path="s.situ")
	assert "modulus" in caught.value.diagnostic.render()
