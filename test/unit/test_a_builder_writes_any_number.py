"""A builder takes a float, a signed odd width and a marker-ordered run.

It declined the first two by name, so a message holding an `f32` or an `i24`
could be read in four languages and built in none. A run under a byte-order
marker it accepted, and wrote big-endian whatever the marker said (26.1389).

And a run as long as the struct's ARGUMENT says -- DNS's record data, a
WebAssembly section's body -- was built in C and declined in the other three
(26.1391).
"""
from __future__ import annotations

import os
import shutil
import struct as wire
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

import pytest							# noqa: E402

SCHEMA = """target buffer;
endian little;
endian_marker order : u16 { little = 0x0101, big = 0x0202, }
struct plain {
	f32 f;
	f64 d;
	i24 a;
	f32 pair[2];
	i40 c;
}
struct turned [endian = from(order)] {
	endian_marker order;
	i24 a;
	u24 b;
	f32 f;
	u16 c[2];
	f32 g[2];
}
struct argued {
	parameter u16 size [stream];
	u8 kind;
	u8 data[size + 1];
}
"""


def _int(value: int, width: int, big: bool = False) -> bytes:
	return value.to_bytes(width, "big" if big else "little",
	                      signed=value < 0)


PLAIN = (wire.pack("<fd", 1.5, -2.25) + _int(-2, 3)
         + wire.pack("<ff", 0.5, -3.0) + _int(-7, 5))


def _turned(big: bool) -> bytes:
	mark = ">" if big else "<"
	return ((b"\x02\x02" if big else b"\x01\x01")
	        + _int(-9, 3, big) + _int(0x123456, 3, big)
	        + wire.pack(mark + "fHHff", 1.5, 3, 4, 0.5, -3.0))


#: The three messages, then one past an `i24` at either end and its two ends,
#: then `kind` and the two bytes a `size` of one gives.
WANTED = [PLAIN.hex(), _turned(False).hex(), _turned(True).hex(),
          "refused", "refused", "written", "written",
          "076869"]

C = """#include "unit_build.%s"
#include <stdio.h>
static void hex(const uint8_t *from, uint32_t size)
{
	for (uint32_t i = 0; i < size; i++) {
		printf("%%02x", from[i]);
	}
	printf("\\n");
}
int main(void)
{
	uint8_t        out[64];
	uint32_t       size    = 0;
	const float    pair[]  = { 0.5f, -3.0f };
	const uint16_t words[] = { 3, 4 };
	const int32_t  ends[]  = { 8388608, -8388609, 8388607, -8388608 };

	if (%s(out, sizeof out, 1.5f, -2.25, -2, pair, -7, %ssize) == %s) {
		hex(out, size);
	}
	for (unsigned mark = 0x0101; mark <= 0x0202; mark += 0x0101) {
		if (%s(out, sizeof out, (uint16_t)mark, -9, 0x123456u,
		                   1.5f, words, pair, %ssize) == %s) {
			hex(out, size);
		}
	}
	for (int i = 0; i < 4; i++) {
		printf("%%s\\n", %s(out, sizeof out, 1.5f, -2.25, ends[i],
		       pair, -7, %ssize) == %s ? "written" : "refused");
	}
	if (%s(out, sizeof out, 1, 7, (const uint8_t *)"hi", %ssize) == %s) {
		hex(out, size);
	}
	/* And no room for them. */
	return %s(out, 2, 1, 7, (const uint8_t *)"hi", %ssize) == %s;
}
"""


def _spelt(call: str, size: str, fine: str) -> list[str]:
	return [word for name in ("plain", "turned", "plain",
	                                       "argued", "argued")
	        for word in (call.format(name), size, fine)]


def _generate(target: str, out: Path) -> None:
	schema = out / "unit.situ"
	schema.write_text(SCHEMA, encoding="ascii")
	for extra in ([], ["--layer", "edit"]):
		done = subprocess.run(
			[sys.executable, str(ROOT / "bin" / "situc"), "build",
			 "--target", target, *extra, "--out", str(out), str(schema)],
			capture_output=True, text=True)
		assert done.returncode == 0, done.stderr
		assert "no builder" not in done.stderr + done.stdout


def _said(command: list[str], **more: object) -> list[str]:
	ran = subprocess.run(command, capture_output=True, text=True,
	                     timeout=60, **more)	# type: ignore[call-overload]
	assert ran.returncode == 0, ran.stderr
	return str(ran.stdout).splitlines()


@pytest.mark.skipif(shutil.which("cc") is None, reason="no C compiler")
def test_c(tmp_path: Path) -> None:
	_generate("c", tmp_path)
	(tmp_path / "main.c").write_text(
		C % ("h", *_spelt("situ_{}_build", "&", "SITU_OK")), encoding="ascii")
	runtime = ROOT / "runtime" / "c"
	built = subprocess.run(
		["cc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-Wconversion",
		 "-Wsign-conversion", f"-I{runtime}", f"-I{tmp_path}",
		 str(tmp_path / "main.c"), str(tmp_path / "unit.c"),
		 str(runtime / "situ.c"), "-o", str(tmp_path / "run")],
		capture_output=True, text=True)
	assert built.returncode == 0, built.stderr
	assert _said([str(tmp_path / "run")]) == WANTED


@pytest.mark.skipif(shutil.which("c++") is None, reason="no C++ compiler")
def test_cpp(tmp_path: Path) -> None:
	_generate("cpp", tmp_path)
	(tmp_path / "main.cpp").write_text(
		C % ("hpp", *_spelt("::situ_build::{}", "", "::situ::rt::err::ok")),
		encoding="ascii")
	runtime = ROOT / "runtime"
	subprocess.run(["cc", "-std=c11", "-c", f"-I{runtime / 'c'}",
	                str(runtime / "c" / "situ.c"), "-o",
	                str(tmp_path / "situ.o")], check=True)
	built = subprocess.run(
		["c++", "-std=c++17", "-Wall", "-Wextra", "-Werror",
		 f"-I{runtime / 'c'}", f"-I{runtime / 'cpp'}", f"-I{tmp_path}",
		 str(tmp_path / "main.cpp"), str(tmp_path / "situ.o"),
		 "-o", str(tmp_path / "run")], capture_output=True, text=True)
	assert built.returncode == 0, built.stderr
	assert _said([str(tmp_path / "run")]) == WANTED


@pytest.mark.skipif(shutil.which("rustc") is None, reason="no rustc")
def test_rust(tmp_path: Path) -> None:
	_generate("rust", tmp_path)
	(tmp_path / "situ_rt.rs").write_text(
		(ROOT / "runtime" / "rust" / "situ_rt.rs").read_text(
			encoding="utf-8"), encoding="utf-8")
	(tmp_path / "main.rs").write_text("""mod situ_rt;
mod unit;
mod unit_build;
use unit_build::{build_argued, build_plain, build_turned};

fn hex(from: &[u8]) {
	println!("{}", from.iter().map(|one| format!("{one:02x}")).collect::<String>());
}

fn main() {
	let mut out = [0u8; 64];
	let size = build_plain(&mut out, 1.5, -2.25, -2, &[0.5, -3.0], -7).unwrap();
	hex(&out[..size]);
	for mark in [0x0101, 0x0202] {
		let size = build_turned(&mut out, mark, -9, 0x123456, 1.5, &[3, 4],
			&[0.5, -3.0]).unwrap();
		hex(&out[..size]);
	}
	for end in [8388608, -8388609, 8388607, -8388608] {
		println!("{}", match build_plain(&mut out, 1.5, -2.25, end, &[0.5, -3.0], -7) {
			Ok(_) => "written",
			Err(_) => "refused",
		});
	}
	let size = build_argued(&mut out, 1, 7, b"hi").unwrap();
	hex(&out[..size]);
	assert!(build_argued(&mut out, 1, 7, b"h").is_err());
}
""", encoding="ascii")
	built = subprocess.run(
		["rustc", "--edition", "2021", "-A", "dead_code", "-o",
		 str(tmp_path / "run"), str(tmp_path / "main.rs")],
		capture_output=True, text=True)
	assert built.returncode == 0, built.stderr
	assert _said([str(tmp_path / "run")]) == WANTED


def test_python(tmp_path: Path) -> None:
	_generate("python", tmp_path)
	(tmp_path / "main.py").write_text("""from situ_runtime import ConstraintError
from unit_build import build_argued, build_plain, build_turned
out = bytearray(64)
print(out[:build_plain(out, 1.5, -2.25, -2, [0.5, -3.0], -7)].hex())
for mark in (0x0101, 0x0202):
	print(out[:build_turned(out, mark, -9, 0x123456, 1.5, [3, 4],
	                        [0.5, -3.0])].hex())
for end in (8388608, -8388609, 8388607, -8388608):
	try:
		build_plain(out, 1.5, -2.25, end, [0.5, -3.0], -7)
		print("written")
	except Exception as why:
		print("refused")
print(out[:build_argued(out, 1, 7, b"hi")].hex())
try:
	build_argued(out, 1, 7, b"h")
	raise SystemExit("one byte short of what its argument says was written")
except ConstraintError:
	pass
""", encoding="ascii")
	assert _said([sys.executable, str(tmp_path / "main.py")], env={
		**os.environ, "PYTHONPATH": os.pathsep.join(
			[str(tmp_path), str(ROOT / "runtime" / "python")])}) == WANTED


def test_the_generated_python_holds_to_its_annotations(tmp_path: Path) -> None:
	"""`f32 x[2]` was read by a getter declared `-> int` (26.1389)."""
	pytest.importorskip("mypy")
	_generate("python", tmp_path)
	ran = subprocess.run(
		[sys.executable, "-m", "mypy", "--strict", "--no-pretty",
		 "--cache-dir", str(tmp_path / "cache"), "unit_build.py",
		 "unit_edit.py"] if (tmp_path / "unit_edit.py").exists() else
		[sys.executable, "-m", "mypy", "--strict", "--no-pretty",
		 "--cache-dir", str(tmp_path / "cache"), "unit_build.py"],
		cwd=tmp_path, capture_output=True, text=True, env={
			**os.environ, "MYPYPATH": str(ROOT / "runtime" / "python")})
	assert ran.returncode == 0, ran.stdout
