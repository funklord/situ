"""A float field reads and writes its IEEE 754 value in C and C++ (26.1349).

Both declared `f32` and `f64` accessors as `float` and `double` and
converted the integer bits numerically: `(double)situ_get_be64(...)` read
1.5 as 4.6e18, and a setter stored `(uint64_t)1.5`, which is 1. Rust and
Python hand the bit pattern back as an integer and were right about the
bytes. The differential drivers print no float, so nothing compared them;
found putting `[endian]` on a float imported from Kaitai's gallery and
reading the result by hand. The bits are now reinterpreted, not converted.
"""
from __future__ import annotations

import shutil
import struct
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
CC = shutil.which("cc") or shutil.which("gcc")
CXX = shutil.which("c++") or shutil.which("g++")

SCHEMA = """target buffer;
endian big;
struct s {
	f64 a;
	f32 b;
	u8  n;
	f64 w[n];
}
"""

#: 1.5, -2.25, then a run of two: 3.0 and -0.125.
BYTES = (struct.pack(">d", 1.5) + struct.pack(">f", -2.25) + bytes([2])
         + struct.pack(">d", 3.0) + struct.pack(">d", -0.125))
#: What each program prints: the four values, then `a` after setting -0.5
#: and the first two bytes that wrote.
WANT = "1.5 -2.25 3 -0.125\n-0.5 bfe0\n"

C_MAIN = """#include <stdio.h>
#include "unit.h"
int main(void) {
	static uint8_t bytes[] = {%s};
	situ_msg_t msg;
	situ_view_t view;
	situ_msg_init(&msg, bytes, sizeof bytes);
	if (situ_s_view(&msg, 0u, sizeof bytes, &view) != SITU_OK) return 1;
	printf("%%g %%g %%g %%g\\n", situ_s_a_get(view), (double)situ_s_b_get(view),
	       situ_s_w_get(view, 0u), situ_s_w_get(view, 1u));
	situ_s_a_set(view, -0.5);
	printf("%%g %%02x%%02x\\n", situ_s_a_get(view), bytes[0], bytes[1]);
	return 0;
}
"""

CPP_MAIN = """#include <cstdio>
#include "unit.hpp"
int main() {
	static std::uint8_t bytes[] = {%s};
	::situ::rt::message msg(bytes, sizeof bytes);
	::situ::s v;
	if (::situ::s::at(msg, 0, sizeof bytes, v) != ::situ::rt::err{}) return 1;
	std::printf("%%g %%g %%g %%g\\n", v.a(), static_cast<double>(v.b()),
	            v.w(0), v.w(1));
	v.set_a(-0.5);
	std::printf("%%g %%02x%%02x\\n", v.a(), bytes[0], bytes[1]);
	return 0;
}
"""


def _build(tmp_path: Path, target: str) -> None:
	(tmp_path / "unit.situ").write_text(SCHEMA, encoding="ascii")
	built = subprocess.run(
		[sys.executable, "-m", "situc", "build", str(tmp_path / "unit.situ"),
		 "--target", target, "--out", str(tmp_path)],
		capture_output=True, text=True, cwd=ROOT)
	assert built.returncode == 0, built.stderr[-1500:]


def _run(tmp_path: Path, compiler: str, source: str, *extra: str) -> str:
	done = subprocess.run(
		[compiler, *extra, "-Wall", "-Wextra", "-Werror", f"-I{tmp_path}",
		 f"-I{ROOT / 'runtime' / 'c'}", f"-I{ROOT / 'runtime' / 'cpp'}",
		 source, "-o", str(tmp_path / "main")],
		capture_output=True, text=True)
	assert done.returncode == 0, done.stderr[-2000:]
	ran = subprocess.run([str(tmp_path / "main")], capture_output=True,
	                     text=True)
	assert ran.returncode == 0, ran.stderr
	return ran.stdout


def _listed() -> str:
	return ", ".join(f"0x{byte:02X}" for byte in BYTES)


@pytest.mark.skipif(CC is None, reason="no C compiler")
def test_c_reads_and_writes_the_value(tmp_path: Path) -> None:
	_build(tmp_path, "c")
	(tmp_path / "main.c").write_text(C_MAIN % _listed(), encoding="ascii")
	assert CC is not None
	got = _run(tmp_path, CC, str(tmp_path / "main.c"), "-std=c11",
	           str(tmp_path / "unit.c"), str(ROOT / "runtime" / "c" / "situ.c"))
	assert got == WANT, got


@pytest.mark.skipif(CXX is None, reason="no C++ compiler")
def test_cpp_reads_and_writes_the_value(tmp_path: Path) -> None:
	_build(tmp_path, "cpp")
	(tmp_path / "main.cpp").write_text(CPP_MAIN % _listed(), encoding="ascii")
	assert CXX is not None
	got = _run(tmp_path, CXX, str(tmp_path / "main.cpp"), "-std=c++17",
	           str(ROOT / "runtime" / "c" / "situ.c"))
	assert got == WANT, got
