"""A covered setter for an arm's member stays in the frame (26.1472).

    struct chunk { u32 length; authenticated summed { u8 kind;
	    variant body[length] switch (kind) { case 1: hdr h; default: ... } }
	    checksum u8 crc[4] covers(summed) is ...; }

A tag covering a variant puts setters for the arm's members on the
parent, so that writing one marks the tag stale. Each sits at a constant
offset, and C, C++ and Python wrote there without asking the frame:
constant offsets had been inside every view, because a view is at least
the struct's minimum -- and an arm's member is past it. PNG's IHDR height
is at 12; C and C++ stored four bytes past a twelve-byte IEND chunk and
Python's memoryview raised. Rust's `write_be` already did nothing there.
Found by example/png's chunk bodies through the four-way differential.
"""

from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from situc.codegen.c import generate as generate_c		# noqa: E402
from situc.codegen.cpp import generate as generate_cpp		# noqa: E402
from situc.codegen.python import generate as generate_python	# noqa: E402
from situc.layout import solve					# noqa: E402
from situc.parser import parse_text				# noqa: E402
from situc.resolve import resolve				# noqa: E402

HOST_CC  = shutil.which("cc") or shutil.which("gcc")
HOST_CXX = shutil.which("c++") or shutil.which("g++")
SANITIZE = ["-g", "-fsanitize=address,undefined", "-fno-sanitize-recover=all"]

SCHEMA = """target buffer;
endian big;
codec sum32 {
	kernel = polynomial(width = 32, poly = 0x04C11DB7, init = 0xFFFFFFFF,
	                    xorout = 0xFFFFFFFF, reflect);
}
impl sum32 derived;
struct hdr {
	u32 width;
	u32 height;
}
struct chunk {
	u32 length [max = 64];
	authenticated summed {
		u8 kind;
		variant body[length] switch (kind) {
			case 1:  hdr h;
			default: u8 data[length];
		}
	}
	checksum u8 crc[4] covers(summed) is sum32;
}
"""

#: A chunk of kind 0 and no body: five bytes and the CRC, so `h.height` at
#: nine is past the end.
FRAME = "{0, 0, 0, 0, 0, 0, 0, 0, 0}"

C_PROBE = """#include "unit.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
int main(void)
{
	static const uint8_t bytes[] = %s;
	uint8_t *p = malloc(sizeof bytes);
	situ_msg_t m;
	situ_view_t view;
	memcpy(p, bytes, sizeof bytes);
	situ_msg_init(&m, p, sizeof bytes);
	if (situ_chunk_view(&m, 0, sizeof bytes, &view) != SITU_OK) {
		return 2;
	}
	situ_chunk_body_h_height_set(&m, view, 7);
	printf("%%u\\n", p[sizeof bytes - 1]);
	free(p);
	return 0;
}
""" % FRAME

CPP_PROBE = """#include "unit.hpp"
#include <cstdio>
#include <cstdlib>
#include <cstring>
int main()
{
	static const std::uint8_t bytes[] = %s;
	auto *p = static_cast<std::uint8_t *>(std::malloc(sizeof bytes));
	std::memcpy(p, bytes, sizeof bytes);
	::situ::rt::message m(p, sizeof bytes);
	::situ::chunk view;
	if (::situ::chunk::at(m, 0, sizeof bytes, view) != ::situ::rt::err::ok) {
		return 2;
	}
	view.set_body_h_height(m, 7);
	std::printf("%%u\\n", p[sizeof bytes - 1]);
	std::free(p);
	return 0;
}
""" % FRAME


def _resolved() -> tuple[object, object]:
	schema = parse_text(SCHEMA)
	return schema, resolve(schema, solve(schema))


@pytest.mark.skipif(HOST_CC is None, reason="no host C compiler")
def test_c_does_not_store_past_the_frame(tmp_path: Path) -> None:
	schema, resolved = _resolved()
	built = generate_c(schema, resolved, "unit")		# type: ignore[arg-type]
	(tmp_path / "unit.h").write_text(built.header, encoding="ascii")
	(tmp_path / "unit.c").write_text(built.source, encoding="ascii")
	(tmp_path / "main.c").write_text(C_PROBE, encoding="ascii")
	made = subprocess.run(
		[HOST_CC or "cc", "-std=c11", *SANITIZE,
		 f"-I{ROOT / 'runtime' / 'c'}", f"-I{tmp_path}",
		 str(tmp_path / "main.c"), str(tmp_path / "unit.c"),
		 str(ROOT / "runtime" / "c" / "situ.c"), "-o", str(tmp_path / "bin")],
		capture_output=True, text=True)
	assert made.returncode == 0, made.stderr[-2000:]
	ran = subprocess.run([str(tmp_path / "bin")], capture_output=True,
	                     text=True, timeout=60)
	assert ran.returncode == 0, ran.stderr[-2000:]
	assert ran.stdout.strip() == "0", ran.stdout


@pytest.mark.skipif(HOST_CXX is None, reason="no host C++ compiler")
def test_cpp_does_not_store_past_the_frame(tmp_path: Path) -> None:
	schema, resolved = _resolved()
	header = generate_cpp(schema, resolved, "unit").header	# type: ignore[arg-type]
	(tmp_path / "unit.hpp").write_text(header, encoding="ascii")
	(tmp_path / "main.cpp").write_text(CPP_PROBE, encoding="ascii")
	# The C runtime under the same sanitizers, compiled as C.
	runtime = subprocess.run(
		[HOST_CC or "cc", "-std=c11", *SANITIZE, "-c",
		 f"-I{ROOT / 'runtime' / 'c'}", str(ROOT / "runtime" / "c" / "situ.c"),
		 "-o", str(tmp_path / "situ.o")],
		capture_output=True, text=True)
	assert runtime.returncode == 0, runtime.stderr[-2000:]
	made = subprocess.run(
		[HOST_CXX or "c++", "-std=c++17", *SANITIZE,
		 f"-I{ROOT / 'runtime' / 'c'}", f"-I{ROOT / 'runtime' / 'cpp'}",
		 f"-I{tmp_path}", str(tmp_path / "main.cpp"), str(tmp_path / "situ.o"),
		 "-o", str(tmp_path / "bin")],
		capture_output=True, text=True)
	assert made.returncode == 0, made.stderr[-2000:]
	ran = subprocess.run([str(tmp_path / "bin")], capture_output=True,
	                     text=True, timeout=60)
	assert ran.returncode == 0, ran.stderr[-2000:]
	assert ran.stdout.strip() == "0", ran.stdout


def test_python_does_not_store_past_the_frame(tmp_path: Path) -> None:
	schema, resolved = _resolved()
	source = generate_python(schema, resolved, "unit").module	# type: ignore[arg-type]
	(tmp_path / "unit.py").write_text(source, encoding="ascii")
	runtime = ROOT / "runtime" / "python" / "situ_runtime.py"
	(tmp_path / "situ_runtime.py").write_text(
		runtime.read_text(encoding="ascii"), encoding="ascii")
	probe = (
		"import situ_runtime, unit\n"
		"buf = bytearray(9)\n"
		"msg = situ_runtime.Message(buf)\n"
		"view = unit.chunk.at(msg, 0, len(buf))\n"
		"view.set_body_h_height(msg, 7)\n"
		"print(buf[-1])\n")
	ran = subprocess.run([sys.executable, "-c", probe], capture_output=True,
	                     text=True, cwd=tmp_path, timeout=60)
	assert ran.returncode == 0, ran.stderr[-2000:]
	assert ran.stdout.strip() == "0", ran.stdout
