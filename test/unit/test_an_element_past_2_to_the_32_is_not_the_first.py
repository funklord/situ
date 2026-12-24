"""Element `i` of a run, where `i` times its width passes 2^32, is not in
the frame (26.1677).

C's and C++'s element accessors computed `base + index * stride` in 32
bits, which wraps: with a count of 0x40000001 a caller looping to the
count asked element 0x08000000 of 32-byte structs, and got element 0's
bytes; C's getter of a `u32` run answered element 0's value at 0x40000000.
The index is below the count the message states, so a loop to it is what
the schema says to do (invariant 41). Rust and Python compute the offset
in 64 bits and refuse.
"""

from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from situc.codegen.c import generate as generate_c	# noqa: E402
from situc.codegen.cpp import generate as generate_cpp	# noqa: E402
from situc.layout import solve				# noqa: E402
from situc.parser import parse_text			# noqa: E402
from situc.resolve import resolve			# noqa: E402
from test_a_run_past_2_to_the_32_places_what_follows import SCHEMA	# noqa: E402

HOST_CC  = shutil.which("cc") or shutil.which("gcc")
HOST_CXX = shutil.which("g++") or shutil.which("clang++")
SANITIZE = ["-g", "-fsanitize=address,undefined", "-fno-sanitize-recover=all"]

#: One byte, a count of 0x40000001, then 32 bytes of 0xab and 8 of 0x5c.
MESSAGE = ("{ 0x01, 0x40, 0x00, 0x00, 0x01,"
           + " 0xab," * 32 + " 0x5c," * 8 + " }")

#: Each index in turn: the first, the second, and two past 2^32 bytes.
INDEXES = "{ 0u, 1u, 0x08000000u, 0x40000000u }"

C_PROBE = """#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "unit.h"
int main(void)
{
	static const unsigned char msg[] = MESSAGE;
	static const uint32_t index[] = INDEXES;
	uint8_t *p = malloc(sizeof msg);
	situ_msg_t m;
	situ_view_t f, g, element;
	memcpy(p, msg, sizeof msg);
	situ_msg_init(&m, p, sizeof msg);
	if (situ_f_view(&m, 0, sizeof msg, &f) != SITU_OK
			|| situ_g_view(&m, 0, sizeof msg, &g) != SITU_OK) {
		return 2;
	}
	for (int i = 0; i < 4; i++) {
		printf("ds %d w %u\\n", (int)situ_f_ds_at(f, index[i], &element),
		       (unsigned)situ_g_w_get(g, index[i]));
	}
	free(p);
	return 0;
}
"""

CPP_PROBE = """#include <cstdio>
#include <cstdlib>
#include <cstring>
#include "unit.hpp"
int main()
{
	static const unsigned char msg[] = MESSAGE;
	static const std::uint32_t index[] = INDEXES;
	auto *p = static_cast<std::uint8_t *>(std::malloc(sizeof msg));
	std::memcpy(p, msg, sizeof msg);
	::situ::rt::message m(p, sizeof msg);
	::situ::f f;
	::situ::g g;
	::situ::d element;
	if (::situ::f::at(m, 0, sizeof msg, f) != ::situ::rt::err::ok
			|| ::situ::g::at(m, 0, sizeof msg, g) != ::situ::rt::err::ok) {
		return 2;
	}
	for (int i = 0; i < 4; i++) {
		std::printf("ds %d w %u\\n", static_cast<int>(f.ds_at(index[i], element)),
		            static_cast<unsigned>(g.w(index[i])));
	}
	std::free(p);
	return 0;
}
"""

#: Element 0 of `ds` is there and element 1 runs past the frame; elements
#: 0 and 1 of `w` are 0xabababab; nothing past 2^32 bytes is there.
EXPECTED = ["ds 0 w 2880154539", "ds 1 w 2880154539",
            "ds 1 w 0", "ds 1 w 0"]


def _built() -> tuple[object, object]:
	schema = parse_text(SCHEMA)
	return schema, resolve(schema, solve(schema))


def _probe(text: str) -> str:
	return text.replace("MESSAGE", MESSAGE).replace("INDEXES", INDEXES)


@pytest.mark.skipif(HOST_CC is None, reason="no host C compiler")
def test_c_refuses_an_element_past_2_to_the_32(tmp_path: Path) -> None:
	schema, resolved = _built()
	built = generate_c(schema, resolved, "unit")	# type: ignore[arg-type]
	(tmp_path / "unit.h").write_text(built.header, encoding="ascii")
	(tmp_path / "unit.c").write_text(built.source, encoding="ascii")
	(tmp_path / "main.c").write_text(_probe(C_PROBE), encoding="ascii")
	made = subprocess.run(
		[HOST_CC or "cc", "-std=c11", *SANITIZE,
		 f"-I{ROOT / 'runtime' / 'c'}", f"-I{tmp_path}",
		 str(tmp_path / "main.c"), str(tmp_path / "unit.c"),
		 str(ROOT / "runtime" / "c" / "situ.c"), "-o", str(tmp_path / "bin")],
		capture_output=True, text=True, timeout=300)
	assert made.returncode == 0, made.stderr[-2000:]
	ran = subprocess.run([str(tmp_path / "bin")], capture_output=True,
	                     text=True, timeout=60)
	assert ran.returncode == 0, ran.stderr[-2000:]
	assert ran.stdout.splitlines() == EXPECTED, ran.stdout


@pytest.mark.skipif(HOST_CXX is None, reason="no host C++ compiler")
def test_cpp_refuses_an_element_past_2_to_the_32(tmp_path: Path) -> None:
	schema, resolved = _built()
	(tmp_path / "unit.hpp").write_text(
		generate_cpp(schema, resolved, "unit").header,	# type: ignore[arg-type]
		encoding="ascii")
	(tmp_path / "main.cpp").write_text(_probe(CPP_PROBE), encoding="ascii")
	made = subprocess.run(
		[HOST_CXX or "g++", "-std=c++17", *SANITIZE,
		 f"-I{ROOT / 'runtime' / 'c'}", f"-I{ROOT / 'runtime' / 'cpp'}",
		 f"-I{tmp_path}", str(tmp_path / "main.cpp"),
		 str(ROOT / "runtime" / "c" / "situ.c"), "-o", str(tmp_path / "bin")],
		capture_output=True, text=True, timeout=300)
	assert made.returncode == 0, made.stderr[-2000:]
	ran = subprocess.run([str(tmp_path / "bin")], capture_output=True,
	                     text=True, timeout=60)
	assert ran.returncode == 0, ran.stderr[-2000:]
	assert ran.stdout.splitlines() == EXPECTED, ran.stdout
