"""Clearing one flag leaves the rest of the register as it was (26.1270).

A `w1c` clear wrote its bit and zero everywhere else, so clearing `err`
beside an `rw` `en` switched the device off, and a `w0c` clear wrote ones
that cleared every `w1c` flag beside it. The register here holds an
enable, two write-one-to-clear flags, a write-zero-to-clear one and
preserved reserved bits, every bit 1 before each action. The words below
are worked out by hand from the datasheet meaning of each mode, not from
the derivation the backends share, and asked of all four languages.
"""

from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from every_schema import ROOT
from situc.codegen.c import generate as generate_c
from situc.codegen.cpp import generate as generate_cpp
from situc.codegen.python import generate as generate_py
from situc.codegen.rust import generate as generate_rs
from situc.layout import solve
from situc.parser import parse_text
from situc.resolve import resolve

CC    = shutil.which("gcc") or shutil.which("cc")
CXX   = shutil.which("g++") or shutil.which("clang++")
RUSTC = shutil.which("rustc")

SCHEMA = """target mmio;
endian little;
bit_order lsb_first;

register st @ 0x0 {{
	width = 32; access_width = 32;{no_rmw}
	bit en  [rw];
	bit err [w1c];
	bit irq [w1c];
	bit arm [w0c];
	reserved u28 [preserve];
}}
"""

#: From 0xFFFFFFFF. Reading is free, so the action carries `en` and the
#: reserved bits back: clearing `err` writes err 1 (acts), irq 0 and arm 1
#: (leave them), en and bits 4-31 as read.
FREE = {"err": 0xFFFFFFFB, "arm": 0xFFFFFFF1}
#: Under `no_rmw` nothing is read: `en` and the reserved bits are written
#: 0, as the function's comment says, and the flags are still left alone.
HELD = {"err": 0x0000000A, "arm": 0x00000000}


def _built(no_rmw: bool):  # type: ignore[no-untyped-def]
	schema = parse_text(SCHEMA.format(no_rmw=" no_rmw;" if no_rmw else ""))
	return schema, resolve(schema, solve(schema))


def _run(command: list[str], cwd: Path) -> str:
	built = subprocess.run(command[:-1], capture_output=True, text=True,
	                       timeout=600, cwd=cwd)
	assert built.returncode == 0, built.stderr[-3000:]
	ran = subprocess.run([command[-1]], capture_output=True, text=True,
	                     timeout=60, cwd=cwd)
	assert ran.returncode == 0, ran.stderr
	return ran.stdout.strip()


def _expected(no_rmw: bool) -> str:
	held = HELD if no_rmw else FREE
	return f"{held['err']:08x} {held['arm']:08x}"


@pytest.mark.skipif(CC is None, reason="no C compiler")
@pytest.mark.parametrize("no_rmw", [False, True])
def test_c(no_rmw: bool, tmp_path: Path) -> None:
	schema, resolved = _built(no_rmw)
	built = generate_c(schema, resolved, "reg")
	(tmp_path / "reg.h").write_text(built.header, encoding="ascii")
	(tmp_path / "reg.c").write_text(built.source, encoding="ascii")
	(tmp_path / "main.c").write_text("""#include <stdio.h>
#include "reg.h"
static _Alignas(4) uint8_t block[4];
static void ones(void) { situ_st_write(block, 0xFFFFFFFFu); }
int main(void)
{
	ones(); situ_st_err_clear(block);
	printf("%08x ", (unsigned)situ_st_read(block));
	ones(); situ_st_arm_clear(block);
	printf("%08x\\n", (unsigned)situ_st_read(block));
	return 0;
}
""", encoding="ascii")
	said = _run([CC or "cc", "-std=c11", "-Wall", "-Wextra", "-Werror",
	             "-Wconversion", f"-I{ROOT / 'runtime' / 'c'}",
	             f"-I{tmp_path}", "main.c", "reg.c",
	             str(ROOT / "runtime" / "c" / "situ.c"), "-o", "run",
	             str(tmp_path / "run")], tmp_path)
	assert said == _expected(no_rmw)


@pytest.mark.skipif(CXX is None, reason="no C++ compiler")
@pytest.mark.parametrize("no_rmw", [False, True])
def test_cpp(no_rmw: bool, tmp_path: Path) -> None:
	schema, resolved = _built(no_rmw)
	(tmp_path / "reg.hpp").write_text(
		generate_cpp(schema, resolved, "reg").header, encoding="ascii")
	(tmp_path / "main.cpp").write_text("""#include <cstdio>
#include "reg.hpp"
alignas(4) static std::uint8_t block[4];
int main()
{
	const situ::st reg(block);
	reg.write(situ::st::word(0xFFFFFFFFu)); reg.clear_err();
	std::printf("%08x ", static_cast<unsigned>(reg.read().raw()));
	reg.write(situ::st::word(0xFFFFFFFFu)); reg.clear_arm();
	std::printf("%08x\\n", static_cast<unsigned>(reg.read().raw()));
	return 0;
}
""", encoding="ascii")
	said = _run([CXX or "c++", "-std=c++17", "-Wall", "-Wextra", "-Werror",
	             "-Wconversion", "-Wold-style-cast",
	             f"-I{ROOT / 'runtime' / 'c'}", f"-I{ROOT / 'runtime' / 'cpp'}",
	             f"-I{tmp_path}", "main.cpp", "-o", "run",
	             str(tmp_path / "run")], tmp_path)
	assert said == _expected(no_rmw)


@pytest.mark.skipif(RUSTC is None, reason="no rustc")
@pytest.mark.parametrize("no_rmw", [False, True])
def test_rust(no_rmw: bool, tmp_path: Path) -> None:
	schema, resolved = _built(no_rmw)
	(tmp_path / "situ_rt.rs").write_text(
		(ROOT / "runtime" / "rust" / "situ_rt.rs").read_text(encoding="ascii")
		.replace("#![no_std]\n", ""), encoding="ascii")
	(tmp_path / "reg.rs").write_text(
		generate_rs(schema, resolved, "reg").module, encoding="ascii")
	(tmp_path / "main.rs").write_text("""#![allow(dead_code)]
mod situ_rt;
mod reg;
fn main() {
	let mut block = [0u32; 1];
	// SAFETY: the block lives for the whole of main.
	let st = unsafe { reg::St::new(block.as_mut_ptr() as *mut u8) };
	st.write(reg::StWord::new(0xFFFF_FFFF)); st.clear_err();
	print!("{:08x} ", st.read().raw());
	st.write(reg::StWord::new(0xFFFF_FFFF)); st.clear_arm();
	println!("{:08x}", st.read().raw());
}
""", encoding="ascii")
	said = _run([RUSTC or "rustc", "--edition", "2021", "-D", "warnings",
	             "-A", "dead_code", "main.rs", "-o", "run",
	             str(tmp_path / "run")], tmp_path)
	assert said == _expected(no_rmw)


def test_python(tmp_path: Path) -> None:
	"""Python composes words: the caller's word is what is carried, so the
	answer is the free-read one whatever the register says of reading."""
	for no_rmw in (False, True):
		schema, resolved = _built(no_rmw)
		emitted = generate_py(schema, resolved, "reg")
		(tmp_path / "reg.py").write_text(str(getattr(emitted, "module",
		                                             emitted)),
		                                  encoding="ascii")
		ran = subprocess.run(
			[sys.executable, "-I", "-c",
			 "import sys; sys.path[:0] = [sys.argv[1], sys.argv[2]]\n"
			 "import reg\n"
			 "w = reg.st.word(0xFFFFFFFF)\n"
			 "print(f'{w.clear_err().raw:08x} {w.clear_arm().raw:08x}')",
			 str(tmp_path), str(ROOT / "runtime" / "python")],
			capture_output=True, text=True, timeout=60)
		assert ran.returncode == 0, ran.stderr
		assert ran.stdout.strip() == _expected(False)


#: `update_en(0)` from all ones, worked out by hand (26.1271): en 0 as
#: assigned, err and irq 0 and arm 1 to leave them, reserved bits kept.
UPDATED = "fffffff8"


@pytest.mark.skipif(CC is None or CXX is None or RUSTC is None,
                    reason="needs gcc, g++ and rustc")
def test_an_update_assigns_one_field_and_clears_no_flag(tmp_path: Path) -> None:
	"""`write(with_en(read(), 0))` writes every pending w1c flag back as a
	1, and clears it; the update writes them 0. Asked of C, C++ and Rust,
	and of Python's `unchanged()`, which is the same word."""
	schema, resolved = _built(False)
	built = generate_c(schema, resolved, "reg")
	(tmp_path / "reg.h").write_text(built.header, encoding="ascii")
	(tmp_path / "reg.c").write_text(built.source, encoding="ascii")
	(tmp_path / "u.c").write_text("""#include <stdio.h>
#include "reg.h"
static _Alignas(4) uint8_t block[4];
int main(void)
{
	situ_st_write(block, 0xFFFFFFFFu);
	situ_st_en_update(block, 0u);
	printf("%08x\\n", (unsigned)situ_st_read(block));
	return 0;
}
""", encoding="ascii")
	assert _run([CC or "cc", "-std=c11", "-Wall", "-Wextra", "-Werror",
	             "-Wconversion", f"-I{ROOT / 'runtime' / 'c'}",
	             f"-I{tmp_path}", "u.c", "reg.c",
	             str(ROOT / "runtime" / "c" / "situ.c"), "-o", "u",
	             str(tmp_path / "u")], tmp_path) == UPDATED
	(tmp_path / "reg.hpp").write_text(
		generate_cpp(schema, resolved, "reg").header, encoding="ascii")
	(tmp_path / "u.cpp").write_text("""#include <cstdio>
#include "reg.hpp"
alignas(4) static std::uint8_t block[4];
int main()
{
	const situ::st reg(block);
	reg.write(situ::st::word(0xFFFFFFFFu));
	reg.update_en(0u);
	std::printf("%08x\\n", static_cast<unsigned>(reg.read().raw()));
	return 0;
}
""", encoding="ascii")
	assert _run([CXX or "c++", "-std=c++17", "-Wall", "-Wextra", "-Werror",
	             "-Wconversion", "-Wold-style-cast",
	             f"-I{ROOT / 'runtime' / 'c'}", f"-I{ROOT / 'runtime' / 'cpp'}",
	             f"-I{tmp_path}", "u.cpp", "-o", "ux",
	             str(tmp_path / "ux")], tmp_path) == UPDATED
	(tmp_path / "situ_rt.rs").write_text(
		(ROOT / "runtime" / "rust" / "situ_rt.rs").read_text(encoding="ascii")
		.replace("#![no_std]\n", ""), encoding="ascii")
	(tmp_path / "reg.rs").write_text(
		generate_rs(schema, resolved, "reg").module, encoding="ascii")
	(tmp_path / "main.rs").write_text("""#![allow(dead_code)]
mod situ_rt;
mod reg;
fn main() {
	let mut block = [0u32; 1];
	// SAFETY: the block lives for the whole of main.
	let st = unsafe { reg::St::new(block.as_mut_ptr() as *mut u8) };
	st.write(reg::StWord::new(0xFFFF_FFFF));
	st.update_en(0);
	println!("{:08x}", st.read().raw());
}
""", encoding="ascii")
	assert _run([RUSTC or "rustc", "--edition", "2021", "-D", "warnings",
	             "-A", "dead_code", "main.rs", "-o", "ur",
	             str(tmp_path / "ur")], tmp_path) == UPDATED
	emitted = generate_py(schema, resolved, "reg")
	(tmp_path / "reg.py").write_text(str(getattr(emitted, "module", emitted)),
	                                  encoding="ascii")
	ran = subprocess.run(
		[sys.executable, "-I", "-c",
		 "import sys; sys.path[:0] = [sys.argv[1], sys.argv[2]]\n"
		 "import reg\n"
		 "print(f'{reg.st.word(0xFFFFFFFF).unchanged().with_en(0).raw:08x}')",
		 str(tmp_path), str(ROOT / "runtime" / "python")],
		capture_output=True, text=True, timeout=60)
	assert ran.stdout.strip() == UPDATED, ran.stderr


def test_no_update_where_reading_is_not_free() -> None:
	"""Under `no_rmw` the field is `RewriteRequired`: no in-place setter,
	in any language, and the header says to compose the word."""
	schema, resolved = _built(True)
	assert "_update(" not in generate_c(schema, resolved, "reg").header
	assert "update_en" not in generate_cpp(schema, resolved, "reg").header
	assert "update_en" not in generate_rs(schema, resolved, "reg").module
