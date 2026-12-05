"""A register reads in the byte order its block declares (26.1257).

openmlx4 (inbox 20261205T1938Z) described CX3 CR space -- big-endian, read
through `be32toh` -- as `endian big`, and every backend loaded the word
natively: BUSY, bit 30 of a register the card presents as `40 00 00 00`,
read as 0 on x86, so a poll would read "done" on its first try, and a
command composed with BUSY landed as `01 00 00 40`. `endian` changed
nothing in the generated code but the header guard.

The bus still moves one volatile word, and the value is put in order
after it. Asked in C, C++ and Rust over the bytes the card presents, and
for a little-endian register over the same bytes, which must keep reading
as it did.
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

from every_schema import ROOT
from situc.codegen.c import generate as generate_c
from situc.codegen.cpp import generate as generate_cpp
from situc.codegen.rust import generate as generate_rs
from situc.layout import solve
from situc.parser import parse_text
from situc.resolve import resolve

CC    = shutil.which("gcc") or shutil.which("cc")
CXX   = shutil.which("g++") or shutil.which("clang++")
RUSTC = shutil.which("rustc")

SCHEMA = """target mmio;
endian {endian};
bit_order lsb_first;

register cmd @ 0x04 {{
	width        = 32;
	access_width = 32;
	bit      read_op [rw];
	reserved u29     [preserve];
	bit      busy    [rw];
	bit      last    [rw];
}}
"""

#: What the card presents at the register, and what each order makes of it:
#: (busy read, the bytes a write of busy and read_op leaves).
EXPECTED = {
	"big":    (1, "40 00 00 01"),
	"little": (0, "01 00 00 40"),
}


def _resolved(endian: str):  # type: ignore[no-untyped-def]
	schema = parse_text(SCHEMA.format(endian=endian))
	return schema, resolve(schema, solve(schema))


def _run(command: list[str], cwd: Path) -> str:
	built = subprocess.run(command[:-1], capture_output=True, text=True,
	                       timeout=600, cwd=cwd)
	assert built.returncode == 0, built.stderr[-3000:]
	ran = subprocess.run([command[-1]], capture_output=True, text=True,
	                     timeout=60, cwd=cwd)
	assert ran.returncode == 0, ran.stderr
	return ran.stdout.strip()


@pytest.mark.skipif(CC is None, reason="no C compiler")
@pytest.mark.parametrize("endian", EXPECTED)
def test_c_reads_the_declared_order(endian: str, tmp_path: Path) -> None:
	schema, resolved = _resolved(endian)
	built = generate_c(schema, resolved, "reg")
	(tmp_path / "reg.h").write_text(built.header, encoding="ascii")
	(tmp_path / "reg.c").write_text(built.source, encoding="ascii")
	(tmp_path / "main.c").write_text("""#include <stdio.h>
#include "reg.h"
static uint8_t block[16];
int main(void)
{
	block[4] = 0x40;
	printf("%u ", (unsigned)situ_cmd_busy_get(situ_cmd_read(block)));
	situ_cmd_write(block, situ_cmd_busy_with(situ_cmd_read_op_with(0u, 1u), 1u));
	printf("%02x %02x %02x %02x\\n", block[4], block[5], block[6], block[7]);
	return 0;
}
""", encoding="ascii")
	said = _run([CC or "cc", "-std=c11", "-Wall", "-Wextra", "-Werror",
	             "-Wconversion", f"-I{ROOT / 'runtime' / 'c'}",
	             f"-I{tmp_path}", "main.c", "reg.c",
	             str(ROOT / "runtime" / "c" / "situ.c"), "-o", "run",
	             str(tmp_path / "run")], tmp_path)
	busy, written = EXPECTED[endian]
	assert said == f"{busy} {written}"


@pytest.mark.skipif(CXX is None, reason="no C++ compiler")
@pytest.mark.parametrize("endian", EXPECTED)
def test_cpp_reads_the_declared_order(endian: str, tmp_path: Path) -> None:
	schema, resolved = _resolved(endian)
	(tmp_path / "reg.hpp").write_text(
		generate_cpp(schema, resolved, "reg").header, encoding="ascii")
	(tmp_path / "main.cpp").write_text("""#include <cstdio>
#include "reg.hpp"
static std::uint8_t block[16];
int main()
{
	block[4] = 0x40;
	const situ::cmd reg(block);
	std::printf("%u ", static_cast<unsigned>(reg.read().busy()));
	reg.write(situ::cmd::word(0u).with_read_op(1u).with_busy(1u));
	std::printf("%02x %02x %02x %02x\\n", block[4], block[5], block[6], block[7]);
	return 0;
}
""", encoding="ascii")
	said = _run([CXX or "c++", "-std=c++17", "-Wall", "-Wextra", "-Werror",
	             "-Wconversion", "-Wold-style-cast",
	             f"-I{ROOT / 'runtime' / 'c'}", f"-I{ROOT / 'runtime' / 'cpp'}",
	             f"-I{tmp_path}", "main.cpp", "-o", "run",
	             str(tmp_path / "run")], tmp_path)
	busy, written = EXPECTED[endian]
	assert said == f"{busy} {written}"


@pytest.mark.skipif(RUSTC is None, reason="no rustc")
@pytest.mark.parametrize("endian", EXPECTED)
def test_rust_reads_the_declared_order(endian: str, tmp_path: Path) -> None:
	schema, resolved = _resolved(endian)
	(tmp_path / "situ_rt.rs").write_text(
		(ROOT / "runtime" / "rust" / "situ_rt.rs").read_text(encoding="ascii")
		.replace("#![no_std]\n", ""), encoding="ascii")
	(tmp_path / "reg.rs").write_text(
		generate_rs(schema, resolved, "reg").module, encoding="ascii")
	(tmp_path / "main.rs").write_text("""#![allow(dead_code)]
mod situ_rt;
mod reg;
fn main() {
	let mut block = [0u8; 16];
	block[4] = 0x40;
	// SAFETY: the block lives for the whole of main.
	let cmd = unsafe { reg::Cmd::new(block.as_mut_ptr()) };
	print!("{} ", cmd.read().busy());
	cmd.write(reg::CmdWord::new(0).with_read_op(1).with_busy(1));
	println!("{:02x} {:02x} {:02x} {:02x}", block[4], block[5], block[6], block[7]);
}
""", encoding="ascii")
	said = _run([RUSTC or "rustc", "--edition", "2021", "-D", "warnings",
	             "-A", "dead_code", "main.rs", "-o", "run",
	             str(tmp_path / "run")], tmp_path)
	busy, written = EXPECTED[endian]
	assert said == f"{busy} {written}"
