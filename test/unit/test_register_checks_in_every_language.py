"""`gen-checks` checks registers in C++, Rust and Python too (26.1276).

C's suite held each register field's compose and decode and each clear,
set or trigger to the bits it may touch; the other three generated
nothing for a register -- "every struct is a register" -- so a driver
written in them had no scaffolding at all. Each language's suite is run
here as generated, and again over accessors whose clear has been made
to drop what it should keep: the suite must fail then.
"""

from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from every_schema import ROOT
from situc import ast
from situc.codegen.cpp import checks as cpp_checks
from situc.codegen.cpp import generate as generate_cpp
from situc.codegen.python import checks as py_checks
from situc.codegen.python import generate as generate_py
from situc.codegen.rust import checks as rs_checks
from situc.codegen.rust import generate as generate_rs
from situc.layout import solve
from situc.parser import parse_text
from situc.resolve import ResolvedSchema, resolve

CXX   = shutil.which("g++") or shutil.which("clang++")
RUSTC = shutil.which("rustc")

#: One register at a small address and one at a microcontroller's, each
#: with an enable, a write-one-to-clear flag and preserved bits. `near`'s
#: actions keep 0xfffffff9 -- the enable and the reserved bits -- which is
#: what the broken runs set to nothing.
SCHEMA = """target mmio;
endian little;
bit_order lsb_first;

register near @ 0x10 {
	width = 32; access_width = 32;
	bit en   [rw];
	bit err  [w1c];
	bit arm  [w0c];
	reserved u29 [preserve];
}

register far @ 0x40001004 {
	width = 32; access_width = 32;
	u4  mode [rw];
	bit err  [w1c];
	reserved u27 [preserve];
}
"""


def _built() -> tuple[ast.Schema, ResolvedSchema]:
	schema = parse_text(SCHEMA)
	return schema, resolve(schema, solve(schema))


@pytest.mark.skipif(CXX is None, reason="no C++ compiler")
@pytest.mark.parametrize("broken", [False, True])
def test_cpp(broken: bool, tmp_path: Path) -> None:
	schema, resolved = _built()
	header = generate_cpp(schema, resolved, "reg").header
	if broken:
		assert "& 0xfffffff9u)" in header
		header = header.replace("& 0xfffffff9u)", "& 0x0u)", 1)
	(tmp_path / "reg.hpp").write_text(header, encoding="ascii")
	(tmp_path / "reg_checks.cpp").write_text(
		cpp_checks.generate(schema, resolved, "reg"), encoding="ascii")
	built = subprocess.run(
		[CXX or "c++", "-std=c++17", "-Wall", "-Wextra", "-Werror",
		 "-Wconversion", "-Wold-style-cast", f"-I{ROOT / 'runtime' / 'c'}",
		 f"-I{ROOT / 'runtime' / 'cpp'}", "reg_checks.cpp", "-o", "run"],
		cwd=tmp_path, capture_output=True, text=True, timeout=600)
	assert built.returncode == 0, built.stderr[-3000:]
	ran = subprocess.run([str(tmp_path / "run")], capture_output=True,
	                     text=True, timeout=60)
	if broken:
		assert ran.returncode != 0 and "near.err" in ran.stdout, ran.stdout
	else:
		assert ran.returncode == 0, ran.stdout
		assert "0 of 5 check(s) failed" in ran.stdout


@pytest.mark.skipif(RUSTC is None, reason="no rustc")
@pytest.mark.parametrize("broken", [False, True])
def test_rust(broken: bool, tmp_path: Path) -> None:
	schema, resolved = _built()
	module = generate_rs(schema, resolved, "reg").module
	if broken:
		assert "& 0xfffffff9)" in module
		module = module.replace("& 0xfffffff9)", "& 0x0)", 1)
	(tmp_path / "reg.rs").write_text(module, encoding="ascii")
	(tmp_path / "situ_rt.rs").write_text(
		(ROOT / "runtime" / "rust" / "situ_rt.rs").read_text(encoding="ascii")
		.replace("#![no_std]\n", ""), encoding="ascii")
	(tmp_path / "reg_checks.rs").write_text(
		rs_checks.generate(schema, resolved, "reg"), encoding="ascii")
	built = subprocess.run(
		[RUSTC or "rustc", "--edition", "2021", "--test", "-D", "warnings",
		 "-A", "dead_code", "reg_checks.rs", "-o", "run"],
		cwd=tmp_path, capture_output=True, text=True, timeout=600)
	assert built.returncode == 0, built.stderr[-3000:]
	ran = subprocess.run([str(tmp_path / "run")], capture_output=True,
	                     text=True, timeout=60)
	if broken:
		assert ran.returncode != 0
		assert "near_err_clear_leaves_the_others" in ran.stdout
	else:
		assert ran.returncode == 0, ran.stdout
		assert "5 passed" in ran.stdout


@pytest.mark.parametrize("broken", [False, True])
def test_python(broken: bool, tmp_path: Path) -> None:
	schema, resolved = _built()
	emitted = generate_py(schema, resolved, "reg")
	module = str(getattr(emitted, "module", emitted))
	if broken:
		assert "& 0xfffffff9)" in module
		module = module.replace("& 0xfffffff9)", "& 0x0)", 1)
	(tmp_path / "reg.py").write_text(module, encoding="ascii")
	(tmp_path / "reg_checks.py").write_text(
		py_checks.generate(schema, resolved, "reg"), encoding="ascii")
	ran = subprocess.run(
		[sys.executable, "-I", "-c",
		 "import sys, unittest; sys.path[:0] = [sys.argv[1], sys.argv[2]]\n"
		 "unittest.main(module='reg_checks', argv=['x', '-v'])",
		 str(tmp_path), str(ROOT / "runtime" / "python")],
		cwd=tmp_path, capture_output=True, text=True, timeout=120)
	if broken:
		assert ran.returncode != 0
		assert "test_near_err_clear_leaves_the_others" in ran.stderr
	else:
		assert ran.returncode == 0, ran.stderr
		assert "Ran 5 tests" in ran.stderr
