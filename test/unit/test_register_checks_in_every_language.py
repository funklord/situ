"""`gen-checks` checks registers in C++, Rust and Python too (26.1276).

C's suite held each register field's compose and decode and each clear,
set or trigger to the bits it may touch; the other three generated
nothing for a register -- "every struct is a register" -- so a driver
written in them had no scaffolding at all. Each language's suite is run
here as generated, and again over accessors whose clear has been made
to drop what it should keep: the suite must fail then. And over an
`update` turned into the obvious read-modify-write, which writes each
pending `w1c` flag back and clears it (26.1277): it must fail then too.
"""

from __future__ import annotations

import re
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
#: what the broken runs set to nothing. `near.en`'s update keeps
#: 0xfffffff8, which the broken update widens to every bit. `mid`'s
#: reserved runs hold 0xfffffffe at 0x6; the broken validate holds only
#: the must-be-one bits, and lets a must-be-zero bit through (26.1280).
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

register mid @ 0x20 {
	width = 32; access_width = 32;
	bit en   [rw];
	reserved u2  [must_be_one];
	reserved u29 [must_be_zero];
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


def _break(text: str, broken: str, action: tuple[str, str],
		update: tuple[str, str], validate: tuple[str, str]) -> str:
	"""`text` with its first clear made to drop what it keeps, its
	update made the read-modify-write that writes pending flags back, or
	its validate made to hold no bit."""
	if not broken:
		return text
	old, new = {"action": action, "update": update,
	            "validate": validate}[broken]
	assert old in text, old
	return text.replace(old, new, 1)


def _failed(broken: str, action: str, update: str, validate: str) -> str:
	"""The check the broken run must name."""
	if broken == "validate":
		return f"{validate}_validate_holds_the_reserved_bits"
	return f"{action if broken == 'action' else update}_leaves_the_others"


@pytest.mark.skipif(CXX is None, reason="no C++ compiler")
@pytest.mark.parametrize("broken", ["", "action", "update", "validate"])
def test_cpp(broken: str, tmp_path: Path) -> None:
	schema, resolved = _built()
	header = generate_cpp(schema, resolved, "reg").header
	header = _break(header, broken, ("& 0xfffffff9u)", "& 0x0u)"),
	                ("& 0xfffffff8u) | 0x4u)", "& 0xffffffffu) | 0x4u)"),
	                ("(w.raw() & 0xfffffffeu)", "(w.raw() & 0x6u)"))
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
		failed = {"action": "near.err", "update": "near.en",
		          "validate": "mid"}[broken]
		assert ran.returncode != 0 and failed in ran.stdout, ran.stdout
	else:
		assert ran.returncode == 0, ran.stdout
		assert "0 of 10 check(s) failed" in ran.stdout


@pytest.mark.skipif(RUSTC is None, reason="no rustc")
@pytest.mark.parametrize("broken", ["", "action", "update", "validate"])
def test_rust(broken: str, tmp_path: Path) -> None:
	schema, resolved = _built()
	module = generate_rs(schema, resolved, "reg").module
	module = _break(module, broken, ("& 0xfffffff9)", "& 0x0)"),
	                ("& 0xfffffff8) | 0x4)", "& 0xffffffff) | 0x4)"),
	                ("word.0 & 0xfffffffe", "word.0 & 0x6"))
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
		assert _failed(broken, "near_err_clear", "near_en_update", "mid") \
			in ran.stdout, ran.stdout
	else:
		assert ran.returncode == 0, ran.stdout
		assert "10 passed" in ran.stdout


@pytest.mark.parametrize("broken", ["", "action", "update", "validate"])
def test_python(broken: str, tmp_path: Path) -> None:
	schema, resolved = _built()
	emitted = generate_py(schema, resolved, "reg")
	module = str(getattr(emitted, "module", emitted))
	module = _break(module, broken, ("& 0xfffffff9)", "& 0x0)"),
	                ("(self.raw & 0xfffffff9) | 0x4)",
	                 "(self.raw & 0xffffffff) | 0x4)"),
	                ("word.raw & 0xfffffffe", "word.raw & 0x6"))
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
		assert _failed(broken, "near_err_clear", "near_en_update",
		               "test_mid") in ran.stderr, ran.stderr
	else:
		assert ran.returncode == 0, ran.stderr
		assert "Ran 10 tests" in ran.stderr


@pytest.mark.skipif(RUSTC is None, reason="no rustc")
def test_rust_under_a_device_name(tmp_path: Path) -> None:
	"""A schema imported from a device's SVD is named in capitals --
	`STM32F103xx.situ` -- and the crate root's `mod STM32F103xx;` was
	refused by `non_snake_case` under `-D warnings`: the STM32F103's
	7898 checks did not compile (26.1283)."""
	schema, resolved = _built()
	(tmp_path / "STM32x.rs").write_text(
		generate_rs(schema, resolved, "STM32x").module, encoding="ascii")
	(tmp_path / "situ_rt.rs").write_text(
		(ROOT / "runtime" / "rust" / "situ_rt.rs").read_text(encoding="ascii")
		.replace("#![no_std]\n", ""), encoding="ascii")
	(tmp_path / "checks.rs").write_text(
		rs_checks.generate(schema, resolved, "STM32x"), encoding="ascii")
	built = subprocess.run(
		[RUSTC or "rustc", "--edition", "2021", "--test", "-D", "warnings",
		 "-A", "dead_code", "checks.rs", "-o", "run"],
		cwd=tmp_path, capture_output=True, text=True, timeout=600)
	assert built.returncode == 0, built.stderr[-3000:]


#: Every access mode a register field takes, with and without a trigger,
#: an enum, reserved runs of each policy, and a register past the check
#: ceiling.
EVERY_MODE = """target mmio;
endian little;
bit_order lsb_first;

enum speed : u2 { slow = 0, fast = 1, turbo = 2 }

register ctl @ 0x10 {
	width = 32; access_width = 32;
	bit   en    [rw];
	bit   err   [w1c];
	bit   arm   [w0c];
	bit   irq   [w1s];
	bit   off   [w0s];
	bit   busy  [rw, on_write = trigger];
	bit   go    [wo, on_write = trigger];
	speed rate  [rw];
	u4    ver   [ro];
	reserved u2  [must_be_one];
	reserved u4  [preserve];
	reserved u12 [must_be_zero];
}

register far @ 0x40001004 {
	width = 32; access_width = 32;
	u8  mode [rw];
	bit err  [w1c];
	reserved u23 [preserve];
}
"""


def test_every_language_checks_what_c_checks() -> None:
	"""C++, Rust and Python check each register what C checks it for,
	by name (26.1285). An `[rw, on_write = trigger]` field -- openmlx4's
	`flash_cmd.busy` and `hcr_ctrl.go` -- had its compose and decode
	checked in C and nowhere else, and every suite passed: a check one
	language omits fails nothing in the others."""
	from situc.codegen.c import checks as c_checks
	schema = parse_text(EVERY_MODE)
	resolved = resolve(schema, solve(schema))

	def names(text: str, pattern: str) -> set[str]:
		return {re.sub("_+", "_", found)
		        for found in re.findall(pattern, text)}

	c   = names(c_checks.generate(schema, resolved, "reg"),
	            r"situ_check_case\(check_(\w+)\)")
	cpp = names(cpp_checks.generate(schema, resolved, "reg"),
	            r"static void check_(\w+)\(void\)")
	rs  = names(rs_checks.generate(schema, resolved, "reg"),
	            r"fn (\w+)\(\)")
	py  = names(py_checks.generate(schema, resolved, "reg"),
	            r"def test_(\w+)\(self\)")
	assert "ctl_busy_composes_and_decodes" in c
	assert "ctl_validate_holds_the_reserved_bits" in c
	assert cpp == c, (sorted(c - cpp), sorted(cpp - c))
	assert rs == c, (sorted(c - rs), sorted(rs - c))
	assert py == c, (sorted(c - py), sorted(py - c))
