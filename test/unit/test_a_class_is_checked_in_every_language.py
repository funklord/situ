"""A fixed run's class and grammar are checked in every language (26.1495,
26.1497).

`[chars]` (26.1099) is held by every reader's `validate`, and no
generated check asked that it was: `gen-checks` broke a pinned run by a
byte no pin begins with, and a class by nothing. Each language's suite now
writes a baseline the class admits, asks `validate` to accept it, puts a
byte outside the class at the run's start and asks `validate` to refuse.
Each suite runs here as generated, and with that poke turned into a byte
the class admits, when the check must fail -- so it asserts the refusal
rather than passing beside it.
"""
from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from every_schema import ROOT

CC    = shutil.which("gcc") or shutil.which("cc")
CXX   = shutil.which("g++") or shutil.which("clang++")
RUSTC = shutil.which("rustc")

SCHEMA = """endian big;
grammar digits = "[0-9]+";
struct tagged {
	u8 tag[2] [chars = "A-Z"];
	u8 code[3] [matches = digits];
	u8 z;
}
"""

#: Each language's pokes -- the class's at 0, the grammar's at 2 -- and
#: the bytes that defeat them: one the class admits, a digit.
POKES = {
	"c":      [("\tbuf[0u] = 0x00u;", "\tbuf[0u] = 0x41u;"),
	           ("\tbuf[2u] = 0x00u;", "\tbuf[2u] = 0x31u;")],
	"cpp":    [("\traw[0u] = 0x00u;", "\traw[0u] = 0x41u;"),
	           ("\traw[2u] = 0x00u;", "\traw[2u] = 0x31u;")],
	"rust":   [("\t\traw[0] = 0x00;", "\t\traw[0] = 0x41;"),
	           ("\t\traw[2] = 0x00;", "\t\traw[2] = 0x31;")],
	"python": [("\t\traw[0] = 0x00", "\t\traw[0] = 0x41"),
	           ("\t\traw[2] = 0x00", "\t\traw[2] = 0x31")],
}
SUFFIX = {"c": "c", "cpp": "cpp", "rust": "rs", "python": "py"}


def _generate(target: str, out: Path, broken: int) -> None:
	(out / "cl.situ").write_text(SCHEMA, encoding="ascii")
	for command in (["build", "--layer", "frame"], ["gen-checks"]):
		done = subprocess.run(
			[sys.executable, "-m", "situc.cli", command[0], str(out / "cl.situ"),
			 *command[1:], "--target", target, "--out", str(out)],
			cwd=ROOT, capture_output=True, text=True, timeout=300)
		assert done.returncode == 0, done.stderr[-2000:]
	checks = out / f"cl_checks.{SUFFIX[target]}"
	text = checks.read_text(encoding="ascii")
	assert "class_is_enforced" in text, "no class check was generated"
	assert "matches_is_enforced" in text, "no grammar check was generated"
	if broken:
		for old, new in POKES[target][broken - 1:broken]:
			assert text.count(old) == 1, (target, old)
			text = text.replace(old, new)
		checks.write_text(text, encoding="ascii")


@pytest.mark.skipif(CC is None, reason="no C compiler")
@pytest.mark.parametrize("broken", [0, 1, 2])
def test_c(broken: int, tmp_path: Path) -> None:
	_generate("c", tmp_path, broken)
	runtime = ROOT / "runtime" / "c"
	built = subprocess.run(
		[CC or "cc", "-std=c11", "-Wall", "-Wextra", "-Werror",
		 f"-I{runtime}", f"-I{tmp_path}", "cl_checks.c", "cl.c",
		 str(runtime / "situ.c"), "-o", "run"],
		cwd=tmp_path, capture_output=True, text=True, timeout=600)
	assert built.returncode == 0, built.stderr[-3000:]
	ran = subprocess.run([str(tmp_path / "run")], capture_output=True,
	                     text=True, timeout=60)
	assert (ran.returncode != 0) == bool(broken), ran.stdout[-2000:]


@pytest.mark.skipif(CC is None or CXX is None, reason="no C and C++ compiler")
@pytest.mark.parametrize("broken", [0, 1, 2])
def test_cpp(broken: int, tmp_path: Path) -> None:
	_generate("cpp", tmp_path, broken)
	runtime = ROOT / "runtime"
	for command in (
			[CC or "cc", "-std=c11", "-c", f"-I{runtime / 'c'}",
			 str(runtime / "c" / "situ.c"), "-o", "situ.o"],
			[CXX or "c++", "-std=c++17", "-Wall", "-Wextra", "-Werror",
			 f"-I{runtime / 'c'}", f"-I{runtime / 'cpp'}", f"-I{tmp_path}",
			 "cl_checks.cpp", "situ.o", "-o", "run"]):
		done = subprocess.run(command, cwd=tmp_path, capture_output=True,
		                      text=True, timeout=600)
		assert done.returncode == 0, done.stderr[-3000:]
	ran = subprocess.run([str(tmp_path / "run")], capture_output=True,
	                     text=True, timeout=60)
	assert (ran.returncode != 0) == bool(broken), ran.stdout[-2000:]


@pytest.mark.skipif(RUSTC is None, reason="no rustc")
@pytest.mark.parametrize("broken", [0, 1, 2])
def test_rust(broken: int, tmp_path: Path) -> None:
	_generate("rust", tmp_path, broken)
	(tmp_path / "situ_rt.rs").write_text(
		(ROOT / "runtime" / "rust" / "situ_rt.rs").read_text(encoding="ascii")
		.replace("#![no_std]\n", ""), encoding="ascii")
	built = subprocess.run(
		[RUSTC or "rustc", "--edition", "2021", "--test", "-D", "warnings",
		 "-A", "dead_code", "cl_checks.rs", "-o", "run"],
		cwd=tmp_path, capture_output=True, text=True, timeout=600)
	assert built.returncode == 0, built.stderr[-3000:]
	ran = subprocess.run([str(tmp_path / "run")], capture_output=True,
	                     text=True, timeout=60)
	for at, name in ((1, "tagged_tag_class_is_enforced"),
	                 (2, "tagged_code_matches_is_enforced")):
		verdict = "FAILED" if broken == at else "ok"
		assert f"{name} ... {verdict}" in ran.stdout, ran.stdout


@pytest.mark.parametrize("broken", [0, 1, 2])
def test_python(broken: int, tmp_path: Path) -> None:
	_generate("python", tmp_path, broken)
	shutil.copy(ROOT / "runtime" / "python" / "situ_runtime.py", tmp_path)
	ran = subprocess.run([sys.executable, "cl_checks.py", "-v"], cwd=tmp_path,
	                     capture_output=True, text=True, timeout=120)
	for at, name in ((1, "test_tagged_tag_class_is_enforced"),
	                 (2, "test_tagged_code_matches_is_enforced")):
		assert name in ran.stderr, ran.stderr
		if broken == at:
			assert f"FAIL: {name}" in ran.stderr, ran.stderr
	assert (ran.returncode != 0) == bool(broken), ran.stderr
