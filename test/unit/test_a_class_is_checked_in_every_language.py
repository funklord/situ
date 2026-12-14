"""A fixed `[chars]` run's class is checked in every language (26.1495).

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
struct tagged {
	u8 tag[2] [chars = "A-Z"];
	u8 z;
}
"""

#: Each language's poke, and the in-class byte that defeats it.
POKES = {
	"c":      ("\tbuf[0u] = 0x00u;", "\tbuf[0u] = 0x41u;"),
	"cpp":    ("\traw[0u] = 0x00u;", "\traw[0u] = 0x41u;"),
	"rust":   ("\t\traw[0] = 0x00;", "\t\traw[0] = 0x41;"),
	"python": ("\t\traw[0] = 0x00", "\t\traw[0] = 0x41"),
}
SUFFIX = {"c": "c", "cpp": "cpp", "rust": "rs", "python": "py"}


def _generate(target: str, out: Path, broken: bool) -> None:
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
	if broken:
		old, new = POKES[target]
		assert text.count(old) == 1, (target, old)
		checks.write_text(text.replace(old, new), encoding="ascii")


@pytest.mark.skipif(CC is None, reason="no C compiler")
@pytest.mark.parametrize("broken", [False, True])
def test_c(broken: bool, tmp_path: Path) -> None:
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
	assert (ran.returncode != 0) == broken, ran.stdout[-2000:]


@pytest.mark.skipif(CC is None or CXX is None, reason="no C and C++ compiler")
@pytest.mark.parametrize("broken", [False, True])
def test_cpp(broken: bool, tmp_path: Path) -> None:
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
	assert (ran.returncode != 0) == broken, ran.stdout[-2000:]


@pytest.mark.skipif(RUSTC is None, reason="no rustc")
@pytest.mark.parametrize("broken", [False, True])
def test_rust(broken: bool, tmp_path: Path) -> None:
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
	verdict = "FAILED" if broken else "ok"
	assert f"tagged_tag_class_is_enforced ... {verdict}" in ran.stdout, \
		ran.stdout


@pytest.mark.parametrize("broken", [False, True])
def test_python(broken: bool, tmp_path: Path) -> None:
	_generate("python", tmp_path, broken)
	shutil.copy(ROOT / "runtime" / "python" / "situ_runtime.py", tmp_path)
	ran = subprocess.run([sys.executable, "cl_checks.py", "-v"], cwd=tmp_path,
	                     capture_output=True, text=True, timeout=120)
	name = "test_tagged_tag_class_is_enforced"
	assert name in ran.stderr, ran.stderr
	if broken:
		assert ran.returncode != 0 and f"FAIL: {name}" in ran.stderr, ran.stderr
	else:
		assert ran.returncode == 0, ran.stderr
