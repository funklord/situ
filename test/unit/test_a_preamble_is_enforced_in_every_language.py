"""A preamble is checked to be enforced in every language (26.1310).

A reserved run pinned to its bytes -- PNG's eight-byte signature,
gitidx's magic -- is a preamble, and C's `gen-checks` requires
`validate` to refuse it broken. C++, Rust and Python declined it as the
pin's business, and their pin checks skip reserved members, so nothing
checked it there. Each language's suite runs here over PNG, as
generated and with `validate` no longer comparing the pinned bytes: the
check must fail then.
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

SCHEMA = ROOT / "example" / "png" / "png.situ"


def _generate(target: str, out: Path) -> None:
	for command in (["build", "--layer", "frame"], ["gen-checks"]):
		done = subprocess.run(
			[sys.executable, "-m", "situc.cli", command[0], str(SCHEMA),
			 *command[1:], "--target", target, "--out", str(out)],
			cwd=ROOT, capture_output=True, text=True, timeout=300)
		assert done.returncode == 0, done.stderr[-2000:]


def _ignore(path: Path, old: str, new: str) -> None:
	text = path.read_text(encoding="ascii")
	assert old in text, old
	path.write_text(text.replace(old, new), encoding="ascii")


@pytest.mark.skipif(CC is None or CXX is None, reason="no C and C++ compiler")
@pytest.mark.parametrize("broken", [False, True])
def test_cpp(broken: bool, tmp_path: Path) -> None:
	_generate("cpp", tmp_path)
	if broken:
		_ignore(tmp_path / "png.hpp", "matched = false;\n\t\t\t\t\t\tbreak;",
		        "break;")
	runtime = ROOT / "runtime"
	for command in (
			[CC or "cc", "-std=c11", "-c", f"-I{runtime / 'c'}",
			 str(runtime / "c" / "situ.c"), "-o", "situ.o"],
			[CXX or "c++", "-std=c++17", "-Wall", "-Wextra",
			 f"-I{runtime / 'c'}", f"-I{runtime / 'cpp'}", f"-I{tmp_path}",
			 "png_checks.cpp", "situ.o", "-o", "run"]):
		done = subprocess.run(command, cwd=tmp_path, capture_output=True,
		                      text=True, timeout=600)
		assert done.returncode == 0, done.stderr[-3000:]
	ran = subprocess.run([str(tmp_path / "run")], capture_output=True,
	                     text=True, timeout=60)
	assert "preamble_is_enforced" in \
		(tmp_path / "png_checks.cpp").read_text(encoding="ascii")
	if broken:
		assert ran.returncode != 0 and "png_signature" in ran.stdout, ran.stdout
	else:
		assert ran.returncode == 0, ran.stdout


@pytest.mark.skipif(RUSTC is None, reason="no rustc")
@pytest.mark.parametrize("broken", [False, True])
def test_rust(broken: bool, tmp_path: Path) -> None:
	_generate("rust", tmp_path)
	if broken:
		_ignore(tmp_path / "png.rs",
		        "if !WANT.iter().any(|arm| arm == &self.bytes[at..at + 8]) {",
		        "if false {")
	(tmp_path / "situ_rt.rs").write_text(
		(ROOT / "runtime" / "rust" / "situ_rt.rs").read_text(encoding="ascii")
		.replace("#![no_std]\n", ""), encoding="ascii")
	built = subprocess.run(
		[RUSTC or "rustc", "--edition", "2021", "--test", "-A", "warnings",
		 "png_checks.rs", "-o", "run"],
		cwd=tmp_path, capture_output=True, text=True, timeout=600)
	assert built.returncode == 0, built.stderr[-3000:]
	ran = subprocess.run([str(tmp_path / "run")], capture_output=True,
	                     text=True, timeout=60)
	verdict = "FAILED" if broken else "ok"
	assert f"preamble_is_enforced ... {verdict}" in ran.stdout, ran.stdout


@pytest.mark.parametrize("broken", [False, True])
def test_python(broken: bool, tmp_path: Path) -> None:
	_generate("python", tmp_path)
	if broken:
		_ignore(tmp_path / "png.py",
		        "if bytes(self._msg.buffer[at:at + 8]) not in "
		        "(b'\\x89PNG\\r\\n\\x1a\\n',):",
		        "if False:")
	shutil.copy(ROOT / "runtime" / "python" / "situ_runtime.py", tmp_path)
	ran = subprocess.run([sys.executable, "png_checks.py", "-v"], cwd=tmp_path,
	                     capture_output=True, text=True, timeout=120)
	assert "preamble_is_enforced" in ran.stderr, ran.stderr
	if broken:
		assert ran.returncode != 0, ran.stderr
		assert "preamble_is_enforced" in ran.stderr.split("FAIL:", 1)[-1]
	else:
		assert ran.returncode == 0, ran.stderr
