"""A sealed region's gate is checked in every language (26.1309).

C's `gen-checks` requires a sealed region to give no view of its
interior before its tag verifies, and one after: the half of the stage
gate (14.3) a running test can reach. C++, Rust and Python asked
nothing. Each language's suite runs here over DTLS's record, as
generated and over a gate that opens whether or not the tag verified:
the check must fail then.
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

SCHEMA = ROOT / "example" / "dtls" / "dtls.situ"


def _generate(target: str, out: Path) -> None:
	for command in (["build", "--layer", "frame"], ["gen-checks"]):
		done = subprocess.run(
			[sys.executable, "-m", "situc.cli", command[0], str(SCHEMA),
			 *command[1:], "--target", target, "--out", str(out)],
			cwd=ROOT, capture_output=True, text=True, timeout=300)
		assert done.returncode == 0, done.stderr[-2000:]


def _open(path: Path, old: str, new: str) -> None:
	text = path.read_text(encoding="ascii")
	assert text.count(old) == 1, old
	path.write_text(text.replace(old, new), encoding="ascii")


@pytest.mark.skipif(CC is None or CXX is None, reason="no C and C++ compiler")
@pytest.mark.parametrize("broken", [False, True])
def test_cpp(broken: bool, tmp_path: Path) -> None:
	_generate("cpp", tmp_path)
	if broken:
		_open(tmp_path / "dtls.hpp", "if (!verified) {", "if (false) {")
	runtime = ROOT / "runtime"
	for command in (
			[CC or "cc", "-std=c11", "-c", f"-I{runtime / 'c'}",
			 str(runtime / "c" / "situ.c"), "-o", "situ.o"],
			[CXX or "c++", "-std=c++17", "-Wall", "-Wextra",
			 f"-I{runtime / 'c'}", f"-I{runtime / 'cpp'}", f"-I{tmp_path}",
			 "dtls_checks.cpp", "situ.o", "-o", "run"]):
		done = subprocess.run(command, cwd=tmp_path, capture_output=True,
		                      text=True, timeout=600)
		assert done.returncode == 0, done.stderr[-3000:]
	ran = subprocess.run([str(tmp_path / "run")], capture_output=True,
	                     text=True, timeout=60)
	if broken:
		assert ran.returncode != 0
		assert "opened before its tag verified" in ran.stdout, ran.stdout
	else:
		assert ran.returncode == 0, ran.stdout


@pytest.mark.skipif(RUSTC is None, reason="no rustc")
@pytest.mark.parametrize("broken", [False, True])
def test_rust(broken: bool, tmp_path: Path) -> None:
	_generate("rust", tmp_path)
	if broken:
		_open(tmp_path / "dtls.rs", "if !verified {", "if false {")
	(tmp_path / "situ_rt.rs").write_text(
		(ROOT / "runtime" / "rust" / "situ_rt.rs").read_text(encoding="ascii")
		.replace("#![no_std]\n", ""), encoding="ascii")
	built = subprocess.run(
		[RUSTC or "rustc", "--edition", "2021", "--test", "-A", "warnings",
		 "dtls_checks.rs", "-o", "run"],
		cwd=tmp_path, capture_output=True, text=True, timeout=600)
	assert built.returncode == 0, built.stderr[-3000:]
	ran = subprocess.run([str(tmp_path / "run")], capture_output=True,
	                     text=True, timeout=60)
	verdict = "FAILED" if broken else "ok"
	assert f"record_sealed_refuses_before_verification ... {verdict}" \
		in ran.stdout, ran.stdout


@pytest.mark.parametrize("broken", [False, True])
def test_python(broken: bool, tmp_path: Path) -> None:
	_generate("python", tmp_path)
	if broken:
		_open(tmp_path / "dtls.py",
		      "open_gate(type(self)._sealed_gate, self, verified)",
		      "open_gate(type(self)._sealed_gate, self, True)")
	shutil.copy(ROOT / "runtime" / "python" / "situ_runtime.py", tmp_path)
	ran = subprocess.run([sys.executable, "dtls_checks.py", "-v"], cwd=tmp_path,
	                     capture_output=True, text=True, timeout=120)
	name = "test_record_sealed_refuses_before_verification"
	assert name in ran.stderr, ran.stderr
	if broken:
		assert ran.returncode != 0 and f"FAIL: {name}" in ran.stderr, ran.stderr
	else:
		assert ran.returncode == 0, ran.stderr
