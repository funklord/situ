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

#: `ssh`'s interior holds a bound and a rule zeros break, so its open refuses
#: the fixture once verified; the check was emitted asserting that it opens,
#: and failed in all four languages (26.1533).
SCHEMAS = {"dtls": "record_sealed", "ssh": "sealed_packet_body"}
BOTH    = pytest.mark.parametrize("stem", sorted(SCHEMAS))


def _generate(stem: str, target: str, out: Path) -> None:
	for command in (["build", "--layer", "frame"], ["gen-checks"]):
		done = subprocess.run(
			[sys.executable, "-m", "situc.cli", command[0],
			 str(ROOT / "example" / stem / f"{stem}.situ"),
			 *command[1:], "--target", target, "--out", str(out)],
			cwd=ROOT, capture_output=True, text=True, timeout=300)
		assert done.returncode == 0, done.stderr[-2000:]


def _open(path: Path, old: str, new: str) -> None:
	"""Every gate of the file opened: DTLS seals two records."""
	text = path.read_text(encoding="ascii")
	assert old in text, old
	path.write_text(text.replace(old, new), encoding="ascii")


@pytest.mark.skipif(CC is None or CXX is None, reason="no C and C++ compiler")
@pytest.mark.parametrize("broken", [False, True])
@BOTH
def test_cpp(stem: str, broken: bool, tmp_path: Path) -> None:
	_generate(stem, "cpp", tmp_path)
	if broken:
		_open(tmp_path / f"{stem}.hpp", "if (!verified) {", "if (false) {")
	runtime = ROOT / "runtime"
	for command in (
			[CC or "cc", "-std=c11", "-c", f"-I{runtime / 'c'}",
			 str(runtime / "c" / "situ.c"), "-o", "situ.o"],
			[CXX or "c++", "-std=c++17", "-Wall", "-Wextra",
			 f"-I{runtime / 'c'}", f"-I{runtime / 'cpp'}", f"-I{tmp_path}",
			 f"{stem}_checks.cpp", "situ.o", "-o", "run"]):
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
@BOTH
def test_rust(stem: str, broken: bool, tmp_path: Path) -> None:
	_generate(stem, "rust", tmp_path)
	if broken:
		_open(tmp_path / f"{stem}.rs", "if !verified {", "if false {")
	(tmp_path / "situ_rt.rs").write_text(
		(ROOT / "runtime" / "rust" / "situ_rt.rs").read_text(encoding="ascii")
		.replace("#![no_std]\n", ""), encoding="ascii")
	built = subprocess.run(
		[RUSTC or "rustc", "--edition", "2021", "--test", "-A", "warnings",
		 f"{stem}_checks.rs", "-o", "run"],
		cwd=tmp_path, capture_output=True, text=True, timeout=600)
	assert built.returncode == 0, built.stderr[-3000:]
	ran = subprocess.run([str(tmp_path / "run")], capture_output=True,
	                     text=True, timeout=60)
	verdict = "FAILED" if broken else "ok"
	assert f"{SCHEMAS[stem]}_refuses_before_verification ... {verdict}" \
		in ran.stdout, ran.stdout


@pytest.mark.parametrize("broken", [False, True])
@BOTH
def test_python(stem: str, broken: bool, tmp_path: Path) -> None:
	_generate(stem, "python", tmp_path)
	if broken:
		region = SCHEMAS[stem].rsplit("_", 1)[1]
		_open(tmp_path / f"{stem}.py",
		      f"open_gate(type(self)._{region}_gate, self, verified)",
		      f"open_gate(type(self)._{region}_gate, self, True)")
	shutil.copy(ROOT / "runtime" / "python" / "situ_runtime.py", tmp_path)
	ran = subprocess.run([sys.executable, f"{stem}_checks.py", "-v"], cwd=tmp_path,
	                     capture_output=True, text=True, timeout=120)
	name = f"test_{SCHEMAS[stem]}_refuses_before_verification"
	assert name in ran.stderr, ran.stderr
	if broken:
		assert ran.returncode != 0, ran.stderr
		# ERROR where the interior is refused by its own error instead.
		assert f"FAIL: {name}" in ran.stderr \
			or f"ERROR: {name}" in ran.stderr, ran.stderr
	else:
		assert ran.returncode == 0, ran.stderr
