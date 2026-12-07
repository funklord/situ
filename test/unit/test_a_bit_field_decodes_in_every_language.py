"""A bit field is checked to decode its own bits in every language (26.1307).

C's `gen-checks` writes a known pattern into a bit field's bits, placed
by the map's own arithmetic, and demands the number back; C++, Rust and
Python asked it of byte-aligned integers only, and 208 corpus fields --
CoAP's version, IPv4's header lengths, TCP's flags -- were checked in C
alone. Each language's suite runs here over CoAP, as generated and with
the version's getter reading its bits in the other order: the decode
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

SCHEMA = ROOT / "example" / "coap" / "coap.situ"


def _generate(target: str, out: Path) -> None:
	for command in (["build", "--layer", "frame"], ["gen-checks"]):
		done = subprocess.run(
			[sys.executable, "-m", "situc.cli", command[0], str(SCHEMA),
			 *command[1:], "--target", target, "--out", str(out)],
			cwd=ROOT, capture_output=True, text=True, timeout=300)
		assert done.returncode == 0, done.stderr[-2000:]


def _flip(path: Path, old: str, new: str) -> None:
	text = path.read_text(encoding="ascii")
	assert old in text, old
	path.write_text(text.replace(old, new), encoding="ascii")


@pytest.mark.skipif(CC is None or CXX is None, reason="no C and C++ compiler")
@pytest.mark.parametrize("broken", [False, True])
def test_cpp(broken: bool, tmp_path: Path) -> None:
	_generate("cpp", tmp_path)
	if broken:
		_flip(tmp_path / "coap.hpp", "situ_bits_get_msb(situ_base(raw_), 0, 2)",
		      "situ_bits_get_lsb(situ_base(raw_), 0, 2)")
	runtime = ROOT / "runtime"
	for command in (
			[CC or "cc", "-std=c11", "-c", f"-I{runtime / 'c'}",
			 str(runtime / "c" / "situ.c"), "-o", "situ.o"],
			[CXX or "c++", "-std=c++17", "-Wall", "-Wextra",
			 f"-I{runtime / 'c'}", f"-I{runtime / 'cpp'}", f"-I{tmp_path}",
			 "coap_checks.cpp", "situ.o", "-o", "run"]):
		done = subprocess.run(command, cwd=tmp_path, capture_output=True,
		                      text=True, timeout=600)
		assert done.returncode == 0, done.stderr[-3000:]
	ran = subprocess.run([str(tmp_path / "run")], capture_output=True,
	                     text=True, timeout=60)
	if broken:
		assert ran.returncode != 0
		assert "coap.version: does not decode its own bits" in ran.stdout, \
			ran.stdout
	else:
		assert ran.returncode == 0, ran.stdout


@pytest.mark.skipif(RUSTC is None, reason="no rustc")
@pytest.mark.parametrize("broken", [False, True])
def test_rust(broken: bool, tmp_path: Path) -> None:
	_generate("rust", tmp_path)
	if broken:
		_flip(tmp_path / "coap.rs", "read_bits(self.bytes, 0, 2, true)",
		      "read_bits(self.bytes, 0, 2, false)")
	(tmp_path / "situ_rt.rs").write_text(
		(ROOT / "runtime" / "rust" / "situ_rt.rs").read_text(encoding="ascii")
		.replace("#![no_std]\n", ""), encoding="ascii")
	built = subprocess.run(
		[RUSTC or "rustc", "--edition", "2021", "--test", "-A", "warnings",
		 "coap_checks.rs", "-o", "run"],
		cwd=tmp_path, capture_output=True, text=True, timeout=600)
	assert built.returncode == 0, built.stderr[-3000:]
	ran = subprocess.run([str(tmp_path / "run")], capture_output=True,
	                     text=True, timeout=60)
	verdict = "FAILED" if broken else "ok"
	assert f"coap_version_decodes_a_known_encoding ... {verdict}" \
		in ran.stdout, ran.stdout


@pytest.mark.parametrize("broken", [False, True])
def test_python(broken: bool, tmp_path: Path) -> None:
	_generate("python", tmp_path)
	if broken:
		_flip(tmp_path / "coap.py", "self._bits(0, 2, msb=True, signed=False)",
		      "self._bits(0, 2, msb=False, signed=False)")
	shutil.copy(ROOT / "runtime" / "python" / "situ_runtime.py", tmp_path)
	ran = subprocess.run([sys.executable, "coap_checks.py", "-v"], cwd=tmp_path,
	                     capture_output=True, text=True, timeout=120)
	name = "test_coap_version_decodes_a_known_encoding"
	assert name in ran.stderr, ran.stderr
	if broken:
		assert ran.returncode != 0 and f"FAIL: {name}" in ran.stderr, ran.stderr
	else:
		assert ran.returncode == 0, ran.stderr
