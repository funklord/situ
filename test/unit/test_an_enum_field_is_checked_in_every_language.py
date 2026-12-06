"""An enum-typed field's encoding is checked in every language (26.1286).

C's `gen-checks` held an enum field to the number its bytes mean, at its
byte order; C++, Rust and Python declined the field without a reason,
169 of them across the corpus, and Rust also declined its claimed-bytes
check, 38 more. Each language's suite runs here as generated, and again
over an accessor that reads the field in the wrong byte order: the
decode check must fail then.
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

SCHEMA = """endian little;
enum op : u16 { read = 1, write = 2, }
struct pkt {
	u8 version;
	op kind;
	u8 tail;
}
"""

CHECK = "pkt_kind_decodes_a_known_encoding"


def _generate(target: str, out: Path) -> None:
	(out / "en.situ").write_text(SCHEMA, encoding="ascii")
	for command in (["build", "--layer", "frame"], ["gen-checks"]):
		done = subprocess.run(
			[sys.executable, "-m", "situc.cli", command[0], str(out / "en.situ"),
			 *command[1:], "--target", target, "--out", str(out)],
			cwd=ROOT, capture_output=True, text=True, timeout=300)
		assert done.returncode == 0, done.stderr[-2000:]


def _break(path: Path, old: str, new: str) -> None:
	text = path.read_text(encoding="ascii")
	assert old in text, old
	path.write_text(text.replace(old, new), encoding="ascii")


@pytest.mark.skipif(CC is None or CXX is None, reason="no C and C++ compiler")
@pytest.mark.parametrize("broken", [False, True])
def test_cpp(broken: bool, tmp_path: Path) -> None:
	_generate("cpp", tmp_path)
	if broken:
		_break(tmp_path / "en.hpp", "situ_get_le16(situ_base(raw_) + 1)",
		       "situ_get_be16(situ_base(raw_) + 1)")
	runtime = ROOT / "runtime"
	for command in (
			[CC or "cc", "-std=c11", "-c", f"-I{runtime / 'c'}",
			 str(runtime / "c" / "situ.c"), "-o", "situ.o"],
			[CXX or "c++", "-std=c++17", "-Wall", "-Wextra", "-Werror",
			 f"-I{runtime / 'c'}", f"-I{runtime / 'cpp'}", f"-I{tmp_path}",
			 "en_checks.cpp", "situ.o", "-o", "run"]):
		done = subprocess.run(command, cwd=tmp_path, capture_output=True,
		                      text=True, timeout=600)
		assert done.returncode == 0, done.stderr[-3000:]
	ran = subprocess.run([str(tmp_path / "run")], capture_output=True,
	                     text=True, timeout=60)
	assert CHECK in (tmp_path / "en_checks.cpp").read_text(encoding="ascii")
	if broken:
		assert ran.returncode != 0 and "pkt.kind" in ran.stdout, ran.stdout
	else:
		assert ran.returncode == 0, ran.stdout


@pytest.mark.skipif(RUSTC is None, reason="no rustc")
@pytest.mark.parametrize("broken", [False, True])
def test_rust(broken: bool, tmp_path: Path) -> None:
	_generate("rust", tmp_path)
	if broken:
		_break(tmp_path / "en.rs", "situ_rt::read_le(self.bytes, 1, 2)",
		       "situ_rt::read_be(self.bytes, 1, 2)")
	(tmp_path / "situ_rt.rs").write_text(
		(ROOT / "runtime" / "rust" / "situ_rt.rs").read_text(encoding="ascii")
		.replace("#![no_std]\n", ""), encoding="ascii")
	built = subprocess.run(
		[RUSTC or "rustc", "--edition", "2021", "--test", "-D", "warnings",
		 "-A", "dead_code", "en_checks.rs", "-o", "run"],
		cwd=tmp_path, capture_output=True, text=True, timeout=600)
	assert built.returncode == 0, built.stderr[-3000:]
	ran = subprocess.run([str(tmp_path / "run")], capture_output=True,
	                     text=True, timeout=60)
	assert f"{CHECK} ... {'FAILED' if broken else 'ok'}" in ran.stdout, \
		ran.stdout
	assert "pkt_kind_occupies_its_claimed_bytes ... ok" in ran.stdout


@pytest.mark.parametrize("broken", [False, True])
def test_python(broken: bool, tmp_path: Path) -> None:
	_generate("python", tmp_path)
	if broken:
		_break(tmp_path / "en.py", "self._read(1, 2, signed=False, big=False)",
		       "self._read(1, 2, signed=False, big=True)")
	shutil.copy(ROOT / "runtime" / "python" / "situ_runtime.py", tmp_path)
	ran = subprocess.run([sys.executable, "en_checks.py", "-v"], cwd=tmp_path,
	                     capture_output=True, text=True, timeout=120)
	assert f"test_{CHECK}" in ran.stderr, ran.stderr
	if broken:
		assert ran.returncode != 0
		assert f"FAIL: test_{CHECK}" in ran.stderr, ran.stderr
	else:
		assert ran.returncode == 0, ran.stderr
