"""An arm's builder and a struct's are two functions, whatever they are called.

`coverage`'s arm `glyphs` is built by `coverage_glyphs`, and so was a struct
`coverage_glyphs`: OpenType names its tables that way. C++ and Rust refused the
second definition, and in Python it replaced the first (26.1924).
"""

from __future__ import annotations

import importlib.util
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
CXX  = shutil.which("g++") or shutil.which("clang++")

SCHEMA = """target buffer;
endian big;
struct cov_glyphs { u16 count; u16 id[count]; }
struct cov_ranges { u16 count; u8 id[count]; }
struct cov {
	u16 format;
	variant data switch (format) {
		case 1:  cov_glyphs glyphs;
		case 2:  cov_ranges ranges;
		default: u8 one;
	}
}
"""


def _build(tmp_path: Path, target: str) -> Path:
	schema = tmp_path / "unit.situ"
	schema.write_text(SCHEMA, encoding="ascii")
	done = subprocess.run(
		[sys.executable, str(ROOT / "bin" / "situc"), "build", "--target",
		 target, "--layer", "edit", str(schema), "--out", str(tmp_path)],
		capture_output=True, text=True, timeout=600)
	assert done.returncode == 0, done.stderr
	return tmp_path


def test_python_keeps_both(tmp_path: Path,
		monkeypatch: pytest.MonkeyPatch) -> None:
	_build(tmp_path, "python")
	monkeypatch.syspath_prepend(str(ROOT / "runtime" / "python"))
	monkeypatch.syspath_prepend(str(tmp_path))
	spec = importlib.util.spec_from_file_location(
		"unit_build", tmp_path / "unit_build.py")
	assert spec is not None and spec.loader is not None
	made = importlib.util.module_from_spec(spec)
	spec.loader.exec_module(made)

	out = bytearray(16)
	assert bytes(out[:made.build_cov_glyphs(out, [7, 8])]) == \
		b"\x00\x02\x00\x07\x00\x08"
	assert out[:made.build_cov_glyphs_(out, b"\x00\x01\x00\x09")] == \
		b"\x00\x01\x00\x01\x00\x09"
	assert out[:made.build_cov_one(out, 3, 5)] == b"\x00\x03\x05"


@pytest.mark.skipif(CXX is None, reason="no C++ compiler")
def test_cpp_compiles(tmp_path: Path) -> None:
	_build(tmp_path, "cpp")
	(tmp_path / "main.cpp").write_text('#include "unit_build.hpp"\n')
	done = subprocess.run(
		[CXX or "c++", "-std=c++17", "-fsyntax-only",
		 f"-I{ROOT / 'runtime' / 'cpp'}", f"-I{ROOT / 'runtime' / 'c'}",
		 "main.cpp"], cwd=tmp_path, capture_output=True, text=True,
		timeout=600)
	assert done.returncode == 0, done.stderr


def test_rust_names_each_once(tmp_path: Path) -> None:
	_build(tmp_path, "rust")
	named = [line.split("(")[0] for line in
	         (tmp_path / "unit_build.rs").read_text().splitlines()
	         if line.startswith("pub fn build_")]
	assert len(named) == 5
	assert len(set(named)) == 5, named
