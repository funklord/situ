"""A run of fixed-size elements that recurse through a member placed by
`at` compiles in C++ and Rust (26.1361).

The nesting probe walks a run's elements and steps by each one's
`extent()`, which a fixed-size struct does not emit: its size is a
constant, `size_bytes` in C++ and `SIZE` in Rust. An element recursing
only through a located member is still fixed -- mach-o's code-signature
blob index is eight bytes and a blob placed by its offset -- and neither
backend compiled it. Found compiling every gallery import.
"""
from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
CXX = shutil.which("c++") or shutil.which("g++")
RUSTC = shutil.which("rustc")

SCHEMA = """target buffer;
endian little;
struct none { }
struct idx [depth = 8] { u8 kind; u8 offset; blob value at offset; }
struct reqs [depth = 8] { u8 count; idx items[count]; }
struct blob [depth = 8] {
	u8 kind;
	variant b switch (kind) {
		case 1: reqs r;
		default: none n;
	}
}
"""


def _build(tmp_path: Path, target: str) -> None:
	(tmp_path / "unit.situ").write_text(SCHEMA, encoding="ascii")
	built = subprocess.run(
		[sys.executable, "-m", "situc", "build", str(tmp_path / "unit.situ"),
		 "--target", target, "--out", str(tmp_path)],
		capture_output=True, text=True, cwd=ROOT)
	assert built.returncode == 0, built.stderr[-1500:]


@pytest.mark.skipif(CXX is None, reason="no C++ compiler")
def test_it_compiles_in_cpp(tmp_path: Path) -> None:
	_build(tmp_path, "cpp")
	(tmp_path / "main.cpp").write_text(
		'#include "unit.hpp"\nint main() { return 0; }\n', encoding="ascii")
	assert CXX is not None
	done = subprocess.run(
		[CXX, "-std=c++17", "-Wall", "-Wextra", "-Werror", f"-I{tmp_path}",
		 f"-I{ROOT / 'runtime' / 'c'}", f"-I{ROOT / 'runtime' / 'cpp'}", "-c",
		 str(tmp_path / "main.cpp"), "-o", str(tmp_path / "main.o")],
		capture_output=True, text=True)
	assert done.returncode == 0, done.stderr[-2000:]


@pytest.mark.skipif(RUSTC is None, reason="no rustc")
def test_it_compiles_in_rust(tmp_path: Path) -> None:
	_build(tmp_path, "rust")
	(tmp_path / "situ_rt.rs").write_text(
		(ROOT / "runtime" / "rust" / "situ_rt.rs").read_text(encoding="ascii")
		.replace("#![no_std]\n", ""), encoding="ascii")
	(tmp_path / "main.rs").write_text(
		"mod situ_rt;\n#[allow(dead_code)]\nmod unit;\nfn main() {}\n",
		encoding="ascii")
	assert RUSTC is not None
	done = subprocess.run(
		[RUSTC, "--edition", "2021", "-D", "warnings", "main.rs", "-o",
		 "main"], capture_output=True, text=True, cwd=tmp_path)
	assert done.returncode == 0, done.stderr[-2000:]
