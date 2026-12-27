"""A class in a cycle is declared by the name it is defined under (26.1787).

C++ calls the class of a struct a member shares its name with `node_`, with
an alias where nothing else has the name. A cycle's classes are declared
before any is defined, and that spelled `class node;`, which the alias then
contradicts: "conflicting declaration". Kaitai's mcap, whose `chunk_index`
has a member spelled so, did not compile.
"""
from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]

SCHEMA = """target buffer;
endian little;
struct none { }
struct node [depth = 4] {
	u8 node;
	variant next switch (node) { case 0: none no; default: held more; }
}
struct held [depth = 4] { u8 k; node inside; }
"""


@pytest.mark.skipif(shutil.which("g++") is None, reason="no g++")
def test_it_compiles(tmp_path: Path) -> None:
	(tmp_path / "one.situ").write_text(SCHEMA, encoding="ascii")
	built = subprocess.run(
		[sys.executable, "-m", "situc", "build", "--target", "cpp", "--out",
		 str(tmp_path), str(tmp_path / "one.situ")],
		capture_output=True, text=True, cwd=ROOT, timeout=120)
	assert built.returncode == 0, built.stderr[-1500:]
	(tmp_path / "main.cpp").write_text('#include "one.hpp"\n',
	                                   encoding="ascii")
	done = subprocess.run(
		[str(shutil.which("g++")), "-std=c++17", "-Wall", "-Wextra",
		 "-Werror", "-fsyntax-only", f"-I{ROOT / 'runtime' / 'c'}",
		 f"-I{ROOT / 'runtime' / 'cpp'}", f"-I{tmp_path}",
		 str(tmp_path / "main.cpp")], capture_output=True, text=True,
		timeout=120)
	assert done.returncode == 0, done.stderr[-2000:]
