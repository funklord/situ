"""An argument's expression reaches the compilers with every operator
parenthesised (26.1368).

A size's source text is printed with every operator in parentheses,
because each backend hands it to a compiler with its own precedence table.
An argument's was printed minimally: `inner(v = (a + b) | 4)` became
`a + b | 4`, which C's and C++'s `-Wparentheses` refuse, and a `let` handed
as an argument went the same way. Found by `import-ksy` (renderware's
version, 26.1366). A variant's size and an `at` offset were printed the
same way and fail the same way (26.1369).
"""
from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "test" / "unit"))

import pytest							# noqa: E402

import fourway							# noqa: E402

SCHEMA = """target buffer;
endian little;
struct inner { parameter u32 v [stream]; u8 x [max = v]; }
struct s {
	u8 a;
	u8 b;
	let u64 w = (a + b) | 4;
	inner(v = w) y;
	inner(v = (a + b) | 4) z;
	inner(v = a * 2 + b) q;
	variant sized[(a + b) | 4] switch (a) { default: none n; }
	u8 c;
	u8 placed at (a + b) | 4 [max = 9];
}
struct none { }
"""

CC = shutil.which("cc") or shutil.which("gcc")
CXX = shutil.which("c++") or shutil.which("g++")


def _build(tmp_path: Path, target: str) -> None:
	(tmp_path / "unit.situ").write_text(SCHEMA, encoding="ascii")
	built = subprocess.run(
		[sys.executable, "-m", "situc", "build", str(tmp_path / "unit.situ"),
		 "--target", target, "--out", str(tmp_path)],
		capture_output=True, text=True, cwd=ROOT)
	assert built.returncode == 0, built.stderr[-1500:]


@pytest.mark.skipif(CC is None, reason="no C compiler")
def test_it_compiles_under_the_c_flags(tmp_path: Path) -> None:
	_build(tmp_path, "c")
	assert CC is not None
	done = subprocess.run(
		[CC, "-std=c11", "-pedantic-errors", "-Wall", "-Wextra", "-Werror",
		 "-Wconversion", "-Wsign-conversion", "-c",
		 f"-I{ROOT / 'runtime' / 'c'}", str(tmp_path / "unit.c"), "-o",
		 str(tmp_path / "unit.o")], capture_output=True, text=True)
	assert done.returncode == 0, done.stderr[-2000:]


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


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs all four toolchains")
def test_four_backends_agree(tmp_path: Path) -> None:
	schema = tmp_path / "args.situ"
	schema.write_text(SCHEMA, encoding="ascii")
	command = fourway.build(tmp_path, schema)
	for raw in (bytes([1, 2, 3, 3, 3]) + bytes(8),
	            bytes([1, 2, 9, 9, 9]) + bytes(8),
	            bytes([0, 0, 4, 4, 0, 0, 0, 0, 0, 7])):
		said = {name: fourway.answers(argv, raw, tmp_path)
		        for name, argv in command.items()}
		assert len(set(said.values())) == 1, (raw, said)


@pytest.mark.skipif(CC is None, reason="no C compiler")
def test_a_tag_decode_compiles_under_the_c_flags(tmp_path: Path) -> None:
	"""A TLV's `tag_decode` parts were printed minimally while its
	`tag_running` beside them was not: `(tag + 0) >> 3` came out as
	`tag + 0 >> 3`, which `-Wparentheses` refuses (26.1370)."""
	source = (ROOT / "example" / "protobuf" / "protobuf.situ").read_text(
		encoding="utf-8")
	plain = "tag_decode     = { field = tag >> 3, wire = tag & 0x7 },"
	assert plain in source, "protobuf's decode is not where it was"
	(tmp_path / "unit.situ").write_text(source.replace(
		plain, "tag_decode     = { field = (tag + 0) >> 3,"
		" wire = (tag + 0) & 0x7 | 0 },"), encoding="utf-8")
	built = subprocess.run(
		[sys.executable, "-m", "situc", "build", str(tmp_path / "unit.situ"),
		 "--target", "c", "--out", str(tmp_path)],
		capture_output=True, text=True, cwd=ROOT)
	assert built.returncode == 0, built.stderr[-1500:]
	assert CC is not None
	done = subprocess.run(
		[CC, "-std=c11", "-pedantic-errors", "-Wall", "-Wextra", "-Werror",
		 "-Wconversion", "-Wsign-conversion", "-c",
		 f"-I{ROOT / 'runtime' / 'c'}", str(tmp_path / "unit.c"), "-o",
		 str(tmp_path / "unit.o")], capture_output=True, text=True)
	assert done.returncode == 0, done.stderr[-2000:]
