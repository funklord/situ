"""The suites, vectors and harnesses `situc` writes of a versioned message.

`gen-checks` failed to plan an instance of `u8 d[n] [since = 2]`, `gen-tests`
called a getter for a value it hands out beside a status, and `gen-fuzz` named
accessors no backend writes: each would have been found by the first schema
that used what 26.1792 allows, so each is built and run here.
"""

from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT  = Path(__file__).resolve().parents[2]
CC    = shutil.which("cc")
CXX   = shutil.which("c++")
RUSTC = shutil.which("rustc")

SCHEMA = """target buffer;
endian big;
varint_type leb { encoding = leb128; max_bits = 32; }
enum col : u8 { red = 1, blue = 2, default = error, }
enum wide : u16 { red = 258, blue = 515, default = error, }
struct r { u8 a [max = 200]; u16 b [max = 40000]; }
struct vs { u8 k [max = 9]; u8 e[k]; }
struct i { u8 n; col d[2]; }
struct holds { i one; u8 after; }
struct m1 [version = ver] { u8 ver; u8 n; u8 d[n] [since = 2]; u16 z [since = 3]; }
struct m2 [version = ver] { u8 ver; u8 n [since = 2]; wide d[n] [since = 2]; }
struct m3 [version = ver] { u8 ver; u8 n; r d[n] [since = 2]; f32 z [since = 3]; }
struct m4 [version = ver] { u8 ver; vs d[2] [since = 2]; leb e [since = 3]; }
struct m5 [version = ver] { u8 ver; col d[2] [since = 2]; col z [since = 2]; }
struct m6 [version = ver] { u8 ver; leb d[2] [since = 2]; decimal u16 e until ";" [since = 3]; }
struct m7 [version = ver] { u8 ver; r d [since = 2]; vs e[] until "\\n" [since = 3]; }
struct m8 [version = ver] { u8 ver; u8 n; vs d[n] [since = 2]; hex u16 e[3] [since = 3]; }
struct in { m5 one; u8 after; }
struct h1 [version = rev] { parameter u8 rev; u8 n; u8 d[n] [since = 2]; u16 z [since = 3, max = 900]; }
struct h2 [version = rev] { parameter u8 rev; u8 k; u8 n [since = 2]; r d[n] [since = 2]; col c [since = 3]; }
struct h3 [version = rev] { parameter u16 rev; u16 a; u8 b [since = 2]; f32 c [since = 3]; }
struct h4 [version = rev] { parameter u8 rev; u16 a; r one [since = 2]; reserved u8 [since = 3]; }
struct o1 [version = ver] { u8 ver; h1(rev = ver) one; u8 after; u8 tail [since = 3]; }
struct o2 { u8 ver; u8 n; h2(rev = ver) some[n]; u8 after; }
struct o3 { u8 ver; h3(rev = ver) one; h3(rev = ver) two[2]; u8 after; }
struct o4 { u8 ver; h4(rev = ver) one; u8 after; }
"""

VECTORS = """m1 older 01 02
m1 newer 03 02 05 06 00 07
m2 older 01
m2 newer 02 01 01 02
m3 newer 03 01 05 00 06 40 00 00 00
m5 older 01
m5 newer 02 01 02 01
in older 01 09
o1 older 01 02 09
o1 newer 03 02 05 06 00 07 09 08
o2 older 01 02 05 06 09
o2 newer 03 01 05 01 07 00 07 01 09
o4 older 01 00 05 09
o4 newer 03 00 05 01 00 02 00 09
"""


def _run(command: list[str], cwd: Path) -> str:
	done = subprocess.run(command, cwd=cwd, capture_output=True, text=True,
	                      timeout=600)
	assert done.returncode == 0, (done.stdout + done.stderr)[-3000:]
	return done.stdout + done.stderr


def _generate(target: str, out: Path) -> None:
	(out / "e.situ").write_text(SCHEMA, encoding="ascii")
	(out / "e.vectors").write_text(VECTORS, encoding="ascii")
	for command in (["build", "e.situ", "--layer", "frame"],
	                ["gen-checks", "e.situ"],
	                ["gen-tests", "e.situ", "e.vectors"]):
		_run([sys.executable, str(ROOT / "bin" / "situc"), *command,
		      "--target", target, "--out", str(out)], out)
	for path in out.glob("e_*"):
		assert "since:" not in path.read_text(encoding="utf-8"), path.name


@pytest.mark.skipif(CC is None, reason="no C compiler")
def test_c(tmp_path: Path) -> None:
	_generate("c", tmp_path)
	_run([sys.executable, str(ROOT / "bin" / "situc"), "gen-fuzz", "e.situ",
	      "--out", str(tmp_path)], tmp_path)
	runtime = ROOT / "runtime" / "c"
	flags   = [CC or "cc", "-std=c11", "-Wall", "-Wextra", "-Werror",
	           "-fsanitize=address,undefined", f"-I{runtime}", f"-I{tmp_path}"]
	for name in ("checks", "vectors"):
		_run([*flags, f"e_{name}.c", "e.c", str(runtime / "situ.c"),
		      "-o", name], tmp_path)
		said = _run([str(tmp_path / name)], tmp_path)
		assert "FAILED" not in said and "OK" in said, said
	_run([*flags, "-fsyntax-only", "e_fuzz.c"], tmp_path)


@pytest.mark.skipif(CC is None or CXX is None, reason="no C and C++ compiler")
def test_cpp(tmp_path: Path) -> None:
	_generate("cpp", tmp_path)
	runtime = ROOT / "runtime"
	_run([CC or "cc", "-std=c11", "-c", f"-I{runtime / 'c'}",
	      str(runtime / "c" / "situ.c"), "-o", "situ.o"], tmp_path)
	for name in ("checks", "vectors"):
		_run([CXX or "c++", "-std=c++17", "-Wall", "-Wextra", "-Werror",
		      f"-I{runtime / 'c'}", f"-I{runtime / 'cpp'}", f"-I{tmp_path}",
		      f"e_{name}.cpp", "situ.o", "-o", name], tmp_path)
		_run([str(tmp_path / name)], tmp_path)


@pytest.mark.skipif(RUSTC is None, reason="no rustc")
def test_rust(tmp_path: Path) -> None:
	_generate("rust", tmp_path)
	(tmp_path / "situ_rt.rs").write_text(
		(ROOT / "runtime" / "rust" / "situ_rt.rs").read_text(encoding="ascii")
		.replace("#![no_std]\n", ""), encoding="ascii")
	for name in ("checks", "vectors"):
		_run([RUSTC or "rustc", "--edition", "2021", "--test", "-A", "warnings",
		      f"e_{name}.rs", "-o", name], tmp_path)
		assert "test result: ok" in _run([str(tmp_path / name)], tmp_path)


def test_python(tmp_path: Path) -> None:
	_generate("python", tmp_path)
	shutil.copy(ROOT / "runtime" / "python" / "situ_runtime.py", tmp_path)
	for name in ("checks", "vectors"):
		_run([sys.executable, f"e_{name}.py"], tmp_path)
