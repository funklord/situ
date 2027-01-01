"""A vector states the members a later version of its message brought.

A `[since]` member's getter refuses an older message, so in C, C++ and Rust
it hands its value back another way than its neighbours do, and `gen-tests`
called it as one of those: no suite compiled that stated a `[since]` member,
and one that stated a field of a `[since]` struct was refused for naming no
field of its message (26.1893).
"""

from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

import test_every_vector_target_builds_and_runs as suites	# noqa: E402

CC = shutil.which("cc") or shutil.which("gcc")

SCHEMA = """target buffer;
endian big;
bit_order msb_first;
enum kind : u8 { low = 1, high = 2 }
varint_type num { encoding = leb128; max_bits = 32; }
struct sub { u16 x; u8 y[2]; }
struct s [version = v] {
	u8   v;
	u16  a       [since = 2];
	i16  neg     [since = 2];
	u8   b[3]    [since = 2];
	kind k       [since = 2];
	sub  one     [since = 2];
	u8   n       [since = 3];
	u8   c[n]    [since = 3];
	num  w       [since = 3];
}
"""

BYTES = "03 0102 FFFE 0A0B0C 02 0007 0809 02 AABB 8101"
SAID  = {"v": "3", "a": "258", "neg": "-2", "b": "0A 0B 0C", "k": "2",
         "one.x": "7", "one.y": "08 09", "n": "2", "c": "AA BB", "w": "129"}


def _written(tmp_path: Path, **changed: str) -> Path:
	place = tmp_path / "from"
	place.mkdir(exist_ok=True)
	schema = place / "later.situ"
	schema.write_text(SCHEMA, encoding="ascii")
	lines = [f"\t{path} = {changed.get(path.replace('.', '_'), value)}"
	         for path, value in SAID.items()]
	schema.with_suffix(".vectors").write_text(
		"\n".join([f"s newest {BYTES}", *lines, "s oldest 01", "\tv = 1", ""]),
		encoding="ascii")
	return schema


def _c_suite(schema: Path, out: Path) -> subprocess.CompletedProcess[str]:
	suites.emit(schema, "c", out)
	runtime = suites.ROOT / "runtime" / "c"
	built = subprocess.run(
		[CC or "cc", "-std=c11", "-Wall", "-Wextra", "-Werror",
		 f"-I{runtime}", "-I.", "later_vectors.c", "later.c",
		 str(runtime / "situ.c"), "-o", "vectors"],
		capture_output=True, text=True, cwd=out)
	assert built.returncode == 0, built.stderr[-2000:]
	return subprocess.run([str(out / "vectors")], capture_output=True,
	                      text=True, cwd=out, timeout=60)


@pytest.mark.skipif(CC is None, reason="no C compiler")
def test_the_c_suite_compares_every_one(tmp_path: Path) -> None:
	out  = tmp_path / "out"
	done = _c_suite(_written(tmp_path), out)
	assert done.returncode == 0, done.stdout
	text = (out / "later_vectors.c").read_text(encoding="ascii")
	for name in ("a", "neg", "k", "w", "n"):
		assert f"situ_s_{name}_get(view, &got)" in text, name
	for name in ("b", "c"):
		assert f"situ_s_{name}_ptr(view, &got, &len)" in text, name


@pytest.mark.skipif(CC is None, reason="no C compiler")
@pytest.mark.parametrize("path, value", [
	("a", "259"), ("b", "0A 0B 0D"), ("k", "1"), ("one_x", "8"),
	("c", "AA BC"), ("w", "130")])
def test_a_wrong_value_fails(tmp_path: Path, path: str, value: str) -> None:
	schema = _written(tmp_path, **{path: value})
	assert _c_suite(schema, tmp_path / "out").returncode != 0
	done = subprocess.run(
		[sys.executable, "-m", "situc", "verify", str(schema),
		 str(schema.with_suffix(".vectors"))],
		capture_output=True, text=True, cwd=suites.ROOT)
	assert done.returncode != 0
	assert "1 of 10 expectations do not hold" in done.stdout, done.stdout


@pytest.mark.parametrize("target", ["python", "cpp", "rust", "picolisp"])
def test_the_other_suites_run(tmp_path: Path, target: str) -> None:
	needed = {"cpp": suites.CXX, "rust": suites.RUSTC, "python": sys.executable,
	          "picolisp": shutil.which("pil")}[target]
	if needed is None:
		pytest.skip(f"no compiler or interpreter for {target}")
	run = {"python": suites.test_the_python_vector_suite_runs,
	       "cpp": suites.test_the_cpp_vector_suite_builds_and_runs,
	       "rust": suites.test_the_rust_vector_suite_builds_and_runs,
	       "picolisp": suites.test_the_picolisp_vector_suite_runs}[target]
	out = tmp_path / "out"
	out.mkdir()
	run(_written(tmp_path), out)


@pytest.mark.parametrize("target", ["python", "cpp", "rust", "c"])
def test_one_behind_a_run_is_compared(tmp_path: Path, target: str) -> None:
	"""SMBIOS's `table.each[0].body.firmware.major` (26.2080)."""
	needed = {"cpp": suites.CXX, "rust": suites.RUSTC, "python": sys.executable,
	          "c": CC}[target]
	if needed is None:
		pytest.skip(f"no compiler for {target}")
	schema = _written(tmp_path)
	schema.write_text(SCHEMA + "struct many { u8 m; s each[m]; }\n",
	                  encoding="ascii")
	schema.with_suffix(".vectors").write_text(
		"\n".join([f"many two 02 {BYTES} 01",
		           *(f"\teach[0].{path} = {SAID[path]}" for path in (
		               "a", "neg", "k", "one.x", "n")), ""]),
		encoding="ascii")
	out = tmp_path / "out"
	if target == "c":
		done = _c_suite(schema, out)
		assert done.returncode == 0, done.stdout
		return
	out.mkdir()
	{"python": suites.test_the_python_vector_suite_runs,
	 "cpp": suites.test_the_cpp_vector_suite_builds_and_runs,
	 "rust": suites.test_the_rust_vector_suite_builds_and_runs}[target](
		schema, out)


def test_verify_reads_every_one(tmp_path: Path) -> None:
	schema = _written(tmp_path)
	done = subprocess.run(
		[sys.executable, "-m", "situc", "verify", str(schema),
		 str(schema.with_suffix(".vectors"))],
		capture_output=True, text=True, cwd=suites.ROOT)
	assert done.returncode == 0, done.stderr
	assert "2 vectors conform" in done.stdout + done.stderr
