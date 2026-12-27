"""A vector names the fields of a struct placed by `at` (26.1789).

`name_held name at ofs` is read as its bytes by `name` and as the struct by
`name_view`. A vector's `name.name = 61 62` went through the first: `situc
verify` answered "'memoryview' object has no attribute 'name'", and the suites
`gen-tests` writes did not compile in C, C++ and Rust and raised in Python.
"""
from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

import test_every_vector_target_builds_and_runs as suites
from every_schema import ROOT
from situc.cli import main

SCHEMA = """target buffer;
endian little;
struct name_held { u8 name[] until "\\x00"; }
struct pt { u8 x; u16 y; }
struct deep {
	u8 k;
	variant v switch (k) { case 1: pt p; default: u8 raw; }
	u8 to;
	pt far at to;
}
struct top { u8 ofs; u8 n; name_held name at ofs; deep d at 4; }
struct lead { u8 a; u8 b; }
struct at_zero {
	lead l at 0;
	u8 k;
	variant v switch (k) { case 0: pt far at 6 from at_zero; default: u8 raw; }
}
"""

VECTORS = """top one 09 00 02 00 01 07 08 00 0a 61 62 00 00
	name.name = 61 62
	d.k = 1
	d.v.p.x = 7
	d.v.p.y = 8
	d.to = 10
	d.far.x = 0x62
at_zero two 00 05 06 07 08 09 0a 0b 0c
	l.a = 0
	l.b = 5
	v.far.x = 10
	v.far.y = 0x0c0b
"""


def _written(tmp_path: Path, vectors: str = VECTORS) -> Path:
	schema = tmp_path / "placed.situ"
	schema.write_text(SCHEMA, encoding="ascii")
	schema.with_suffix(".vectors").write_text(vectors, encoding="ascii")
	return schema


def test_verify_reads_them(tmp_path: Path,
		capsys: pytest.CaptureFixture[str]) -> None:
	schema = _written(tmp_path)
	assert main(["verify", str(schema),
	             str(schema.with_suffix(".vectors"))]) == 0, capsys.readouterr()


@pytest.mark.parametrize("line, wrong", [
	("d.far.x = 0x62", "d.far.x = 0x63"),
	("name.name = 61 62", "name.name = 61 63"),
	("v.far.y = 0x0c0b", "v.far.y = 0x0b0c"),
])
def test_verify_refuses_another_value(tmp_path: Path, line: str, wrong: str,
		capsys: pytest.CaptureFixture[str]) -> None:
	assert VECTORS.count(line) == 1
	schema = _written(tmp_path, VECTORS.replace(line, wrong))
	assert main(["verify", str(schema),
	             str(schema.with_suffix(".vectors"))]) != 0
	said = capsys.readouterr()
	assert f"`{line.split(' = ')[0]}` is" in said.out + said.err


@pytest.mark.skipif(shutil.which("gcc") is None, reason="needs gcc")
def test_the_c_suite_compares_them(tmp_path: Path) -> None:
	schema = _written(tmp_path)
	out    = tmp_path / "out"
	suites.emit(schema, "c", out)
	built = subprocess.run(
		["gcc", "-std=c11", "-Wall", "-Wextra", "-Werror",
		 f"-I{ROOT / 'runtime' / 'c'}", f"-I{out}",
		 str(out / "placed_vectors.c"), str(out / "placed.c"),
		 str(ROOT / "runtime" / "c" / "situ.c"), "-o", str(out / "run")],
		capture_output=True, text=True)
	assert built.returncode == 0, built.stderr[-2000:]
	ran = subprocess.run([str(out / "run")], capture_output=True, text=True,
	                     timeout=60)
	assert ran.returncode == 0, ran.stdout + ran.stderr
	assert "2 test(s)" in ran.stdout + ran.stderr


@pytest.mark.parametrize("target", ["cpp", "rust", "python", "picolisp"])
def test_the_other_suites_compare_them(target: str, tmp_path: Path) -> None:
	needs = {"cpp": suites.CXX, "rust": suites.RUSTC, "python": "here",
	         "picolisp": shutil.which("pil")}[target]
	if needs is None:
		pytest.skip(f"no toolchain for {target}")
	out = tmp_path / "out"
	out.mkdir()
	getattr(suites, {
		"cpp":      "test_the_cpp_vector_suite_builds_and_runs",
		"rust":     "test_the_rust_vector_suite_builds_and_runs",
		"python":   "test_the_python_vector_suite_runs",
		"picolisp": "test_the_picolisp_vector_suite_runs",
	}[target])(_written(tmp_path), out)
