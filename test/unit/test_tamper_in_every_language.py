"""The tamper harness in C++, Rust and Python (holder, 2026-12-05).

`test_tamper.py` runs C's against an honest verifier and two liars, one
per half of the claim. The same three run here against each other
language's harness, written in that language: an XOR over the covered
bytes stored as `x, ~x` in the tag. The honest one survives every flip;
the one ignoring the last covered byte is caught at offset 3, where `b`
sits; the greedy one noticing `hop` is caught at offset 0, which only the
"and only those" half of a fixed layout flips.

And every tagged schema in the corpus gets a harness in each language that
compiles under that language's strict settings, for the structs C's
harness covers.
"""

from __future__ import annotations

import importlib.util
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from every_schema import ROOT, SCHEMAS, ids, load_schema
from situc import ast
from situc.codegen import tamper as other
from situc.codegen.c import tamper
from situc.codegen.cpp import generate as generate_cpp
from situc.codegen.python import generate as generate_py
from situc.codegen.rust import generate as generate_rs
from situc.layout import solve
from situc.parser import parse_text
from situc.resolve import ResolvedSchema, resolve

RUSTC = shutil.which("rustc")
CXX   = shutil.which("g++") or shutil.which("clang++")

FIXED = ("target buffer;\nendian big;\n\n"
         "struct s {\n\tu8 hop;\n"
         "\tauthenticated {\n\t\tu16 a;\n\t\tu8  b;\n\t}\n"
         "\ttag u8[2];\n}\n")

#: The buffer each verifier accepts, as `(hop, a, a, b)` and the XOR the
#: verifier keys on.
MESSAGE = [0x55, 0x12, 0x34, 0x99]
EXPECTED = {"honest": None, "lying": 3, "greedy": 0}


def _signed(kind: str) -> list[int]:
	"""The message, its tag computed as `kind` computes it."""
	covered = {"honest": MESSAGE[1:4], "lying": MESSAGE[1:3],
	           "greedy": MESSAGE[0:4]}[kind]
	x = 0
	for byte in covered:
		x ^= byte
	return [*MESSAGE, x, x ^ 0xFF]


def _fixed() -> tuple[ast.Schema, ResolvedSchema]:
	schema   = parse_text(FIXED)
	return schema, resolve(schema, solve(schema))


def test_python_catches_both_liars(tmp_path: Path) -> None:
	schema, resolved = _fixed()
	module = generate_py(schema, resolved, "unit").module
	(tmp_path / "unit.py").write_text(module, encoding="ascii")
	(tmp_path / "unit_tamper.py").write_text(
		other.generate_python(schema, resolved, "unit", module),
		encoding="ascii")
	sys.path[:0] = [str(tmp_path), str(ROOT / "runtime" / "python")]
	try:
		spec = importlib.util.spec_from_file_location(
			"unit_tamper", tmp_path / "unit_tamper.py")
		assert spec is not None and spec.loader is not None
		harness = importlib.util.module_from_spec(spec)
		spec.loader.exec_module(harness)
	finally:
		del sys.path[:2]
		sys.modules.pop("unit", None)

	def verifier(kind: str):  # type: ignore[no-untyped-def]
		reach = {"honest": (1, 4), "lying": (1, 3), "greedy": (0, 4)}[kind]

		def verify(data: bytearray) -> bool:
			x = 0
			for byte in data[reach[0]:reach[1]]:
				x ^= byte
			return data[4] == x and data[5] == x ^ 0xFF
		return verify

	for kind, failed in EXPECTED.items():
		data = bytearray(_signed(kind))
		before = bytes(data)
		assert harness.s_tamper(data, verifier(kind)) == failed, kind
		assert bytes(data) == before, f"{kind}: the buffer was not restored"


@pytest.mark.skipif(RUSTC is None, reason="no rustc")
def test_rust_catches_both_liars(tmp_path: Path) -> None:
	schema, resolved = _fixed()
	module = generate_rs(schema, resolved, "unit").module
	(tmp_path / "situ_rt.rs").write_text(
		(ROOT / "runtime" / "rust" / "situ_rt.rs").read_text(encoding="ascii")
		.replace("#![no_std]\n", ""), encoding="ascii")
	(tmp_path / "unit.rs").write_text(module, encoding="ascii")
	(tmp_path / "unit_tamper.rs").write_text(
		other.generate_rust(schema, resolved, "unit", module), encoding="ascii")
	checks = []
	for kind, failed in EXPECTED.items():
		reach = {"honest": "1..4", "lying": "1..3", "greedy": "0..4"}[kind]
		signed = ", ".join(str(b) for b in _signed(kind))
		want = "None" if failed is None else f"Some({failed})"
		checks += [
			"\t{",
			f"\t\tlet mut bytes = [{signed}u8];",
			"\t\tlet before = bytes;",
			"\t\tlet got = unit_tamper::s_tamper(&mut bytes, |b: &[u8]| {",
			f"\t\t\tlet x = b[{reach}].iter().fold(0u8, |x, y| x ^ y);",
			"\t\t\tb[4] == x && b[5] == !x",
			"\t\t});",
			f"\t\tassert_eq!(got, Ok({want}), \"{kind}\");",
			"\t\tassert_eq!(bytes, before);",
			"\t}",
		]
	(tmp_path / "main.rs").write_text("\n".join([
		"#![allow(dead_code)]", "mod situ_rt;", "mod unit;", "mod unit_tamper;",
		"fn main() {", *checks, "}", ""]), encoding="ascii")
	assert RUSTC is not None
	built = subprocess.run(
		[RUSTC, "--edition", "2021", "-D", "warnings", "-A", "dead_code",
		 str(tmp_path / "main.rs"), "-o", str(tmp_path / "run")],
		capture_output=True, text=True, timeout=600, cwd=tmp_path)
	assert built.returncode == 0, built.stderr[-4000:]
	ran = subprocess.run([str(tmp_path / "run")], capture_output=True,
	                     text=True, timeout=60)
	assert ran.returncode == 0, ran.stderr[-2000:]


CXX_FLAGS = ["-std=c++17", "-pedantic-errors", "-O1", "-Wall", "-Wextra",
             "-Werror", "-Wconversion", "-Wsign-conversion",
             "-Wold-style-cast", "-Wshadow", "-fno-exceptions", "-fno-rtti"]


@pytest.mark.skipif(CXX is None, reason="no C++ compiler")
def test_cpp_catches_both_liars(tmp_path: Path) -> None:
	schema, resolved = _fixed()
	header = generate_cpp(schema, resolved, "unit").header
	(tmp_path / "unit.hpp").write_text(header, encoding="ascii")
	(tmp_path / "unit_tamper.hpp").write_text(
		other.generate_cpp(schema, resolved, "unit", header), encoding="ascii")
	checks = []
	for step, (kind, failed) in enumerate(EXPECTED.items(), start=1):
		reach = {"honest": (1, 4), "lying": (1, 3), "greedy": (0, 4)}[kind]
		signed = ", ".join(str(b) for b in _signed(kind))
		checks += [
			"\t{",
			f"\t\tstd::uint8_t bytes[6] = {{{signed}}};",
			"\t\tstd::uint32_t failed = 99u;",
			"\t\tconst ::situ::rt::err got = ::situ::s_tamper(bytes, 6u,",
			"\t\t\t[](const std::uint8_t *b, std::uint32_t) {",
			"\t\t\t\tstd::uint8_t x = 0u;",
			f"\t\t\t\tfor (std::uint32_t i = {reach[0]}u; i < {reach[1]}u;"
			" i++) {",
			"\t\t\t\t\tx = static_cast<std::uint8_t>(x ^ b[i]);",
			"\t\t\t\t}",
			"\t\t\t\treturn b[4] == x"
			" && b[5] == static_cast<std::uint8_t>(~x);",
			"\t\t\t}, failed);",
			(f"\t\tif (got != ::situ::rt::err::ok) {{ return {step}; }}"
			 if failed is None else
			 f"\t\tif (got != ::situ::rt::err::constraint || failed != {failed}u)"
			 f" {{ return {step}; }}"),
			"\t}",
		]
	(tmp_path / "main.cpp").write_text("\n".join([
		'#include "unit_tamper.hpp"', "int main()", "{", *checks,
		"\treturn 0;", "}", ""]), encoding="ascii")
	assert CXX is not None
	runtime = subprocess.run(
		[shutil.which("gcc") or shutil.which("cc") or "cc", "-std=c11", "-O1",
		 "-c", str(ROOT / "runtime" / "c" / "situ.c"),
		 "-o", str(tmp_path / "situ.o")],
		capture_output=True, text=True, timeout=300)
	assert runtime.returncode == 0, runtime.stderr[-2000:]
	built = subprocess.run(
		[CXX, *CXX_FLAGS, f"-I{ROOT / 'runtime' / 'c'}",
		 f"-I{ROOT / 'runtime' / 'cpp'}", f"-I{tmp_path}",
		 str(tmp_path / "main.cpp"), str(tmp_path / "situ.o"),
		 "-o", str(tmp_path / "run")],
		capture_output=True, text=True, timeout=600)
	assert built.returncode == 0, built.stderr[-4000:]
	ran = subprocess.run([str(tmp_path / "run")], capture_output=True,
	                     text=True, timeout=60)
	assert ran.returncode == 0, f"the harness answered wrongly at step {ran.returncode}"


TAGGED = [path for path in SCHEMAS
          if path.stem in {"dtls", "keystore", "packet", "edges"}]


@pytest.mark.parametrize("path", TAGGED, ids=ids(TAGGED))
def test_every_language_covers_the_structs_c_covers(path: Path) -> None:
	"""The same population as C's harness, by struct, in all three."""
	schema   = load_schema(path)
	resolved = resolve(schema, solve(schema))
	c_text = tamper.generate(schema, resolved, path.stem)[
		f"{path.stem}_tamper.h"]
	in_c = {name for name in resolved.structs
	        if f"situ_{name}_tamper(" in c_text}
	assert in_c
	py = other.generate_python(schema, resolved, path.stem,
	                           generate_py(schema, resolved, path.stem).module)
	rs = other.generate_rust(schema, resolved, path.stem,
	                         generate_rs(schema, resolved, path.stem).module)
	cpp = other.generate_cpp(schema, resolved, path.stem,
	                         generate_cpp(schema, resolved, path.stem).header)
	for text in (py, rs, cpp):
		assert {name for name in resolved.structs
		        if f" {name}_tamper(" in text} == in_c


@pytest.mark.skipif(RUSTC is None or CXX is None, reason="no rustc or C++")
@pytest.mark.parametrize("path", TAGGED, ids=ids(TAGGED))
def test_every_tagged_schema_compiles_its_harness(path: Path,
		tmp_path: Path) -> None:
	schema   = load_schema(path)
	resolved = resolve(schema, solve(schema))
	stem = path.stem
	module = generate_rs(schema, resolved, stem).module
	(tmp_path / "situ_rt.rs").write_text(
		(ROOT / "runtime" / "rust" / "situ_rt.rs").read_text(encoding="ascii")
		.replace("#![no_std]\n", ""), encoding="ascii")
	(tmp_path / f"{stem}.rs").write_text(module, encoding="ascii")
	(tmp_path / f"{stem}_tamper.rs").write_text(
		other.generate_rust(schema, resolved, stem, module), encoding="ascii")
	(tmp_path / "lib.rs").write_text(
		f"pub mod situ_rt;\npub mod {stem};\npub mod {stem}_tamper;\n",
		encoding="ascii")
	assert RUSTC is not None and CXX is not None
	built = subprocess.run(
		[RUSTC, "--edition", "2021", "-D", "warnings", "--crate-type", "lib",
		 str(tmp_path / "lib.rs"), "-o", str(tmp_path / "lib.rlib")],
		capture_output=True, text=True, timeout=900, cwd=tmp_path)
	assert built.returncode == 0, built.stderr[-4000:]
	header = generate_cpp(schema, resolved, stem).header
	(tmp_path / f"{stem}.hpp").write_text(header, encoding="ascii")
	(tmp_path / f"{stem}_tamper.hpp").write_text(
		other.generate_cpp(schema, resolved, stem, header), encoding="ascii")
	(tmp_path / "main.cpp").write_text(
		f'#include "{stem}_tamper.hpp"\nint main() {{ return 0; }}\n',
		encoding="ascii")
	built = subprocess.run(
		[CXX, *CXX_FLAGS, "-fsyntax-only", f"-I{ROOT / 'runtime' / 'c'}",
		 f"-I{ROOT / 'runtime' / 'cpp'}", f"-I{tmp_path}",
		 str(tmp_path / "main.cpp")],
		capture_output=True, text=True, timeout=600)
	assert built.returncode == 0, built.stderr[-4000:]


def test_a_second_tag_gets_rows_of_its_own() -> None:
	"""Two rows per tag, numbered by tag: the first version numbered them by
	the lines already written, which put a second tag's rows at 5 and 6 of
	an array of four. No corpus struct has two tags, so only this asks."""
	schema = parse_text(
		"target buffer;\nendian big;\n\nstruct s {\n\tu8 hop;\n"
		"\tauthenticated first {\n\t\tu8 a;\n\t}\n\ttag u8 one[2] covers(first);\n"
		"\tauthenticated second {\n\t\tu8 b;\n\t}\n"
		"\ttag u8 two[2] covers(second);\n}\n")
	resolved = resolve(schema, solve(schema))
	text = other.generate_cpp(schema, resolved, "unit",
	                          generate_cpp(schema, resolved, "unit").header)
	assert "std::uint32_t spans[4][2]" in text
	rows = {int(row) for row in re.findall(r"spans\[(\d+)\]\[[01]\]", text)}
	assert rows == {0, 1, 2, 3}, rows
