"""Every example, taken into a namespace, generates code with no `zz::` in it
(26.1558).

A name in a block is `zz::name` until a backend spells it, and every backend
spells it through one function -- `c_name`, `py_name` -- that makes `zz_name`.
A site that wrote the name raw compiled for every schema without a namespace,
which was every schema anybody had, and failed for the first with one: Rust's
codec functions, CRC tables and token modules, Python's decoder calls and
held views, a C++ run's count, and C's codec tests. Compiling all of them takes half an hour;
reading what was generated for the shape takes seconds, and is what this does.
Comments and string literals may name the schema's own `zz::type`.
"""
from __future__ import annotations

import re
from pathlib import Path

import pytest

from every_schema import ROOT
from situc import verify
from situc.codegen.c import codectests
from situc.codegen.c.vectors import generate as c_vectors, parse_vectors
from situc.codegen.cpp.vectors import generate as cpp_vectors
from situc.codegen.python.vectors import generate as py_vectors
from situc.codegen.rust.vectors import generate as rust_vectors
from situc.codegen.c import generate as c_generate
from situc.codegen.cpp import generate as cpp_generate
from situc.codegen.python import generate as py_generate
from situc.codegen.rust import generate as rust_generate
from situc.diagnostics import Source
from situc.layout import solve
from situc.parser import parse
from situc.resolve import resolve

EXAMPLES = sorted(ROOT.glob("example/*/*.situ"))

#: A comment or a literal, which may say `zz::record` as the schema does.
C_LIKE = re.compile(r'//[^\n]*|/\*.*?\*/|"(?:[^"\\\n]|\\.)*"'
                    r"|'(?:[^'\\\n]|\\.)'", re.S)
PYTHON = re.compile(r'#[^\n]*|"""(?:.|\n)*?"""|"(?:[^"\\\n]|\\.)*"'
                    r"|'(?:[^'\\\n]|\\.)*'")


@pytest.mark.parametrize("path", EXAMPLES, ids=lambda path: path.stem)
def test_no_backend_writes_a_qualified_name_raw(path: Path,
		tmp_path: Path) -> None:
	found = re.search(r"(?m)^target\s+([\w ]+);", path.read_text())
	text = (f'namespace zz {{ import "{path}"; }}\n'
	        f"target {found.group(1) if found else 'buffer'};\nendian big;\n")
	where = tmp_path / "wrapped.situ"
	where.write_text(text, encoding="utf-8")
	schema = parse(Source(str(where), text))
	resolved = resolve(schema, solve(schema))
	c = c_generate(schema, resolved, "unit")
	said = {"c": c.header + c.source,
	        "cpp": cpp_generate(schema, resolved, "unit").header,
	        "rust": rust_generate(schema, resolved, "unit").module,
	        "python": py_generate(schema, resolved, "unit").module,
	        # Where the last one hid: a codec's tests named by the codec.
	        "codec tests": codectests.generate(schema, "unit")}
	raw = {backend: sorted(set(re.findall(
	               r"\w*zz::\w+", (PYTHON if backend == "python" else C_LIKE)
	               .sub("", code), re.I)))
	       for backend, code in said.items()}
	assert not any(raw.values()), raw


VECTORS = sorted(ROOT.glob("example/*/*.vectors"))


def _qualified(path: Path) -> str:
	"""The example's vectors, naming its structs and constants in `zz`."""
	return re.sub(r"\bSITU_", "SITU_ZZ_", re.sub(
		r"(?m)^([a-z_][a-z0-9_]*)([ \t])", r"zz::\1\2",
		path.read_text(encoding="utf-8")))


@pytest.mark.parametrize("path", VECTORS, ids=lambda path: path.stem)
def test_its_vectors_conform_and_their_suites_name_nothing_raw(path: Path,
		tmp_path: Path) -> None:
	"""The golden-vector tests too: `verify` looked a struct up in the
	module by its raw name and found none of TLS's eight in a block, and
	C, Python and C++'s suites named their tests and classes `zz::x`."""
	schema_path = path.with_suffix(".situ")
	found = re.search(r"(?m)^target\s+([\w ]+);", schema_path.read_text())
	text = (f'namespace zz {{ import "{schema_path}"; }}\n'
	        f"target {found.group(1) if found else 'buffer'};\nendian big;\n")
	where = tmp_path / "wrapped.situ"
	where.write_text(text, encoding="utf-8")
	schema = parse(Source(str(where), text))
	resolved = resolve(schema, solve(schema))
	vectors = Source(str(tmp_path / "wrapped.vectors"), _qualified(path))
	refused = [one.refusal for one in
	           verify.check(schema, resolved, "wrapped", vectors)
	           if one.refusal is not None]
	assert not refused, refused[:3]
	cases = parse_vectors(vectors)
	raw = {}
	for backend, generate in (("c", c_vectors), ("cpp", cpp_vectors),
	                          ("rust", rust_vectors),
	                          ("python", py_vectors)):
		code = generate(schema, resolved, cases, "wrapped")
		hits = re.findall(r"\w*zz::\w+", (PYTHON if backend == "python"
		                                  else C_LIKE).sub("", code))
		if hits:
			raw[backend] = sorted(set(hits))[:4]
	assert not raw, raw
