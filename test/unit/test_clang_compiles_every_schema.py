"""Every schema's generated C and C++ compile under clang without a warning
(26.1235).

The every-schema compiles in `test_codegen_c` and `test_codegen_cpp` hold
the generated code to `-Werror`, through gcc and g++. clang warns by default
where gcc does not, and a consumer building with clang read 188 warnings
across 21 schemas: a single comparison in a doubled pair of parentheses
(`if ((arg_order == 0x4949u))`, tiff and edges, `-Wparentheses-equality`),
`sum()` handed to the unsigned leaf as a signed value (ogg and edges,
`-Wsign-conversion`), a C++ span walk's counter kept where nothing read it
(fifteen schemas, `-Wunused-but-set-variable`), and a getter the one-pass
derivation made for a struct it then refused (keystore,
`-Wunused-function`). The same flags as those two tests, through the other
compiler.
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

from every_schema import ROOT, SCHEMAS, ids, load_schema
from situc.codegen.c import generate
from situc.codegen.cpp import generate as generate_cpp
from situc.layout import solve
from situc.resolve import resolve
from test_codegen_c import WARNINGS as C_WARNINGS
from test_codegen_cpp import WARNINGS as CPP_WARNINGS

CLANG   = shutil.which("clang")
CLANGXX = shutil.which("clang++")


def _buildable(path: Path) -> bool:
	return "STATUS: needs phase" not in path.read_text(encoding="ascii")


@pytest.mark.skipif(CLANG is None, reason="no clang")
@pytest.mark.parametrize("path", SCHEMAS, ids=ids(SCHEMAS))
def test_the_c_compiles_under_clang(path: Path, tmp_path: Path) -> None:
	if not _buildable(path):
		pytest.skip("declares itself unbuildable")
	schema   = load_schema(path)
	resolved = resolve(schema, solve(schema))
	for name, text in generate(schema, resolved, path.stem).files().items():
		(tmp_path / name).write_text(text, encoding="ascii")
	assert CLANG is not None
	result = subprocess.run(
		[CLANG, *C_WARNINGS, "-fsyntax-only", f"-I{ROOT / 'runtime' / 'c'}",
		 f"-I{tmp_path}", str(tmp_path / f"{path.stem}.c")],
		capture_output=True, text=True, timeout=300)
	assert result.returncode == 0, f"{path.stem}:\n{result.stderr[-3000:]}"


@pytest.mark.skipif(CLANGXX is None, reason="no clang++")
@pytest.mark.parametrize("path", SCHEMAS, ids=ids(SCHEMAS))
def test_the_cpp_compiles_under_clang(path: Path, tmp_path: Path) -> None:
	if not _buildable(path):
		pytest.skip("declares itself unbuildable")
	schema   = load_schema(path)
	resolved = resolve(schema, solve(schema))
	built    = generate_cpp(schema, resolved, path.stem)
	(tmp_path / f"{path.stem}.hpp").write_text(built.header, encoding="ascii")
	main = tmp_path / "main.cpp"
	main.write_text(f'#include "{path.stem}.hpp"\nint main() {{ return 0; }}\n',
	                encoding="ascii")
	assert CLANGXX is not None
	result = subprocess.run(
		[CLANGXX, *CPP_WARNINGS, "-fsyntax-only",
		 f"-I{ROOT / 'runtime' / 'c'}", f"-I{ROOT / 'runtime' / 'cpp'}",
		 f"-I{tmp_path}", str(main)],
		capture_output=True, text=True, timeout=300)
	assert result.returncode == 0, f"{path.stem}:\n{result.stderr[-3000:]}"
