"""Generated C++ compiles under the warnings a careful consumer adds (26.1239).

The C sibling is `test_generated_c_takes_stricter_warnings`. For C++ the
next common flags, over every schema with g++ and clang++, found two
things: clang's -Wold-style-cast reported 14904 casts inside `situ.h`, the
C runtime the C++ header includes, in every schema -- a consumer cannot
edit that header, so `situ.hpp` now quiets the C header alone -- and three
C-style casts the C++ emitter wrote itself, in a `[remaining]` run's room
(rtp).

Two flags stay out. g++'s -Wuseless-cast reports 945 casts in generated
code that name a width the operand already has: they are explicit on
purpose, the flag is GCC's alone, and every other flag here is quiet.
-Wshadow is asked of clang++ only: g++ reports a parameter or local named
like the class it is in (json's `value` and `element`), which is the
schema's own naming and harmless.
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

from every_schema import ROOT, SCHEMAS, ids, load_schema
from situc.codegen.cpp import generate as generate_cpp
from situc.layout import solve
from situc.resolve import resolve
from test_codegen_cpp import WARNINGS

STRICTER = ["-Wold-style-cast", "-Wcast-qual", "-Wmissing-declarations",
            "-Wextra-semi", "-Wzero-as-null-pointer-constant", "-Wundef",
            "-Wnon-virtual-dtor", "-Woverloaded-virtual", "-Wredundant-decls",
            "-Wcast-align", "-Wdouble-promotion"]

COMPILERS = [(name, path) for name, path in
             (("g++", shutil.which("g++")), ("clang++", shutil.which("clang++")))
             if path is not None]


@pytest.mark.skipif(not COMPILERS, reason="no C++ compiler")
@pytest.mark.parametrize("path", SCHEMAS, ids=ids(SCHEMAS))
def test_the_cpp_takes_stricter_warnings(path: Path, tmp_path: Path) -> None:
	if "STATUS: needs phase" in path.read_text(encoding="ascii"):
		pytest.skip("declares itself unbuildable")
	schema   = load_schema(path)
	resolved = resolve(schema, solve(schema))
	(tmp_path / f"{path.stem}.hpp").write_text(
		generate_cpp(schema, resolved, path.stem).header, encoding="ascii")
	main = tmp_path / "main.cpp"
	main.write_text(f'#include "{path.stem}.hpp"\nint main() {{ return 0; }}\n',
	                encoding="ascii")
	for name, compiler in COMPILERS:
		shadow = ["-Wshadow"] if name == "clang++" else []
		result = subprocess.run(
			[compiler, *WARNINGS, *STRICTER, *shadow, "-fsyntax-only",
			 f"-I{ROOT / 'runtime' / 'c'}", f"-I{ROOT / 'runtime' / 'cpp'}",
			 f"-I{tmp_path}", str(main)],
			capture_output=True, text=True, timeout=300)
		assert result.returncode == 0, \
			f"{path.stem} ({name}):\n{result.stderr[-3000:]}"
