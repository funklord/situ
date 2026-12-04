"""Generated C compiles under the warnings a careful consumer adds (26.1238).

`test_codegen_c` holds every schema to `-Wall -Wextra -Wconversion
-Wsign-conversion -Werror`. A consumer adding the next common few met, over
the corpus: 121 `check` functions defined with external linkage and
declared in no header, so a caller could not ask which member refused a
fixed struct (`-Wmissing-prototypes`); the five register structs' buffer
`check` and `validate`, which the bus API declares nowhere; a register's
pointer cast through `void *`, dropping `volatile` for a moment
(`-Wcast-qual`); the one-pass check's cursor `at` shadowed by blocks it
copies in (`-Wshadow`); and 683 repeated prototypes in recursive schemas
(`-Wredundant-decls`). Held here, but for the last: ten repeats remain,
a codec's decoder declared per member and one prototype after its
definition, and are left.
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

from every_schema import ROOT, SCHEMAS, ids, load_schema
from situc.codegen.c import generate
from situc.layout import solve
from situc.resolve import resolve
from test_codegen_c import WARNINGS

COMPILER = shutil.which("gcc") or shutil.which("cc")

STRICTER = ["-Wmissing-prototypes", "-Wcast-qual", "-Wshadow",
            "-Wstrict-prototypes", "-Wundef", "-Wpedantic"]


@pytest.mark.skipif(COMPILER is None, reason="no C compiler")
@pytest.mark.parametrize("path", SCHEMAS, ids=ids(SCHEMAS))
def test_the_c_takes_stricter_warnings(path: Path, tmp_path: Path) -> None:
	if "STATUS: needs phase" in path.read_text(encoding="ascii"):
		pytest.skip("declares itself unbuildable")
	schema   = load_schema(path)
	resolved = resolve(schema, solve(schema))
	for name, text in generate(schema, resolved, path.stem).files().items():
		(tmp_path / name).write_text(text, encoding="ascii")
	assert COMPILER is not None
	result = subprocess.run(
		[COMPILER, *WARNINGS, *STRICTER, "-fsyntax-only",
		 f"-I{ROOT / 'runtime' / 'c'}", f"-I{tmp_path}",
		 str(tmp_path / f"{path.stem}.c")],
		capture_output=True, text=True, timeout=300)
	assert result.returncode == 0, f"{path.stem}:\n{result.stderr[-3000:]}"


@pytest.mark.parametrize("compiler", [one for one in ("gcc", "clang")
                                      if shutil.which(one)])
@pytest.mark.parametrize("source", ["situ_walk.c", "main.c"])
def test_the_c_walker_and_runtime_take_stricter_warnings(compiler: str,
		source: str) -> None:
	"""The C walker is embeddable (26.1227): a consumer compiles
	`situ_walk.c` in its own build, with its own flags, as it compiles
	`situ.c`. Under these, -Wshadow found 13 inner declarations in the
	walker and one in its driver reusing a name the enclosing block held
	-- a `count` inside a run's loop over the function's `count`, an `i`
	inside an `i`. Renamed in their blocks; the -O2 object code is the
	same instruction for instruction (26.1253)."""
	walker = ROOT / "walker" / "c"
	result = subprocess.run(
		[compiler, *WARNINGS, *STRICTER, "-fsyntax-only", f"-I{walker}",
		 f"-I{ROOT / 'runtime' / 'c'}", str(walker / source),
		 str(ROOT / "runtime" / "c" / "situ.c")],
		capture_output=True, text=True, timeout=300)
	assert result.returncode == 0, result.stderr[-3000:]
