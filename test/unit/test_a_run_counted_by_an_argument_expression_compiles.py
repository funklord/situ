"""A run of structs counted by an expression over an argument compiles
in C (26.1334).

`frame frames[last_frame + 1]`, nt-mdt's, with `last_frame` handed down:
the run's walk stops at the count, so `_at`, `_next` and `_fits` call
`_count(view, arg_last_frame)`, and the rule that gives them the
argument recognised only a bare argument as the count (ZIP's
`entries[count]`, 26.1177). `arg_last_frame` was undeclared.
"""

from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
CC = shutil.which("cc") or shutil.which("gcc")

SCHEMA = """target buffer;
endian little;
struct item { u8 n; u8 d[n]; }
struct t { parameter u16 c [stream]; item items[c + 1]; }
"""


@pytest.mark.skipif(CC is None, reason="no C compiler")
def test_it_compiles(tmp_path: Path) -> None:
	(tmp_path / "unit.situ").write_text(SCHEMA, encoding="ascii")
	built = subprocess.run(
		[sys.executable, "-m", "situc", "build", str(tmp_path / "unit.situ"),
		 "--target", "c", "--out", str(tmp_path)],
		capture_output=True, text=True, cwd=ROOT)
	assert built.returncode == 0, built.stderr[-1500:]
	assert CC is not None
	done = subprocess.run(
		[CC, "-std=c11", "-Wall", "-Wextra", "-Werror", "-c",
		 f"-I{ROOT / 'runtime' / 'c'}", "unit.c", "-o", "unit.o"],
		capture_output=True, text=True, cwd=tmp_path)
	assert done.returncode == 0, done.stderr[-2000:]
