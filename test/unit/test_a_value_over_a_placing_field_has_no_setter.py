"""A named value over fields that place a member has no setter (26.1336).

s3m's `swapped_u3 { u8 hi; u16 lo; let u64 value = lo | (hi << 16); }`,
imported from Kaitai's gallery, is what another struct places a sample
by (`at (ptr.lo | (ptr.hi << 16)) * 16`), so writing `lo` or `hi` moves
it: their C setters take the message to bump its generation, and the
value's setter called them with the view alone, ahead of their
definitions. `let_split` declines a field `invalidating_members` names,
as it does a discriminant (26.1335), in all four backends alike.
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
struct p { c ptr; u32 len; u8 data[len] at (ptr.lo | (ptr.hi << 16)) * 16; }
struct c { u8 hi; u16 lo; let u64 value = lo | (hi << 16); }
"""


@pytest.mark.skipif(CC is None, reason="no C compiler")
def test_it_compiles_with_no_value_setter(tmp_path: Path) -> None:
	(tmp_path / "unit.situ").write_text(SCHEMA, encoding="ascii")
	built = subprocess.run(
		[sys.executable, "-m", "situc", "build", str(tmp_path / "unit.situ"),
		 "--target", "c", "--out", str(tmp_path)],
		capture_output=True, text=True, cwd=ROOT)
	assert built.returncode == 0, built.stderr[-1500:]
	assert "situ_c_value_set" not in (tmp_path / "unit.h").read_text(
		encoding="utf-8")
	assert CC is not None
	done = subprocess.run(
		[CC, "-std=c11", "-Wall", "-Wextra", "-Werror", "-c",
		 f"-I{ROOT / 'runtime' / 'c'}", "unit.c", "-o", "unit.o"],
		capture_output=True, text=True, cwd=tmp_path)
	assert done.returncode == 0, done.stderr[-2000:]
