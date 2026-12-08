"""A named value over a variant's discriminant has no setter (26.1335).

`let u64 pos_int7_value = b1;` -- msgpack's, imported from Kaitai's
gallery -- split back into `b1`, whose setter is not the plain one: a
discriminant re-selects the arm when written, so C's takes the message.
The value's setter called `b1_set(view, value)` ahead of that definition
and C did not compile. `let_split` declines a field whose setter is not
the plain one in every backend; it already did for a checksum's and a
version's.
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
struct s {
	u8 b1;
	variant v switch (b1) { case 1: u8 x; default: u16 y; }
	let u64 val = b1;
}
"""


@pytest.mark.skipif(CC is None, reason="no C compiler")
def test_it_compiles_with_no_value_setter(tmp_path: Path) -> None:
	(tmp_path / "unit.situ").write_text(SCHEMA, encoding="ascii")
	built = subprocess.run(
		[sys.executable, "-m", "situc", "build", str(tmp_path / "unit.situ"),
		 "--target", "c", "--out", str(tmp_path)],
		capture_output=True, text=True, cwd=ROOT)
	assert built.returncode == 0, built.stderr[-1500:]
	assert "situ_s_val_set" not in (tmp_path / "unit.h").read_text(
		encoding="utf-8")
	assert CC is not None
	done = subprocess.run(
		[CC, "-std=c11", "-Wall", "-Wextra", "-Werror", "-c",
		 f"-I{ROOT / 'runtime' / 'c'}", "unit.c", "-o", "unit.o"],
		capture_output=True, text=True, cwd=tmp_path)
	assert done.returncode == 0, done.stderr[-2000:]
