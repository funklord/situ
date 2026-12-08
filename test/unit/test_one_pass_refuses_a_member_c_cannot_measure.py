"""C's one-pass check falls back where it cannot measure a member (26.1318).

A recursive struct whose run of itself sits in a variant arm --
MagicaVoxel's chunk, children to the end of the chunk -- has an extent
by the layout and none C writes: no backend walks a run in an arm, so
the struct is no run element and `_struct_extent` is empty. Held as a
plain member of another struct, the one-pass check took `_has_length`'s
yes and asserted on the missing function, and `situc build --target c`
crashed where `--no-one-pass` declines the member. It falls back to the
ordinary check now, as for any member it cannot measure.
"""

from __future__ import annotations

import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
CC = shutil.which("cc") or shutil.which("gcc")

SCHEMA = """target buffer;
endian little;
struct absent { }
struct chunk [depth = 4] {
	u8 kids;
	variant c switch (kids) {
		case 0:  absent none;
		default: chunk children[remaining];
	}
}
struct top {
	u8 v;
	chunk main;
}
"""


def _build(tmp_path: Path, *extra: str) -> str:
	schema = tmp_path / "unit.situ"
	schema.write_text(SCHEMA, encoding="ascii")
	out = tmp_path / ("plain" if extra else "fast")
	done = subprocess.run(
		[sys.executable, "-m", "situc", "build", str(schema), "--target", "c",
		 *extra, "--out", str(out)],
		capture_output=True, text=True, cwd=ROOT)
	assert done.returncode == 0, done.stderr[-1500:]
	return (out / "unit.c").read_text(encoding="utf-8")


@pytest.mark.skipif(CC is None, reason="no C compiler")
def test_it_builds_and_compiles(tmp_path: Path) -> None:
	_build(tmp_path)
	assert CC is not None
	done = subprocess.run(
		[CC, "-std=c11", "-Wall", "-Wextra", "-Werror", "-c",
		 f"-I{ROOT / 'runtime' / 'c'}", "unit.c", "-o", "unit.o"],
		capture_output=True, text=True, cwd=tmp_path / "fast")
	assert done.returncode == 0, done.stderr[-2000:]


def test_it_is_the_plain_check(tmp_path: Path) -> None:
	"""Fallen back, `top` is what `--no-one-pass` writes: the same
	functions, none of them a fast check."""
	def functions(text: str) -> set[str]:
		return set(re.findall(r"\bsitu_top_\w+(?=\()", text))
	fast, plain = _build(tmp_path), _build(tmp_path, "--no-one-pass")
	assert functions(plain), "the pattern found no function of `top`"
	assert functions(fast) == functions(plain)
