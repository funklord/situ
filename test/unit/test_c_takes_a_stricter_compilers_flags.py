"""Two headers C refused under the flags this tree builds with (26.2129):
an unsigned getter and a number looked up in a table, and an argument that
only a call had named, left out of that call later.
"""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from situc.codegen.c.emit import generate
from situc.layout import solve
from situc.parser import parse_text
from situc.resolve import resolve

RUNTIME = Path(__file__).resolve().parents[2] / "runtime" / "c"
LOOKED_UP = """const few = { 1, 0, 3, 2, 5, 1, 4, 300 };
varint_type uvar { encoding = leb128; max_bits = 32; }
struct a { uvar q [max = 9]; }
struct b {
	a m;
	variant n switch (few[m.q + 1]) { case 1, 3: u8 x; default: u16 y; }
}
"""
LEFT_OUT = """struct held { u16 c; u8 n; u8 b[n]; }
struct low { u8 lo; }
struct lows { u8 n; low t[2]; }
struct s [version = v] {
	u8 v;
	parameter u8 k [stream];
	u8 a;
	variant m switch (a) { case 1: held x[] until ";"; default: u8 y; }
	u8 n;
	u8 t[n];
	lows l;
	u8 p[l.t[0].lo] at k;
	u8 late[] until ";" [since = 2];
}
"""


@pytest.mark.parametrize("text", [LOOKED_UP, LEFT_OUT],
                         ids=["looked-up", "left-out"])
def test_the_header_compiles(text: str, tmp_path: Path) -> None:
	parsed = parse_text("target buffer;\nendian big;\n" + text, path="x.situ")
	made   = generate(parsed, resolve(parsed, solve(parsed)), "x")
	(tmp_path / "x.h").write_text(made.header, encoding="utf-8")
	(tmp_path / "x.c").write_text(made.source, encoding="utf-8")
	ran = subprocess.run(
		["cc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-Wconversion",
		 "-Wsign-conversion", f"-I{RUNTIME}", "-c", "x.c", "-o", "x.o"],
		cwd=tmp_path, capture_output=True, text=True, timeout=60)
	assert ran.returncode == 0, ran.stderr[:1000]
