"""A run whose element's size the image does not carry is judged by neither
walker (26.2101): the Python one found no element in it, and passed."""

from __future__ import annotations

from pathlib import Path

import pytest

from situc.layout import solve
from situc.pack import pack
from situc.parser import parse_text
from situc.resolve import resolve
from test_walker_c import (COMPILER, VERDICT, _build_driver, c_verdict,
                           python_verdict)
from walker.image import load

SCHEMA = """target buffer;
endian big;
struct none { }
struct a { parameter u8 k [stream]; u8 n;
  variant v switch (n) { case 1: none w; default: u16 y; } u8 x; }
struct b { parameter u8 k [stream]; u8 n; a(k = k) m; }
struct c { b(k = 2) m; u8 d[m.m.x]; u8 n; }
struct nest { u8 v; c r; }
struct whiled { u8 v; c r[] while (n == 1); }
struct fixed { u8 v; c r[2]; }
struct counted { u8 v; c r[v]; }
struct ended { u8 v; c r[] until ";"; }
struct rest { u8 v; c r[remaining]; }
"""


@pytest.mark.skipif(COMPILER is None, reason="needs a C compiler")
def test_neither_walker_says_what_it_cannot(tmp_path: Path) -> None:
	parsed = parse_text(SCHEMA)
	raw, said = pack(parsed, resolve(parsed, solve(parsed)), metadata=True)
	assert list(said.unencodable) == ["c.d"]
	image  = load(raw)
	driver = _build_driver(tmp_path, raw, VERDICT)
	# One element that is whole, and one whose `d` the frame cuts short.
	for told in ("01ff0100050501050505", "01000109050505050505"):
		message = bytes.fromhex(told)
		for index in range(len(image.structs)):
			name = image.struct_name(index)
			if name in ("none", "a", "b", "c"):
				continue
			assert python_verdict(raw, message, index) == "cannot-say", name
			assert c_verdict(tmp_path, raw, message, index, drive=driver) \
				== "cannot-say", name
