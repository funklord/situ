"""A field of a `coded` region has no setter: the message holds the codec's
output there (26.1870).

C stored one that decides a length over the compressed bytes, and under a
checksum all four languages stored any field of the region.
"""

from __future__ import annotations

import re

import pytest

from situc.codegen.c import generate as generate_c
from situc.codegen.cpp import generate as generate_cpp
from situc.codegen.python import generate as generate_python
from situc.codegen.rust import generate as generate_rust
from situc.layout import solve
from situc.parser import parse_text
from situc.resolve import resolve

SCHEMA = """target buffer;
endian big;
codec crc { kernel = polynomial(width = 16, poly = 0x1021, init = 0xFFFF); }
impl crc derived;
codec zlib { kernel = lz77(code = zlib); }
impl zlib derived;
struct plain {
	u8 a;
	coded body(zlib) [size = remaining, max = 90] { u8 n; u8 x[n]; u16 y; }
}
struct covered {
	u8 a;
	authenticated w {
		u8 g;
		coded body(zlib) [size = a, max = 90] { u8 n; u8 x[n]; u16 y; }
	}
	checksum u8 k[2] covers(w) is crc;
}
"""


@pytest.mark.parametrize("generate", [generate_c, generate_cpp,
                                      generate_rust, generate_python])
def test_only_what_the_message_holds_is_written(generate: object) -> None:
	assert callable(generate)
	schema = parse_text(SCHEMA)
	made   = generate(schema, resolve(schema, solve(schema)), "unit")
	text   = made if isinstance(made, str) else \
		"\n".join(str(one) for one in vars(made).values())
	assert re.search(r"g_set\(|set_g\(", text)
	assert not re.search(r"body_[nxy]_set\(|set_body_[nxy]\(", text)
