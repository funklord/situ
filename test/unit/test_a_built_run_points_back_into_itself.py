"""A run whose elements place a member `at` a byte of the message, built.

Rust's builder checked each element against what was left of the run from
there, so one pointing back to a byte ahead of it was refused, and it handed
the start of the struct that holds the run as a number where its reader takes
an address. C, C++ and Python wrote the run (26.2005).
"""

from __future__ import annotations

from pathlib import Path

import pytest

import fourway
from every_schema import load_schema
from situc.codegen import plain_build
from situc.layout import solve
from situc.resolve import resolve
from situc.versions import described
from test_the_four_builders_agree import Given, four_say

FROM_THE_MESSAGE = """
target buffer;
endian little;
struct held { u8 a [min = 1]; u8 b; }
struct one { u8 place; u8 rest[7]; held it at place; }
struct rest { one each[remaining]; }
"""

FROM_A_HOLDER = """
target buffer;
endian little;
struct held { u8 a [min = 1]; u8 b; }
struct one { u8 place; u8 rest[7]; held it at place from whole; }
struct run { u8 count; one each[count]; }
struct whole { u8 n; run r; }
"""


def _built(text: str, name: str, each: bytes, tmp_path: Path) -> str:
	schema = tmp_path / "back.situ"
	schema.write_text(text, encoding="ascii")
	parsed = load_schema(schema)
	parsed, resolved = described(parsed, resolve(parsed, solve(parsed)))
	units = plain_build.units(resolved, plain_build.shape(parsed, resolved))
	unit  = next(one for one in units if one.struct.name == name)
	given: Given = []
	for part in unit.parts:
		if part.local == "each":
			given.append((part, each))
		if part.local == "whole_start":
			given.append((part, 0))
	return four_say(schema, tmp_path, units, [(unit, given)]).splitlines()[-1]


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs gcc, g++ and rustc")
@pytest.mark.parametrize("places,written", [
	((8, 2), True),		# ahead, and back into the first element
	((2, 8), True),		# each its own, and the second its own again
	((16, 2), False),	# past the run
], ids=["back", "own", "past"])
@pytest.mark.parametrize("text,name,count", [
	(FROM_THE_MESSAGE, "rest", b""),
	(FROM_A_HOLDER, "run", b"\x02"),
], ids=["message", "holder"])
def test_an_element_is_placed_in_the_run(text: str, name: str, count: bytes,
		places: tuple[int, int], written: bool, tmp_path: Path) -> None:
	each = b"".join(bytes([place]) + b"\x01" * 7 for place in places)
	said = _built(text, name, each, tmp_path)
	assert said == f"{name}. " + ((count + each).hex() if written
	                              else "refused")
