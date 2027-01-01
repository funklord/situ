"""`let u8 one = (mode == channel_mode.mono) * 3;` (26.2039).

A size read an enum's member and a named value did not, which left the value
to be a size written out at each place it was wanted.
"""

from __future__ import annotations

import random
import shutil
from pathlib import Path

import pytest

import fourway
from situc.diagnostics import SituError
from situc.layout import solve
from situc.parser import parse_text
from situc.unparse import unparse
from test_drawn_schemas_are_read_alike import HEAD, _read_alike

ENUMS = """enum mode : u2 { stereo = 0, joint = 1, dual = 2, mono = 3 }
enum step : i8 { back = -1, stay = 0, on = 1, default = pass }
enum wide : u16 { low = 1, high = 0x0102, default = pass }
"""
SCHEMA = ENUMS + """struct s { u6 x; mode m; step st; wide w;
	let u8  one  = (m == mode.mono) * 3 + (m != mode.stereo);
	let i16 two  = st * 300 + w;
	let u8  less = st < step.stay;
	let i32 part = st / 2 - w % 5;
	u8 d[one]; u8 e[(two & 3) + less]; }
struct q { u8 by; let u8 each = 12 / max(by, 1) + min(by, 2); u8 d[each]; }
struct h { s inner; let u32 far = inner.m * 2 + 1; u8 g[far]; }
"""


@pytest.mark.skipif(shutil.which("cc") is None, reason="needs a C compiler")
def test_six_readers_read_it_alike(tmp_path: Path) -> None:
	choose   = random.Random(3)
	messages = [bytes([choose.choice((0, 1, 2, 3, 7, 255, 254, 128)),
	                   choose.choice((255, 0, 1, 2, 128, 127, 7)),
	                   choose.choice((1, 2, 0, 255)),
	                   choose.choice((0, 1, 9, 255)), *[7] * size])
	            for size in (0, 1, 2, 3, 5, 7, 9, 13) for _ in range(12)]
	assert _read_alike(SCHEMA, messages, tmp_path) > 180


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs gcc, g++ and rustc")
def test_the_value_is_the_arms(tmp_path: Path) -> None:
	schema = tmp_path / "unit.situ"
	schema.write_text(HEAD + SCHEMA, encoding="ascii")
	# mono, back, high: one 4, two -300 + 258, less 1, part 0 - 3, and so
	# e is (-42 & 3) + 1 long; and the same with a byte less.
	whole = bytes.fromhex("03ff0102") + bytes(4 + 3)
	for language, command in fourway.build(tmp_path, schema).items():
		said = fourway.answers(command, whole, tmp_path)
		mine = said.split("-- s\n")[1].split("\n-- ")[0].splitlines()
		assert "validate 0" in mine, (language, mine)
		for line in ("one 4", "two -42", "less 1", "part -3"):
			assert line in mine, (language, line, mine)
		said = fourway.answers(command, whole[:-1], tmp_path)
		assert "validate 0" not in said.split("-- s\n")[1].split("\n-- ")[0]


def test_it_is_written_as_it_was_and_an_arm_is_one_of_its_own() -> None:
	text = unparse(parse_text(HEAD + SCHEMA))
	assert "let u8 one = (m == mode.mono) * 3 + (m != mode.stereo);" in text
	assert unparse(parse_text(text)) == text
	for bad, why in (("m == mode.nobody", "nobody"),
	                 ("m == mode", "`mode`")):
		with pytest.raises(SituError) as told:
			solve(parse_text(HEAD + ENUMS + "struct s { u6 x; mode m;"
			                 f" let u8 v = {bad}; }}"))
		assert why in str(told.value)
