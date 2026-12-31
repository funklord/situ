"""A variant whose cases are every value its discriminant can be has nothing
left for a `default` to take, over an enum or not (26.1985).

What it can be is of its type and its arithmetic, not of a `[max]`, which an
accessor asked of an unvalidated message cannot count on.
"""
from __future__ import annotations

import random
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "test" / "unit"))

import pytest							# noqa: E402

import fourway							# noqa: E402
from situc.cli import analyse					# noqa: E402
from situc.diagnostics import SituError				# noqa: E402
from situc.parser import parse_text				# noqa: E402
from test_dissector import LUA, compare			# noqa: E402
from test_drawn_schemas_are_read_alike import _read_alike	# noqa: E402

HEAD = "target buffer;\nendian big;\n"
WHAT = "struct one { u8 v [min = 3]; }\nstruct two { u16 w; u8 x; }\n"

#: The fields, what is switched on, and the cases that are all of it.
WHOLE = (
	("u1 more; u7 rest;", "more", (0, 1)),
	("u8 k;", "k & 1", (0, 1)),
	("u8 k;", "k >> 6", (0, 1, 2, 3)),
	("u8 k; let u8 kind = (k >= 22) + (k >= 28);", "kind", (0, 1, 2)),
	("u8 k;", "k > 9", (0, 1)),
	("u8 k;", "!k", (0, 1)))


def _schema(fields: str, over: str, cases: tuple[int, ...],
		more: str = "") -> str:
	arms = " ".join(f"case {one}: {('one', 'two')[one % 2]} a{one};"
	                for one in cases)
	return f"{WHAT}struct s {{ {fields} variant b switch ({over}) " \
	       f"{{ {arms} {more} }} u8 l; }}\n"


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs all four toolchains")
@pytest.mark.parametrize("fields,over,cases", WHOLE)
def test_six_readers_take_it_alike(fields: str, over: str,
		cases: tuple[int, ...], tmp_path: Path) -> None:
	draw = random.Random(11)
	said = [bytes([first, *(draw.choice((0, 2, 3, 200)) for _ in range(size))])
	        for first in (0, 1, 9, 10, 21, 22, 27, 28, 64, 128, 192, 255)
	        for size in (0, 1, 2, 4, 5)]
	assert _read_alike(_schema(fields, over, cases), said, tmp_path) > 40


@pytest.mark.skipif(LUA is None, reason="no lua")
def test_the_dissector_shows_it(tmp_path: Path) -> None:
	schema = tmp_path / "unit.situ"
	schema.write_text(HEAD + _schema(*WHOLE[3]), encoding="ascii")
	said = compare(schema)
	assert said.compared > 10 and not said.differ, said


@pytest.mark.parametrize("fields,over,cases", (
	("u8 k;", "k & 3", (0, 1, 2)),
	("u8 k [max = 1];", "k", (0, 1)),
	("u8 k; let u8 kind = (k >= 22) + (k >= 28);", "kind", (0, 1)),
	("i8 k;", "k", (0, 1)),
	("u64 k;", "k", (0, 1))))
def test_a_value_no_case_names_wants_a_default(fields: str, over: str,
		cases: tuple[int, ...], tmp_path: Path) -> None:
	schema = tmp_path / "unit.situ"
	schema.write_text(HEAD + _schema(fields, over, cases), encoding="ascii")
	with pytest.raises(SituError, match="has no `default` arm") as refused:
		analyse(schema)
	assert "it can hold a value no case names" in str(
		refused.value.diagnostic.notes)
	schema.write_text(HEAD + _schema(fields, over, cases, "default: error;"),
	                  encoding="ascii")
	analyse(schema)


def test_a_constant_at_fault_is_told_first() -> None:
	"""The cases are held to the constants, and an empty token was an
	assertion of the compiler's where a variant was looked at first."""
	for wrong in ('nothing = ""', "one = 1"):
		with pytest.raises(SituError, match="is empty|is not a token"):
			parse_text("target buffer;\nendian big;\ntokens t { ok = \"OK\","
			           f" {wrong} }}\nstruct s {{ u8 a; u8 b[] until \" \";"
			           " variant v switch (a & 1) { case 0: u8 x;"
			           " case 1: u8 y; } }", path="s.situ")
