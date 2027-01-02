"""A variant switches on whether a signed field is below zero (26.2091).

`switch (length < 0)` was refused, a comparison's left side being below zero,
though no step of it goes wrong: RESP's `$-1`, and PostgreSQL's column of -1
bytes, are no value, and that is what chooses the arm.
"""

from __future__ import annotations

import itertools
from pathlib import Path

import pytest

from situc.diagnostics import SituError
from situc.layout import solve
from situc.parser import parse_text
from test_a_dissector_agrees_on_drawn_schemas import _compared
from test_dissector import LUA
from test_drawn_schemas_are_read_alike import _read_alike
from test_the_picolisp_reader_agrees_with_python import _reads_as_python

SCHEMA = """target buffer;
endian big;
varint_type svar { encoding = leb128; max_bits = 64; transform = zigzag; }
struct none { }
struct a { i8 n; variant v switch (n < 0) { case 1: none x; default: u8 y; } u8 z; }
struct b { i16 n; variant v switch (n >= -5) { case 1: u8 x; default: none y; } u8 z; }
struct c { decimal i32 n until ";" max 12 [min = -1]; variant v switch (n != -1) { case 1: u8 y; default: none x; } u8 z; }
struct d { i32 n; u8 m; variant v switch (n > -3 && m < 4) { case 1: u8 y; case 0: none x; default: none w; } u8 z; }
struct e { i64 n; variant v[(n < 0) + 1] switch (n == -2) { case 1: u8 y; default: u8 x; } u8 z; }
struct f { svar n; variant v switch (n < 0) { case 1: none x; default: u8 y; } u8 z; }
struct g { u64 n; variant v switch (n > 4) { case 1: none x; default: u8 y; } u8 z; }
"""

MESSAGES = [bytes(one) for one in itertools.product(
	(0, 1, 127, 128, 250, 251, 252, 255), (0, 3, 255, 251), (0, 255, 1),
	(0, 255, 253))]
MESSAGES += [b"\xff" * 7 + bytes([last]) + b"\1\2\3" for last in (0, 253, 254, 255)]
MESSAGES += [b"\0" * 7 + bytes([last]) + b"\1\2" for last in range(8)]
MESSAGES += [b"\xff\xff\xff" + bytes([n, m, 1, 2])
             for n in (252, 253, 254, 255) for m in (0, 3, 4, 9)]
MESSAGES += [b"-1;ab", b"0;ab", b"12;a", b"-1;", b"-2;a", b"5;ab"]


def test_every_reader_takes_the_same_arm(tmp_path: Path,
		monkeypatch: pytest.MonkeyPatch) -> None:
	monkeypatch.setattr("test_drawn_schemas_are_read_alike.HEAD", "")
	assert _read_alike(SCHEMA, MESSAGES, tmp_path) > 1000


def test_picolisp_does_too(tmp_path: Path) -> None:
	schema = tmp_path / "drawn.situ"
	schema.write_text(SCHEMA, encoding="ascii")
	_reads_as_python(schema, tmp_path)


@pytest.mark.skipif(LUA is None, reason="no Lua")
def test_wireshark_does_too(tmp_path: Path,
		monkeypatch: pytest.MonkeyPatch) -> None:
	assert _compared(SCHEMA, tmp_path, monkeypatch) > 80


@pytest.mark.parametrize("field, asked", [
	("u8 n;", "n > -1"),			# C compares as unsigned numbers
	("i32 n;", "n < 4294967296"),
	("i32 n;", "n > -2147483649"),
	("i8 n; i8 m;", "n < m"),
	("i8 n;", "-n < 0"),
	("i8 n;", "(n < 0) - 1")])
def test_what_the_languages_may_part_on_is_still_refused(field: str,
		asked: str) -> None:
	with pytest.raises(SituError, match="below zero or past 31 bits"):
		solve(parse_text(
			"target buffer;\nendian big;\nstruct none { }\n"
			f"struct s {{ {field} variant v switch ({asked}) {{"
			" case 1: none a; default: u8 b; } }\n", "<sign>"))
