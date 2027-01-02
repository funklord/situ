"""`size(s.region)` in a rule (26.2093).

Python's, C++'s and Rust's generators raised on a covered region whose length
the message decides, and C compared 0. And `10 - size(s)` was, in Python, 10
less what never varies with the rest added.
"""

from __future__ import annotations

import itertools
from pathlib import Path

import pytest

from situc.diagnostics import SituError
from situc.layout import solve
from situc.parser import parse_text
from situc.resolve import resolve
from test_drawn_schemas_are_read_alike import _read_alike
from test_the_picolisp_reader_agrees_with_python import _reads_as_python

HEAD = """target buffer;
endian big;
codec sum8 { kernel = byte_sum(width = 8, negate); }
impl sum8 derived;
codec box { tag_bytes = 2; length_preserving; seekable = linear;
            granularity = byte; authenticated; invertible; deterministic; }
impl box extern "x";
"""
COVERED = """struct e { u8 n; authenticated m { u8 a; u8 b[n]; }
           checksum u8 t[1] covers(m) is sum8; }
"""
SCHEMA = HEAD + COVERED + """
struct s { u8 k; e each[] until ";" max 6; }
when size(e.m) * 2 > 6 || 10 - size(e) < 4
	refuse long "a region of three";
when count(x in s.each: size(x.m) > 2) > 1
	refuse two "two of them";
"""


def _told(n: int) -> bool:
	"""What `long` asks of an `e` whose `b` has `n` bytes."""
	return (1 + n) * 2 > 6 or 10 - (3 + n) < 4


def test_the_rule_is_asked_alike(tmp_path: Path,
		monkeypatch: pytest.MonkeyPatch) -> None:
	monkeypatch.setattr("test_drawn_schemas_are_read_alike.HEAD", "")
	messages = [bytes(one) for one in itertools.product(
		(1, 2, 3), (0, 2, 9), (7, 59), (1, 59), (2, 59))]
	assert _read_alike(SCHEMA, messages, tmp_path) > 100


def test_it_is_what_the_schema_says(tmp_path: Path) -> None:
	schema = tmp_path / "drawn.situ"
	schema.write_text(SCHEMA, encoding="ascii")
	from situc import verify
	from situc.cli import analyse
	source, resolved, _ = analyse(schema)
	module = verify._module(parse_text(SCHEMA, str(schema)), resolved, "drawn")
	for n in range(6):
		data = bytes([n, *range(1 + n)])
		data += bytes([-sum(data[1:]) & 0xFF])
		view = getattr(module, "e").at(
			getattr(module, "Message")(bytearray(data)), 0, len(data))
		said = ""
		try:
			view.validate()
		except Exception as refused:				# noqa: BLE001
			said = str(refused)
		assert bool(said) == _told(n), (n, said)


def test_picolisp_declines_or_agrees(tmp_path: Path) -> None:
	schema = tmp_path / "drawn.situ"
	schema.write_text(SCHEMA, encoding="ascii")
	_reads_as_python(schema, tmp_path)


SEALED = """struct e { u8 n; sealed m(box) { u8 k; u8 b[k]; }
           tag u8 t[2] covers(m); }
when size(e.m) > 3
	refuse r "x";
"""


def test_one_whose_length_is_behind_its_seal_is_refused() -> None:
	schema = parse_text(HEAD + SEALED, "<size>")
	with pytest.raises(SituError, match=r"`size\(e.m\)` cannot be measured"):
		resolve(schema, solve(schema))


def test_a_length_that_asks_it_is_told_what_to_write() -> None:
	schema = parse_text("target buffer;\nendian big;\nstruct q {"
	                    " u8 n; u8 m[n]; u8 c[9 - size(m)]; }\n", "<size>")
	with pytest.raises(SituError) as refused:
		solve(schema)
	said = refused.value.diagnostic.render()
	assert "not the name of a struct" in said and "`n` for `u8 m[n]`" in said
