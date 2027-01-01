"""`row r[] until ";" max 6`: the run ends within six bytes, `;` and all (26.2048).

`max` bounds the scan of `u8 name[] until " " max 16`, and a run of structs
took it and was as long as it liked, in all six readers, while the map and
`SITU_X_SIZE_MAX` said six.
"""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest

import fourway
from situc.cli import analyse
from situc.dissector import generate
from situc.parser import parse_text
from test_drawn_schemas_are_read_alike import _read_alike
from test_walker_c import image_for, python_verdict

HEAD = "target buffer;\nendian big;\n"
TEXT = """struct row { u8 k; u8 j; }
struct text { u8 n; u8 b[n]; }
struct tree [depth = 8] { u8 k; variant v switch (k) { case 1: tree t; default: none z; } }
struct none { }
struct rows { u8 x; row r[] until ";" max 6; u8 t; }
struct texts { u8 x; text r[] until ";" max 6; u8 t; }
struct open { u8 x; row r[] until ";" | end max 6; }
struct arm { u8 x; variant v switch (x) { case 1: row r[] until ";" max 6;
	default: u8 z; } u8 t; }
struct last { u8 x; variant v switch (x) { case 1: text r[] until ";" max 6;
	default: u8 z; } }
struct small { u8 n [max = 3]; u8 b[n]; }
struct smalls { u8 x; small r[] until ";" | end max 6; }
struct trees { u8 x; tree r[] until "," max 6; u8 t; }
"""

#: Struct, message, verdict.
MESSAGES = [
	("rows",  "01010101013b09", "0"),		# five, `;` and all
	("rows",  "010101010101013b09", "2"),		# the seventh byte is the `;`
	("rows",  "013b09", "0"),
	("rows",  "01010101010101010101013b09", "2"),
	("texts", "01026161016101613b09", "2"),
	("texts", "01026161013b3b09", "0"),
	("texts", "010361616100003b09", "2"),
	("open",  "010101010101013b", "0"),		# six and a byte of no one's
	("open",  "01010101010101", "0"),
	("open",  "010101010101010101", "0"),
	("arm",   "01010101013b09", "0"),
	("arm",   "010101010101013b09", "2"),
	("last",  "01026161013b3b", "0"),
	("last",  "010361616100003b", "2"),
	# The element past the cap is not the run's, and is not asked of.
	("smalls", "01026161020000090909", "0"),
	("smalls", "010261610909", "0"),
	("trees", "0101002c09", "0"),
	("trees", "01010000022c09", "0"),
	("trees", "0101000101002c09", "0"),
	("trees", "01010100010101002c09", "2"),
]


@pytest.mark.parametrize(("struct", "message", "verdict"), MESSAGES)
def test_the_run_ends_within_its_cap(struct: str, message: str, verdict: str,
		tmp_path: Path) -> None:
	schema = tmp_path / "cap.situ"
	schema.write_text(HEAD + TEXT, encoding="ascii")
	names = [one.name for one in parse_text(HEAD + TEXT).structs()]
	assert python_verdict(image_for(schema), bytes.fromhex(message),
	                      names.index(struct)) == verdict


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs gcc, g++ and rustc")
def test_the_six_readers_end_it_alike(tmp_path: Path) -> None:
	messages = [bytes.fromhex(one) for _, one, _ in MESSAGES]
	assert _read_alike(TEXT, [*messages, *(one[:-1] for one in messages)],
	                   tmp_path) > 200


@pytest.mark.skipif(shutil.which("lua") is None and shutil.which("lua5.4") is None,
                    reason="no lua")
def test_the_dissector_ends_it_there(tmp_path: Path) -> None:
	from test_dissector import _read_all

	schema = tmp_path / "cap.situ"
	schema.write_text(HEAD + TEXT, encoding="ascii")
	_, resolved, _ = analyse(schema)
	lua = tmp_path / "cap.lua"
	lua.write_text(generate(parse_text(HEAD + TEXT), resolved, "cap"),
	               encoding="ascii")
	for struct, message, verdict in MESSAGES:
		_, _, experts = _read_all(lua, struct, bytes.fromhex(message))
		assert bool(experts) == (verdict != "0"), (struct, message, experts)


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs gcc, g++ and rustc")
def test_a_cursor_ends_it_there_too(tmp_path: Path) -> None:
	"""`_next` resumes at a record, and measured the six bytes from it
	(26.2073)."""
	import test_a_cursor_walks_a_run_as_its_index_does as cursors

	schema = tmp_path / "cursor.situ"
	schema.write_text(HEAD + TEXT, encoding="ascii")
	cursors.VARINT_RUNS[str(schema)] = 0
	for asked in (cursors.test_c_next_answers_as_at_does,
	              cursors.test_cpp_next_answers_as_at_does,
	              cursors.test_rust_next_answers_as_at_does,
	              cursors.test_python_next_answers_as_at_does):
		where = tmp_path / asked.__name__
		where.mkdir()
		asked(str(schema), where)
