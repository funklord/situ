"""The elements of an `indexed` region are where its table says (26.1915).

The dissector laid them one after another from the table's first byte, so a
SQLite page's cells were read out of its pointers and what follows a table of
fixed-size elements stood a table's width off, against every other reader.
"""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from situc.cli import analyse
from situc.dissector import generate
from situc.parser import parse
from test_a_dissector_holds_a_value_to_its_check import (
	TEXT2PCAP, TSHARK, shown_by_tshark)
from test_dissector import LUA, read_back, read_back_experts
from test_walker_c import packed_text, python_verdict, shape_named_text

ROOT = Path(__file__).resolve().parents[2]

pytestmark = pytest.mark.skipif(LUA is None, reason="needs lua")

SCHEMA = """target buffer;
endian big;
struct e { u8 q; u8 w; }
struct v { u8 n; u8 d[n]; }
struct a { parameter u8 k [stream]; u8 d[k]; }
struct two { u8 k; indexed(offset_type = u8, count = 2) { e m[]; } u8 z; }
struct var { u8 k; indexed(offset_type = u16, count = k + 1) { v m[]; } u8 z; }
struct top { u8 k; indexed(offset_type = u8, count = k, base = message) { e m[]; } u8 z; }
struct sub { u16 h; top t; }
struct mid { u8 h; two t; u8 y; }
struct own { u8 k; u8 heap; indexed(offset_type = u8, count = k, base = heap) { e m[]; } u8 z; }
struct arg { u8 k; indexed(offset_type = u8, count = k) { a(k = k) m[]; } u8 z; }
"""

#: Struct, message, the rows from the table on, by hand.
SAID = (
	("two", "0903020708 09", [("two.m", 1, 2, "0302"), ("e.q", 4, 1, "8"),
	                          ("e.w", 5, 1, "9"), ("e.q", 3, 1, "7"),
	                          ("e.w", 4, 1, "8"), ("two.z", 3, 1, "7")]),
	("var", "01 0007 0004 02aabb 00", [
		("var.m", 1, 4, "00070004"), ("v.n", 8, 1, "0"), ("v.d", 9, 0, ""),
		("v.n", 5, 1, "2"), ("v.d", 6, 2, "aabb"), ("var.z", 5, 1, "2")]),
	("top", "02 03 00 0708", [("top.m", 1, 2, "0300"), ("e.q", 3, 1, "7"),
	                          ("e.w", 4, 1, "8"), ("e.q", 0, 1, "2"),
	                          ("e.w", 1, 1, "3"), ("top.z", 3, 1, "7")]),
	# From the message's first byte, wherever the struct is.
	("sub", "0506 01 00 07", [("top.k", 2, 1, "1"), ("top.m", 3, 1, "00"),
	                          ("e.q", 0, 1, "5"), ("e.w", 1, 1, "6"),
	                          ("top.z", 4, 1, "7")]),
	# What follows a struct with a table stands behind the table.
	("mid", "05 02 03 00 070809", [
		("mid.h", 0, 1, "5"), ("two.k", 1, 1, "2"),
		("two.m", 2, 2, "0300"), ("e.q", 5, 1, "8"), ("e.w", 6, 1, "9"),
		("e.q", 2, 1, "3"), ("e.w", 3, 1, "0"),
		("two.z", 4, 1, "7"), ("mid.y", 5, 1, "8")]),
	("own", "01 05 02 0708", [("own.m", 2, 1, "02"), ("e.q", 3, 1, "7"),
	                          ("e.w", 4, 1, "8"), ("own.z", 3, 1, "7")]),
	("arg", "02 02 03 070809", [("arg.m", 1, 2, "0203"),
	                            ("a.d", 3, 2, "0708"), ("a.d", 4, 2, "0809"),
	                            ("arg.z", 3, 1, "7")]),
)


def _written(tmp_path: Path, schema: Path) -> Path:
	source, resolved, _ = analyse(schema)
	made = tmp_path / f"{schema.stem}.lua"
	made.write_text(generate(parse(source), resolved, schema.stem),
	                encoding="utf-8")
	return made


@pytest.fixture(scope="module")
def tables(tmp_path_factory: pytest.TempPathFactory) -> Path:
	where  = tmp_path_factory.mktemp("tables")
	schema = where / "tables.situ"
	schema.write_text(SCHEMA, encoding="ascii")
	return _written(where, schema)


@pytest.mark.parametrize("struct, message, rows", SAID,
                         ids=[one[0] for one in SAID])
def test_an_element_is_where_its_entry_says(struct: str, message: str,
		rows: list[tuple[str, int, int, str]], tables: Path) -> None:
	raw = bytes.fromhex(message)
	assert read_back(tables, struct, raw)[1][-len(rows):] == rows
	assert not read_back_experts(tables, struct, raw)
	# No walker is handed an argument from outside, and a struct holding a
	# table ends with the table where another holds it.
	if struct not in ("arg", "mid"):
		assert python_verdict(packed_text(SCHEMA), raw,
		                      shape_named_text(SCHEMA, struct)) == "0"


#: A table cut short, and entries that lead past the message: refused by
#: `validate` in every reader.
CUT = (("own", "03 05 00 00 03"), ("top", "02 03 09 0708"),
       ("var", "01 0007 00ff 02aabb 00"), ("two", "09 09 ff 07 08"))


@pytest.mark.parametrize("struct, message", CUT)
def test_what_is_not_in_the_message_is_malformed(struct: str, message: str,
		tables: Path) -> None:
	raw  = bytes.fromhex(message)
	said = read_back_experts(tables, struct, raw)
	assert f"{struct}.m_fits_frame" in {one[0] for one in said}
	blob = packed_text(SCHEMA)
	assert python_verdict(blob, raw, shape_named_text(SCHEMA, struct)) == "1"


def test_a_page_sqlite_wrote_is_read(tmp_path: Path) -> None:
	"""Rows written out of order, and one deleted, so that the cells stand in
	neither the table's order nor one after another."""
	made = sqlite3.connect(tmp_path / "a.db")
	made.execute("pragma page_size = 512")
	made.execute("create table t(a, b)")
	made.executemany("insert into t(rowid, a, b) values (?, ?, ?)",
	                 [(3, "three", 33), (500, "five hundred", 5),
	                  (70000, "seventy", 7), (2, "two", 2)])
	made.execute("delete from t where rowid = 500")
	made.commit()
	made.close()
	page = (tmp_path / "a.db").read_bytes()[512:1024]
	lua  = _written(tmp_path, ROOT / "example" / "sqlite" / "sqlite.situ")
	rows = read_back(lua, "btree_leaf_page", page)[1]
	assert [row[3] for row in rows if row[0].endswith(".rowid")] \
		== ["2", "3", "70000"]
	held = [bytes.fromhex(row[3]) for row in rows
	        if row[0].endswith(".payload")]
	assert [word in one for word, one in zip((b"two", b"three", b"seventy"),
	                                         held)] == [True] * 3


@pytest.mark.skipif(TSHARK is None or TEXT2PCAP is None,
                    reason="needs tshark and text2pcap")
def test_tshark_finds_no_fault_in_what_is_whole(tmp_path: Path) -> None:
	cases = [(struct, message, None) for struct, message, _ in SAID
	         if struct != "arg"]
	said, _ = shown_by_tshark(tmp_path, SCHEMA,
	                          [*cases, *((*one, None) for one in CUT)])
	assert said[:len(cases)] == [set()] * len(cases)
	assert all(f"situ.{struct}.m_fits_frame" in one
	           for (struct, _), one in zip(CUT, said[len(cases):]))
