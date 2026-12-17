"""A run of fixed records as tuples, in one call (26.1550).

Held to the element views, which read one member at a time: every run in the
corpus that has a table, over random messages, and the shapes that have none.
"""
from __future__ import annotations

import importlib
import random
import shutil
import sys
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

from every_schema import ROOT, SCHEMAS, load_schema
from situc.codegen.python import generate
from situc.layout import solve
from situc.parser import parse_text
from situc.resolve import ResolvedSchema, resolve

RECORDS = """target buffer;
endian %s;
enum kind : u16 { a = 1, default = pass, }
struct record {
	u32  first;
	i16  second;
	kind third;
	u8   tag[3];
	reserved u8 [must_be_zero];
	u8   last;
	f32  real;
	i64  wide;
}
struct counted { u32 n; record rows[n]; }
struct rest { u8 lead; record rows[remaining]; }
"""


def _module(resolved: ResolvedSchema, schema: Any, tmp_path: Path
		) -> tuple[ModuleType, ModuleType, str]:
	shutil.copy(ROOT / "runtime" / "python" / "situ_runtime.py", tmp_path)
	text = generate(schema, resolved, "unit").module
	(tmp_path / "unit.py").write_text(text, encoding="utf-8")
	held = {name: sys.modules.pop(name, None)
	        for name in ("situ_runtime", "unit")}
	sys.path.insert(0, str(tmp_path))
	try:
		unit    = importlib.import_module("unit")
		runtime = importlib.import_module("situ_runtime")
		return unit, runtime, text
	finally:
		sys.path.remove(str(tmp_path))
		for name, one in held.items():
			sys.modules.pop(name, None)
			if one is not None:
				sys.modules[name] = one


def _row(element: Any, names: list[str]) -> tuple[Any, ...]:
	got = (getattr(element, name) for name in names)
	return tuple(one if isinstance(one, float) else int(one)
	             if isinstance(one, int) else bytes(one) for one in got)


@pytest.mark.parametrize("order", ["little", "big"])
def test_a_table_is_its_elements(order: str, tmp_path: Path) -> None:
	schema = parse_text(RECORDS % order)
	unit, runtime, _ = _module(resolve(schema, solve(schema)), schema, tmp_path)
	rng  = random.Random(26)
	rows = b"".join(
		bytes(rng.randrange(256) for _ in range(13)) + b"\x3f" * 4
		+ bytes(rng.randrange(256) for _ in range(8)) for _ in range(40))
	names = ["first", "second", "third", "tag", "last", "real", "wide"]
	data  = bytearray((40).to_bytes(4, order) + rows)	# type: ignore[arg-type]
	view  = unit.counted.at(runtime.Message(data), 0, len(data))
	table = view.rows_table()
	assert len(table) == 40 and min(one[1] for one in table) < 0
	assert table == [_row(view.rows(i), names) for i in range(40)]
	# Elsewhere in a message, the last element cut short.
	data = bytearray(b"\xee" * 7 + b"\x01" + rows[:-1])
	view = unit.rest.at(runtime.Message(data), 7, len(data) - 7)
	assert view.rows_table() == table[:-1]
	# A count the frame does not hold.
	data = bytearray((41).to_bytes(4, order) + rows)	# type: ignore[arg-type]
	with pytest.raises(runtime.BoundsError):
		unit.counted.at(runtime.Message(data), 0, len(data)).rows_table()


@pytest.mark.parametrize("member", [
	"u4 x; u4 y;", "u24 x;", "u16 x[2];", "i8 x[2];", "decimal u16 x[4];",
	"inner x;", "u16 x; u32 y [endian = little];", "uvar x;"])
def test_what_struct_cannot_say_has_none(member: str, tmp_path: Path) -> None:
	schema = parse_text(
		"target buffer;\nendian big;\nbit_order msb_first;\n"
		+ ("varint_type uvar { encoding = leb128; max_bits = 32; }\n"
		   if "uvar" in member else "")
		+ "struct inner { u8 a; u8 b; }\nstruct record { " + member
		+ " }\nstruct s { u8 n; record rows[n]; }\n")
	assert "_table(self)" not in generate(
		schema, resolve(schema, solve(schema)), "unit").module


def test_the_corpus_tables_are_its_elements(tmp_path: Path) -> None:
	import re
	asked = 0
	for at, path in enumerate(SCHEMAS):
		schema = load_schema(path)
		text = generate(schema, resolve(schema, solve(schema)), "unit").module
		if "_table(self)" not in text:
			continue
		where = tmp_path / str(at)
		where.mkdir()
		unit, runtime, _ = _module(resolve(schema, solve(schema)), schema, where)
		rng = random.Random(str(path.stem))
		for cls, body in re.findall(
				r"^class (\w+)\(View\):(.*?)(?=^class |\Z)", text, re.S | re.M):
			for run, listed in re.findall(
					r"def (\w+)_table\(self\).*?\n\t\t([\w, \n\t]+)\.\n", body,
					re.S):
				names = [one.strip() for one in listed.split(",")]
				for _ in range(60):
					data = bytearray(rng.choice((0, 0, 1, 2, 5, 255))
					                 for _ in range(rng.randrange(400)))
					try:
						view  = getattr(unit, cls).at(runtime.Message(data), 0,
						                              len(data))
						table = getattr(view, f"{run}_table")()
					except (runtime.SituError, TypeError):
						continue
					rows = [getattr(view, run)(i)
					        for i in range(getattr(view, f"{run}_count"))]
					assert table == [_row(one, names) for one in rows], \
						(path.stem, cls, run)
					asked += bool(rows)
	assert asked > 100, asked
