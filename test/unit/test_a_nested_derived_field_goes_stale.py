"""A write through an outer struct leaves a nested derived field stale
(26.2127).

`out.x.a` is what `in.len` counts. The setter on `out` named a macro nobody
defined in C, and in the others marked nothing, so the message said that it
may be sent. Each marks the bit the nested struct's own recompute clears.
"""

from __future__ import annotations

import importlib
import sys
from pathlib import Path

import pytest

from situc.codegen.c.emit import generate as in_c
from situc.codegen.cpp.emit import generate as in_cpp
from situc.codegen.python.emit import generate as in_python
from situc.codegen.rust.emit import generate as in_rust
from situc.layout import solve
from situc.parser import parse_text
from situc.resolve import resolve

RUNTIME = Path(__file__).resolve().parents[2] / "runtime" / "python"
SCHEMA = """target buffer;
endian big;
struct flat { u16 len; u8 a; u8 b; }
invariant flat.len == size(flat.a);
struct by { u8 z; flat x; u8 n; u8 v[n]; flat y; }
struct two { by one; u8 k; }
"""


def test_each_names_the_nested_structs_bit() -> None:
	parsed   = parse_text(SCHEMA, path="nested.situ")
	resolved = resolve(parsed, solve(parsed))
	header   = in_c(parsed, resolved, "nested").header
	assert header.count("situ_msg_mark_dirty(msg, SITU_FLAT_LEN_STALE);") == 3
	assert "INVARIANT" not in header
	assert in_cpp(parsed, resolved, "nested").header.count(
		"owner.mark_dirty(::situ::flat::dirty_len);") == 2
	assert in_rust(parsed, resolved, "nested").module.count(
		"dirty.mark(FlatMut::DIRTY_LEN);") == 2


def test_a_write_from_outside_is_stale_until_recomputed(tmp_path: Path,
		monkeypatch: pytest.MonkeyPatch) -> None:
	parsed = parse_text(SCHEMA, path="nested_stale.situ")
	(tmp_path / "nested_stale.py").write_text(
		in_python(parsed, resolve(parsed, solve(parsed)), "nested_stale").module,
		encoding="utf-8")
	monkeypatch.syspath_prepend(str(RUNTIME))
	monkeypatch.syspath_prepend(str(tmp_path))
	monkeypatch.delitem(sys.modules, "nested_stale", raising=False)
	made    = importlib.import_module("nested_stale")
	message = made.Message(bytearray(bytes(10)))
	outer   = made.by.at(message, 0, 10)
	assert message.dirty == 0
	outer.set_x_a(message, 7)
	assert message.dirty == made.flat.DIRTY_LEN
	outer.x.recompute_len()
	assert message.dirty == 0
	assert bytes(message.buffer)[:5] == b"\0\0\x01\x07\0"
