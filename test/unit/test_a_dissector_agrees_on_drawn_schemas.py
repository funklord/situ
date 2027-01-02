"""The dissector and the walker, over schemas nobody wrote (26.2078).

`test_the_dissector_agrees_with_the_walker` asks this of what is committed,
and the six readers are asked of what is drawn; the dissector was not. FOUND is
each thing it read wrongly, in small.

`SITU_DRAWN=0:400` draws those seeds instead of the first twelve.
"""

from __future__ import annotations

import random
from pathlib import Path

import pytest

import test_dissector
from situc.cli import analyse
from situc.diagnostics import SituError
from test_dissector import LUA, compare
from test_drawn_schemas_are_read_alike import HEAD, _message, _rules, \
	_schema, _seeds

FOUND = """target buffer;
endian big;
bit_order msb_first;
varint_type leb { encoding = leb128; max_bits = 32; }
/* `at k` of an argument read a byte of the message where one would stand. */
struct placed { u8 n; parameter u8 k [stream]; u8 m[remaining] at k from placed; }
/* A field of bits in front, and every version was as long as the newest. */
struct dated  [version = v] { u8 v; bit a; u7 b; u8 late [since = 2]; }
struct packed [version = v] { u8 v; u8 a; bit b [since = 2]; u7 c [since = 2];
                              u16 d [since = 3]; }
/* A u64 is a variant's size, and the walk went on past 2^63. */
struct sized  { u64 n; variant v[n] switch (n & 1) { case 1: u8 one;
                default: opaque; } u8 z; }
struct beside [version = v] { u8 v; u8 m[2] at 3 from beside; u8 late [since = 2]; }
/* No arm takes most of these, and `z` was read where the variant is. */
struct sign  { u8 g; u8 w; }
struct taken { leb n; sign m; variant v switch (m.w) { case 1: i32 a;
               default: error; } u16 z; }
/* `table.pack` was asked of the struct (26.2079). */
struct table { parameter u8 k [stream]; u8 d[k]; }
struct holds { u8 n; table(k = n) t; u8 z; }
/* A number in `&&` is asked whether it is 0, which Lua calls true. */
struct asked { parameter u8 k [stream]; u8 d[k]; }
struct truth { u8 n; u8 m; asked(k = n && m) a; asked(k = !m || n) b; u8 z; }
/* A length the bytes make negative is none. */
struct signed_run { i32 n [min = 1]; u8 d[n]; }
struct runs  { signed_run a; u8 z; }
/* What says the place is past the frame's end, which is no place. */
struct late_place { u8 n; u8 d[n]; sign m; u8 x[2] at m.w from late_place; }
struct handed [version = v] { u8 v; parameter u8 k [stream]; u8 late [since = 2]; }
struct hands { handed(k = 1) a; handed(k = 2) b; u8 z; }
/* A member of no bytes before the newest (26.2098). */
struct nothing { }
struct behind [version = v] { u8 v; nothing m; u8 late [since = 2]; }
struct s { dated a; packed b; beside c; behind d; u8 z; }
"""


def _compared(text: str, where: Path,
		monkeypatch: pytest.MonkeyPatch) -> int:
	monkeypatch.setattr(test_dissector, "dissect_bytes", _message)
	schema = where / "drawn.situ"
	schema.write_text(text, encoding="ascii")
	said = compare(schema)
	assert said.differ == (), "\\n  ".join(said.differ)
	return said.compared


@pytest.mark.skipif(LUA is None, reason="no Lua")
def test_what_was_found_is_read(tmp_path: Path,
		monkeypatch: pytest.MonkeyPatch) -> None:
	assert _compared(FOUND, tmp_path, monkeypatch) > 80


@pytest.mark.skipif(LUA is None, reason="no Lua")
@pytest.mark.parametrize("seed", _seeds() if len(_seeds()) != 40 else range(12))
def test_what_is_drawn_is_read(seed: int, tmp_path: Path,
		monkeypatch: pytest.MonkeyPatch) -> None:
	choose = random.Random(seed)
	text   = _schema(choose)
	schema = tmp_path / "asked.situ"
	schema.write_text(HEAD + text, encoding="ascii")
	try:
		analyse(schema)
		text = _rules(text, choose)
		schema.write_text(HEAD + text, encoding="ascii")
		analyse(schema)
	except SituError:
		pytest.skip("not a schema: most of what is drawn says so by name")
	_compared(HEAD + text, tmp_path, monkeypatch)
