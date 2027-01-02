"""What a struct held in another leaves stale is a bit of its own (26.2133).

A message has one dirty word. Each struct counted its tags and derived fields
from bit 0, so a tag of a struct reached through a view of its own and its
holder's were one bit: finalizing the holder's said that the message may be
sent with the other still to be computed.
"""

from __future__ import annotations

import importlib
import re
import sys
from pathlib import Path

import pytest

from situc.codegen.c.emit import generate as in_c
from situc.codegen.cpp.emit import generate as in_cpp
from situc.codegen.python.emit import generate as in_python
from situc.codegen.rust.emit import generate as in_rust
from situc.diagnostics import SituError
from situc.layout import solve
from situc.parser import parse_text
from situc.resolve import ResolvedSchema, resolve
from situc.traverse import dirty_mask, obligations

RUNTIME = Path(__file__).resolve().parents[2] / "runtime" / "python"
SCHEMA = """target buffer;
endian big;
struct leaf { authenticated m { u8 a; } tag u8[2] covers(m); }
struct grown { u8 n; authenticated m { u8 a; } tag u8[2] covers(m); u8 b[n]; }
struct ahead { u8 x; authenticated p { u8 q; } checksum u8 first[2] covers(p);
	leaf one; leaf two; }
struct length { u16 size; grown one; u8 rest[remaining]; }
invariant length.size == size(length);
struct listed { authenticated p { u8 q; } tag u8[2] covers(p); u8 n; grown list[n]; }
struct chosen { u8 k; authenticated p { u8 q; } tag u8[2] covers(p);
	variant v switch (k) { case 0: u8 none; default: listed some; } }
"""
#: What a tag of a held struct is where its holder names it is the bit that
#: struct's own view marks, for the first of them.
BITS = {
	"leaf": {"tag": 0}, "grown": {"tag": 0},
	"ahead": {"first": 1, "one.tag": 0, "two.tag": 2},
	"length": {"one.tag": 0, "size": 1},
	"listed": {"tag": 1, "list[].tag": 0},
	"chosen": {"tag": 2, "v.some.tag": 1, "v.some.list[].tag": 0},
}


def _resolved(text: str) -> ResolvedSchema:
	parsed = parse_text(text, path="bits.situ")
	return resolve(parsed, solve(parsed))


def test_no_bit_of_a_struct_held_is_its_holders() -> None:
	parsed = parse_text(SCHEMA, path="bits.situ")
	held   = {name: obligations(parsed, struct) for name, struct
	          in resolve(parsed, solve(parsed)).structs.items()}
	assert {name: {one.local: one.bit for one in found}
	        for name, found in held.items()} == BITS


def test_every_language_has_those_bits_and_their_mask() -> None:
	parsed   = parse_text(SCHEMA, path="bits.situ")
	resolved = resolve(parsed, solve(parsed))
	masks    = [dirty_mask(obligations(parsed, resolved.structs[name]))
	            for name in BITS]
	for text, said in (
			(in_c(parsed, resolved, "bits").header, r"_DIRTY_MASK (0x\w+)u"),
			(in_cpp(parsed, resolved, "bits").header, r"dirty_mask = (0x\w+)u;"),
			(in_rust(parsed, resolved, "bits").module,
			 r"DIRTY_MASK: u32 = (0x\w+);"),
			(in_python(parsed, resolved, "bits").module,
			 r"DIRTY_MASK = (0x\w+)")):
		found = [int(one, 16) for one in re.findall(said, text)]
		assert sorted(set(found)) == sorted(set(masks)), said


def test_the_holders_recompute_leaves_the_tag_inside_stale(
		tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
	parsed = parse_text(SCHEMA, path="bits.situ")
	(tmp_path / "one_bit.py").write_text(
		in_python(parsed, resolve(parsed, solve(parsed)), "one_bit").module,
		encoding="utf-8")
	monkeypatch.syspath_prepend(str(RUNTIME))
	monkeypatch.syspath_prepend(str(tmp_path))
	monkeypatch.delitem(sys.modules, "one_bit", raising=False)
	made    = importlib.import_module("one_bit")
	message = made.Message(bytearray(bytes(8)))
	outer   = made.length.at(message, 0, 8)
	inner   = outer.one
	inner.set_a(message, 7)
	outer.recompute_size()
	assert message.dirty != 0 and inner.tag_is_dirty()
	inner.tag_finalize()
	assert message.dirty == 0


def test_more_than_the_word_holds_is_refused() -> None:
	members = "".join(f"authenticated m{at} {{ u8 a{at}; }}"
	                  f" checksum u8 c{at}[2] covers(m{at});\n"
	                  for at in range(33))
	head = "target buffer;\nendian big;\nstruct s {\n"
	_resolved(head + members.split("authenticated m32")[0] + "}\n")
	with pytest.raises(SituError, match="33 tags and derived fields"):
		_resolved(head + members + "}\n")
