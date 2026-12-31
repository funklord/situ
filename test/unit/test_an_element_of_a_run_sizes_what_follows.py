"""`u8 a[lens[k]]`, `u8 b[n] at table[k].offset`: one element of a run read by
its index, in a size, a count, a place and an argument (26.1895).

Of the 195 specs of Kaitai's library 50 lose members for want of it. What the
four languages and both walkers make of whole and cut messages is held by
`test_small_shapes_read_alike.py` and by the drawn schemas; here is what is
taken and what is refused, and the readers those two do not ask.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

import test_dissector					# noqa: E402
import test_the_picolisp_reader_agrees_with_python as picolisp	# noqa: E402
from situc import ast, pack as packer				# noqa: E402
from situc.codegen.picolisp import generate			# noqa: E402
from situc.diagnostics import SituError			# noqa: E402
from situc.dissector import generate as dissector		# noqa: E402
from situc.layout import solve				# noqa: E402
from situc.parser import parse_text			# noqa: E402
from situc.resolve import ResolvedSchema, resolve		# noqa: E402
from situc.traverse import invalidating_members		# noqa: E402
from situc.unparse import expr_to_source			# noqa: E402

HEAD = "target buffer;\nendian big;\nbit_order msb_first;\n"

#: A table, a run of numbers, and each place an element is read.
TABLE = """\
struct point { i8 a; u3 hi; u5 lo; }
struct entry { u16 offset; point p; u16 length; }
struct child { parameter u8 k [stream]; u8 held[k]; }
struct s {
	u8 which;
	u8 n;
	u16 lens[4];
	entry table[n];
	u8 a[lens[which]];
	entry rows[table[0].p.lo & 1];
	child(k = table[which].p.hi) one;
	u8 wide[max(table[1].p.a, 0)];
	u8 b[table[lens[3]].length] at table[which].offset;
}
"""


def _resolved(body: str) -> ResolvedSchema:
	schema = parse_text(HEAD + body)
	return resolve(schema, solve(schema))


def _refusal(body: str) -> str:
	with pytest.raises(SituError) as caught:
		_resolved(body)
	return caught.value.diagnostic.render()


def test_a_size_is_bounded_by_what_the_element_holds() -> None:
	"""0 among it, whatever a rule says of the field: what an index past the
	run reads."""
	layout = _resolved(
		"struct e { u8 l [min = 2, max = 9]; }"
		" struct s { u8 k; e t[2]; u8 a[t[k].l]; }").structs["s"].layout
	held = next(one for one in layout.placements if one.name == "a")
	assert (held.size_bits, held.size_max_bits) == (0, 72)


def test_it_is_written_as_it_was_read() -> None:
	written = "table[lens[(k + 1)]].p.a"
	schema  = parse_text(HEAD + TABLE.replace("lens[which]", written)
	                     .replace("u8 which;", "u8 which; u8 k;"))
	held = next(one for struct in schema.structs() if struct.name == "s"
	            for one in struct.members if getattr(one, "name", "") == "a")
	assert isinstance(held, ast.Field) and held.array is not None
	assert held.array.size is not None
	assert expr_to_source(held.array.size) == "table[lens[k + 1]].p.a"


@pytest.mark.parametrize(("body", "why"), [
	("struct s { u8 l[2]; u8 x[l[2]]; }", "`l` has no element `2`"),
	("struct s { u8 l[2]; u8 x[l[-1]]; }", "`l` has no element `-1`"),
	("struct s { u8 x[l[0]]; u8 l[2]; }", "not a run declared before it"),
	("struct s { u8 l; u8 x[l[0]]; }", "`l`, which is not a run"),
	("struct s { u8 l[2]; u8 x[l[k]]; u8 k; }", "`k` is not in scope here"),
	("struct s { u8 l[2]; u8 x[l[0].n]; }", "a `u8` has no members"),
	("struct e { u8 a; } struct s { e t[2]; u8 x[t[0]]; }",
	 "name a field of it"),
	("struct e { u8 a; } struct s { e t[2]; u8 x[t[0].b]; }",
	 "`e.b`, which `e` does not have"),
	("struct e { u8 a; u8 b[a]; } struct s { e t[2]; u8 x[t[0].a]; }",
	 "is not of the same size as the next"),
	("struct e { u8 a[2]; } struct s { e t[2]; u8 x[t[0].a]; }",
	 "which is not one number"),
	("struct e { f32 a; } struct s { e t[2]; u8 x[t[0].a]; }",
	 "which is not an integer"),
	("struct i { parameter u8 k [stream]; u8 a; }"
	 " struct e { i(k = 3) p; } struct s { e t[2]; u8 x[t[0].p.a]; }",
	 "which is handed arguments"),
	("struct h { u8 l[2]; } struct s { u8 y[x.l[0]]; h x; }",
	 "`x`, which is not declared before it in this struct"),
	("struct h { u8 l[2]; } struct s { u8 x; u8 y[x.l[0]]; }",
	 "a member of `x`, which is no struct"),
	("struct h { u8 l[2]; } struct s { h x[2]; u8 y[x.l[0]]; }",
	 "a run of `x`, which is a run itself"),
	("struct h { u8 l[2]; } struct s { u8 k; h x at k; u8 y[x.l[0]]; }",
	 "`x` is placed by `at`"),
	("struct h { u8 l[2]; } struct s [version = v] { u8 v; h x [since = 2];"
	 " u8 y[x.l[0]] [since = 2]; }",
	 "of a member that is not in every version"),
	("struct h { parameter u8 k [stream]; u8 l[2]; }"
	 " struct s { h(k = 1) x; u8 y[x.l[0]]; }",
	 "a run of `x`, whose struct is handed arguments"),
	("struct h { u8 l[2]; } struct s { h x; u8 y[x.l[2]]; }",
	 "`l` has no element `2`"),
	('struct s { u8 l[] until ";"; u8 x[l[0]]; }', "found by walking it"),
	("struct e { u8 a; } struct s { e t[] while (a != 0); u8 x[t[0].a]; }",
	 "found by walking it"),
	("struct s { u8 l[remaining / 2]; u8 x[l[0]]; }", "counted by what is left of the frame"),
	("varint_type v { encoding = leb128; max_bits = 32; }"
	 " struct s { v l[2]; u8 x[l[0]]; }", "of differing widths"),
	("struct s { decimal u32 l[4]; u8 x[l[0]]; }",
	 "count the digits of one number"),
	("struct s { u4 l[2]; u8 x[l[0]]; }", "not whole bytes"),
	("struct s [version = v] { u8 v; u8 l[2] [since = 2];"
	 " u8 x[l[0]] [since = 2]; }", "not in every version"),
	("struct s { u8 k; u8 l[2] at k; u8 x[l[0]]; }",
	 "`l` is placed by `at`"),
	("endian native; struct s { u16 l[2]; u8 x[l[0]]; }",
	 "whose byte order the schema does not say"),
	("struct s { i8 l[2]; u8 x[l[0]]; }", "may be negative"),
	("struct s { u8 l[2]; u8 x [max = l[0]]; }",
	 "`[max]` reads `l[0]`, which no reader compares against"),
	("struct s { u8 l[2]; u8 b; }\nwhen s.b > s.l[1] refuse over \"o\";",
	 "`s` has no field `l[1]`"),
	("struct s { u8 l[2]; variant v switch (l[0]) { default: opaque; } }",
	 "`l[0]` is not readable before variant `v`"),
])
def test_what_it_cannot_multiply_to_is_refused_by_name(
		body: str, why: str) -> None:
	assert why in _refusal(body)


def test_an_index_out_of_range_may_be_refused() -> None:
	"""The value is 0 there; a schema that wants the message refused says so."""
	_resolved("struct s { u8 k; u8 n; u16 lens[n]; u8 x[lens[k]]; }\n"
	          'when s.k >= s.n refuse no_such_length "no such length";')


def test_writing_what_an_element_says_moves_what_it_sizes() -> None:
	"""The run, its index and the field, each through the struct that has a
	setter for it (12.3)."""
	moves = invalidating_members(_resolved(TABLE).structs)
	assert {"which", "n", "lens", "table"} <= moves["s"]
	assert {"offset", "length", "p.a", "p.hi", "p.lo"} <= moves["entry"]
	assert moves["point"] == {"a", "hi", "lo"}
	untouched = invalidating_members(_resolved(
		"struct e { u8 a; u8 b; } struct s { e t[2]; u8 x[t[0].a]; }").structs)
	assert untouched["e"] == {"a"}


def test_writing_in_a_struct_held_moves_what_it_sizes() -> None:
	"""What the read goes through has its setter in the struct it is in."""
	moves = invalidating_members(_resolved(
		"struct e { u8 a; u8 b; } struct h { u8 n; e t[n]; u8 l[2]; }"
		" struct s { h x; u8 y[x.t[x.l[1]].a]; u8 z; }").structs)
	assert moves["e"] == {"a"}
	assert {"n", "l"} <= moves["h"]


def test_a_walker_that_does_not_know_it_says_so() -> None:
	"""One opcode more and no other change to an image: one that reads no
	element is the image it was."""
	schema = parse_text(HEAD + TABLE)
	image, coverage = packer.pack(schema, resolve(schema, solve(schema)),
	                              metadata=True)
	assert not coverage.unencodable
	assert packer.Op.ELEMENT == 0x29
	assert packer.Op.ELEMENT_IN == 0x2B


def test_picolisp_reads_what_python_reads(tmp_path: Path) -> None:
	if picolisp.PIL is None:
		pytest.skip("no PicoLisp")
	# It hands on a field and nothing worked out, an element neither, and
	# says so by name of what follows.
	told   = HEAD + TABLE.replace("	child(k = table[which].p.hi) one;\n", "")
	schema = tmp_path / "unit.situ"
	schema.write_text(told, encoding="ascii")
	picolisp._reads_as_python(schema, tmp_path)
	parsed = parse_text(told)
	text   = generate(parsed, resolve(parsed, solve(parsed)), "unit").text
	for member in ("a", "rows", "wide", "b"):
		assert f"(de situ_s_{member}" in text, member


@pytest.mark.skipif(test_dissector.LUA is None, reason="no Lua interpreter")
def test_the_dissector_places_what_the_walker_does(tmp_path: Path) -> None:
	schema = tmp_path / "unit.situ"
	schema.write_text(HEAD + TABLE, encoding="ascii")
	said = test_dissector.compare(schema)
	assert said.compared and not said.differ, said
	assert "situ_element(" in dissector(
		parse_text(HEAD + TABLE), _resolved(TABLE), "unit")


HELD = """struct e { u8 a; u8 len; }
struct h { u8 k; e t[2]; u8 l[2]; }
struct s { u8 c; h m; u8 b[m.t[m.k].len]; u8 d[m.l[1]]; u8 z; }
struct far { u8 c; u8 pad[c]; h m; u8 b[m.t[1].len]; }
"""


@pytest.mark.skipif(test_dissector.LUA is None, reason="no Lua interpreter")
def test_the_dissector_reads_through_a_struct_it_has_placed(
		tmp_path: Path) -> None:
	"""At a place the schema states, and at one the message decides."""
	schema = parse_text(HEAD + HELD)
	script = tmp_path / "unit.lua"
	script.write_text(dissector(schema, resolve(schema, solve(schema)), "unit"),
	                  encoding="ascii")
	# k = 1, so `b` is two bytes at 8; `d` one, by the second of `l`.
	rows = test_dissector.read_back(
		script, "s", bytes.fromhex("00" "01" "0903" "0902" "0701"
		                           "b1b2" "d1" "55"))[1]
	assert [row[1:3] for row in rows
	        if row[0].endswith((".b", ".d", ".z"))] == [(8, 2), (10, 1), (11, 1)]
	rows = test_dissector.read_back(
		script, "far", bytes.fromhex("01" "aa" "00" "0903" "0902" "0701"
		                             "b1b2"))[1]
	assert [row[1:3] for row in rows if row[0].endswith(".b")] == [(9, 2)]
