"""`invariant s.len == size(s.body)` over a member the data sizes (26.897).

The corpus's one invariant sums scalars, so `size` only ever folded to a number
and no backend had been asked for a run-time extent there. Rust named
`body_extent` on its `Mut`, which has none, and did not compile.

And an invariant was only ever written. `validate` passed a `len` contradicting
the body, which is fuzznet's report: a length prefix could not be tied to a
nested object's size. It is a refusal now, which is what brings it to all four
and both walkers.
"""

from __future__ import annotations

from pathlib import Path

import pytest

import fourway
from situc import ast, wire
from situc.diagnostics import SituError
from situc.layout import solve
from situc.parser import parse_text
from situc.resolve import resolve
from situc.unparse import unparse

SCHEMA = """target buffer;
endian big;
struct rec { u8 k; u8 v[k]; }
struct s { u16 len; rec body; u8 z; }
invariant s.len == size(s.body);
"""


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs all four toolchains")
def test_the_four_build_and_recompute_alike(tmp_path: Path) -> None:
	source = tmp_path / "unit.situ"
	source.write_text(SCHEMA, encoding="ascii")
	command = fourway.build(tmp_path, source)
	assert len(command) == 4
	packet = bytes([0, 3, 2, 9, 9, 7])
	given = {name: fourway.answers(argv, packet, tmp_path)
	         for name, argv in command.items()}
	assert len(set(given.values())) == 1, given


GOOD  = bytes([0, 3, 2, 9, 9, 7])
LYING = bytes([0, 9, 2, 9, 9, 7])


def test_an_invariant_implies_a_refusal() -> None:
	schema = parse_text(SCHEMA, path="s.situ")
	refused = [one for one in schema.whens()
	           if one.severity is ast.Severity.REFUSE]
	assert [one.name for one in refused] == ["s_len_contradicted"]


def test_the_refusal_is_in_the_signature() -> None:
	schema = parse_text(SCHEMA, path="s.situ")
	said = wire.render(schema, resolve(schema, solve(schema)), "s.situ")
	assert "s_len_contradicted" in said


def test_the_unparser_writes_only_what_the_author_did() -> None:
	once = unparse(parse_text(SCHEMA, path="s.situ"))
	assert "invariant s.len" in once
	assert "contradicted" not in once


def test_an_invariant_no_reader_can_evaluate_implies_nothing() -> None:
	"""16.1: no recompute and no setter, so there is nothing to refuse over."""
	text = SCHEMA.replace("size(s.body)", "offset(s.z)")
	assert parse_text(text, path="s.situ").whens() == []


@pytest.mark.parametrize("call", ["offset(s.z)", "count(s.body)"])
def test_a_when_cannot_ask_what_no_reader_evaluates(call: str) -> None:
	text = SCHEMA.replace("invariant s.len == size(s.body);",
	                      f'when s.len != {call} refuse bad "no";')
	with pytest.raises(SituError) as caught:
		parse_text(text, path="s.situ")
	assert "cannot be read in a `when`" in caught.value.diagnostic.render()


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs all four toolchains")
@pytest.mark.parametrize("text", [
	SCHEMA,
	SCHEMA.replace("invariant s.len == size(s.body);",
	               'when s.len != size(s.body) refuse bad "no";'),
], ids=["invariant", "when"])
def test_the_four_refuse_a_contradicted_length(tmp_path: Path, text: str) -> None:
	source = tmp_path / "unit.situ"
	source.write_text(text, encoding="ascii")
	command = fourway.build(tmp_path, source)
	said = {}
	for packet in (GOOD, LYING):
		given = {name: fourway.answers(argv, packet, tmp_path)
		         for name, argv in command.items()}
		assert len(set(given.values())) == 1, given
		said[packet] = given["c"].split("-- s", 1)[1]
	assert "validate 0" in said[GOOD]
	assert "validate 0" not in said[LYING]


@pytest.mark.parametrize("statement, said", [
	('when s != 0 refuse bad "no";', "a `when` reads its members"),
	("invariant s.len == offset(s);", "an invariant derives from its fields"),
	("invariant s.len == s;", "an invariant derives from its fields"),
	("invariant s.len == size(s) + s;", "an invariant derives from its fields"),
], ids=["when-bare", "invariant-offset", "invariant-bare", "invariant-both"])
def test_a_struct_s_own_name_is_refused_where_a_member_is_read(
		statement: str, said: str) -> None:
	"""A path with no member stepped through nothing: `s` in a `when`
	reached all four backends as a name none defines, and they raised
	`UnknownName`; `invariant s.len == s` was taken and maintained nothing.
	`size(s)` in a `when` measures the struct since 26.981."""
	text = SCHEMA.replace("invariant s.len == size(s.body);", statement)
	with pytest.raises(SituError) as caught:
		parse_text(text, path="s.situ")
	assert said in caught.value.diagnostic.render()


#: A length over the whole message, with the message in which it is right.
WHOLE = {
	"fixed": ("struct s { u16 len; u32 b; u8 t; }", bytes(7)),
	"run and the rest": (
		"struct s { u8 k; u16 len; u8 n; u8 opts[n]; u8 rest[remaining]; }",
		bytes([1, 0, 0, 2]) + b"abrest"),
	"variant": (
		"struct s { u16 len; u8 k; variant v switch (k) "
		"{ case 1: u8 a; case 2: u32 b; default: u8 c[remaining]; } }",
		bytes([0, 0, 2, 9, 9, 9, 9])),
	"delimited": ('struct s { u16 len; u8 name[] until "\0"; }',
	              b"\0\0abc\0"),
	"nested": ("struct r { u8 k; u8 v[k]; }\nstruct s { u16 len; r a; r b; }",
	           bytes([0, 0, 1, 7, 2, 8, 8])),
}


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs all four toolchains")
@pytest.mark.parametrize("shape", WHOLE)
def test_a_length_may_count_the_whole_struct(
		tmp_path: Path, shape: str) -> None:
	"""`size(s)`, as IPv4's and UDP's lengths are (26.2124): checked and
	recomputed alike by the four."""
	struct, packet = WHOLE[shape]
	at = struct.index("struct s")
	at = 1 if struct[at:].startswith("struct s { u8") else 0
	source = tmp_path / "unit.situ"
	source.write_text("target buffer;\nendian big;\n" + struct
	                  + "\ninvariant s.len == size(s);\n", encoding="ascii")
	command = fourway.build(tmp_path, source)
	assert len(command) == 4
	right = packet[:at] + len(packet).to_bytes(2, "big") + packet[at + 2:]
	for given, holds in ((right, True), (packet, False)):
		said = {name: fourway.answers(argv, given, tmp_path)
		        for name, argv in command.items()}
		assert len(set(said.values())) == 1, said
		assert ("validate 0" in said["c"].split("-- s", 1)[1]) is holds


def test_what_a_whole_length_recomputes(
		monkeypatch: pytest.MonkeyPatch) -> None:
	"""The generated Python, run: what was wrong is right afterwards."""
	from situc.codegen.python import emit

	struct, packet = WHOLE["run and the rest"]
	text = f"target buffer;\nendian big;\n{struct}\ninvariant s.len == size(s);\n"
	schema = parse_text(text, path="unit.situ")
	generated = emit.generate(schema, resolve(schema, solve(schema)), "unit")
	held: dict[str, object] = {"__name__": "unit"}
	monkeypatch.syspath_prepend(
		str(Path(__file__).resolve().parents[2] / "runtime" / "python"))
	exec(compile(generated.module, "unit.py", "exec"), held)
	buffer = bytearray(packet)
	view = held["s"].at(held["Message"](buffer), 0, len(buffer))	# type: ignore[attr-defined, operator]
	view.recompute_len()
	view.validate()
	assert view.len == len(packet)


def test_only_what_changes_the_length_is_covered_by_it() -> None:
	"""Writing `k` cannot change how long this is, and writing `n` can."""
	struct, _ = WHOLE["run and the rest"]
	schema = parse_text(f"target buffer;\nendian big;\n{struct}\n"
	                    "invariant s.len == size(s);\n", path="unit.situ")
	held = {entry.placement.name: entry.placement.covered_by
	        for entry in resolve(schema, solve(schema)).structs["s"].entries}
	assert held["k"] == ()
	assert held["n"] == held["opts"] == held["rest"] == ("invariant len",)


def test_a_length_that_sizes_the_struct_is_not_its_size() -> None:
	text = ("target buffer;\nendian big;\nstruct s { u16 len [min = 2]; u8 body[len - 2]; }\n"
	        "invariant s.len == size(s);\n")
	with pytest.raises(SituError) as caught:
		solve(parse_text(text, path="unit.situ"))
	assert "it says how long `s` is" in caught.value.diagnostic.render()
