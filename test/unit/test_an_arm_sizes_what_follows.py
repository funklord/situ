"""`u8 body[opt.len]`: a member of an earlier variant's arm, read in a size, a
count, a place and an argument (26.1896).

It is 0 where another arm is chosen, or none, or the frame does not hold it.
What the four languages and both walkers make of whole and cut messages is
held by `test_small_shapes_read_alike.py` and by the drawn schemas; here is
what is taken and what is refused, and the readers those two do not ask.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

import test_dissector					# noqa: E402
import test_the_picolisp_reader_agrees_with_python as picolisp	# noqa: E402
from situc import pack as packer				# noqa: E402
from situc.cli import main				# noqa: E402
from situc.codegen.picolisp import generate			# noqa: E402
from situc.diagnostics import SituError			# noqa: E402
from situc.dissector import generate as dissector		# noqa: E402
from situc.layout import solve				# noqa: E402
from situc.parser import parse_text			# noqa: E402
from situc.resolve import ResolvedSchema, resolve		# noqa: E402
from situc.traverse import invalidating_members		# noqa: E402
from situc.unparse import unparse		# noqa: E402
from situc.wire import render				# noqa: E402

HEAD = ("target buffer;\nendian big;\nbit_order msb_first;\nstruct nil { }\n"
        "struct head { u8 a; u16 len; u3 hi; u5 lo; }\n"
        "struct vary { u8 n; u8 b[n]; }\n"
        "struct late { u8 l; u8 b[l]; u8 n; }\n"
        "struct given { parameter u8 k [stream]; u8 n; u8 b[k]; }\n")

#: A number and a struct in arms, and each place one is read.
ARMS = """\
struct s {
	u8 told;
	u8 n;
	u8 beside;
	variant opt switch (told & 1) { case 1: u16 len; default: nil none; }
	variant ext switch (n) { case 0: head h; default: u8 one; }
	u8 a[opt.len];
	head rows[ext.h.lo & 1];
	u8 b[ext.one + ext.h.hi] at ext.h.len;
}
"""


def _resolved(body: str) -> ResolvedSchema:
	schema = parse_text(HEAD + body)
	return resolve(schema, solve(schema))


def _refusal(body: str) -> str:
	with pytest.raises(SituError) as caught:
		_resolved(body)
	return caught.value.diagnostic.render()


def test_a_size_is_bounded_by_the_member_and_nothing() -> None:
	"""0 among it, whatever a rule says of the field: what an arm not chosen
	reads."""
	layout = _resolved(
		"struct s { u8 f; variant v switch (f) { case 1: u8 l [min = 2,"
		" max = 9]; default: nil no; } u8 a[v.l]; }").structs["s"].layout
	held = next(one for one in layout.placements if one.name == "a")
	assert (held.size_bits, held.size_max_bits) == (0, 72)


def test_it_is_written_as_it_was_read() -> None:
	"""With no index to be seen, in a schema and in what a peer compares."""
	schema = parse_text(HEAD + ARMS)
	source = unparse(schema)
	assert "u8 a[opt.len];" in source and "at ext.h.len;" in source
	assert unparse(parse_text(source)) == source
	said = render(schema, resolve(schema, solve(schema)), "unit")
	assert "sized-by=opt.len" in said and "at=ext.h.len" in said


CHOSEN = "variant v switch (f) { case 1: %s; default: nil no; }"


@pytest.mark.parametrize(("arm", "read", "why"), [
	("vary x", "v.x.b", "`vary.b`, which is not one number"),
	("late x", "v.x.n", "`late.n`, which is not at one place"),
	("given(k = f) x", "v.x.k", "`given.k`, which is handed to it"),
	("u8 x[2]", "v.x", "reads `v.x`, which is not one number"),
	("head x", "v.x", "name a field of it"),
	("head x", "v.x.zz", "`head.zz`, which `head` does not have"),
	("u8 x", "v.x.y", "a member of `v.x`, which is a number"),
	("f32 x", "v.x", "which is not an integer"),
	("decimal u32 x[4]", "v.x", "which is a number in text"),
	("u8 x", "v[0].x", "a member of an arm is `v.member`"),
	("i8 x", "v.x", "may be negative"),
	("u8 x", "v.zz", "`v.zz` is not in scope here"),
	("u8 x", "v", "`v` is not in scope here"),
])
def test_what_an_arm_does_not_say_is_refused_by_name(
		arm: str, read: str, why: str) -> None:
	assert why in _refusal(f"struct s {{ u8 f; {CHOSEN % arm} u8 b[{read}]; }}")


CODED = ("codec twice { expansion = ratio_exact(2, 1); granularity = byte;"
         " seekable = linear; invertible; deterministic; }"
         ' impl twice extern "my_twice"; ')


@pytest.mark.parametrize(("body", "why"), [
	(f"struct s {{ u8 f; u8 b[v.x]; {CHOSEN % 'u8 x'} }}",
	 "an arm of `v`, which is not declared before it in this struct"),
	("struct s { u8 f; variant v switch (f) { case 1: u8 x;"
	 " default: u8 y[v.x]; } }",
	 "an arm of `v`, which is not declared before it in this struct"),
	(f"struct t {{ u8 f; {CHOSEN % 'u8 x'} }} struct s {{ t t; u8 b[t.v.z]; }}",
	 "`t.v.z` is not in scope here"),
	(f"struct s {{ u8 f; {CHOSEN % 'u8 x'} variant w switch (v.x > 0)"
	 " { case 1: u8 y; default: nil q; } }",
	 "`struct t { parameter u16 n [stream];"),
	(f"{CODED}struct s {{ u8 f; coded a(twice) {{ {CHOSEN % 'u8 x'}"
	 " u8 b[v.x]; } }", "which is inside a sealed or coded region"),
	(f"{CODED}struct s {{ u8 f; coded a(twice) {{ {CHOSEN % 'u8 x'} }}"
	 " u8 b[v.x]; }", "which is inside a sealed or coded region"),
	("struct s [version = f] { u8 f; head v [since = 2];"
	 " u8 b[v.a] [since = 2]; }", "not in every version"),
	("struct s [version = f] { u8 f; variant v switch (f) { case 1: nil no;"
	 " default: u8 x [since = 2]; } u8 b[v.x] [since = 2]; }",
	 "which only some versions of the message have"),
	("endian native; struct s { u8 f; variant v switch (f) { case 1: u16 x;"
	 " default: nil no; } u8 b[v.x]; }",
	 "whose byte order the schema does not say"),
])
def test_a_variant_out_of_reach_is_refused_by_name(body: str, why: str) -> None:
	assert why in _refusal(body)


def test_writing_what_an_arm_says_moves_what_it_sizes() -> None:
	"""What chooses the arm, and a field of a struct that is one, through
	that struct's setter (12.3). A number in an arm has no setter."""
	moves = invalidating_members(_resolved(ARMS).structs)
	assert {"told", "n"} <= moves["s"]
	assert moves["head"] == {"len", "hi", "lo"}
	assert "beside" not in moves["s"]


def test_an_image_carries_it_whole() -> None:
	schema = parse_text(HEAD + ARMS)
	image, coverage = packer.pack(schema, resolve(schema, solve(schema)),
	                              metadata=True)
	assert not coverage.unencodable


@pytest.mark.parametrize("target", ["c", "cpp", "rust", "python", "picolisp"])
def test_no_reader_shows_the_index_it_is_read_by(
		target: str, tmp_path: Path) -> None:
	"""Its comments and messages name `opt.len`, which is what one wrote."""
	schema = tmp_path / "unit.situ"
	schema.write_text(HEAD + ARMS, encoding="ascii")
	assert main(["build", "--target", target, str(schema),
	             "--out", str(tmp_path)]) == 0
	made = "".join(one.read_text() for one in tmp_path.iterdir()
	               if one.name.startswith("unit.") and one != schema)
	assert made and "opt[0]" not in made and "ext[0]" not in made


def test_picolisp_reads_what_python_reads(tmp_path: Path) -> None:
	if picolisp.PIL is None:
		pytest.skip("no PicoLisp")
	told   = (HEAD + "struct s { u8 told; variant opt switch (told & 1)"
	          " { case 1: head h; default: nil none; } u8 a[opt.h.lo];"
	          " u8 b[2] at opt.h.len; }")
	schema = tmp_path / "unit.situ"
	schema.write_text(told, encoding="ascii")
	picolisp._reads_as_python(schema, tmp_path)
	parsed = parse_text(told)
	text   = generate(parsed, resolve(parsed, solve(parsed)), "unit").text
	for member in ("a", "b"):
		assert f"(de situ_s_{member}" in text, member


@pytest.mark.skipif(test_dissector.LUA is None, reason="no Lua interpreter")
def test_the_dissector_places_what_the_walker_does(tmp_path: Path) -> None:
	schema = tmp_path / "unit.situ"
	schema.write_text(HEAD + ARMS, encoding="ascii")
	said = test_dissector.compare(schema)
	assert said.compared and not said.differ, said
	assert "situ_element(" in dissector(
		parse_text(HEAD + ARMS), _resolved(ARMS), "unit")
	assert "ext[0]" not in dissector(
		parse_text(HEAD + ARMS), _resolved(ARMS), "unit")
