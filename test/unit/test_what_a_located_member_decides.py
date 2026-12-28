"""What may be read of a member placed by `at`, and what takes `remaining`.

Three schemas `situc map` took and no language compiled, found by importing
Kaitai's formats (26.1800, 26.1801), and more by changing one line of an
example at a time (26.1812-26.1815).
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

import fourway						# noqa: E402
from situc.codegen.c import generate as generate_c	# noqa: E402
from situc.diagnostics import SituError			# noqa: E402
from situc.layout import solve				# noqa: E402
from situc.parser import parse_text			# noqa: E402
from situc.resolve import ResolvedSchema, resolve	# noqa: E402
from situc.traverse import frameable			# noqa: E402

PREAMBLE = ("target buffer;\nendian little;\nstruct absent { }\n"
            'struct held { u8 s[] until "\\x00"; }\n')


def _resolved(body: str) -> ResolvedSchema:
	schema = parse_text(PREAMBLE + body)
	return resolve(schema, solve(schema))


def _refused(body: str) -> str:
	with pytest.raises(SituError) as caught:
		_resolved(body)
	return caught.value.diagnostic.render()


@pytest.mark.parametrize("tail", ["", " u8 e;"])
def test_a_variant_does_not_choose_by_a_located_member(tail: str) -> None:
	said = _refused("struct r { u8 k; u8 n at 2; variant v switch (n) "
	                "{ case 0: absent no; default: u8 x; }" + tail + " }")
	assert "`n` is read here, and `n` is placed by `at`" in said
	assert "a variant's choice" in said


def test_a_located_run_does_not_end_at_a_delimiter() -> None:
	said = _refused('struct r { u8 k; u8 s[] until "\\x00" at k; }')
	assert "`s` is placed by `at` and ends at a delimiter" in said
	assert "then `held s at ...;`" in said


def test_what_the_refusal_says_to_write_is_read_by_all(tmp_path: Path) -> None:
	schema = tmp_path / "unit.situ"
	schema.write_text(PREAMBLE + "struct r { u8 k; held s at k; }\n",
	                  encoding="ascii")
	command = fourway.build(tmp_path, schema)
	for message, verdict in ((b"\x02\xffab\x00", 0), (b"\x02\xffab", 2)):
		for name, argv in command.items():
			said = fourway.answers(argv, message, tmp_path).splitlines()
			got  = [line for line in said if line.startswith("validate")]
			assert f"validate {verdict}" in got[-1:], (name, message, said)


def test_a_struct_handed_what_is_left_has_no_frame(tmp_path: Path) -> None:
	"""`required` asks a prefix, and a prefix does not know what is left. C
	answered from what had arrived, so one byte of two was a whole message;
	Rust and Python raised `UnknownName` for `remaining`."""
	body = ("struct opt { parameter u64 p [stream]; variant v switch (p) "
	        "{ case 0: absent no; default: u8 x; } }\n"
	        "struct r { u8 k; opt(p = remaining > 0) z; }\n")
	held = _resolved(body)
	assert not frameable(held.structs, held.structs["r"])
	assert "situ_r_required(" not in generate_c(
		parse_text(PREAMBLE + body), held, "unit").header
	schema = tmp_path / "unit.situ"
	schema.write_text(PREAMBLE + body, encoding="ascii")
	command = fourway.build(tmp_path, schema)
	said = {name: fourway.answers(argv, b"\x01\x07", tmp_path)
	        for name, argv in command.items()}
	assert len(set(said.values())) == 1, said


def test_what_is_left_of_a_stated_size_is_known(tmp_path: Path) -> None:
	"""Inside a variant that states its bytes, `remaining` is of those."""
	body = ("struct opt { parameter u64 p [stream]; variant v switch (p) "
	        "{ case 0: absent no; default: u8 x; } }\n"
	        "struct r { u8 k; u8 n; variant w[n] switch (k) "
	        "{ case 1: opt(p = remaining > 0) z; default: opaque; } u8 e; }\n")
	held = _resolved(body)
	assert frameable(held.structs, held.structs["r"])
	schema = tmp_path / "unit.situ"
	schema.write_text(PREAMBLE + body, encoding="ascii")
	command = fourway.build(tmp_path, schema)
	for message in (b"\x01\x01\x07\x09", b"\x01\x00\x09", b"\x01\x01\x07",
	                b"\x02\x02\x07\x08\x09"):
		said = {name: fourway.answers(argv, message, tmp_path)
		        for name, argv in command.items()}
		assert len(set(said.values())) == 1, said


def test_a_wide_bound_is_told_the_rule_that_says_it() -> None:
	body = "struct r { u64 k; u64 v [max = k]; }\n"
	with pytest.raises(SituError) as caught:
		generate_c(parse_text(PREAMBLE + body), _resolved(body), "unit")
	assert "`when r.v > r.k refuse NAME" in caught.value.diagnostic.render()
	rule = 'struct r { u64 k; u64 v; }\nwhen r.v > r.k refuse over "over";\n'
	generate_c(parse_text(PREAMBLE + rule), _resolved(rule), "unit")


ENUM   = "enum kind : u8 { one = 1, default = error }\n"
VARINT = "varint_type uleb { encoding = leb128; max_bits = 32; }\n"


@pytest.mark.parametrize("member, why", [
	("uleb s at k", "is a varint"),
	("uleb s[k] at 1", "is a varint"),
	("kind s[2] at 1", "is a run of an enum"),
	("decimal u16 s[3] at 1", "is a number in digits"),
])
def test_a_located_member_no_language_built(member: str, why: str) -> None:
	said = _refused(ENUM + VARINT + f"struct r {{ u8 k; {member}; }}")
	assert f"`s` is placed by `at` and {why}" in said


@pytest.mark.parametrize("member", ["u8 o[2]", "u8 o[k]", "held o"])
@pytest.mark.parametrize("reader, place", [
	("u8 d at o", "`at`"), ("u8 d [min = o]", "`[min]`"),
	("u8 d [must_eq = o]", "`[must_eq]`"),
])
def test_what_is_read_as_a_number_is_one(member: str, reader: str,
		place: str) -> None:
	said = _refused(f"struct r {{ u8 k; {member}; {reader}; }}")
	assert f"{place} reads `o`, which is not one number" in said


def test_a_rule_reads_numbers_of_its_frame() -> None:
	rule = "\nwhen r.o == r.k refuse same \"the same\";"
	assert "`r.o` is a struct, and a `when` reads numbers" in _refused(
		"struct r { u8 k; held o; }" + rule)
	for member in ("u8 o at 1", "u8 o[2] at 1"):
		assert "`o` is placed by `at`" in _refused(
			f"struct r {{ u8 k; {member}; }}" + rule)


@pytest.mark.parametrize("body, why", [
	("half list[2];", "cannot be a run"),
	("half list[remaining];", "cannot be a run"),
	("half one;", "cannot be a member"),		# 26.1867
	("half one at 1;", "cannot be placed by `at`"),
	("u4 one at 1;", "cannot be placed by `at`"),
])
def test_what_is_stepped_over_is_whole_bytes(body: str, why: str) -> None:
	said = _refused("bit_order lsb_first;\nstruct half { u4 k; }\n"
	                f"struct r {{ u8 k; {body} }}")
	assert f"is not a whole number of bytes, so it {why}" in said


INET = ("codec inet { kernel = ones_complement(width = 16); }\n"
        "impl inet derived;\nstruct pair { u8 a; u16 id at 1; }\n")

#: What stands in a covered region, and how many bytes the region then is
#: over `MESSAGE`: none of them the located member's.
COVERED = {
	"u8 k; u16 id at 1; checksum u8 c[2] covers(w) is inet [self_as = 0];"
	" u8 b;": 4,
	"u8 k; checksum u8 c[2] covers(w) is inet [self_as = 0]; u8 n; u8 e[n];"
	" u8 b[n] at 1;": 6,
	"u8 k; checksum u8 c[2] covers(w) is inet [self_as = 0]; pair p;": 4,
	"u8 k; checksum u8 c[2] covers(w) is inet [self_as = 0]; pair p at 1;"
	" u8 b;": 4,
}
MESSAGE = b"\x01\x00\x00\x02\x05\x06\x07"


def _answers(tmp_path: Path, body: str, message: bytes) -> dict[str, str]:
	schema = tmp_path / "unit.situ"
	schema.write_text(PREAMBLE + body + "\n", encoding="ascii")
	return {name: fourway.answers(argv, message, tmp_path)
	        for name, argv in fourway.build(tmp_path, schema).items()}


@pytest.mark.parametrize("held", COVERED)
def test_a_tag_covers_its_region_and_not_what_is_elsewhere(held: str,
		tmp_path: Path) -> None:
	"""C did not compile, and the map had the tag cover the located member."""
	resolved = _resolved(INET + f"struct r {{ authenticated w {{ {held} }} }}")
	for entry in resolved.structs["r"].entries:
		if entry.placement.located is not None:
			assert entry.placement.covered_by == ()
	for name, said in _answers(tmp_path, INET + "struct r { authenticated w "
	                           f"{{ {held} }} }}", MESSAGE).items():
		assert f"c.covered 0+{COVERED[held]}\n" in said, (name, said)


@pytest.mark.parametrize("covers", ["message", "before"])
def test_a_located_member_has_no_covered_setter(covers: str,
		tmp_path: Path) -> None:
	own = " [self_as = 0]" if covers == "message" else ""
	said = _answers(tmp_path, INET + "struct r { u8 k; pair l; pair z at 1; "
	                f"u8 b; checksum u8 c[2] covers({covers}) is inet{own}; }}",
	                MESSAGE)
	assert len(set(said.values())) == 1, said
	assert "k <- 239 dirty=1" in said["c"]


#: Each is a cycle closed by `at`: the second struct is as long as its own
#: bytes, and one of them is fixed in size.
CYCLES = [
	"struct t [depth = 4] { u8 n; s kids[n]; }\n"
	"struct s [depth = 4] { t inner at 5; u8 m; u8 q[m]; }",
	"struct t [depth = 4] { u8 n; s kids[n]; }\n"
	"struct s [depth = 4] { u8 q; t inner at 5; }",
	"struct t [depth = 4] { u8 n; variant v switch (n) "
	"{ case 1: s deeper; default: absent no; } }\n"
	"struct s [depth = 4] { t inner at 5; u8 m; u8 q[m]; }",
]


@pytest.mark.parametrize("cycle", CYCLES)
def test_a_cycle_closed_by_at_measures_its_own_bytes(cycle: str,
		tmp_path: Path) -> None:
	"""What is placed elsewhere was added to the struct's length, by a
	function C and C++ do not have (26.1813)."""
	# One `s`: a count of one and nine; its `t`, five on, holds none.
	said = _answers(tmp_path, cycle, b"\x01\x01\x09\x00\x00\x00\x00\x00")
	assert len(set(said.values())) == 1, said
	outer = said["c"].partition("n 1\n")[2]
	assert "validate 0" in outer, said["c"]


def test_a_covered_write_past_the_frame_marks_nothing(tmp_path: Path) -> None:
	"""Rust said the tag was stale of a write that did not happen (26.1816)."""
	said = _answers(tmp_path, INET + "struct two { u16 a; }\n"
	                "struct r { authenticated w { u8 k; checksum u8 c[2] "
	                "covers(w) is inet [self_as = 0]; variant b switch (k) "
	                "{ case 1: two x; default: u8 y[remaining]; } } }",
	                b"\x02\x01\x03")
	for name, one in said.items():
		assert "b_x_a <- 52719 dirty=0" in one, (name, one)


@pytest.mark.parametrize("reader", [
	"u8 d[x.id];", "u8 d at x.id;", "u8 d [max = x.id];",
	"variant v switch (x.id) { case 1: u8 c; default: absent no; }",
	"takes(n = x.id) s;", "pair l[] while (id == 1) max 3;",
])
def test_nor_is_one_read_inside_a_nested_struct(reader: str) -> None:
	said = _refused("struct pair { u8 a; u8 id at 1; }\n"
	                "struct takes { parameter u8 n [stream]; u8 b[n]; }\n"
	                f"struct r {{ u8 k; pair x; {reader} }}")
	assert "`id` is placed by `at`" in said


def test_nor_through_an_arm_by_a_rule() -> None:
	said = _refused("struct pair { u8 a; u8 id at 1; }\nstruct r { u8 k; "
	                "variant v switch (k) { case 1: pair x; default: "
	                "absent no; } }\nwhen r.v.x.id == r.k refuse w \"w\";")
	assert "`w` reads `r.v.x.id`, and `id` is placed by `at`" in said


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs all four toolchains")
@pytest.mark.parametrize("arms, short", [
	("case 1: two far at n; default: u8 z;", 1),
	("case 1: two far at n; default: error;", 3),
	("case 1: two far at n; case 9: u16 z; default: error;", 1),
])
def test_a_variant_starts_at_an_arm_that_stands_in_it(tmp_path: Path,
		arms: str, short: int) -> None:
	"""Behind a run C took the first arm's start for the variant's, and one
	placed by `at` has none it could name: the source did not compile
	(26.1825)."""
	body = ("struct two { u8 a; u8 b; }\nstruct r { u8 n; u8 d[n]; u8 m; "
	        "variant w switch (m) { " + arms + " } }")
	for message, verdict in ((b"\x01\x07\x01\x05", 0), (b"\x01\x07\x09", short)):
		for name, said in _answers(tmp_path, body, message).items():
			section = said.split("-- r\n")[1].split("\n-- ")[0]
			assert f"validate {verdict}" in section, (name, section)


@pytest.mark.parametrize("member", ["two g", "u8 d", "u8 d[2]"])
def test_an_offset_is_not_read_of_a_run_s_element(member: str) -> None:
	"""Each element has an `a`; the build stopped on it (26.1827)."""
	said = _refused("struct two { u8 a; u8 b; }\n"
	                f"struct r {{ two f[2]; {member} at f.a; }}")
	assert "`at` reads `f.a`, which is not one number" in said
	assert "`f` is declared as more than one value" in said
