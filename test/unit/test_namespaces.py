"""Namespaces, and the C identifier collisions they exist to prevent.

Two features that answer the same question from opposite ends. A namespace lets
two types share a name on purpose; the collision check refuses two that share a
generated identifier by accident. Neither has an opinion about how a schema
spells its names -- that is the author's business (section 25) -- and the tests
below are written in a mix of conventions to keep it that way.
"""

from __future__ import annotations

import pytest

from every_schema import ROOT
from situc import ast
from situc.codegen.c import generate
from situc.diagnostics import SituError
from situc.dump import dump
from situc.layout import solve
from situc.invariant import paths_in
from situc.namespaces import namespace_of, qualify, unqualify
from situc.parser import parse_text
from situc.resolve import resolve
from situc.unparse import unparse

PREAMBLE = "endian big;\n"

TWO_HEADERS = """namespace outer {
	enum kind : u8 { hello = 1, data = 2, }

	struct header {
		u8   version [must_eq = 1];
		kind type;
		u16  length;
	}
}

namespace inner {
	struct header {
		u32 seq;
	}
}

struct packet {
	outer::header out;
	inner::header in;
}
"""


def build(body: str, prefix: str = "situ") -> str:
	schema   = parse_text(PREAMBLE + body)
	resolved = resolve(schema, solve(schema))
	return generate(schema, resolved, "unit", prefix).header


def paths(body: str) -> set[str]:
	schema   = parse_text(PREAMBLE + body)
	resolved = resolve(schema, solve(schema))
	return {entry.placement.path
	        for struct in resolved.structs.values()
	        for entry in struct.entries}


def refusal(body: str) -> str:
	with pytest.raises(SituError) as caught:
		build(body)
	return caught.value.diagnostic.render()


# -- namespaces -------------------------------------------------------------


def test_two_types_may_share_a_name() -> None:
	"""The whole reason the feature exists."""
	held = paths(TWO_HEADERS)
	assert "outer::header.length" in held
	assert "inner::header.seq" in held


def test_an_unqualified_name_resolves_in_its_own_namespace() -> None:
	"""`kind type;` inside `outer` means `outer::kind`, with no fallback.

	No fallback is the point: a schema that silently reached a `kind` from
	somewhere else would produce a layout that looks right and is not.
	"""
	held = paths(TWO_HEADERS)
	assert "outer::header.type" in held

	rendered = refusal("""namespace a { struct s { u8 x; } }
	struct t { kind k; }
	""")
	assert "unknown type `kind`" in rendered


def test_the_fallback_the_documents_forbid_and_the_code_allows() -> None:
	"""Decision 0012 and `namespaces.py` both state a rule the code does not
	implement, and the test above says it checks it and does not.

	0012: "**Unqualified names resolve in the current namespace and nowhere
	else.** No fallback to the enclosing file. A fallback is a guess, and a
	schema that silently picked the wrong `header` would produce a layout
	that looks right and is not." The module docstring says the same.

	`_flatten_one` says otherwise in one line --
	`qualify(namespace.name, name) if name in declared else name` -- so a
	name the namespace does not declare keeps its file-wide meaning. An
	unqualified `H` inside `namespace a` binds to a top-level `H`.

	**The test above was written for this and asks the other direction.**
	`test_an_unqualified_name_resolves_in_its_own_namespace` says "No
	fallback is the point", then checks that a struct *outside* every
	namespace cannot see a type *inside* one -- which is a different rule,
	correctly refused, and true whatever the fallback does. 26.198's shape:
	the assertion that would have caught it is the one nobody wrote.

	**Neither side is obviously right, which is why this pins the
	disagreement rather than either half of it.** The code is safe today: a
	local name wins, so the "wrong `header`" 0012 warns about is not picked
	while both exist. What the fallback does cost is later --- adding an
	`a::H` re-binds an existing unqualified `H` inside `a` and changes the
	layout with no edit to the struct that reads it. And the fallback is
	load-bearing in a way 0012 does not discuss: `name_of` rewrites *every*
	name, so `u8 body[n]` reads a sibling field through the same `else name`
	branch, and refusing it wholesale would refuse every length expression.

	Delete this and give the rule an ordinary test once the holder has
	settled which of the two moves (26.227).
	"""
	held = paths("""struct outsider { u16 a; u16 b; }
	namespace a {
		struct m { outsider o; u8 t; }
	}
	""")

	# The code: an unqualified name inside `a` reached the enclosing file.
	assert "a::m.o" in held

	# The documents: both say it should not have. Whitespace is normalised
	# because both wrap the sentence, and 0012 breaks it between "No" and
	# "fallback" -- a line break is not a difference of opinion.
	for path in (ROOT / "doc" / "decision" / "0012-namespaces.md",
	             ROOT / "situc" / "namespaces.py"):
		text = " ".join(path.read_text(encoding="utf-8").lower().split())
		assert "no fallback to the enclosing file" in text, path.name


def test_a_qualified_name_reaches_across_namespaces() -> None:
	assert "packet.out.version" in paths(TWO_HEADERS)


def test_namespaces_flatten_into_the_generated_names() -> None:
	header = build(TWO_HEADERS)

	assert "situ_outer_header_length_get" in header
	assert "situ_inner_header_seq_get" in header
	assert "typedef enum situ_outer_kind {" in header
	assert "#define SITU_OUTER_HEADER_SIZE_FIXED" in header

	# No separator survives into code. Comments keep it on purpose: they quote
	# the schema, and the schema is where the name has two parts.
	for line in header.splitlines():
		stripped = line.strip()
		if stripped.startswith(("/*", "*", "//")):
			continue
		assert "::" not in line, line


def test_the_prefix_stacks_outside_the_namespace() -> None:
	"""It is called a prefix, so it prefixes rather than replaces.

	A downstream integrator vendoring two copies of a schema wants to tell them
	apart while keeping the author's structure intact.
	"""
	header = build(TWO_HEADERS, prefix="vendor")

	assert "vendor_outer_header_length_get" in header
	assert "vendor_inner_header_seq_get" in header


def test_an_empty_prefix_leaves_the_file_owning_the_whole_name() -> None:
	header = build(TWO_HEADERS, prefix="")
	assert "outer_header_length_get" in header


def test_namespaced_schemas_round_trip() -> None:
	"""The blocks are reconstructed from the qualified names."""
	first = parse_text(PREAMBLE + TWO_HEADERS)
	again = parse_text(unparse(first))
	assert dump(again) == dump(first)

	rendered = unparse(first)
	assert "namespace outer {" in rendered
	assert "\tstruct header {" in rendered
	# Inside the block the qualification comes back off.
	assert "\t\tkind type;" in rendered


def test_nesting_is_refused_and_names_its_phase() -> None:
	rendered = refusal("""namespace a {
		namespace b { struct s { u8 x; } }
	}
	""")
	assert "a nested `namespace` is not yet implemented" in rendered
	assert "one level is supported" in rendered


def test_a_nested_qualified_name_is_refused_the_same_way() -> None:
	"""Both halves of the restriction say the same thing."""
	rendered = refusal("namespace a { struct s { u8 x; } }\n"
	                   "struct t { a::b::c x; }\n")
	assert "a nested qualified name is not yet implemented" in rendered


def test_an_empty_namespace_is_refused() -> None:
	rendered = refusal("namespace a { require size(b) == 1; }\nstruct b { u8 x; }")
	assert "declares no types" in rendered
	assert "keep two types of the same name apart" in rendered


def test_requirements_inside_a_namespace_see_its_names() -> None:
	schema   = parse_text(PREAMBLE + "namespace a { struct s { u16 x; }\n"
	                                 "require size(s) == 2; }")
	resolved = resolve(schema, solve(schema))
	from situc import requirements

	assert requirements.discharge(schema, resolved)[0].satisfied


def test_qualify_and_namespace_of_are_inverses() -> None:
	assert namespace_of(qualify("a", "b")) == "a"
	assert namespace_of("plain") == ""


# -- collisions -------------------------------------------------------------


def test_two_paths_flattening_to_one_identifier_are_refused() -> None:
	"""What used to surface as a redefinition error in generated code.

	The C compiler would name a function nobody wrote and point at no schema at
	all, which is the diagnostic quality section 17 exists to rule out.
	"""
	rendered = refusal("struct A_b { u8 c; }\nstruct A { u8 b_c; }\n")

	assert "generate the same C identifier" in rendered
	assert "`A.b_c`" in rendered and "`A_b.c`" in rendered
	assert "situ_A_b_c" in rendered
	assert "rename either one, or put them in separate namespaces" in rendered


def test_a_type_can_collide_with_a_region() -> None:
	"""The gate types of section 14.3 widened the type namespace.

	`enum a_b` and the sealed region `b` of struct `a` both reach `situ_a_b`,
	and neither is obviously wrong to write.
	"""
	rendered = refusal("""codec aead {
		length_preserving; seekable = linear; granularity = byte;
		authenticated; invertible; deterministic;
	}
	enum a_b : u8 { one = 1, }
	struct a {
		sealed b(aead) { u8 inner; }
		tag u8[16];
	}
	""")
	assert "enum `a_b`" in rendered
	assert "generate the same C identifier" in rendered


def test_a_namespace_resolves_a_collision() -> None:
	"""Which is what the remedy in the diagnostic suggests."""
	header = build("""namespace one { struct A_b { u8 c; } }
	namespace two { struct A { u8 b_c; } }
	""")
	assert "situ_one_A_b_c_get" in header
	assert "situ_two_A_b_c_get" in header


def test_names_differing_only_in_case_warn_rather_than_fail() -> None:
	"""Legal C, and a real hazard in the macro namespace.

	Which convention a schema uses is the author's business, so this is said
	out loud and not enforced.
	"""
	schema   = parse_text(PREAMBLE + "struct Reading { u8 a; }\n"
	                                 "struct reading { u8 b; }\n")
	resolved = resolve(schema, solve(schema))
	generated = generate(schema, resolved, "unit")

	assert len(generated.warnings) == 1
	rendered = generated.warnings[0].render()
	assert "differ only in case" in rendered
	assert "macro names are uppercased" in rendered
	assert "SITU_READING" in rendered


def test_a_schema_mixing_conventions_is_accepted() -> None:
	"""snake_case and PascalCase in one file, and nothing to say about it."""
	schema   = parse_text(PREAMBLE + "struct wire_header { u8 a; }\n"
	                                 "struct PayloadRecord { u8 b; }\n")
	resolved = resolve(schema, solve(schema))
	generated = generate(schema, resolved, "unit")

	assert generated.warnings == []
	assert "situ_wire_header_a_get" in generated.header
	assert "situ_PayloadRecord_b_get" in generated.header


# -- an invariant inside a namespace -----------------------------------------


NAMESPACED_INVARIANT = """namespace wire {
	struct s {
		u16 total;
		u8  body[4];
	}

	invariant s.total == size(s.body);
}
"""


def test_an_invariant_inside_a_namespace_is_qualified() -> None:
	"""It was not, and the construct could not be written at all.

	`rewrite` had no case for an invariant, so it fell through to the
	directive case and came out untouched: flattening renamed the struct to
	`wire::s` and left the invariant naming `s`, which `check_invariants`
	then refused with "unknown struct". A hard error on a valid schema rather
	than a wrong answer, which is the better half of the bug.
	"""
	schema = parse_text(PREAMBLE + NAMESPACED_INVARIANT)
	invariant = schema.invariants()[0]

	assert schema.structs()[0].name == "wire::s"
	assert invariant.derived == "wire::s.total"
	assert paths_in(invariant.expr) == ["wire::s.body"]


def test_only_the_head_of_the_path_is_qualified() -> None:
	"""`s` is the name being scoped; `total` is a field of what it resolves
	to, and a namespace has nothing to say about it."""
	invariant = parse_text(PREAMBLE + NAMESPACED_INVARIANT).invariants()[0]

	assert invariant.derived.endswith(".total")
	assert "wire::total" not in invariant.derived


def test_a_namespaced_invariant_reaches_the_backend() -> None:
	"""Qualifying is not the point; being maintained is.

	`invariant.derived` matches the struct by name, so an unqualified
	invariant beside a qualified struct would have selected nothing even if
	the front end had let it through -- the field would have kept its setter
	and nothing would have recomputed.
	"""
	schema    = parse_text(PREAMBLE + NAMESPACED_INVARIANT)
	resolved  = resolve(schema, solve(schema))
	generated = generate(schema, resolved, "unit")

	assert "situ_wire_s_total_recompute" in generated.header
	assert "wire::s.total == size(wire::s.body)" in generated.header


def test_unqualifying_an_invariant_is_the_same_walk_backwards() -> None:
	"""The unparser reverses `rewrite` with a different `name_of`, so a case
	added for one direction arrives in the other by construction."""
	invariant = parse_text(PREAMBLE + NAMESPACED_INVARIANT).invariants()[0]

	back = unqualify(invariant, "wire")

	assert isinstance(back, ast.Invariant)
	assert back.derived == "s.total"
	assert paths_in(back.expr) == ["s.body"]


#: Each works at top level and did not inside a `namespace`, because
#: `_rewrite_member` descended into some of a member's name-bearing fields
#: and not the rest (26.549). The control is last: an array size has always
#: been rewritten, so the namespace machinery itself was never at fault.
ACROSS_A_NAMESPACE = {
	"a sub-byte checksum":
		"struct s { authenticated r { u8 z; }\n"
		" checksum u5 crc covers(r); }\n",
	"`is codec`":
		"codec crc32 { expansion = +4; systematic;\n"
		"  kernel = polynomial(width = 32, poly = 0x04C11DB7); }\n"
		"impl crc32 derived;\n"
		"struct s { authenticated r { u8 z; }\n"
		"  checksum u8 sum[4] covers(r) is crc32; }\n",
	"`prefix(struct)`":
		"struct pseudo { u8 pad; }\n"
		"struct s { authenticated r { u8 z; }\n"
		"  checksum u8 sum[2] covers(r) prefix(pseudo); }\n",
	"`at expr`":
		"const OFF = 4;\nstruct s { u8 n; u8 x[2] at OFF; }\n",
	"`until D max CONST`":
		'const LIM = 8;\nstruct s { u8 v[] until "," max LIM; u8 t; }\n',
	"an array size, the control":
		"const N = 4;\nstruct s { u8 x[N]; }\n",
	# `prefixed(...)` names a `varint_type` DECLARATION, which a namespace
	# qualifies (26.550). Seven of the `Tlv` branch's eight unset fields need
	# nothing and this was the one that did -- `identity` and `known`'s names
	# are the region's own, a `tag_decode` expression may name only the tag
	# parts and is refused a `const` at top level too, and `known`'s `type`
	# already resolves, measured against a struct declared only inside the
	# namespace.
	"`prefixed(varint)` in a tlv":
		"varint_type pb_varint { encoding = leb128; max_bits = 64; }\n"
		"struct s {\n"
		"	tlv fields (\n"
		"		tag_type   = pb_varint,\n"
		"		tag_decode = { field = tag },\n"
		"		tag_identity = field,\n"
		"		value_size = switch (field) { case 1: prefixed(pb_varint),\n"
		"		                             default: self_delimiting }\n"
		"	);\n"
		"}\n",
}

PREAMBLE = "target buffer;\nendian big;\n"


@pytest.mark.parametrize("case", sorted(ACROSS_A_NAMESPACE))
def test_a_member_means_the_same_inside_a_namespace(case: str) -> None:
	"""A namespace scopes type names and nothing else, so a schema wrapped in
	one has to mean exactly what it meant outside.

	`_rewrite_member` qualifies the declaration names a member references,
	branch by branch, and each branch listed the fields somebody thought of.
	The `TagField` branch rewrote three of six: `codec` is the `is crc32`
	clause, `prefix` names a struct, and `array` -- optional since 0046,
	because a sub-byte checksum IS its scalar -- was asserted non-None, so
	`checksum u5 crc covers(r)` inside a namespace crashed with a bare
	`AssertionError` and no diagnostic at all.

	`Field` missed `located` and the `until` and `while` caps, which are
	expressions and may name a `const` the namespace has just qualified.

    Each case is parsed twice, bare and wrapped, and both must agree --
	which is the assertion that cannot be satisfied by rewriting one field
	and forgetting its neighbour.
	"""
	body = ACROSS_A_NAMESPACE[case]
	bare = parse_text(PREAMBLE + body, path="s.situ")
	resolve(bare, solve(bare))

	wrapped = parse_text(PREAMBLE + "namespace n {\n" + body + "}\n",
	                     path="s.situ")
	resolve(wrapped, solve(wrapped))


ENUM = "enum kind : u8 { a = 1, default = pass }\n"

#: A struct with a member of a type's own name, read by the member's.
HIDDEN = {
	"a switch":  ENUM + "struct s { kind kind; variant v switch (kind) {"
	             " case kind.a: u8 x; default: u16 y; } }",
	"a size":    ENUM + "struct s { kind kind; u8 d[kind]; }",
	"an enum's value in a size":
	             ENUM + "struct s { kind kind; u8 d[(kind == kind.a) * 4]; }",
	"a variant's size":
	             ENUM + "struct s { kind kind; variant v[kind] switch (kind) {"
	             " case kind.a: u8 x; default: u8 y[remaining]; } }",
	"an opaque": ENUM + "struct s { kind kind; opaque o[kind]; }",
	"a reserve": ENUM + "struct s { kind kind; reserved u8[kind]; }",
	"a run's condition":
	             ENUM + "struct e { kind kind; u8 z; }\n"
	             "struct s { e all[] while (kind != 1); }",
	"a struct's field":
	             "struct head { u8 n; }\nstruct s { head head; u8 d[head.n]; }",
	"an argument":
	             ENUM + "struct p { parameter u8 k [stream]; u8 d[k]; }\n"
	             "struct s { kind kind; p(k = kind) q; }",
	"a type an attribute names":
	             "struct body { u8 n; }\n"
	             "struct s { u8 n; u8 body[n] [holds = body]; }",
}


@pytest.mark.parametrize("what", HIDDEN)
def test_a_field_is_read_before_a_type_of_its_name(what: str) -> None:
	"""`family family; variant v switch (family)` is the field, in a block as
	outside one, and `family.ipv4` the enum's (26.1774). The block took each
	for the type, so BGP could not be imported into one. The packed layout
	is the one the schema has alone."""
	from situc.pack import pack

	head = "target buffer;\nendian big;\n"

	def image(text: str) -> bytes:
		schema = parse_text(text)
		return pack(schema, resolve(schema, solve(schema)))[0]

	assert image(head + "namespace zz {\n" + HIDDEN[what] + "\n}\n") \
		== image(head + HIDDEN[what])


NAMED = {
	"a named value":
	             "struct s { u16 w; let u16 low = w & K; u8 d[low]; }",
	"an enum's member":
	             "enum f : u8 { c = K, d = K + 1, default = error, }\n"
	             "struct s { f x; }",
}


@pytest.mark.parametrize("what", NAMED)
def test_a_constant_is_read_in_the_block_it_is_declared_in(what: str) -> None:
	"""By each thing that may name one, as it reads it outside: a `let`, an
	enum's member and a relation each took `K` for a name nobody had declared
	(26.2024)."""
	from situc.pack import pack

	head = "target buffer;\nendian big;\n"
	body = "const K = 3;\n" + ENUM + NAMED[what]

	def image(text: str) -> bytes:
		schema = parse_text(text)
		return pack(schema, resolve(schema, solve(schema)))[0]

	assert image(head + "namespace zz {\n" + body + "\n}\n") \
		== image(head + body)


def test_a_relation_reads_a_constant_of_its_block() -> None:
	"""Its parameters stand before a type of the same name there (26.2024)."""
	from situc.codegen.python import relate

	head = "target buffer;\nendian big;\n"
	body = ("const K = 3;\nstruct s { u16 t; }\nstruct q { u8 u; }\n"
	        "relation r(q: s, p: s) { must p.t == q.t + K; }")

	def module(text: str) -> str:
		schema = parse_text(text)
		return "".join(relate.generate(
			schema, resolve(schema, solve(schema)), "unit").values())

	plain = module(head + body)
	assert "if not (v_0 == (v_1 + 3)):" in plain
	assert module(head + "namespace zz {\n" + body + "\n}\n") \
		.replace("zz_", "").replace("zz::", "") == plain


CODECS = r"""
codec framing { kernel = stuffing(worst_case = 255, per = 254, unit = stream,
                                  code = cobs); }
impl framing derived;
codec crc { kernel = polynomial(width = 32, poly = 0x04C11DB7,
            init = 0xFFFFFFFF, xorout = 0xFFFFFFFF, reflect); }
impl crc derived;
codec line = framing |> framing;
"""

USER = r"""
struct s {
	authenticated body { u8 kept[4]; }
	checksum u8 sum[4] covers(body) is %scrc;
	coded first(%sframing) until "\0" { u8 a[remaining]; }
	coded second(%sline) until "\0" { u8 b[remaining]; }
}
"""


def test_a_codec_is_named_from_outside_its_namespace() -> None:
	"""`link::framing` was refused at the `::`, and a pipeline's stages were
	looked for outside the block that declares them, so that no namespace
	could hold one (26.2123). Either way the struct is what it is without."""
	def placed(text: str) -> list[object]:
		schema = parse_text("target buffer;\n" + PREAMBLE + text)
		struct = resolve(schema, solve(schema)).structs["s"]
		return [(one.placement.path, one.placement.offset_bits,
		         one.placement.size_bits, str(one.vector))
		        for one in struct.entries]

	block = f"namespace link {{ {CODECS} struct own {{ coded c(line) until " \
		'"\\0" { u8 a[remaining]; } } }'
	named = USER.replace("%s", "link::")
	assert placed(block + named) == placed(CODECS + USER.replace("%s", ""))

	# And as the compiler writes it out again.
	again = unparse(parse_text("target buffer;\n" + PREAMBLE + block + named))
	assert "link::framing" in again and "framing |> framing" in again
	assert placed(again.split("endian big;", 1)[1]) == placed(block + named)


def test_what_import_std_reads_has_no_prefix() -> None:
	with pytest.raises(SituError) as refused:
		parse_text(PREAMBLE + USER.replace("%s", "std::"))
	assert "`std` is no namespace" in str(refused.value)
