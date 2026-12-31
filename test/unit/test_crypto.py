"""The cryptographic model (project.md section 14).

Three properties carry the chapter, and each has its own section below:

- coverage is resolved, not guessed. Which bytes a tag authenticates decides
  what goes stale on a write, so every way of leaving it ambiguous is an error.
- in-place mutation and authentication are in direct conflict (14.2). The
  lattice keeps them on separate axes, because the interesting answer is
  "writable, but it costs you a tag recomputation" rather than either half.
- the stage gate of 14.3 is unrepresentable-by-construction, not discouraged.
"""

from __future__ import annotations

import pytest

from situc import requirements, traverse
from situc.capability import Axis, Value
from situc.codegen.c import generate as generate_c
from situc.codegen.cpp import generate as generate_cpp
from situc.codegen.python import generate as generate_py
from situc.codegen.rust import generate as generate_rs
from situc.diagnostics import SituError
from situc.dump import dump
from situc.layout import solve
from situc.parser import parse_text
from situc.propagate import Resolved
from situc.resolve import ResolvedSchema, resolve
from situc.unparse import unparse

CODEC = """codec aead {
	length_preserving;
	seekable = linear;
	granularity = byte;
	authenticated;
	invertible;
	deterministic;
}
"""

PREAMBLE = "endian big;\n" + CODEC


def build(body: str, preamble: str = PREAMBLE) -> ResolvedSchema:
	schema = parse_text(preamble + body)
	return resolve(schema, solve(schema))


def entries(body: str, preamble: str = PREAMBLE) -> dict[str, Resolved]:
	return {
		entry.placement.path: entry
		for struct in build(body, preamble).structs.values()
		for entry in struct.entries
	}


def axis_of(body: str, path: str, axis: Axis, preamble: str = PREAMBLE) -> Value:
	return entries(body, preamble)[path].vector.get(axis)


def discharge(body: str, preamble: str = PREAMBLE) -> list[requirements.Outcome]:
	schema   = parse_text(preamble + body)
	resolved = resolve(schema, solve(schema))
	return requirements.discharge(schema, resolved)


def failure(body: str, preamble: str = PREAMBLE) -> str:
	with pytest.raises(SituError) as caught:
		build(body, preamble)
	return caught.value.diagnostic.render()


SIMPLE = """struct S {
	authenticated {
		u32 seq;
	}
	u8  hop;
	tag u8[16];
}
"""


# -- the front end ----------------------------------------------------------


def test_the_constructs_parse() -> None:
	paths = set(entries(SIMPLE))
	assert "S.authenticated" in paths
	assert "S.seq" in paths
	assert "S.tag" in paths


def test_an_authenticated_block_does_not_open_a_namespace() -> None:
	"""5.3 addresses `Packet.hdr.seq`, not `Packet.authenticated.hdr.seq`.

	The block asserts coverage over members that stay exactly where they were,
	so it cannot rename them. A sealed region is the opposite case: its interior
	is the codec's output, so it does.
	"""
	paths = set(entries(SIMPLE))
	assert "S.seq" in paths and "S.authenticated.seq" not in paths

	sealed = set(entries("""struct S {
		sealed(aead) { u32 inner; }
		tag u8[16];
	}
	"""))
	assert "S.sealed.inner" in sealed and "S.inner" not in sealed


def test_regions_and_tags_may_be_named() -> None:
	paths = set(entries("""struct S {
		authenticated head { u32 seq; }
		sealed body(aead) { u32 inner; }
		tag u8 outer[16] covers(head, body);
	}
	"""))
	assert {"S.head", "S.body", "S.outer"} <= paths


def test_crypto_schemas_round_trip() -> None:
	source = PREAMBLE + SIMPLE
	first  = parse_text(source)
	again  = parse_text(unparse(first))
	assert dump(again) == dump(first)


def test_named_crypto_schemas_round_trip() -> None:
	source = PREAMBLE + """struct S {
		authenticated head { u32 seq; }
		sealed body(aead, nonce = seq) [allow_unverified_read] { u32 inner; }
		checksum u16 crc[1] covers(head);
		tag u8 outer[16] covers(head, body);
	}
	"""
	first = parse_text(source)
	again = parse_text(unparse(first))
	assert dump(again) == dump(first)


def test_a_tag_needs_a_length() -> None:
	with pytest.raises(SituError) as caught:
		parse_text(PREAMBLE + "struct S { authenticated { u8 a; } tag u8; }")
	assert "needs a length" in caught.value.diagnostic.render()


def test_a_bit_packed_tag_is_refused() -> None:
	rendered = failure("struct S { authenticated { u8 a; } tag u3[16]; }")
	assert "whole-byte scalar" in rendered


def test_a_sub_byte_checksum_places_without_a_length() -> None:
	"""USB's token packet: `u7` and `u4` covered by a five-bit CRC, sixteen
	bits altogether. `place_tag` refused a sub-byte checksum until 0046, so
	this layout could not be described at all (26.371).

	The type is the width, so there is no `[N]` -- a run of five-bit
	checksums is not something anybody writes."""
	held = {path: entry.placement for path, entry in entries(
		"""struct token [allow_straddle] {
			authenticated body { u7 address; u4 endpoint; }
			checksum u5 crc covers(body);
		}
		""", preamble=PREAMBLE + "bit_order msb_first;\n").items()}

	crc = held["token.crc"]
	assert (crc.offset_bits, crc.size_bits) == (11, 5)
	assert crc.array_count is None, (
		"a sub-byte checksum is one value, and `array_count` says it is a "
		"run -- a false 1 has cost this tree an access axis before")
	assert held["token.body"].size_bits == 11


def test_a_sub_byte_tag_is_still_refused() -> None:
	"""The mechanism widens and the cryptographic rule does not: no AEAD
	produces five bits, and 14.3 hands a region's interior out on that tag.
	The refusal that survives says which of the two it is."""
	rendered = failure("""struct S {
		authenticated body { u8 a; }
		tag u5 t covers(body);
	}
	""")
	assert "needs a length" in rendered or "whole-byte scalar" in rendered


def test_a_sub_byte_checksum_refuses_a_length() -> None:
	"""Required where it says something, refused where it would be noise."""
	rendered = failure("""struct S {
		authenticated body { u8 a; }
		checksum u5 c[1] covers(body);
	}
	""")
	assert "one value, not a run" in rendered
	assert "remove the length" in rendered


def test_a_data_dependent_tag_length_is_refused() -> None:
	rendered = failure("""struct S {
		u8 n;
		authenticated { u8 a; }
		tag u8[n];
	}
	""")
	assert "constant length" in rendered


# -- coverage ---------------------------------------------------------------


def test_coverage_is_inferred_as_every_region_in_declaration_order() -> None:
	held = entries("""struct S {
		authenticated head { u32 seq; }
		sealed body(aead) { u32 inner; }
		tag u8[16];
	}
	""")
	assert held["S.tag"].placement.tag_covers == ("head", "body")


def test_an_explicit_covers_clause_overrides_inference() -> None:
	held = entries("""struct S {
		authenticated head { u32 seq; }
		authenticated tail { u32 other; }
		tag u8[16] covers(head);
	}
	""")
	assert held["S.tag"].placement.tag_covers == ("head",)
	assert held["S.seq"].placement.covered_by == ("tag",)
	assert held["S.other"].placement.covered_by == ()


def test_an_unknown_region_in_covers_is_refused() -> None:
	rendered = failure("""struct S {
		authenticated head { u32 seq; }
		tag u8[16] covers(nowhere);
	}
	""")
	assert "unknown region `nowhere`" in rendered
	assert "regions in this struct: head" in rendered


def test_a_region_covered_by_no_tag_is_refused() -> None:
	"""A construct whose meaning is silently nothing is what 14.5 refuses."""
	rendered = failure("struct S { authenticated { u32 seq; } }")
	assert "covered by no tag" in rendered
	assert "nothing to go stale" in rendered


def test_overlapping_coverage_that_does_not_nest_is_refused() -> None:
	rendered = failure("""struct S {
		authenticated a { u32 one; }
		authenticated b { u32 two; }
		authenticated c { u32 three; }
		tag u8 first[16]  covers(a, b);
		tag u8 second[16] covers(b, c);
	}
	""")
	assert "overlap without nesting" in rendered
	assert "neither can be computed first" in rendered


def test_nested_coverage_is_allowed_and_orders_innermost_first() -> None:
	"""Decision 0011: an inner tag's own bytes are input to the outer one."""
	held = entries("""struct S {
		authenticated outer_region {
			u32 seq;
			authenticated inner_region { u32 secret_seq; }
		}
		tag u8 inner[16] covers(inner_region);
		tag u8 outer[16] covers(outer_region, inner_region);
	}
	""")
	assert held["S.secret_seq"].placement.covered_by == ("inner", "outer")
	assert held["S.seq"].placement.covered_by == ("outer",)


def test_a_tag_inside_its_own_coverage_is_refused() -> None:
	rendered = failure("""struct S {
		authenticated head {
			u32 seq;
			tag u8[16] covers(head);
		}
	}
	""")
	assert "inside the region it covers" in rendered
	assert "its own bytes as input" in rendered


def test_two_regions_may_not_share_a_name() -> None:
	rendered = failure("""struct S {
		authenticated head { u32 one; }
		sealed head(aead) { u32 two; }
		tag u8[16];
	}
	""")
	assert "member `head` is declared more than once" in rendered


# -- the auth axis ----------------------------------------------------------


def test_covered_bytes_name_their_tag() -> None:
	held = entries(SIMPLE)
	assert held["S.seq"].vector.get(Axis.AUTH) == Value("Covered", ("tag",))
	assert held["S.hop"].vector.get(Axis.AUTH) == Value("Uncovered")


def test_the_tag_itself_is_not_covered() -> None:
	"""Or finalize would look like it invalidated its own output."""
	assert axis_of(SIMPLE, "S.tag", Axis.AUTH) == Value("Uncovered")


def test_a_tag_is_written_by_finalize_and_by_nothing_else() -> None:
	entry = entries(SIMPLE)["S.tag"]
	assert entry.vector.get(Axis.MUTATE) == Value("Immutable")
	assert [w.rule.name for w in entry.blame(Axis.MUTATE)] == ["tag-field"]


def test_the_auth_axis_unions_tags_on_meet() -> None:
	"""It is a set-valued identity, so a meet of two tags keeps both.

	Picking one would lose exactly the information a caller needs: which tags
	go stale when this field is written.

	Asserted on `meet_values` rather than through a struct, which is where
	this test used to look. The STRUCT's line stopped being the meet in
	26.522: it names only tags authenticating the whole struct, and two
	tags over disjoint regions means neither does, so the struct was the
	one place this property could no longer be read off. The meet itself is
	unchanged and is still what a nested member's vector is built from.
	"""
	from situc.capability import meet_values

	assert meet_values(Axis.AUTH,
	                   Value("Covered", ("first",)),
	                   Value("Covered", ("second",))) \
		== Value("Covered", ("first", "second"))

	# And Covered is still the more constrained side, which is the other half
	# of what makes the meet a meet.
	assert meet_values(Axis.AUTH, Value("Covered", ("first",)),
	                   Value("Uncovered")) == Value("Covered", ("first",))


def test_a_struct_under_two_disjoint_tags_names_neither() -> None:
	"""The struct line, since the test above no longer reaches it (26.522).

	`first` covers `a` and `second` covers `b`, so each authenticates half
	the struct and neither authenticates it. The members still carry their
	own tag each, which is where the union lives now.
	"""
	resolved = build("""struct S {
		authenticated a { u32 one; }
		authenticated b { u32 two; }
		tag u8 first[16]  covers(a);
		tag u8 second[16] covers(b);
	}
	""")
	struct = resolved.find_struct("S")
	assert struct is not None
	assert struct.vector.get(Axis.AUTH) == Value("Uncovered")

	held = {entry.placement.name: entry.vector.get(Axis.AUTH)
	        for entry in struct.entries}
	assert held["one"] == Value("Covered", ("first",))
	assert held["two"] == Value("Covered", ("second",))


def test_a_checksum_covers_exactly_as_a_tag_does() -> None:
	"""14.1: the two share the entire mechanism.

	Whether the algorithm is a MAC or a CRC changes nothing about which bytes
	have to be recomputed, which is the only question the lattice asks.
	"""
	held = entries("""struct S {
		authenticated head { u32 seq; }
		checksum u16 crc[1];
	}
	""")
	assert held["S.seq"].vector.get(Axis.AUTH) == Value("Covered", ("crc",))
	assert held["S.crc"].vector.get(Axis.MUTATE) == Value("Immutable")


# -- the stage gate (14.3) --------------------------------------------------


SEALED = """struct S {
	u32 nonce_field;
	sealed(aead, nonce = nonce_field) {
		u16 inner_kind;
		u32 inner_seq;
	}
	tag u8[16];
}
"""


def test_a_sealed_interior_is_verify_gated() -> None:
	assert axis_of(SEALED, "S.sealed.inner_seq", Axis.STAGE) == Value("VerifyGated")
	assert axis_of(SEALED, "S.nonce_field", Axis.STAGE) == Value("CompileTime")


def test_allow_unverified_read_is_loud_rather_than_silent() -> None:
	"""14.3 permits the escape hatch and insists it be greppable and reported."""
	body = SEALED.replace("sealed(aead, nonce = nonce_field) {",
	                      "sealed(aead, nonce = nonce_field) [allow_unverified_read] {")
	entry = entries(body)["S.sealed.inner_seq"]

	assert entry.vector.get(Axis.STAGE) == Value("TransformTime")
	assert [w.rule.name for w in entry.blame(Axis.STAGE)] == ["allow-unverified-read"]
	assert "before the tag verifies" in entry.blame(Axis.STAGE)[0].effect.because


def test_a_nonce_must_be_readable_before_the_region_it_seeds() -> None:
	rendered = failure("""struct S {
		sealed(aead, nonce = missing) { u32 inner; }
		tag u8[16];
	}
	""")
	assert "unknown nonce field `missing`" in rendered
	assert "before it can decode" in rendered


def test_a_nonce_declared_after_the_region_is_refused() -> None:
	rendered = failure("""struct S {
		sealed(aead, nonce = later) { u32 inner; }
		u32 later;
		tag u8[16];
	}
	""")
	assert "unknown nonce field `later`" in rendered


# -- requirements (14.2) ----------------------------------------------------


def test_in_place_fails_on_covered_bytes_and_names_both_fixes() -> None:
	"""The diagnostic 14.2 asks for, in full.

	In-place mutation is *possible* here; what it costs is a tag recomputation.
	Saying only "not in place" would be false, and saying only "possible" would
	hide the cost, so the diagnostic says both and prices each fix.
	"""
	with pytest.raises(SituError) as caught:
		discharge(SIMPLE + "require in_place(S.seq);")

	rendered = caught.value.diagnostic.render()
	assert "auth(S.seq) is Covered(tag), required Uncovered" in rendered
	assert "leaves the tag stale until finalize recomputes it" in rendered
	assert "move the field outside the covering region" in rendered
	assert "require in_place_dirty(...)" in rendered


def test_in_place_dirty_passes_where_in_place_fails() -> None:
	outcome = discharge(SIMPLE + "require in_place_dirty(S.seq);")[-1]
	assert outcome.satisfied


def test_in_place_dirty_still_fails_when_the_write_would_move_things() -> None:
	"""It forgives the tag, not the layout."""
	with pytest.raises(SituError) as caught:
		discharge("""struct S {
			u8 n;
			authenticated { u8 body[n]; }
			tag u8[16];
		}
		require in_place_dirty(S.body);
		""")
	assert "mutate(S.body)" in caught.value.diagnostic.render()


def test_no_tag_invalidation_is_statically_checkable() -> None:
	"""14.2 says so explicitly: it passes only if the field is Uncovered."""
	assert discharge(SIMPLE + "require no_tag_invalidation(S.hop);")[-1].satisfied

	with pytest.raises(SituError) as caught:
		discharge(SIMPLE + "require no_tag_invalidation(S.seq);")
	assert "auth(S.seq) is Covered(tag)" in caught.value.diagnostic.render()


def test_in_place_passes_outside_coverage() -> None:
	"""Which is precisely why real protocols put such fields there."""
	assert discharge(SIMPLE + "require in_place(S.hop);")[-1].satisfied


def test_verify_gated_holds_for_a_sealed_region() -> None:
	assert discharge(SEALED + "require verify_gated(S.sealed);")[-1].satisfied


def test_verify_gated_fails_for_bytes_that_were_never_gated() -> None:
	"""An exact demand, not a lower bound: a field nothing gates does not
	satisfy a requirement that nothing can read it before verification."""
	with pytest.raises(SituError) as caught:
		discharge(SEALED + "require verify_gated(S.nonce_field);")

	rendered = caught.value.diagnostic.render()
	assert "stage(S.nonce_field) is CompileTime, required VerifyGated" in rendered


# -- secrets (14.6) ---------------------------------------------------------


def test_a_secret_field_is_marked_secret() -> None:
	assert axis_of("struct S { u8 key[16] [secret]; }", "S.key",
	               Axis.SECRECY) == Value("Secret")


def test_a_secret_may_not_decide_a_length() -> None:
	"""A secret-dependent length is a side channel the schema can rule out."""
	rendered = failure("""struct S {
		u8 n [secret];
		u8 body[n];
	}
	""")
	assert "takes its size from the secret field `n`" in rendered
	assert "visible to anyone counting bytes" in rendered


SELF_MEASURED = [
	("delimited",   "u8   body[] until ','        [secret];"),
	("record run",  "Item body[] until \"\\r\\n\"     [secret];"),
	("while run",   "Item body[] while (more == 1) [secret];"),
	("varint",      "vint body                     [secret];"),
]


@pytest.mark.parametrize("what, member", SELF_MEASURED,
                         ids=[what for what, _ in SELF_MEASURED])
def test_a_secret_may_not_measure_itself(what: str, member: str) -> None:
	"""A `[secret]` whose own length is read from its own bytes.

	The other cases in this section are about a secret deciding where
	SOMETHING ELSE sits. This is the secret deciding where it itself ends,
	which leaks by the same route and one step earlier: the encoded length
	is a function of the value, so an observer counting bytes reads part of
	the secret off the wire without touching the cipher, and everything
	after it moves.

	All four were accepted -- `size=Unbounded` for the three runs and
	`Bounded(1, 10)` for the varint, with the enclosing struct `3..` and
	`3..12` respectively.
	"""
	rendered = failure("varint_type vint { encoding = leb128; max_bits = 64; }\n"
	                   "struct Item { u8 more; u8 a; }\n"
	                   "struct S {\n\t" + member + "\n\tu8 tail[2];\n}\n")
	assert "its own length is read from its own bytes" in rendered
	assert "visible to anyone counting bytes" in rendered


ERASER = "struct S { u8 n; u8 key[n] [secret]; u16 tail; }"


def _generated(body: str) -> dict[str, str]:
	"""One schema through all four backends, as text."""
	schema   = parse_text(PREAMBLE + body)
	resolved = resolve(schema, solve(schema))
	return {
		"c":      generate_c(schema, resolved, "unit").header,
		"cpp":    generate_cpp(schema, resolved, "unit").header,
		"rust":   generate_rs(schema, resolved, "unit").module,
		"python": generate_py(schema, resolved, "unit").module,
	}


def _eraser_body(source: str) -> str:
	"""The eraser, from its name to the end of it.

	A fixed character window reached the end of Python's docstring and no
	further, so the assertion below read prose rather than code -- and
	passed or failed on how long a comment happened to be, which is the
	kind of test that goes green for the wrong reason later.
	"""
	after = source.split("key_zeroize", 1)[1]
	for end in ('"""', "\n\t}", "\n\tdef ", "\n}"):
		if end in after:
			after = after.split(end, 1)[1] if end == '"""' else after
	# Everything up to whichever terminator comes first.
	cuts = [after.index(e) for e in ("\n\tdef ", "\n\t}", "\n}")
	        if e in after]
	return after[:min(cuts)] if cuts else after


def test_every_backend_erases_a_data_sized_secret() -> None:
	"""The shape both committed `[secret]` fixtures happen not to be.

	`packet`'s `session_key[16]` and `keystore`'s `secret_key[32]` are
	constant spans, so an eraser that handled only constants passed
	everything there was to pass. `u8 key[n] [secret]` is the other half and
	all four got it wrong, in two different directions:

	C read the declared length and did not clamp it, so `n` = 255 in a
	six-byte frame wrote 255 bytes -- a wire-controlled heap overflow, which
	ASan named and `test_spans.c` now catches with a canary. C++, Rust and
	Python guarded on `size_bits is None`, and a data-sized member's
	`size_bits` is ZERO rather than absent, so all three emitted a
	zero-length erase behind a comment promising erasure (26.316).

	Asserting the clamp rather than the erase, because the clamp is what
	distinguishes the fix from either bug: a zero-length erase has no clamp
	in it and an unclamped one has no minimum.
	"""
	text = _generated(ERASER)
	body = {name: _eraser_body(source) for name, source in text.items()}

	assert "situ_min_u32"   in body["c"]
	assert "situ_min_u32"   in body["cpp"]
	assert "core::cmp::min" in body["rust"]
	assert "min("           in body["python"]

	# And none of them still says "erase zero bytes", which is what the
	# three constant-span backends emitted here.
	assert ", 0u)"   not in body["c"]
	assert ", 0u)"   not in body["cpp"]
	assert "[1..1]"  not in body["rust"]
	assert "bytes(0)" not in body["python"]


def test_every_backend_still_erases_a_constant_span() -> None:
	"""The half that worked, kept honest while the other half was added.

	A constant span needs no clamp and gets none: reading the length out of
	the bytes to erase a fixed sixteen would be slower and no safer, and the
	two paths are told apart by `size_bits` being non-zero.
	"""
	text = _generated("struct S { u8 key[16] [secret]; u16 tail; }")

	assert "situ_zeroize(situ_base(view) + 0u, 16u);" in text["c"]
	assert "situ_zeroize(situ_base(raw_) + 0, 16u);" in text["cpp"]
	assert "self.bytes[0..16]" in text["rust"]
	assert "start + 16] = bytes(16)" in text["python"]


def test_a_secret_whose_length_is_public_is_allowed() -> None:
	"""The two controls, and the reason the rule is not "size is Unbounded".

	`[remaining]` is Unbounded and its length belongs to the frame, which an
	observer already knows from the message it is holding; `key[n]` is
	Bounded and its length is in the clear in `n`. Refusing either would
	forbid the ordinary ways to carry a key and buy nothing, and the first
	would be refused by a rule keyed on the size axis -- which is why the
	rule is keyed on who decides the length instead.
	"""
	build("struct S { u8 hdr; u8 rest[remaining] [secret]; }")
	build("struct S { u8 n; u8 key[n] [secret]; u8 tail[2]; }")


def test_a_secret_may_not_decide_a_computed_length() -> None:
	"""The same leak with arithmetic in the way.

	`sized_by` holds a path and holds nothing for `body[n * 2]`, so for as
	long as the check read only that, the commonest shape of a
	secret-dependent length walked straight past it -- `size=1..511`, the
	extent moving with the secret, no complaint.
	"""
	rendered = failure("""struct S {
		u8 n [secret];
		u8 body[n * 2];
	}
	""")
	assert "computes its size from the secret field `n`" in rendered
	assert "visible to anyone counting bytes" in rendered


def test_a_secret_may_not_decide_an_offset() -> None:
	"""A secret offset leaks without any length changing.

	The struct stays one size, so nobody counting bytes learns anything --
	and the accessor touches whichever bytes the secret names, which is the
	data-dependent access pattern 14.6 forbids in the same breath.
	"""
	rendered = failure("""struct S {
		u8 off [secret];
		u8 pad[4];
		u8 body[2] at off;
	}
	""")
	assert "is placed at an offset from the secret field `off`" in rendered
	assert "watching memory" in rendered


VARIANT = """struct A { u8 a; }
	struct B { %s b; }
	struct S {
		u8 kind [secret];
		variant body switch (kind) %s {
			case 1:  A as_a;
			case 2:  B as_b;
			default: error;
		}
	}
	"""


#: A secret one struct down, and structs that lay themselves out by what they
#: are handed (26.1883).
DEEPER = """
struct Head { u8 key [secret]; u8 open; let u8 low = key & 3; }
struct Sized { parameter u8 n [stream]; u8 body[n]; }
struct Handing { parameter u8 j [stream]; Sized(n = j) held; }
struct Chosen { parameter u8 n [stream];
	variant v switch (n) { case 1: u8 q; default: u16 r; } }
struct Aged [version = n] { parameter u8 n [stream]; u8 a;
	u8 b [since = 2]; }
struct Judged { parameter u8 n [stream]; u8 x; let u8 sum = x + n; }
struct More { u8 more [secret]; Head h; }
"""


@pytest.mark.parametrize("what, members, said", [
	("a length", "Head h; u8 b[h.key];", "`b` takes its size from the secret field `h.key`"),
	("arithmetic", "Head h; u8 b[h.key * 2];", "`b` computes its size from"),
	("a named value", "Head h; u8 b[h.low];", "`b` computes its size from"),
	("a place", "Head h; u8 b at h.key;", "`b` is placed at an offset from"),
	("an arm", "Head h; variant v switch (h.key) { case 1: u8 q; default: error; }",
	 "`v` selects an arm using"),
	("all of a struct", "Head h [secret]; u8 b[h.open];", "`b` takes its size from"),
	("a run's end", "More b[] while (more != 0);", "`b` goes on or ends by"),
	("a run's end, deeper", "More b[] while (h.key != 0);",
	 "`b` goes on or ends by"),
	("a parameter", "u8 k [secret]; Sized(n = k) b;",
	 "`b` is handed, and lays itself out by its `n`"),
	("a parameter handed on", "u8 k [secret]; Handing(j = k) b;",
	 "lays itself out by its `j`"),
	("a parameter's arm", "Head h; Chosen(n = h.key) b;",
	 "lays itself out by its `n`"),
	("a parameter's version", "u8 k [secret]; Aged(n = k) b;",
	 "lays itself out by its `n`"),
	("a run's element", "u8 k; Head t[4]; u8 b[t[k].key];",
	 "from the secret field `t[].key`"),
	("an element deeper", "u8 k; More t[4]; u8 b at t[k].h.key;",
	 "from the secret field `t[].h.key`"),
	("an element handed on", "u8 k; Head t[4]; Sized(n = t[k].key) b;",
	 "the secret field `t[].key`"),
	("an element's index", "u8 k; Head t[4]; u8 b[t[t[k].key].open];",
	 "from the secret field `t[].key`"),
	("an arm's number", "u8 k; variant v switch (k) { case 1: u8 q [secret];"
	 " default: u8 r; } u8 b[v.q];", "from the secret field `v.q`"),
	("an arm's struct", "u8 k; variant v switch (k) { case 1: More q;"
	 " default: u8 r; } u8 b at v.q.h.key;", "the secret field `v.q.h.key`"),
	("an arm handed on", "u8 k; variant v switch (k) { case 1: Head q;"
	 " default: u8 r; } Sized(n = v.q.key) b;", "the secret field `v.q.key`"),
	("each element's", "u8 t[3] [secret]; Sized(n = t[index]) b[3];",
	 "the secret field `t`"),
	("each element's, a struct down", "Head t[3]; Sized(n = t[index].key) b[3];",
	 "the secret field `t[].key`"),
])
def test_a_secret_one_struct_down_decides_no_layout(what: str, members: str,
		said: str) -> None:
	with pytest.raises(SituError) as refused:
		build(DEEPER + f"struct S {{ {members} }}")
	assert said in refused.value.diagnostic.render(), what


def test_a_secret_version_is_refused() -> None:
	with pytest.raises(SituError) as refused:
		build("struct S [version = k] { u8 k [secret]; u8 b [since = 2]; }")
	assert "is there or not by the secret field `k`" \
		in refused.value.diagnostic.render()


@pytest.mark.parametrize("members", [
	"Head h; u8 key; u8 b[key];",			# another field of the name
	"Head h; u8 b[h.open];",
	"u8 k; Head t[4]; u8 b[t[k].open];",
	"u8 k; variant v switch (k) { case 1: Head q; default: u8 r; }"
	" u8 b[v.q.open + v.r];",
	"Head t[3]; Sized(n = t[index].open) b[3];",
	"Sized(n = 3) b; u8 n [secret];",		# its own `n` is not this one
	"u8 k [secret]; Judged(n = k) b;",		# lays nothing out by it
])
def test_a_public_field_beside_a_secret_decides_layout(members: str) -> None:
	build(DEEPER + f"struct S {{ {members} }}")


def test_a_secret_may_not_select_an_arm() -> None:
	"""The discriminant half, which 14.6 has always named.

	The function enforcing this said "a length or a discriminant" in its own
	docstring while checking only the length, so `size=2..3` compiled: the
	extent says which arm was taken and therefore something about the key.
	"""
	rendered = failure(VARIANT % ("u16", ""))
	assert "selects an arm using the secret field `kind`" in rendered
	assert "the arms differ in width" in rendered


def test_a_secret_discriminant_is_refused_however_the_arms_are_shaped() -> None:
	"""Equal widths, and `[equalize]`, and neither is a way out.

	The first version of this rule permitted both, on the reasoning that the
	extent is what an observer counts and padding the arms removes it. That
	is true and it is one of two channels: reading an arm emits
	`if (kind != 1u)`, so the accessor branches on the secret whatever the
	arms are shaped like, and that is the bullet after the one about layout.

	Both shapes are here rather than one because they even the extent by
	different routes -- equal widths by accident of the schema, `[equalize]`
	on purpose -- and a rule conditioned on the extent let both through.
	"""
	for arms, attr in (("u8", ""), ("u16", "[equalize]")):
		rendered = failure(VARIANT % (arms, attr))
		assert "selects an arm using the secret field `kind`" in rendered
		assert "branches on secret material" in rendered
		assert "the arms differ in width" not in rendered, \
			"the extent is even here, so only the branch may be cited"
	assert "not the remedy here" in failure(VARIANT % ("u16", "[equalize]")), \
		"and `[equalize]` must be named as a non-remedy, since it is the " \
		"first thing an author reaching for it will try"


def test_equal_width_arms_do_not_invalidate_a_view() -> None:
	"""The other half of the same discovery, which is not about secrets.

	`arm_sizes` pairs each size with its arm's name, so the obvious
	`len(set(arm_sizes)) > 1` counts ARMS -- true of every variant worth
	writing. `invalidating_members` reached for it and so told the
	generators that writing any discriminant shifts the bytes after it.

	`icmp_message` is the committed example: six arms, every one 32 bits,
	and its header told callers to re-acquire their views after writing
	`type` while its setter bumped the generation. Nothing moves.
	"""
	built = build("""struct A { u8 a; }
	struct G { u8 g; }
	struct S {
		u8 kind;
		variant body switch (kind) {
			case 1:  A as_a;
			case 2:  G as_g;
			default: error;
		}
	}
	""")
	placement = {entry.placement.name: entry.placement
	             for entry in built.structs["S"].entries}["body"]
	assert len(placement.arm_sizes) == 2, "two arms, so the pair-set says 2"
	assert placement.arm_widths == {8}, "one width, which is the question"
	assert traverse.invalidating_members(built.structs)["S"] == set()


SHAPES = """struct texted { u8 line[] until ";"; }
struct sized { u8 n; u8 x[n]; }
struct el { u8 more; u8 v; }
struct handed { parameter u8 size [stream]; u8 x[size]; }
varint_type size_type { encoding = lebprefix; prefix = 4; max_bits = 64; }
codec gcm { tag_bytes = 16; length_preserving; seekable = linear;
	granularity = byte; authenticated; invertible; deterministic; }
"""


@pytest.mark.parametrize(("body", "struct", "moving"), [
	# No arm has a largest size, so there were no widths to differ.
	("u8 k; variant v switch (k) { case 1: texted p; default: u8 q; }",
	 "S", {"k"}),
	# One maximum between them, and each ends where its own count says.
	("u8 k; variant v switch (k) { case 1: sized p; case 2: sized q; "
	 "default: error; }", "S", {"k"}),
	("u8 k; variant v switch (k) { case 1: u8 p; default: u8 q; }",
	 "S", set()),
	# The bytes are given, so the choice moves nothing behind it.
	("u8 k; u8 n; variant v[n] switch (k) { case 1: texted p; "
	 "default: u8 q; }", "S", {"n"}),
	# Read by a member inside an arm, and inside a region, there under the
	# region's own name for it and under the struct's.
	("u8 k; u8 n; variant v switch (k) { case 1: u8 p[n]; default: u8 q; }",
	 "S", {"k", "n"}),
	("u8 k; u8 n; variant v switch (k) { case 1: handed(size = n) p; "
	 "default: u8 q; }", "S", {"k", "n"}),
	("u8 n; u8 nonce[12]; u16 key; sealed s(gcm, nonce = nonce, key = key) "
	 "{ u8 m; u8 p[n]; u8 q[m]; } tag u8[16];", "S", {"n", "s.m"}),
	# The varint's first byte is shared, and its top bit is `more`.
	("u1 more; u3 type; size_type size;", "S", {"more"}),
	# The element's own field ends the run.
	("el run[] while (more != 0);", "el", {"more"}),
])
def test_a_field_that_moves_a_member_is_named(
		body: str, struct: str, moving: set[str]) -> None:
	"""gzip's `fname` says whether a name of any length is there, and
	writing it left every view of the message valid (26.1747)."""
	built = build("bit_order msb_first;\n" + SHAPES + "struct S { " + body
	              + " u16 after; }")
	assert traverse.invalidating_members(built.structs)[struct] == moving


MOVED = "bit_order msb_first;\n" + SHAPES


def header_of(body: str) -> str:
	schema = parse_text(PREAMBLE + MOVED + body)
	return generate_c(schema, resolve(schema, solve(schema)), "unit").header


def test_a_count_inside_a_region_is_written_through_its_gate() -> None:
	"""Naming `s.m` as a mover gave C a setter on the ungated view, which
	writes plaintext nobody has verified. The gate's own setter stays, and
	says as well that views are stale (26.1747)."""
	header = header_of("struct S { u8 nonce[12]; u16 key; sealed s(gcm, "
	                   "nonce = nonce, key = key) { u8 m; u8 q[m]; } "
	                   "tag u8[16]; }")
	setter = header.split("situ_S_s_m_set(situ_msg_t")[1].split("}")[0]
	assert header.count("situ_S_s_m_set(situ_msg_t") == 1
	assert "situ_S_s_t gate" in setter.splitlines()[0]
	assert "situ_msg_touch(msg);" in setter


def test_a_discriminant_behind_whitespace_keeps_its_refusal() -> None:
	"""The invalidating setter had no such test, no length having needed one:
	JSON's `next` written as a space read as whatever followed (26.1747)."""
	header = header_of('struct S { u8 next skip " "; variant v switch (next) '
	                   "{ case 1: texted p; default: u8 q; } u16 after; }")
	setter = header.split("situ_S_next_set(situ_msg_t")[1].split("\n}")[0]
	assert "== 0x20u" in setter
	assert setter.index("== 0x20u") < setter.index("situ_msg_touch(msg);")


@pytest.mark.parametrize("body", [
	"v h; u8 x[h.n];",
	"v h; u8 x[3] at h.n;",
	"v h; variant w switch (h.n) { case 1: u8 p; default: u16 q; }",
	"v h; variant w switch (h.ver) { case 1: u8 p[h.n]; default: u16 q; }",
	"v h; handed(size = h.n) x;",
	"v r[] while (n != 0);",
])
def test_nothing_is_measured_by_a_field_a_version_lacks(body: str) -> None:
	"""An older message has the next member's bytes there (26.1748)."""
	said = failure(SHAPES + "struct v [version = ver] { u8 ver; u8 a; "
	               "u8 n [since = 2]; }\nstruct S { " + body + " }")
	assert "is measured by `v.n`, which a message before version 2" in said


LAYOUT_DECIDING = """struct A { u8 a; }
struct B { u16 b; }
struct S {
	u8 n;
	u8 m;
	u8 off;
	u8 kind;
	u8 named[n];
	u8 arith[m * 2];
	u8 spot[1] at off;
	variant body switch (kind) {
		case 1:  A as_a;
		case 2:  B as_b;
		default: error;
	}
}
"""


def test_every_layout_deciding_field_is_refused_as_a_secret() -> None:
	"""The population, rather than the four cases above one at a time.

	`traverse.invalidating_members` already answers "which fields decide
	where later members sit", because the differential needs to know which
	setters shift the bytes underneath a view. That is 14.6's question read
	from the other end -- a field a writer can move the layout with is a
	field an observer can read the layout for -- so every driver it names
	must be refused as a secret.

	Containment rather than equality, and the gap is one case: a variant
	whose arms are all one width moves nothing, so it is not a driver, and
	it is refused anyway because reading an arm branches on the
	discriminant. The secret rule is the wider of the two and this asserts
	the direction that has to hold.

	Deriving the list here rather than typing it is what keeps this honest:
	a fifth source of layout dependence added to the differential arrives in
	this test as a fifth driver, and fails it until the secret check learns
	about it too. A list typed out would have gone on passing -- which is
	how three of the first four came to be missing.
	"""
	drivers = traverse.invalidating_members(build(LAYOUT_DECIDING).structs)["S"]
	assert drivers == {"n", "m", "off", "kind"}, \
		"the schema no longer exercises every source; the sweep below is " \
		"only as wide as this set"

	for driver in sorted(drivers):
		marked = LAYOUT_DECIDING.replace(f"\tu8 {driver};",
		                                 f"\tu8 {driver} [secret];")
		assert marked != LAYOUT_DECIDING, f"no field `{driver}` to mark"
		rendered = failure(marked)
		assert f"the secret field `{driver}`" in rendered
		assert "layout depends on secret material" in rendered


# -- strictness (14.5) ------------------------------------------------------


def test_lenient_is_not_canonical() -> None:
	body = "strictness = lenient;\nstruct S { u8 a; }\n"
	assert axis_of(body, "S.a", Axis.CANONICAL, preamble="") == Value("NonCanonical")


def test_strict_is_the_default_and_needs_no_directive() -> None:
	assert axis_of("struct S { u8 a; }", "S.a", Axis.CANONICAL,
	               preamble="") == Value("Canonical")


def test_strict_may_be_stated_explicitly() -> None:
	body = "strictness = strict;\nstruct S { u8 a; }\n"
	assert axis_of(body, "S.a", Axis.CANONICAL, preamble="") == Value("Canonical")


def test_an_unknown_strictness_is_refused() -> None:
	with pytest.raises(SituError) as caught:
		parse_text("strictness = whatever;\nstruct S { u8 a; }\n")
	assert "expected `strict` or `lenient`" in caught.value.diagnostic.render()


# -- the canonicity checklist (14.4) ----------------------------------------
#
# Section 14.4 lists every structural source of encoding freedom and calls the
# list a checklist for the implementer. Each row here is one item, so a source
# that stops being detected shows up as a named failure rather than as a
# `require canonical` that quietly starts passing.

CANONICITY = [
	("endian native",
	 "endian native;\nstruct S [allow_host_dependent] { u16 a; }",
	 "endian-native"),
	("reserved [unknown]",
	 "struct S { u8 a; reserved u8 [unknown]; }",
	 "reserved-unknown"),
	("enum default = pass",
	 "enum E : u8 { one = 1, default = pass, }\nstruct S { E a; }",
	 "enum-default-pass"),
	("tlv unknown = preserve",
	 "struct S { tlv opts (tag_type = u8, unknown = preserve); }",
	 "tlv-unknown-preserve"),
	("a non-minimal varint",
	 "varint_type v { encoding = leb128; max_bits = 32; }\nstruct S { v a; }",
	 "non-minimal-varint"),
	("strictness = lenient",
	 "strictness = lenient;\nstruct S { u8 a; }",
	 "strictness-lenient"),
]


@pytest.mark.parametrize(("cause", "body", "rule"), CANONICITY,
	ids=[case[0] for case in CANONICITY])
def test_every_source_of_non_canonicity_is_detected(cause: str, body: str,
		rule: str) -> None:
	entry = next(entry for entry in entries(body, preamble="endian big;\n").values()
	             if entry.vector.get(Axis.CANONICAL).base == "NonCanonical")

	assert rule in [w.rule.name for w in entry.blame(Axis.CANONICAL)], (
		f"{cause} is not blamed on `{rule}`")


def test_a_non_deterministic_codec_is_not_canonical() -> None:
	"""The seventh item, which needs a signature rather than a construct.

	A transform that can produce more than one output for the same input makes
	the region it covers non-canonical whatever the schema around it does.
	"""
	sloppy = CODEC.replace("\tdeterministic;\n", "")
	held   = entries("""struct S {
		sealed(aead) { u32 inner; }
		tag u8[16];
	}
	""", preamble="endian big;\n" + sloppy)

	entry = held["S.sealed.inner"]
	assert entry.vector.get(Axis.CANONICAL) == Value("NonCanonical")


def test_require_canonical_passes_on_a_sealed_deterministic_packet() -> None:
	"""Positional layout plus a deterministic codec: exactly one encoding.

	This is what makes a format signable at all, and it is the property
	protobuf cannot offer for five independent reasons (section 9.7).
	"""
	assert discharge(SEALED + "require canonical(S);")[-1].satisfied


# -- a tag's covered run is its own struct's (26.527) ------------------------


NESTED_SAME_NAME = """
codec summing { kernel = ones_complement(width = 16); }
impl summing derived;

struct leaf {
	authenticated body { u16 y; }
	checksum u8 lsig[2] covers(body) is summing;
}
struct outer {
	authenticated body { u16 own_field; }
	leaf first;
	checksum u8 osig[2] covers(body) is summing;
}
"""


def test_a_covered_run_stops_at_its_own_structs_regions() -> None:
	"""`tag_covers` holds bare names, so `covered_run` gathered a nested
	struct's same-named region too and returned a span across both.

	`outer.osig` covers `outer.body`, two bytes. The run returned
	`outer.body..outer.first.body` -- four -- so the checksum ran over
	twice the bytes the schema declares.

	The language requires every `authenticated` region to carry a tag,
	which is what makes the two adjacent: `outer.body` then `outer.first`,
	whose own region starts immediately. With a second nested member the
	intervening tag breaks contiguity and the run is refused instead,
	which is the same fault wearing a harmless face.
	"""
	schema   = parse_text(PREAMBLE + NESTED_SAME_NAME)
	resolved = resolve(schema, solve(schema))

	held = resolved.structs["outer"]
	tag  = next(entry.placement for entry in traverse.own_entries(held)
	            if entry.placement.path == "outer.osig")

	run = traverse.covered_run(held, tag)
	assert run is not None, "one region is a contiguous run"
	first, last = run

	# Asserted through `covered_run`, which exists either side of the
	# fix, rather than through the helper the fix introduced. A test
	# that names a new symbol cannot fail against the old code -- it
	# raises AttributeError, which is a crash where the control should
	# be a message, and proves only that the symbol is new.
	assert (first.path, last.path) == ("outer.body", "outer.body"), \
		"the run reached a nested struct's region of the same name"
	assert first.offset_bits is not None and last.offset_bits is not None
	assert (last.offset_bits + last.size_bits) - first.offset_bits == 16, \
		"the span is two bytes; four means it swallowed outer.first.body"


def test_every_backend_writes_the_covered_span_it_is_given() -> None:
	"""The reason the one above matters: all four emit this number.

	They derive it from one function, so before the fix all four agreed
	on 4 and the differential harness could not tell them apart. Only
	the schema says 2.
	"""
	sources = _generated(NESTED_SAME_NAME)

	for lang, text in sources.items():
		after = text.split("osig_covered", 1)[1]
		window = after[:400]
		assert "end   = 2" in window or "end = 2" in window, \
			f"{lang} emitted a covered span that is not two bytes"


# -- a sealed region that ends at a delimiter (26.535) ----------------------


SEALED_UNTIL = """
codec sealed_stuffing {
	granularity = byte;
	seekable    = linear;
	authenticated;
	invertible;
	deterministic;
	expansion   = ratio_exact(2, 1);
}
impl sealed_stuffing extern "my_sealed_stuffing";

struct framed {
	u8     lead;
	sealed body(sealed_stuffing) until "\\xC0" { u8 inner; }
	tag u8 sig[16] covers(body);
}
"""


def test_a_sealed_region_can_end_at_a_delimiter() -> None:
	"""Authenticated dot-stuffing: a body that ends at a delimiter AND
	carries a tag.

	`ast.Sealed` simply lacked the field, so `traverse.classify` had
	answered DELIMITED for a condition whose `sealed` half no schema
	could reach. 13.6 already settled the framing -- the scan is over
	the ENCODED bytes, because that is the form the terminator is
	unambiguous in -- so the grammar was the only missing part.
	"""
	schema   = parse_text(PREAMBLE + SEALED_UNTIL)
	resolved = resolve(schema, solve(schema))

	body = next(entry.placement
	            for entry in resolved.structs["framed"].entries
	            if entry.placement.path == "framed.body")
	assert body.kind == "sealed"
	assert body.delimiters == (b"\xc0",)


def test_every_backend_frames_a_delimited_seal_and_gates_it() -> None:
	"""The scan is in ADDITION to the gate, not instead of it.

	C does not use `traverse.classify` -- it hand-rolls the dispatch --
	and its `sealed` branch returned before reaching any delimiter
	handling. The other three followed the shared classifier, so the
	grammar alone left C emitting call sites for a scan nothing
	defined: `implicit declaration of situ_framed_body_span_from`. The
	header would not compile, which is the good failure, and the
	corpus compile gates are what caught it.

	Asserted on all four rather than on C, because a guard naming the
	backend that was wrong is a guard that cannot see the next one.

	**The assertion is on the DEFINITION, not on the name appearing.**
	The first version of this test tested `"body_span_from" in text` and
	passed against the broken emitter, because a call site mentions the
	accessor exactly as loudly as a definition does -- which is the same
	mis-measurement that made the bug look absent when it was counted by
	grep. Each backend spells a definition its own way, so the patterns
	are listed rather than inferred.
	"""
	defined = {
		"c":      "uint32_t situ_framed_body_span_from(situ_view_t",
		"cpp":    "std::uint32_t body_span_from(std::uint32_t",
		"python": "def body_span_from(self",
		"rust":   "fn body_span_from(&self",
	}
	sources = _generated(SEALED_UNTIL)

	for lang, text in sources.items():
		assert defined[lang] in text, \
			f"{lang} calls a scan for the seal that it never defines"
		assert ("body_open" in text or "open_body" in text
		        or "body_gate" in text), f"{lang} emits no gate for the seal"
