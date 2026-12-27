"""Whole-schema well-formedness checks.

Situ has no field numbers: position carries identity and names are the identity
(project.md section 4). Every duplicate here would be a silent correctness
problem rather than a style one.
"""

from __future__ import annotations

import ast as python_ast
import re
from pathlib import Path
from types import SimpleNamespace

import pytest

from situc import wellformed
from situc import ast
from situc.diagnostics import SituError
from situc.layout import solve
from situc.parser import ATTRIBUTE_NAMES, BARE_ATTRIBUTE_NAMES, parse_text
from situc.types import NUMERIC_BOUNDS
from situc.resolve import ResolvedSchema, resolve
from situc.unparse import unparse


def rendered(source: str) -> str:
	with pytest.raises(SituError) as caught:
		parse_text(source, path="s.situ")
	return caught.value.diagnostic.render()


def discharged(source: str) -> str:
	"""The report from DISCHARGING the requirements, not from parsing.

	A `require` parses fine and fails when it is evaluated against the
	capability vectors, which needs the layout and the resolved schema --
	so a helper that stops at the parser sees no error at all.
	"""
	from situc import requirements			# noqa: PLC0415
	from situc.resolve import resolve		# noqa: PLC0415

	parsed = parse_text(source, path="s.situ")
	with pytest.raises(SituError) as caught:
		requirements.discharge(parsed, resolve(parsed, solve(parsed)))
	return caught.value.diagnostic.render()


# -- duplicate declarations -------------------------------------------------



# -- `when`: messages a schema carries (0051) --------------------------------


WHEN_PREAMBLE = ("endian big;\n"
                 "enum kind : u8 {\n"
                 "\thello = 1,\n"
                 "\tbye   = 2,\n"
                 "}\n"
                 "struct packet { u8 mode; u8 flags; }\n"
                 "struct other { u8 x; }\n")


def when_refused(body: str) -> str:
	with pytest.raises(SituError) as caught:
		parse_text(WHEN_PREAMBLE + body + "\n")
	return caught.value.diagnostic.render()


def test_a_when_may_name_an_enum_constant() -> None:
	"""An enum member is a constant, and it is spelled like a path.

	`kind.bye` parses as `Access(NameRef('kind'), 'bye')`, exactly as
	`packet.mode` does, so the two-message check read it as a second
	message and refused the only spelling that uses the enum's NAME --
	leaving the bare number, which is what an enum exists to replace.
	Reported by bbq-predictor as the second of its minor items.
	"""
	parsed = parse_text(
		WHEN_PREAMBLE
		+ 'when packet.mode == kind.bye refuse no_bye "a bye is refused";\n')
	wellformed.check(parsed)


def test_a_when_naming_an_enum_member_that_is_not_there_is_refused() -> None:
	"""And the member still has to exist.

	Skipping the check outright is what the first fix did, and
	`kind.farewell` then reached the code generator and raised
	`UnknownName` as a traceback -- the same failure the conditional-holder
	refusal next door was written for, met one construct over. Section
	17.0: a crash is not a diagnostic.
	"""
	report = when_refused(
		'when packet.mode == kind.farewell refuse no_bye "x";')
	assert "has no member `farewell`" in report
	assert "members are: bye, hello" in report


def test_a_when_over_two_messages_is_a_relation() -> None:
	"""The construct that already exists takes two messages as parameters in
	temporal order (0030). A `when` is evaluated against ONE view, so a
	predicate reaching across is not a `when` that needs widening -- it is a
	second spelling of a relation."""
	report = when_refused(
		'when packet.mode == other.x refuse mixed "x";')

	assert "names members of `packet` and `other`" in report
	assert "`relation`" in report


def test_two_whens_may_not_share_a_name() -> None:
	"""The name is what a consumer keys on, so two messages behind one
	identity cannot be told apart. The TEXT may say anything."""
	report = when_refused('when packet.mode == 3 note twice "a";\n'
	                      'when packet.flags == 1 warn twice "b";')

	assert "names two messages" in report
	assert "keys on" in report


def test_a_when_that_reads_nothing_is_refused() -> None:
	"""A statement that does not depend on the bytes is always true or
	always false, and either way it is not about this message."""
	assert "reads no member" in when_refused('when 1 == 1 note constant "x";')


def test_a_when_names_a_field_that_exists() -> None:
	assert "has no field `nope`" in when_refused(
		'when packet.nope == 3 note bad "x";')


#: A struct whose members sit where a view cannot read them unconditionally.
CONDITIONAL = ("endian big;\n"
               "codec aead { tag_bytes = 16; nonce_bytes = 12;\n"
               "\tgranularity = byte; length_preserving; seekable;\n"
               "\tauthenticated; invertible; deterministic; }\n"
               "impl aead extern \"x\";\n"
               "struct probe {\n"
               "\tu8 k;\n"
               "\tu8 nonce[12];\n"
               "\tvariant b switch (k) { case 1: u8 armed; default: error; }\n"
               "\tsealed(aead, nonce = nonce) { u8 hidden; }\n"
               "\ttag u8[16];\n"
               "\tauthenticated body { u8 shown; }\n"
               "\tchecksum u8[2] covers(body);\n"
               "}\n")


def _conditional_refused(body: str) -> str:
	with pytest.raises(SituError) as caught:
		parse_text(CONDITIONAL + body + "\n")
	return caught.value.diagnostic.render()


def test_a_when_may_not_read_a_variant_arm() -> None:
	"""It raised `UnknownName` out of the code generator (26.439).

	Whether an arm member is there at all is the discriminant's answer, so
	a predicate over the whole view cannot read it. `map` printed the path
	and all four backends then failed to emit the check -- a traceback for
	the most ordinary schema of its family, a constraint on an optional
	field.
	"""
	report = _conditional_refused('when probe.armed == 0 refuse bad "x";')

	assert "which is inside a variant arm" in report
	assert "not readable from a view of `probe`" in report


def test_a_when_may_not_read_a_sealed_interior() -> None:
	"""Same refusal, same reason: the interior is reached through the gate,
	and every accessor on it takes that gate (26.439)."""
	assert "inside a `sealed` region" in _conditional_refused(
		'when probe.hidden == 0 refuse bad "x";')


def test_a_when_may_read_an_authenticated_interior() -> None:
	"""The control, and the half that says what was refused.

	An `authenticated` region is not a gate: its members sit at the offsets
	they would have had anyway and the view reads them directly. A refusal
	keyed on "inside a region" rather than on readability would fail here,
	and this shape builds in all four backends today.
	"""
	schema = parse_text(CONDITIONAL
	                    + 'when probe.shown == 0 refuse bad "x";\n')

	assert schema is not None


def test_a_when_may_read_a_plain_member() -> None:
	"""The second control: the ordinary case must stay ordinary."""
	schema = parse_text(CONDITIONAL + 'when probe.k == 3 note fine "x";\n')

	assert schema is not None


def test_a_when_needs_a_severity_the_language_has() -> None:
	"""Three and no fourth: a fourth would be situ adopting one consumer's
	presentation model."""
	report = when_refused('when packet.mode == 3 shout loud "x";')

	assert "unknown severity `shout`" in report
	assert "expected `refuse`, `warn` or `note`" in report


def test_a_when_needs_its_default_text() -> None:
	"""An identity with no rendering leaves the sentence in hand-written
	code, which is what the construct exists to remove."""
	assert "has no text" in when_refused(
		'when packet.mode == 3 note legacy_framing;')


def test_duplicate_struct_name_rejected() -> None:
	assert "struct `S` is declared more than once" in rendered(
		"struct S { u8 a; } struct S { u8 b; }")


def test_duplicate_enum_name_rejected() -> None:
	assert "enum `E` is declared more than once" in rendered(
		"enum E : u8 { a = 1, } enum E : u8 { b = 2, }")


def test_duplicate_const_name_rejected() -> None:
	assert "const `N` is declared more than once" in rendered("const N = 1; const N = 2;")


def test_struct_and_const_share_one_namespace() -> None:
	"""`Foo x[Foo];` would be unreadable if they did not."""
	report = rendered("const X = 1; struct X { u8 a; }")
	assert "declared more than once" in report
	assert "types and constants share one namespace" in report


def test_struct_and_enum_collide() -> None:
	assert "declared more than once" in rendered(
		"struct X { u8 a; } enum X : u8 { a = 1, }")


def test_redeclaration_points_at_both_sites() -> None:
	report = rendered("struct S { u8 a; }\nstruct S { u8 b; }")
	assert "redeclared here" in report
	assert "first declared here" in report
	assert "s.situ:1:1" in report
	assert "s.situ:2:1" in report


# -- duplicate members ------------------------------------------------------


def test_duplicate_field_name_rejected() -> None:
	report = rendered("struct S { u8 a; u16 a; }")
	assert "field `a` is declared more than once" in report
	assert "the name is the identity" in report


def test_duplicate_field_across_a_positional_block_rejected() -> None:
	"""A positional block asserts staticness; it does not open a scope."""
	assert "field `a` is declared more than once" in rendered(
		"struct S { u8 a; positional { u8 a; } }")


def test_duplicate_field_inside_a_positional_block_rejected() -> None:
	assert "field `a` is declared more than once" in rendered(
		"struct S { positional { u8 a; u8 a; } }")


def test_same_field_name_in_different_structs_is_fine() -> None:
	schema = parse_text("struct A { u8 value; } struct B { u8 value; }")
	assert len(schema.structs()) == 2


def test_duplicate_enum_member_rejected() -> None:
	assert "enum member `a` is declared more than once" in rendered(
		"enum E : u8 { a = 1, a = 2, }")


def test_same_member_name_in_different_enums_is_fine() -> None:
	schema = parse_text("enum A : u8 { none = 0, } enum B : u8 { none = 0, }")
	assert len(schema.enums()) == 2


# -- duplicate attributes ---------------------------------------------------


def test_duplicate_attribute_rejected() -> None:
	assert "attribute `must_eq` is declared more than once" in rendered(
		"struct S { u8 a [must_eq = 1, must_eq = 2]; }")


def test_duplicate_struct_attribute_rejected() -> None:
	assert "attribute `allow_straddle` is declared more than once" in rendered(
		"struct S [allow_straddle, allow_straddle] { u8 a; }")


def test_duplicate_reserved_attribute_rejected() -> None:
	assert "attribute `preserve` is declared more than once" in rendered(
		"struct S { reserved u8 [preserve, preserve]; }")


def test_distinct_attributes_are_fine() -> None:
	schema = parse_text("struct S { u8 a [must_eq = 1, max = 4]; }")
	assert len(schema.structs()) == 1


# -- const shadowing an attribute name --------------------------------------


def test_const_named_after_an_attribute_rejected() -> None:
	"""Closes the hole left by decision 0006.

	`const secret = 4;` would make `u8 buf[secret];` parse as a flag rather
	than an array size, silently, with no way to spell the other reading.
	"""
	report = rendered("const secret = 4;")
	assert "collides with an attribute name" in report
	assert "would read as an attribute, not as an array size" in report


@pytest.mark.parametrize("name", ["secret", "preserve", "rw", "w1c", "unknown"])
def test_attribute_names_are_all_refused_as_constants(name: str) -> None:
	assert "collides with an attribute name" in rendered(f"const {name} = 1;")


def test_ordinary_const_names_are_fine() -> None:
	schema = parse_text("const MAX_PAYLOAD = 1500; struct S { u8 buf[MAX_PAYLOAD]; }")
	assert len(schema.consts()) == 1


def test_the_check_covers_the_whole_vocabulary() -> None:
	"""If a name is added to BARE_ATTRIBUTE_NAMES it must also become an
	illegal constant name, or decision 0006's ambiguity reopens for it."""
	for name in BARE_ATTRIBUTE_NAMES:
		assert "collides with an attribute name" in rendered(f"const {name} = 1;")


# -- type resolution --------------------------------------------------------


def test_unknown_type_rejected() -> None:
	report = rendered("struct S { Nope x; }")
	assert "unknown type `Nope`" in report
	assert "expected a scalar type or a struct or enum declared in this file" in report


def test_unknown_type_suggests_a_near_match() -> None:
	report = rendered("struct Header { u8 a; } struct S { Heade x; }")
	assert "a type named `Header` is declared; did you mean that?" in report


def test_unknown_type_suggests_a_case_difference() -> None:
	report = rendered("struct Header { u8 a; } struct S { header x; }")
	assert "did you mean that?" in report


def test_unknown_type_offers_no_wild_suggestion() -> None:
	"""A confident wrong suggestion is worse than none."""
	report = rendered("struct Header { u8 a; } struct S { Payload x; }")
	assert "did you mean" not in report


def test_unknown_type_in_a_positional_block_rejected() -> None:
	assert "unknown type `Nope`" in rendered("struct S { positional { Nope x; } }")


def test_forward_reference_to_a_later_struct_is_fine() -> None:
	"""Declaration order is not use order; the layout solver orders the work."""
	schema = parse_text("struct Outer { Inner x; } struct Inner { u8 a; }")
	assert len(schema.structs()) == 2


def test_enum_used_as_a_field_type_resolves() -> None:
	schema = parse_text("enum E : u8 { a = 1, } struct S { E kind; }")
	assert len(schema.structs()) == 1


def test_an_unknown_type_is_refused_even_where_a_file_imports() -> None:
	"""Type resolution used to step aside entirely when a schema imported,
	because the name might live in the imported file. Imports resolve now
	(17.0a), so every name a schema can see is present by the time this runs
	and an unknown one is a typo again."""
	assert "unknown type `Elsewhere`" in rendered(
		BUFFER + "struct S { Elsewhere x; }\n")


def test_an_unknown_type_without_an_import_does_not_blame_one() -> None:
	"""The note is conditional, and a schema with no import must not be told
	to look at one."""
	with pytest.raises(SituError) as caught:
		solve(parse_text('target buffer;\nendian big;\n'
		                 'struct s { elsewhere x; }'))

	assert "import resolution" not in caught.value.diagnostic.render()


# -- recursion --------------------------------------------------------------


def test_direct_recursion_rejected() -> None:
	assert "contains itself" in rendered("struct Node { u8 tag; Node next; }")


def test_mutual_recursion_rejected() -> None:
	assert "cycle: A -> B -> A" in rendered("struct A { B b; } struct B { A a; }")


def test_recursion_survives_the_other_checks() -> None:
	"""Recursion runs last, so a schema with both faults reports the other one
	first; this one has only the cycle."""
	report = rendered("struct A { B b; } struct B { C c; } struct C { A a; }")
	assert "recursive" in report
	assert "recursion needs a bound" in report


def test_an_encoding_situ_cannot_check_is_refused() -> None:
	"""`ascii` and `utf8` are validated; anything else would be a claim the
	generated code never tests, which is worse than declaring nothing."""
	message = rendered("struct s { u8 name[8] [encoding = zzz]; }")

	assert "not an encoding situ validates" in message
	assert "`ascii` and `utf8`" in message


def test_bare_utf16_is_refused_and_names_the_two_orders() -> None:
	"""`utf16` alone does not say the byte order, and a default would be a
	guess a byte-swapped string passes silently (0044). The message points at
	the two named forms rather than merely refusing."""
	message = rendered("struct s { u16 name[8] [encoding = utf16]; }")

	assert "not an encoding situ validates" in message
	assert "utf16le" in message and "utf16be" in message


def test_utf16_on_an_eight_bit_element_is_refused() -> None:
	"""utf16 reads two-byte code units, so it validates a `u16` run and not a
	`u8` one; a check over the wrong element is worse than none (0044)."""
	message = rendered(BUFFER + "struct b { u8 s[8] [encoding = utf16le]; }\n")

	assert "16-bit encoding on a 8-bit element" in message
	assert "u16" in message


def test_utf8_on_a_sixteen_bit_element_is_refused() -> None:
	"""The mirror: ascii and utf8 read one byte at a time, so a `u16` run
	declaring one validates something other than the schema means."""
	message = rendered(BUFFER + "struct b { u16 s[8] [encoding = utf8]; }\n")

	assert "8-bit encoding on a 16-bit element" in message


def test_utf16le_on_a_sixteen_bit_run_is_accepted() -> None:
	parse_text(BUFFER + "struct b { u16 s[8] [encoding = utf16le]; }\n",
	           path="s.situ")


# -- what may seal (decision 0019) -------------------------------------------


AEAD = """codec aead {
	granularity = byte;
	length_preserving;
	seekable;
	authenticated;
	invertible;
	deterministic;
}
"""

PLAIN = """codec plain {
	granularity = byte;
	length_preserving;
	seekable;
	invertible;
	deterministic;
}
"""

SEALING = """struct h { u8 v; u16 length; }
struct s {
	u8 hop;
	authenticated { h hdr; u8 nonce[12]; }
	sealed(%s, nonce = nonce) { u16 inner; }
	tag u8[16];
}
"""


def test_a_codec_that_does_not_authenticate_cannot_seal() -> None:
	"""Section 14.3's gate hands out the interior once a tag has verified. A
	codec with no tag makes that a promise nothing keeps -- the ceremony
	without the substance."""
	message = rendered(PLAIN + 'impl plain extern "p";\n' + SEALING % "plain")

	assert "does not authenticate, so it cannot seal" in message
	assert "no tag to verify" in message
	assert "coded(plain)" in message


def test_a_derived_implementation_cannot_seal() -> None:
	"""Generated code is table driven, and a table indexed by secret data is a
	cache-timing channel -- which 14.6 forbids and this would reintroduce.

	No kernel derives `authenticated`, so the reachable case is a *pipeline*
	whose authentication comes from an extern stage and whose implementation is
	generated anyway. That is open question 12's own example: encrypt-then-code,
	where situ would emit a table-driven Reed-Solomon over sealed plaintext.
	"""
	body = (AEAD + 'impl aead extern "my_aead";\n'
	        "codec rs { kernel = polynomial(field = 256, n = 255, k = 223); }\n"
	        "impl rs derived;\n"
	        "codec protected = aead |> rs;\n"
	        "impl protected derived;\n" + SEALING % "protected")
	message = rendered(body)

	assert "has a derived implementation, so it cannot seal" in message
	assert "cache-timing channel" in message
	assert "extern" in message


def test_an_extern_authenticating_codec_may_seal() -> None:
	"""Which is the way out both diagnostics name, so it has to work."""
	parse_text(AEAD + 'impl aead extern "my_aead";\n' + SEALING % "aead")


def test_a_transform_that_does_not_authenticate_may_still_code() -> None:
	"""`coded` is for exactly this: a transform with no security claim."""
	parse_text(PLAIN + 'impl plain extern "p";\n'
	           "struct s { u8 hop; coded body(plain) { u16 inner; } }\n")


# -- invariants (open question 3) --------------------------------------------


def test_an_invariant_must_name_a_field_that_exists() -> None:
	message = rendered("struct s { u16 total; }\ninvariant s.nope == 1;")

	assert "has no field `nope`" in message
	assert "nothing would keep it true" in message


def test_an_invariant_must_name_a_struct_that_exists() -> None:
	message = rendered("struct s { u16 total; }\ninvariant other.total == 1;")

	assert "unknown struct `other`" in message


def test_an_invariant_may_not_reach_across_structs() -> None:
	"""It is evaluated against one view, and a field of another struct is not
	reachable from it."""
	message = rendered("struct a { u16 n; }\nstruct s { u16 total; }\n"
	                   "invariant s.total == size(a.n);")

	assert "not a field of `s`" in message
	assert "outside the struct this invariant maintains" in message


def test_an_invariant_may_not_derive_a_field_from_itself() -> None:
	"""Recomputing it would read the value it is about to write."""
	message = rendered("struct s { u16 total; u8 body[4]; }\n"
	                   "invariant s.total == s.total + 1;")

	assert "derives from itself" in message
	assert "circular" in message


def test_an_invariant_may_only_ask_layout_questions() -> None:
	"""`checksum(s.a)` used to reach the backends, which each declined it with
	"this build cannot evaluate it" -- true of a dynamic offset on a target
	that cannot resolve one, and misleading about a question that does not
	exist anywhere. A reader told the build was at fault goes looking for a
	better compiler."""
	message = rendered("struct s { u16 total; u8 a; }\n"
	                   "invariant s.total == checksum(s.a);")

	assert "`checksum` is not something an invariant can ask" in message
	assert "not a layout question" in message
	assert "`count`, `offset`, `size`" in message


def test_the_refusal_names_what_a_computed_value_actually_is() -> None:
	"""A blame chain has to end in a remedy (section 17). Here the remedy is
	not a different expression but a different construct: a value derived from
	the bytes is a tag or a codec, and those have their own dirty bits."""
	message = rendered("struct s { u16 total; u8 a; }\n"
	                   "invariant s.total == crc32(s.a);")

	assert "is a codec or a tag, not an invariant" in message


@pytest.mark.parametrize("right", ["s.a + s.b", "size(s.a) + s.b", "s.b"])
def test_an_invariant_reads_no_value(right: str) -> None:
	"""It was taken, recomputed by nobody and asked by no reader (26.1759)."""
	message = rendered("struct s { u16 total; u8 a; u8 b; }\n"
	                   f"invariant s.total == {right};")
	assert "an invariant cannot read what `s." in message
	assert f"when s.total != {right} refuse" in message


def test_a_nested_call_is_refused_too() -> None:
	"""The walk has to reach arguments, not just the outermost call."""
	message = rendered("struct s { u16 total; u8 a; }\n"
	                   "invariant s.total == size(s.a) + popcount(s.a);")

	assert "`popcount` is not something an invariant can ask" in message


# -- versioned members (section 19.4) ----------------------------------------


def test_a_member_may_not_arrive_before_one_declared_earlier() -> None:
	"""The whole of `[since]`. Situ has no field numbers, so a member inserted
	before an existing one moves every byte after it -- and a schema claiming
	"this arrived in v2" is making a compatibility claim that has to be true."""
	message = rendered("struct s [version = v] { u8 v; u32 b [since = 2]; u16 a; }")

	assert "arrives in version 1, after a member that arrives in 2" in message
	assert "append-only" in message


def test_a_tag_may_not_follow_a_versioned_member_either() -> None:
	"""Every member that occupies bytes is in the order, not only fields
	(26.772). A tag after a region holding `b [since = 2]` was accepted,
	the minimum was taken where `b` starts, and the tag sat at a constant
	offset past it: Rust panicked on a whole version-1 message."""
	message = rendered(
		"struct s [version = v] { u8 v;"
		" authenticated part { u8 a; u16 b [since = 2]; }"
		" tag u8 mac[4] covers(part); }")

	assert "`mac` arrives in version 1, after a member that arrives in 2" \
		in message


def test_a_tag_before_a_versioned_region_is_fine() -> None:
	"""The same members with the tag first: nothing follows `b`."""
	parse_text("struct s [version = v] { u8 v; tag u8 mac[4] covers(part);"
	           " authenticated part { u8 a; u16 b [since = 2]; } }")


def test_a_versioned_member_needs_a_version_field() -> None:
	"""A reader has to know which version a message is before it knows whether
	the bytes are there."""
	message = rendered("struct s { u32 b [since = 2]; }")

	assert "has a versioned member and no version field" in message


def test_the_version_field_may_not_be_versioned() -> None:
	message = rendered("struct s [version = v] { u8 v [since = 2]; u16 a [since = 2]; }")

	assert "cannot be one of them" in message
	assert "know the version to find the version" in message


def test_the_version_field_must_hold_a_number() -> None:
	message = rendered("struct s [version = v] { u8 v[4]; u16 a [since = 2]; }")

	assert "not a single scalar" in message


def test_a_version_field_with_nothing_versioned_yet_is_fine() -> None:
	"""The ordinary first revision of an extensible format. Refusing it would
	force the attribute into the same commit as the first new member, which is
	where its absence matters least."""
	parse_text("struct s [version = v] { u8 v; u16 a; }")


# -- runs ending on a condition (section 8.6.6) ------------------------------


def test_a_while_condition_may_only_read_the_element() -> None:
	"""The enclosing struct's later members are placed after the run, so
	asking about one would be circular -- and its earlier members are a
	temptation worth refusing, because a condition mixing both scopes reads as
	though it were evaluated once and it is evaluated per element."""
	message = rendered("struct e { u8 n; }\n"
	                   "struct s { u8 k; e x[] while (k == 1); }")

	assert "has no field `k`" in message
	assert "not against `s`" in message


def test_a_run_condition_may_not_reach_an_element_through_a_subscript() -> None:
	"""The test above uses a name the element does not have, which is the safe
	path: a subscript whose TAIL names a real field walked straight through it.

	`paths_in` had no case for `ast.Index`, so `a[-1].v` reported `["v"]` --
	and `v` is a field of `e`, so the check found it and passed. All four
	backends then raised `UnknownName: 'a'` from `names.over_fields`, which is
	the complaint 26.253 answered and this spelling reopened (26.497)."""
	message = rendered("struct e { u8 v; }\n"
	                   "struct s { u8 n; e a[2]; e b[] while (a[-1].v != 0); }")

	assert "`a[-1].v` is a qualified name" in message


def test_a_subscript_on_a_field_the_element_really_has_is_refused() -> None:
	"""The worst spelling of the same thing, because nothing looks wrong.

	Here the dropped base IS a field of the element, so the shortened list was
	not merely accepted -- it was accepted for a correct-looking reason. The
	backends emitted `situ_elem_v_get(element)[0]`, subscripting a scalar, and
	the C compiler refused it: *"subscripted value is neither array nor
	pointer nor vector"*."""
	message = rendered("struct elem { u8 v; }\n"
	                   "struct s { elem items[] while (v[0] == 0); }")

	assert "has no field `v[0]`" in message


def test_a_when_predicate_may_not_reach_a_field_through_a_subscript() -> None:
	"""A `when` was attributed to the struct its truncated path named.

	`when s.a[0].b == 1` reported `["b"]`, so the predicate was read as naming
	`struct b` and the refusal was recorded against it -- in `situc doc`, and
	in the committed wire signature as `b refuses: bad_a when s.a[0].b == 1`.
	A peer contract naming a struct the predicate never reads is worse than a
	crash, because nothing downstream disagrees with it."""
	message = rendered("struct b { u8 q; }\n"
	                   "struct s { u8 n; u8 a[4]; }\n"
	                   "when s.a[0].b == 1 refuse bad_a \"wrong\";")

	# A run of bytes has no element to take a member of; the refusal says
	# that since `s.run[N].member` reads one of a run of structs (26.1484),
	# and still names `s`, not `b`.
	assert "`s.a` is no run of structs" in message


def test_an_invariant_may_not_name_a_field_through_a_subscript() -> None:
	"""The silent one, and the reason this is not just a crash bug.

	`size(msg.nosuchfield[0])` names a field the struct does not have, and the
	schema compiled: `check_invariants` iterates `paths_in(invariant.expr)`,
	which was empty, so it inspected nothing and passed as loudly as a real
	pass. The generated Python then carried *"No recompute_total: this backend
	cannot evaluate"* -- a declared invariant dropped, with the comment
	blaming the backend. Removing the `[0]` was refused all along."""
	message = rendered("struct rec { u8 v; }\n"
	                   "struct msg { u8 total; rec recs[2]; }\n"
	                   "invariant msg.total == size(msg.nosuchfield[0]);")

	assert "has no field `nosuchfield[0]`" in message


def test_a_run_may_not_say_twice_where_it_ends() -> None:
	message = rendered('struct e { u8 n; }\n'
	                   'struct s { e x[] until "\\r\\n" while (n == 1); }')

	assert "says twice where its run ends" in message


def test_a_condition_needs_a_run_to_end() -> None:
	message = rendered("struct s { u8 x while (x == 1); }")

	assert "there is no run to end" in message


def test_a_condition_needs_an_element_with_fields() -> None:
	message = rendered("struct s { u8 x[] while (x == 1); }")

	assert "which is not a struct" in message


# -- an attribute has to sit where something reads it (14.5, 17.0) ----------
#
# Spelling was checked and place was not, so `[equalize]` on a plain field or
# `[rw]` outside a register was accepted, dropped, and produced output
# byte-identical to the schema without it. Each entry in the table was settled
# by reading the code that consumes the attribute, not inferred from its name
# -- an over-restrictive table refuses valid schemas, which is worse than the
# silence it replaces, so every rule here has a control below it.

BUFFER = "target buffer;\nendian big;\nbit_order msb_first;\n\n"


def test_an_access_mode_outside_a_register_is_refused() -> None:
	text = rendered(BUFFER + "struct b { u16 x [rw]; }\n")
	assert "`[rw]` means nothing here" in text
	assert "field of a `register` struct" in text


def test_an_access_mode_on_a_register_field_is_accepted() -> None:
	"""The control. `layout._access_mode` reads these only when the struct is
	a register and the member is a field, which is exactly what is allowed."""
	parse_text("target mmio;\nendian big;\nbit_order msb_first;\n\n"
	           "register r @ 0x00 {\n"
	           "\twidth = 32;\n"
	           "\taccess_width = 32;\n"
	           "\tbit armed [rs];\n"
	           "\tbit done [w1c];\n"
	           "\tu16 rest;\n"
	           "\tbit spare [ro];\n"
	           "}\n", path="s.situ")


def test_equalize_off_a_variant_is_refused() -> None:
	text = rendered(BUFFER + "struct b { u16 x [equalize]; }\n")
	assert "`[equalize]` means nothing here" in text
	assert "`variant`" in text


def test_a_struct_attribute_on_a_member_is_refused() -> None:
	assert "`[allow_straddle]` means nothing here" in rendered(
		BUFFER + "struct b { u16 x [allow_straddle]; }\n")


def test_allow_unverified_read_off_a_sealed_region_is_refused() -> None:
	text = rendered(BUFFER + "struct b { u16 x [allow_unverified_read]; }\n")
	assert "`sealed` region" in text


def test_minimal_on_a_binary_scalar_is_refused() -> None:
	"""`radix_minimal` is read only where `radix` is set, so this is inert on
	a scalar whose value is stored as bits rather than written as digits."""
	text = rendered(BUFFER + "struct b { u16 x [minimal]; }\n")
	assert "radix-encoded number" in text


def test_minimal_on_a_radix_field_is_accepted() -> None:
	"""The control, and the one that caught an over-restrictive first draft:
	`decimal` sets `radix` on the field rather than leaving an attribute, so a
	rule keyed on the wrong thing refused `example/http`."""
	parse_text(BUFFER + 'struct b { decimal u16 code until " " max 4 [minimal]; }\n',
	           path="s.situ")


def test_the_diagnostic_says_the_output_would_be_identical() -> None:
	"""Which is the argument for refusing rather than warning: there is no
	way for a reader to tell from the generated code that it did nothing."""
	text = rendered(BUFFER + "struct b { u16 x [equalize]; }\n")
	assert "byte-identical to the schema without it" in text


def test_a_delimited_radix_field_survives_a_reprint() -> None:
	"""Found by the attribute check rather than looked for: `unparse` emitted
	no `until` at all and dropped the radix keyword, so

	    decimal u16 code until " " max 4 [minimal]

	came back as `u16 code [minimal]` -- which parses, means a plain binary
	scalar, and says so nowhere. The attribute rule turned a silent change of
	meaning into a refusal, which is how it was noticed.
	"""
	source = BUFFER + 'struct b { decimal u16 code until " " max 4 [minimal]; }\n'
	once   = unparse(parse_text(source, path="s.situ"))
	assert "decimal u16 code" in once
	assert 'until " "' in once
	assert "max 4" in once
	# Idempotent, which is the property that says nothing is lost per pass
	# rather than merely surviving the first one.
	assert unparse(parse_text(once, path="s.situ")) == once


def test_a_predicate_used_as_a_function_says_which_it_is() -> None:
	"""`require max_size(x) <= N` is what both documents used to show.

	`max_size` is a capability PREDICATE whose bound is an argument --
	`max_size(X, n)` -- because a predicate answers yes or no about one
	axis and there is no value for a comparison to be made against.
	`project.md`'s own list spelled `aligned(X, n)` that way in the same
	block, so the prose disagreed with itself and the compiler followed
	one of its two conventions. Settled by the copyright holder
	2026-10-25: the argument form is right, and both documents are
	corrected.

	The message is still worth having, which is why this test is about
	the message rather than about the syntax: the old form is in every
	copy of the README anybody has already read. A reader who copies it
	was told only that `max_size` is "not a builtin", with the six
	builtins listed and no mention of the thing that does exist under
	that name. Reported by bbq-predictor as the first of its minor items.
	"""
	report = discharged("endian big;\n"
	                    "struct m { u8 n; u8 d[n]; }\n"
	                    "require max_size(m) <= 300;\n")
	assert "is a capability predicate, not a function" in report
	assert "`require max_size(X, n)`" in report
	# And the arity shows: `aligned` takes one too, `canonical` does not.
	report = discharged("endian big;\n"
	                    "struct m { u16 a; }\n"
	                    "require canonical(m.a) == 1;\n")
	assert "`require canonical(X)`" in report


def test_an_unknown_function_is_still_unknown() -> None:
	"""The control for the message above: a name that is no predicate
	gets the builtin list, which is the right answer for it."""
	report = discharged("endian big;\n"
	                    "struct m { u16 a; }\n"
	                    "require wibble(m.a) == 1;\n")
	assert "unknown function `wibble`" in report
	assert "builtins: align_up, count, max, min, offset, popcount, size" in report


def test_an_unknown_attribute_is_refused() -> None:
	"""An attribute situ has never heard of was accepted and dropped.

	The placement table settles where a *known* attribute may sit and says
	nothing about one that does not exist: `_attribute_place` returns `None`
	for a name it has no row for, which is the same answer it gives for a name
	that is correctly placed. Measured before this check existed --
	`[wibble = 16, pad_to = 4, utterly_made_up]` on a plain field compiled, and
	the emitted C was byte-identical to the schema with all three deleted.

	The other half of the language already refuses the same mistake: an
	invented `require` predicate is rejected as "not a builtin" with the
	builtins listed.
	"""
	text = rendered(BUFFER + "struct b { u8 a [wibble = 16]; }\n")
	assert "unknown attribute `wibble`" in text
	assert "byte-identical" in text


def test_an_unknown_attribute_suggests_a_near_name() -> None:
	"""A typo is the likely case, so the diagnostic names the near miss --
	one edit only, since a wider search produces confident wrong suggestions."""
	assert "`[min]` exists; did you mean that?" in rendered(
		BUFFER + "struct b { u8 a [mi = 3]; }\n")


def test_an_unknown_attribute_on_a_struct_is_refused() -> None:
	"""Struct attributes are a separate list and were checked separately."""
	assert "unknown attribute `wibble`" in rendered(
		BUFFER + "struct b [wibble] { u8 a; }\n")


def test_every_known_attribute_is_spelled_acceptably() -> None:
	"""The control: the check must not refuse a name the parser accepts.

	A vacuous version of the test above would pass just as loudly, so this
	asserts the complement -- every name in `ATTRIBUTE_NAMES` survives the
	spelling check, whatever the placement table then says about where it sits.
	"""
	for name in sorted(ATTRIBUTE_NAMES):
		source = BUFFER + "struct b { u8 a [%s]; }\n" % name
		try:
			parse_text(source, path="s.situ")
		except SituError as caught:
			# Refused for its place, its value or being unimplemented is
			# fine and expected -- refused for its *spelling* is not.
			assert "unknown attribute" not in caught.diagnostic.render(), name


def test_every_attribute_is_accounted_for() -> None:
	"""A new attribute has to have its place decided, or say it has not.

	The standing form of this section's rule. Without it the table is a
	snapshot that decays: an attribute added later would be neither placed nor
	listed as unplaced, and the silence it was added under is exactly what was
	just removed. Failing here is not a bug -- it is the question "where is
	this read?" arriving at the moment somebody can still answer it.
	"""
	placed = set(wellformed.PLACED_ATTRS)
	# Placed by rules that predate the table, in their own checks. The last
	# three were in `UNPLACED_ATTRS` and did not belong there: each already
	# refuses a wrong position with a better diagnostic than this table could
	# give, because each has the resolved layout to hand and this runs on the
	# AST.
	#
	#   bits             `Solver._narrow_bcd` -- "`[bits]` is for a
	#                    packed-decimal field, and `u8` is not one"
	#   since            `check_versions` -- a versioned member with no
	#                    version field on the struct
	#   require_aligned  `resolve._check_alignment` -- refuses a bit-packed
	#                    field, one with no static offset, and one that lands
	#                    short of its natural boundary
	#
	# `require_aligned` is the one that would have been got wrong by measuring
	# rather than reading: on `u8 a` at offset zero the generated C is
	# byte-identical with and without it, which looks exactly like an
	# unread attribute and is a check passing.
	#   stream           `check_parameters` -- "`[stream]` belongs on a
	#                    `parameter`", which is a better answer than a
	#                    position table can give: the attribute is legal on
	#                    exactly one KIND of member rather than in one place
	#                    in a declaration (0050).
	#   tag_order        `resolve._check_transform_tag_order` -- three
	#                    diagnostics of its own, including "`X` has
	#                    `tag_order` and no tag covers what it transforms",
	#                    which needs the resolved coverage this table does
	#                    not have.
	#
	# `tag_order` reached this list late: it was read by `resolve` and absent
	# from `ATTRIBUTE_NAMES` entirely, so neither table had an opinion and
	# the accounting above could not notice. Widening the unknown-attribute
	# walk is what surfaced it, by refusing the construct seven tests
	# exercise (26.544).
	#   counter ... expiry  `check_replays` -- a replay window's form is its
	#                    attributes taken together, one form or the other,
	#                    and a position table placing each alone could not
	#                    say "one form whole" (26.1120).
	#   index ... timeout `check_reassemblies` -- where a piece sits and the
	#                    bounds on what is in flight, held to that
	#                    declaration's own list (26.1123).
	#   media            `identify.recognisers` -- the media type a recognised
	#                    format answers with, read where the evidence is
	#                    compiled and nowhere else (26.1124).
	#   after            `_check_after` -- the sealed region a relation's
	#                    reply is matched behind, read off the relation and
	#                    refused on a member as the timing attributes are
	#                    (26.1122).
	from situc.parser import (IDENTIFY_ATTRIBUTES, REASSEMBLE_ATTRIBUTES,
	                          REPLAY_ATTRIBUTES)
	#   hops total       `check_follows` -- a `follow`'s two bounds, held
	#                    to that declaration and refused elsewhere (26.1475).
	elsewhere = {"hops", "total", "quoted", "escape", "timeout_ms", "retries",
	             "resend_ms",
	             "resend_part_ms", "retries_part", "after", "align",
	             "bits", "since", "require_aligned", "stream", "tag_order",
	             *REPLAY_ATTRIBUTES, *REASSEMBLE_ATTRIBUTES,
	             *IDENTIFY_ATTRIBUTES}

	known = (placed | wellformed.UNPLACED_ATTRS | elsewhere
	         | set(wellformed.UNIMPLEMENTED_ATTRS))

	assert set(ATTRIBUTE_NAMES) - known == set(), (
		"attribute with no place decided and not listed as unplaced")
	assert known - set(ATTRIBUTE_NAMES) == set(), (
		"a name in the tables that the parser does not accept")
	# The four groups do not overlap: an attribute is placed, or unplaced, or
	# unimplemented, and two of those at once is a table disagreeing with
	# itself rather than a fact about the language.
	assert not placed & wellformed.UNPLACED_ATTRS
	assert not placed & set(wellformed.UNIMPLEMENTED_ATTRS)


# The second batch. Each was settled by comparing the generated C *and* the
# capability map with and against the attribute -- an attribute can be read
# into one artifact and not the other, and a tool that inspected only the code
# called `[non_canonical]` inert on a plain field when it sets the canonical
# axis and a blame reason. `[trim]`, `[case_insensitive]` and
# `[nul_terminated]` were spared the same way and stay unplaced.


def test_a_reserved_policy_on_an_ordinary_field_is_refused() -> None:
	"""`_reserved_policy` reads these from a `reserved` member."""
	for name in ("preserve", "unknown", "must_be_one"):
		text = rendered(BUFFER + "struct b { u16 x [%s]; }\n" % name)
		assert "`reserved` member" in text


def test_a_reserved_policy_on_a_reserved_member_is_accepted() -> None:
	for name in ("preserve", "unknown", "must_be_one", "must_be_zero"):
		parse_text(BUFFER + "struct b { u8 a; reserved u8 [%s]; }\n" % name,
		           path="s.situ")


# The third batch. `[covers]` joins `[nonce]` and `[trusted]` as a spelling of
# something that is really a clause, and `[endian]`, `[min]`, `[max]` and
# `[must_eq]` get places. Each was measured in five positions -- generated C
# and capability map both -- before a rule was written for it.


def test_no_rmw_as_a_member_attribute_is_refused_as_misplaced() -> None:
	"""And not as unimplemented, which is what it used to say.

	`no_rmw` is a register *setting* -- `no_rmw;` in the body, like
	`volatile` -- and it is honoured: with it, `ctrl.enable` is
	`mutate=RewriteRequired` and has no single-bit setter; without it neither
	holds, which `test_a_partial_field_with_unsafe_reads_loses_its_setter`
	asserts and four tests in `test_registers` fail without.

	The old message was "read-modify-write suppression is not honoured by this
	build", so the compiler shipped a test proving the feature works beside a
	diagnostic telling authors it does not -- and sent them away from a safety
	property whose purpose is making an unsafe read-modify-write a compile
	error. Misplaced is not unimplemented.
	"""
	text = rendered(
		"target mmio;\nendian little;\nbit_order lsb_first;\n\n"
		"register r @ 0x00 {\n\twidth = 32;\n\taccess_width = 32;\n"
		"\tbit enable [rw, no_rmw];\n\treserved u31 [preserve];\n}\n")
	assert "`[no_rmw]` means nothing here" in text
	assert "a `register` body" in text
	assert "not implemented" not in text


# -- a pinned footprint, decision 0039 -------------------------------------


def test_a_pin_needs_an_array_sized_by_an_expression() -> None:
	"""Every refusal is a member that already answers "how many bytes is
	this", and two things saying one thing is 17.0's ambiguity rather than a
	redundancy to tolerate."""
	CASES = [
		("u8 a [size = 4];",                  "an array member"),
		("u8 a[8] [size = 8];",               "a literal length"),
		("u8 n; u8 a[remaining] [size = 8];", "`[remaining]` runs to"),
		('u8 a[] until ":" [size = 8]; u8 b;', "already say where"),
	]
	for body, expected in CASES:
		assert expected in rendered(BUFFER + "struct b { %s }\n" % body), body


def test_a_pin_on_an_expression_sized_array_is_accepted() -> None:
	"""The control. The pin is for exactly the member that has a length the
	message chooses and a footprint the schema wants fixed."""
	parse_text(BUFFER + "struct b { u8 n; u8 a[n] [size = 8]; }\n", path="s.situ")


# -- codec sizes, decision 0038 --------------------------------------------

SIZED_AEAD = (BUFFER + "codec ae {\n\tauthenticated;\n\tlength_preserving;\n"
        "\tinvertible;\n\ttag_bytes = 16;\n\tnonce_bytes = 12;\n}\n\n"
        'impl ae extern "x";\n\n')


def sealed(tag: str, nonce: str = "u8 nonce[12];") -> str:
	return (SIZED_AEAD + "struct s {\n\t" + nonce +
	        "\n\tsealed(ae, nonce = nonce) {\n\t\tu8 body[4];\n\t}\n\t"
	        + tag + "\n}\n")


def test_a_tag_matching_its_codec_is_accepted() -> None:
	"""The control, and the case every committed schema is in."""
	parse_text(sealed("tag u8[16];"), path="s.situ")


def test_a_tag_narrower_than_its_codec_is_refused() -> None:
	"""`tag u8[1]` used to compile beside a 16-byte AEAD, so a deliberate
	truncation and a typo were the same text."""
	text = rendered(sealed("tag u8[8];"))
	assert "is 8 bytes and `ae` produces 16" in text
	assert "`[truncated]`" in text


def test_a_truncated_tag_is_accepted_when_it_says_so() -> None:
	"""OSCORE uses eight bytes on constrained links, so truncation is a design
	choice rather than an error -- which is why it is made sayable rather than
	banned. The attribute is the author stating the loss is intended."""
	parse_text(sealed("tag u8[8] [truncated];"), path="s.situ")


def test_a_tag_wider_than_its_codec_is_refused_even_when_marked() -> None:
	"""`[truncated]` excuses a *narrower* tag and nothing else. No spelling
	gets more authentication out of a primitive than it produces, so there is
	nothing an author could mean by the wider case."""
	for tag in ("tag u8[32];", "tag u8[32] [truncated];"):
		text = rendered(sealed(tag))
		assert "is 32 bytes and `ae` produces 16" in text
		assert "authenticate nothing" in text


def test_a_nonce_of_the_wrong_width_is_refused() -> None:
	"""No exemption either way: a nonce is an input rather than a result, so a
	narrower one is a different nonce rather than a truncation of one."""
	text = rendered(sealed("tag u8[16];", "u8 nonce[8];"))
	assert "takes a 12-byte nonce" in text


def test_an_out_of_band_nonce_is_told_what_it_cannot_be() -> None:
	"""The remedy has to be one the reader can reach.

	A scalar `parameter` stops at 64 bits, so "widen the field" is impossible
	for a 12-byte nonce -- which is AES-GCM's and ChaCha20-Poly1305's, so the
	case an author is most likely to hit. What reaches one is a byte run
	(26.887), and the diagnostic spells it.

	The general remedy is unchanged for a nonce carried in the message,
	where widening is exactly right; the asymmetry is the point.
	"""
	body = ("endian big;\n\n"
	        "codec ae {\n\tauthenticated;\n\texpansion = +16;\n"
	        "\ttag_bytes = 16;\n\tnonce_bytes = 12;\n}\n\n"
	        "struct s {\n"
	        "\tparameter u64 iv;\n"
	        "\tu8 kind;\n"
	        "\tsealed body (ae, nonce = iv) {\n\t\tu8 payload[4];\n\t}\n"
	        "\ttag u8 seal[16];\n}\n")
	text = rendered(body)

	assert "takes a 12-byte nonce" in text
	assert "a scalar stops at 64 bits" in text, (
		"the parameter case was told to widen a field it cannot widen")
	assert "`parameter u8 iv[12];`" in text
	assert "widen the field" not in text


def test_a_nonce_in_the_message_is_still_told_to_widen() -> None:
	"""The control for the case above. A nonce the message carries is a
	byte run with no ceiling worth speaking of, so widening is the right
	advice and must survive the parameter case being special-cased."""
	text = rendered(sealed("tag u8[16];", "u8 nonce[8];"))
	assert "widen the field" in text
	assert "scalars stop at" not in text


def test_a_codec_that_states_no_size_checks_nothing() -> None:
	"""Silence claims nothing, which is already the rule for a declaration the
	compiler cannot verify. An extern codec's implementation belongs to
	somebody else, and an author who does not know its tag width must still be
	able to declare the codec."""
	quiet = (BUFFER + "codec ae {\n\tauthenticated;\n\tlength_preserving;\n"
	         "\tinvertible;\n}\n\n" + 'impl ae extern "x";\n\n'
	         "struct s {\n\tu8 nonce[12];\n"
	         "\tsealed(ae, nonce = nonce) {\n\t\tu8 body[4];\n\t}\n"
	         "\ttag u8[3];\n}\n")
	parse_text(quiet, path="s.situ")


def test_truncated_outside_a_tag_is_refused() -> None:
	"""Its place, so it cannot sit where `check_codec_sizes` never reads it."""
	text = rendered(BUFFER + "struct b { u8 a [truncated]; }\n")
	assert "belongs on a `tag`" in text
	assert "byte-identical to the schema without it" in text


# -- a checksum is the width of its code, 26.674 ---------------------------

#: A derived CRC states its width through its kernel rather than through
#: `tag_bytes`, which is how every codec in `std/kernels.situ` states it and
#: is the case the width check could not see at all until 26.674.
def crc(width: int, poly: int, name: str = "code") -> str:
	return (BUFFER + f"codec {name} {{\n\tkernel = polynomial(width = "
	        f"{width}, poly = {poly:#x}, init = 0x00);\n}}\n\n"
	        f"impl {name} derived;\n\n")


def checked(field: str, width: int = 7, poly: int = 0x09,
		name: str = "code") -> str:
	return (crc(width, poly, name) + "struct s {\n"
	        "\tauthenticated a {\n\t\tu8 body[4];\n\t}\n\t"
	        + field + "\n}\n")


def test_a_checksum_matching_its_kernel_is_accepted() -> None:
	"""The control, and the case the corpus is in.

	MMC's seven-bit CRC in a `u7` is an exact match, and the eleven
	comparable check fields in the corpus are all exact. A width check that
	refused this would be refusing `test/schema/edges.situ`'s `mmc_command`,
	which is verified against a real CMD0 (26.372).
	"""
	parse_text(checked("checksum u7 crc covers(a) is code;"), path="s.situ")


def test_a_checksum_narrower_than_its_kernel_is_refused() -> None:
	"""Seven bits for a 32-bit CRC compiled, and generated a check that
	cannot pass: every backend compared the whole computed value against the
	narrow stored one (26.674).

	The width check could not see it twice over -- it read the codec off the
	covered region, where only `sealed` carries one, and its width in bytes,
	where `7 % 8` answers "cannot tell".
	"""
	text = rendered(checked("checksum u7 crc covers(a) is code;",
	                        width = 32, poly = 0x04C11DB7))
	assert "is 7 bits and `code` produces 32" in text
	assert "narrower than the check it holds" in text
	assert "crc7_mmc" in text, "the remedy has to name a kernel this wide"


def test_a_byte_wide_checksum_narrower_than_its_kernel_is_refused() -> None:
	"""The same fault with a whole-byte field, which is the shape an adopter
	writes. Phrased in bytes because both widths are whole bytes."""
	text = rendered(checked("checksum u8 crc[1] covers(a) is code;",
	                        width = 32, poly = 0x04C11DB7))
	assert "is 1 bytes and `code` produces 4" in text


def test_a_checksum_wider_than_its_kernel_is_refused() -> None:
	"""The question 0067 left open, closed on a measurement (26.677).

	It was accepted at first on the reasoning that a narrow code in a wider
	field is zero-extended and compares exactly. It does not: the generated
	check compares the WHOLE field against the narrower value, so the spare
	bits decide the verdict and nothing in the schema says what they are.
	Measured in C -- crc7 of `12 34` is 0x20, and the check passes with the
	eighth bit clear and returns SITU_ERR_CHECKSUM with it set, for the same
	code over the same bytes.

	Two messages whose declared content is identical therefore get different
	verdicts, decided by a bit the schema never describes. The remedy is the
	one 0046 already built: name the narrow code and declare the spare bits,
	as `edges.situ`'s `mmc_command` does with MMC's stop bit.
	"""
	for field in ("checksum u8 crc[1] covers(a) is code;",
	              "checksum u8 crc[4] covers(a) is code;"):
		text = rendered(checked(field))
		assert "wider than the code it holds" in text
		assert "the spare bits decide the verdict" in text
		assert "must_be_zero" in text, "the remedy has to name the spelling"


def test_a_tag_wider_than_its_codec_is_still_refused() -> None:
	"""The control for the arm above, so that excusing a checksum does not
	quietly excuse a tag."""
	text = rendered(sealed("tag u8[32];"))
	assert "is 32 bytes and `ae` produces 16" in text
	assert "authenticate nothing" in text


def test_truncated_on_a_checksum_is_refused() -> None:
	"""`[truncated]` is a tag's. A codec compares the tag it is handed and
	applies its own convention; a checksum's comparison is generated, so
	truncating one asks situ which end of the value a format keeps -- a
	choice undetectable at runtime, which section 17.0 refuses to guess.

	It was accepted and read by nothing in codegen, which is how four
	backends came to compare a 32-bit CRC against one stored byte.
	"""
	text = rendered(checked("checksum u8 crc[1] covers(a) is code "
	                        "[truncated];", width = 32, poly = 0x04C11DB7))
	assert "belongs on a `tag`" in text
	assert "section 17.0" in text
	assert "byte-identical" not in text, (
		"removing it does not make this schema compile, so the general "
		"note about neutral removal must not be the one shown")


def test_a_truncated_tag_is_still_accepted() -> None:
	"""The other half of the family is untouched. OSCORE's eight bytes stay
	sayable, because the codec does that comparison and knows its own
	truncation."""
	parse_text(sealed("tag u8[8] [truncated];"), path="s.situ")


def test_a_checksum_cannot_name_a_codec_that_states_no_width() -> None:
	"""Why the width check is now total for a checksum, where 0038 had to
	accept silence for a tag.

	A checksum situ computes has to be one situ generates, so its codec is
	`derived` (0053) -- and a derived kernel states its width, which is how
	`_codec_output_bits` reads it. An extern codec, whose output width
	belongs to somebody else and is 0038's silent case, cannot be a
	checksum's at all. So there is no route left to the unsatisfiable
	comparison that 26.674 found, rather than a narrower one.
	"""
	quiet = (BUFFER + "codec code {\n\tauthenticated;\n}\n\n"
	         'impl code extern "x";\n\n'
	         "struct s {\n\tauthenticated a {\n\t\tu8 body[4];\n\t}\n"
	         "\tchecksum u8 crc[1] covers(a) is code;\n}\n")
	assert "is not a derived codec" in rendered(quiet)


def test_a_codec_size_must_be_a_literal() -> None:
	"""A size the compiler cannot see is one it cannot check a field against,
	and guessing would be worse than the silence 0038 permits."""
	text = rendered(BUFFER + "codec ae {\n\tauthenticated;\n"
	                "\ttag_bytes = 0;\n}\n")
	assert "needs a literal byte count" in text


def test_the_covers_attribute_is_refused() -> None:
	"""`covers(a, b)` is a clause on a `coded` region (14.1a). The attribute
	spelling is in `ATTRIBUTE_NAMES` for bracket disambiguation only, and is
	read by nothing -- the third of its kind after `nonce` and `trusted`."""
	assert "`covers` is not implemented" in rendered(
		BUFFER + "struct b { u8 a [covers = b]; u8 b; }\n")


def test_endian_on_a_single_byte_is_refused() -> None:
	"""A byte has no byte order, so nothing narrows and nothing is emitted."""
	text = rendered(BUFFER + "struct b { u8 a [endian = little]; }\n")
	assert "more than one byte" in text


def test_endian_on_a_struct_member_is_refused() -> None:
	"""The case worth having a diagnostic for: it looks like it should reach
	the members inside and does not, because the inner struct's scope was
	narrowed from its own declaration. 8.3 scopes `endian` per struct and per
	field, and a struct-typed member is neither."""
	assert "does not pass one inward" in rendered(
		BUFFER + "struct i { u16 x; }\nstruct b { i a [endian = little]; }\n")


def test_endian_on_a_wider_scalar_is_accepted() -> None:
	"""The control. A table that refuses a valid schema is worse than the
	silence it replaces -- including on an array, whose elements each have a
	byte order."""
	for decl in ("u16 a", "u16 a[4]", "u32 a"):
		parse_text(BUFFER + "struct b { %s [endian = little]; }\n" % decl,
		           path="s.situ")


def test_a_bound_on_an_array_is_refused() -> None:
	"""An array has no single value for `validate` to compare."""
	for name in ("min = 1", "max = 4", "must_eq = 2"):
		text = rendered(BUFFER + "struct b { u16 a[4] [%s]; }\n" % name)
		assert "no single value to bound" in text


def test_a_bound_on_a_struct_typed_member_is_refused() -> None:
	"""It has no value either, and this one was costing something.

	`bound-unbounded` tells an author to put an upper bound on an unbounded
	member. Written on a member whose type is a struct, `[max = N]` parsed,
	resolved, moved no axis, and drew the same suggestion again on the next
	run -- the `[size = N]` defect this rule already refuses, arriving under
	a different name. The advisor now points inside the type instead.
	"""
	for name in ("min = 1", "max = 32", "must_eq = 2"):
		text = rendered(BUFFER + "struct i { u8 r[remaining]; }\n"
		                "struct b { i a [%s]; }\n" % name)
		assert "no single value to bound" in text, name
		assert "a bound inside the struct it names" in text, name


def test_a_bound_on_an_enum_typed_member_is_accepted() -> None:
	"""The control, and the reason the rule cannot key on "the type name is
	not a width". An enum-typed member has exactly one value and `validate`
	compares it; only a struct-typed one has none."""
	parse_text(BUFFER + "enum k : u8 { a = 1, b = 2, }\n"
	           "struct b { k a [min = 1, max = 2]; }\n", path="s.situ")


def test_a_bound_on_a_text_number_is_accepted() -> None:
	"""The control that matters, and the one the first version of the rule got
	wrong. `decimal u32 magic[6]` is a six-character number with one value, so
	the brackets are a width rather than a repeat -- cpio constrains its magic
	exactly that way (26.113) and was refused until this exemption existed."""
	parse_text(BUFFER + "struct b { decimal u32 a[6] [min = 70701, max = 70702]; }\n",
	           path="s.situ")
	parse_text(BUFFER + "struct b { u8 a [min = 1, max = 4]; }\n", path="s.situ")


def test_must_be_zero_is_placed_on_reserved_members() -> None:
	"""26.60 kept this out of the table -- inert-by-default is not the same
	as unread -- and 0041 placed it after all, because the distinction had a
	second half nobody measured: on an *ordinary* field it is read by
	nothing anywhere, while the wire signature still carried the claim.
	`tcp_pseudo_header.zero [must_be_zero]` promised every peer a check the
	generated `validate` did not make. On a reserved member it still says
	the default out loud, which stays legal; on a field the enforced
	spelling is `[must_eq = 0]`, which is what tcp says now."""
	assert "must_be_zero" in wellformed.PLACED_ATTRS
	text = rendered(BUFFER + "struct b { u8 zero [must_be_zero]; }\n")
	assert "`[must_eq = 0]`" in text
	parse_text(BUFFER + "struct b { u8 a; reserved u8 [must_be_zero]; }\n",
	           path="s.situ")


def test_a_value_bound_on_a_reserved_member_is_refused() -> None:
	"""The other direction of the test above, and it was a silent lie.

	`must_be_zero` on an ordinary field promised a check nothing made, and
	0041 placed it for that. The mirror was worse and nothing caught it:
	`reserved u16 [must_eq = 0x4D42]` was accepted, and `_reserved_policy`
	reads only `must_be_zero`, `must_be_one`, `preserve` and `unknown` --
	defaulting to the first. So the generated C compared the bytes against
	**zero**, under a comment reading `[must_be_zero]`. Not the constraint
	ignored but its opposite enforced, and unreadable from the emitted
	source too (26.233).

	A reserved member states its content as a policy; `[must_eq]` is the
	spelling for an ordinary field. Both halves are asserted so the pair
	cannot drift into agreeing.
	"""
	for attr in ("must_eq = 0x4D42", "min = 1", "max = 9"):
		text = rendered(BUFFER + f"struct b {{ reserved u16 [{attr}]; }}\n")
		assert "means nothing here" in text, attr
		assert "states its content as a policy" in text, attr

	# The policies themselves stay legal, and so does a bound on a field.
	parse_text(BUFFER + "struct b { reserved u16 [must_be_zero]; u8 a; }\n",
	           path="s.situ")
	parse_text(BUFFER + "struct b { u16 x [must_eq = 5]; u8 a; }\n",
	           path="s.situ")


def test_the_four_held_attributes_are_placed() -> None:
	"""0041's other three, each refused where every backend ignores it and
	accepted where its consumer reads it. The unplaced set closes at the two
	attributes genuinely read in any position."""
	for body, expected in [
			("u8 a [trim];",             "a delimited member"),
			("u8 a[4] [case_insensitive];", "a delimited member"),
			("u8 a [nul_terminated];",   "a counted byte array")]:
		assert expected in rendered(BUFFER + "struct b { %s }\n" % body), body

	parse_text(BUFFER + 'struct b { u8 a[] until ":" [trim, case_insensitive];'
	           " u8 c[4] [nul_terminated]; }\n", path="s.situ")
	assert wellformed.UNPLACED_ATTRS == frozenset({"secret", "non_canonical"})


def test_encoding_on_a_lone_scalar_is_refused() -> None:
	text = rendered(BUFFER + "struct b { u8 x [encoding = ascii]; }\n")
	assert "byte array or a delimited run" in text


def test_encoding_on_an_array_is_accepted() -> None:
	parse_text(BUFFER + "struct b { u8 s[8] [encoding = ascii]; }\n",
	           path="s.situ")


def test_self_as_off_a_tag_is_refused() -> None:
	text = rendered(BUFFER + "struct b { u16 x [self_as = 0]; }\n")
	assert "`tag` or `checksum`" in text


def test_volatile_on_a_member_is_refused() -> None:
	"""A register *setting*, parsed from the register body. It is in the
	attribute vocabulary for bracket disambiguation, which is not the same as
	a member ever carrying one."""
	text = rendered(BUFFER + "struct b { u16 x [volatile]; }\n")
	assert "`register` body" in text


# -- imports resolve (17.0a) -----------------------------------------------


def test_an_unknown_codec_says_nothing_about_imports() -> None:
	"""The note that named the import gap is gone with the gap: a codec that
	is not declared is not declared, and an imported file's codecs are here
	by the time this check runs."""
	text = rendered(BUFFER + "struct b {\n\tcoded body(aes_gcm_128)"
	                " { u8 x; }\n}\n")
	assert "import resolution" not in text
	assert "declare it with" in text


# The third batch, and the last that had rules to find. Sweeping all twenty
# remaining names through the two-artifact test settled most of them without a
# rule: nine are read on a plain scalar, `bits` and `since` refuse for
# themselves, `covers` is a clause rather than an attribute, and
# `must_be_zero` and `require_aligned` are satisfied-by-default rather than
# unread -- a check that passes looks exactly like one nothing runs.


def test_bit_order_on_a_whole_byte_scalar_is_refused() -> None:
	"""It decides how a *packed* field's bits sit in its byte. A whole-byte
	scalar has `endian` for the question it does have."""
	text = rendered(BUFFER + "struct b { u16 x [bit_order = lsb_first]; }\n")
	assert "bit-packed field" in text
	assert "`endian`" in text


def test_bit_order_on_a_packed_field_is_accepted() -> None:
	parse_text(BUFFER + "struct b { bit a [bit_order = lsb_first]; bit c;"
	           " reserved u6; }\n", path="s.situ")


def test_a_side_effect_outside_a_register_is_refused() -> None:
	"""`on_read` and `on_write` are SystemRDL side effects, and a bus is what
	makes a read an event at all."""
	for name, value in (("on_read", "clear"), ("on_write", "trigger")):
		text = rendered(BUFFER + "struct b { u16 x [%s = %s]; }\n"
		                % (name, value))
		assert "`register` struct" in text


def test_a_side_effect_on_a_register_field_is_accepted() -> None:
	parse_text("target mmio;\nendian big;\nbit_order msb_first;\n\n"
	           "register r @ 0x00 {\n\twidth = 32;\n\taccess_width = 32;\n"
	           "\tu8 f [ro, on_read = clear];\n\tu8 g;\n\tu16 h;\n}\n",
	           path="s.situ")


def test_version_on_a_member_is_refused() -> None:
	"""`version` names the field a struct's `[since]` members are counted
	against, and it is written on the struct: `struct s [version = v]`."""
	text = rendered(BUFFER + "struct b { u8 v; u16 x [version = v]; }\n")
	assert "a struct, naming the field" in text


def test_a_nonce_attribute_is_refused() -> None:
	"""The only nonce anything reads is a sealed region's `nonce = ref`
	argument. `[nonce]` beside it said the same thing to nobody, and 14.1's
	table listed it as though a mark were being made."""
	text = rendered(BUFFER + "struct b { u8 n[12] [nonce]; }\n")
	assert "`nonce` is not implemented" in text
	assert "sealed(codec, nonce = field)" in text


def test_a_trusted_attribute_is_refused() -> None:
	"""A codec's trust is derived from whether it has an `impl`; the only
	`trusted` in the compiler is a status string `capmap` prints."""
	text = rendered(BUFFER + "struct b { u16 x [trusted]; }\n")
	assert "`trusted` is not implemented" in text
	assert "derived from its `impl`" in text


def test_the_nonce_argument_still_works() -> None:
	"""The control, and the point: refusing the attribute must not touch the
	thing that actually names a nonce."""
	parse_text(BUFFER + "codec aead {\n\tgranularity = byte;\n"
	           "\tlength_preserving;\n\tseekable;\n\tauthenticated;\n"
	           "\tinvertible;\n\tdeterministic;\n}\n"
	           "impl aead extern \"x\";\n"
	           "struct b {\n\tauthenticated a { u8 n[12]; }\n"
	           "\tsealed s(aead, nonce = n) { u16 v; }\n"
	           "\ttag u8[16] covers(a, s);\n}\n", path="s.situ")


# -- the argv exercise's two defects, 26.124 --------------------------------


def test_a_string_in_a_run_condition_is_refused() -> None:
	"""The front end accepted `while (text != "--")` and the C backend
	emitted a comparison against the literal's address, calling a getter no
	delimited member has -- generated code that does not compile. Found by
	writing an argv schema whose run ends at `--`."""
	text = rendered(
		BUFFER + 'struct arg { u8 text[] until "\\0"; }\n'
		'struct line { arg a[] while (text != "--") max 4; u8 z; }\n')
	assert "a string is not one" in text
	assert "_eq" in text


def test_a_byte_run_in_a_run_condition_is_refused() -> None:
	"""26.113's rule -- a byte run has no value -- met in the condition
	language: `_find_member` found the field and nothing asked whether it
	carries a value."""
	text = rendered(
		BUFFER + 'struct arg { u8 n; u8 text[] until "\\0"; }\n'
		"struct line { arg a[] while (text != 0) max 4; u8 z; }\n")
	assert "no value a condition can compare" in text


def test_an_integer_run_condition_is_accepted() -> None:
	"""The control: dnsname's shape, fields against numbers."""
	parse_text(BUFFER + "struct el { u2 form; u6 rest; }\n"
	           "struct run { el e[] while (form == 0 && rest != 0) max 8; }\n",
	           path="s.situ")


def test_located_on_a_variant_arm_member_is_refused() -> None:
	"""Every backend places an arm member after the discriminant and none
	consults `at` -- the C emitter hard-coded the offset with the expression
	nowhere in it. Accepted and ignored is the silently-nothing shape, so it
	is refused until arm re-addressing is a decision rather than a patch."""
	text = rendered(
		BUFFER + "struct e { u8 first;\n"
		"\tvariant body switch (first) {\n"
		"\t\tcase 0x2D: u8 option[remaining];\n"
		"\t\tdefault:   u8 positional[remaining] at 0;\n\t}\n}\n")
	assert "`at` on a variant arm member is not implemented" in text


def test_located_outside_an_arm_is_untouched() -> None:
	"""The control: a top-level located member is a working construct
	(sqlite and bmp carry one) and the refusal must not reach it."""
	parse_text(BUFFER + "struct s { u32 offset; u8 data[4] at offset; }\n",
	           path="s.situ")


@pytest.mark.parametrize("run", ["t items[k] at off;",
                                 "t items[] while (items.n != 0) at off;"])
def test_a_located_run_of_structs_is_refused(run: str) -> None:
	"""Built, and compiled in no backend but Python, every accessor sizing
	it as one element whatever the count said (26.1041)."""
	text = rendered(BUFFER + "struct t { u8 n; u8 d[n]; }\n"
	                f"struct s {{ u8 off; u8 k; {run} }}\n")
	assert "a run of `t` placed by `at` is not implemented" in text


@pytest.mark.parametrize("member", ["u16 words[k] at off;", "t one at off;"])
def test_a_located_scalar_run_or_one_struct_is_untouched(member: str) -> None:
	"""The controls: both build and run in all four backends, and a
	recursive one is FS2's chain."""
	parse_text(BUFFER + "struct t { u8 n; u8 d[n]; }\n"
	           f"struct s {{ u8 off; u8 k; {member} }}\n", path="s.situ")
@pytest.mark.parametrize("body,said", [
	("plain h at off; u8 d[h.n];", "`h.n` is read here, and `h` is placed"),
	("u8 v at off; u8 d[v];", "`v` is read here, and `v` is placed"),
	("u8 v at off; u8 w [max = v];", "`v` is read here"),
	("u8 v at off; u8 w at v;", "`v` is read here"),
	("u8 v at off; takes(x = v) w;", "`v` is read here"),
], ids=["struct-field", "scalar", "rule", "offset", "argument"])
def test_nothing_reads_a_located_member_as_though_framed(body: str,
		said: str) -> None:
	"""A length, a rule, an offset and an argument are read over the frame:
	the first read frame byte 2 in C, inside `d` itself, the second built a
	header calling a `_v_offset` nobody emits, and the last handed on the
	member's bytes in Python where C handed on its value (26.1603)."""
	text = rendered(BUFFER + "struct plain { u8 k; u8 n; }\n"
	                "struct takes { parameter u8 x [stream]; u8 d[x]; }\n"
	                f"struct s {{ u8 off; {body} }}\n")
	assert said in text, text


@pytest.mark.parametrize("read", ["a.v", "a.h.k"], ids=["scalar", "struct"])
def test_a_relation_reads_no_located_member(read: str) -> None:
	"""`must b.id == a.v` with `v` located built a `_converse.h` calling a
	`_v_get` nobody emits."""
	text = rendered(BUFFER + "struct plain { u8 k; u8 n; }\n"
	                "struct q { u8 id; u8 off; u8 v at off; plain h at off; }\n"
	                "struct r { u8 id; }\n"
	                f"relation rr(a: q, b: r) {{ must b.id == {read}; }}\n")
	assert "is placed by `at`" in text, text


AUTHENTICATED_HEADER = (
	"codec c8 {\n\tkernel = polynomial(width = 8, poly = 0x07);\n}\n"
	"impl c8 derived;\n"
	"struct hdr { u8 next; u8 len; }\n"
	"struct section {\n\tauthenticated body { hdr h; }\n"
	"\tchecksum u8 crc[1] covers(body) is c8;\n\tu8 open;\n}\n")

#: The same section with its header sealed: the message holds ciphertext
#: where `next` would be.
SEALED_HEADER = (
	"codec ae {\n\tauthenticated;\n\tlength_preserving;\n"
	"\tinvertible;\n}\n" 'impl ae extern "x";\n'
	"struct section {\n\tu8 n[12];\n"
	"\tsealed body(ae, nonce = n) { u8 next; u8 len; }\n"
	"\ttag u8[16];\n\tu8 open;\n}\n"
	"struct hdr { u8 a; }\n")


def test_an_offset_reads_nothing_sealed() -> None:
	"""A sealed interior is the codec's output, so an offset read there is
	ciphertext; `situc build` crashed on `UnknownName` (26.1046)."""
	text = rendered(BUFFER + SEALED_HEADER
	                + "struct s { section one; hdr there at one.next; }\n")
	assert "reads into `section`'s sealed region `body`" in text, text


def test_a_located_arm_reads_nothing_sealed() -> None:
	"""The located arm (26.1044) reaches the same check: a variant's arms
	are not the struct's members."""
	text = rendered(BUFFER + SEALED_HEADER + "struct nothing { }\n"
	                "struct s [depth = 8] {\n\tsection one;\n"
	                "\tvariant rest switch (one.open) {\n"
	                "\t\tcase 0xFF: nothing none;\n"
	                "\t\tdefault: hdr following at one.next;\n\t}\n}\n")
	assert "reads into `section`'s sealed region `body`" in text, text


def test_an_offset_may_read_an_authenticated_region() -> None:
	"""openmlx4's FS2 shape: `next` inside the section's `authenticated
	body`. Plaintext, readable as a discriminant or a length reads it, and
	checking the CRC is the caller's (0051); 26.1046 first refused it on a
	premise that did not hold."""
	parse_text(BUFFER + AUTHENTICATED_HEADER
	           + "struct s { section one; hdr there at one.h.next; }\n",
	           path="s.situ")


def test_an_offset_beside_a_region_is_untouched() -> None:
	"""The control: a field of the same nested struct outside its region."""
	parse_text(BUFFER + SEALED_HEADER
	           + "struct s { section one; hdr there at one.open; }\n",
	           path="s.situ")


def test_a_length_beside_a_located_member_is_untouched() -> None:
	"""The control: the field the offset is computed from is in the frame,
	and so is anything else a length names."""
	parse_text(BUFFER + "struct plain { u8 k; u8 n; }\n"
	           "struct s { u8 off; u8 n; plain h at off; u8 d[n]; }\n",
	           path="s.situ")


# -- nonce reuse, the check 14.8 claimed and never had (26.127) -------------


SEALING_AEAD = (BUFFER + "codec ae {\n\tauthenticated;\n\tlength_preserving;\n"
                "\tinvertible;\n}\n\n" + 'impl ae extern "x";\n\n')


def test_one_nonce_feeding_two_sealed_regions_is_refused() -> None:
	"""14.8 has claimed this refusal since the survey was written -- "one
	nonce field feeding two sealed regions is refused, which is real
	nonce-reuse reasoning" -- and it was never implemented: the schema below
	built in every backend. Under one key a repeated nonce is the worst
	failure an AEAD has; GCM yields the authentication key."""
	text = rendered(SEALING_AEAD +
	                "struct s {\n\tu8 n[12];\n"
	                "\tsealed one(ae, nonce = n) { u8 a[4]; }\n"
	                "\tsealed two(ae, nonce = n) { u8 b[4]; }\n"
	                "\ttag u8[16];\n}\n")
	assert "`n` seeds two sealed regions" in text
	assert "authentication key" in text


def test_distinct_nonces_for_distinct_regions_are_accepted() -> None:
	"""The control, and the remedy the diagnostic names."""
	parse_text(SEALING_AEAD +
	           "struct s {\n\tu8 n[12];\n\tu8 m[12];\n"
	           "\tsealed one(ae, nonce = n) { u8 a[4]; }\n"
	           "\tsealed two(ae, nonce = m) { u8 b[4]; }\n"
	           "\ttag u8[16];\n}\n", path="s.situ")


def test_the_same_nonce_name_in_two_structs_is_fine() -> None:
	"""Two structs are two messages; their fields are different fields."""
	one = ("struct %s {\n\tu8 n[12];\n"
	       "\tsealed one(ae, nonce = n) { u8 a[4]; }\n\ttag u8[16];\n}\n")
	parse_text(SEALING_AEAD + one % "s" + one % "t", path="s.situ")


# -- key selection, decision 0040 -------------------------------------------


def test_a_key_selector_is_accepted_with_and_without_a_nonce() -> None:
	"""`key = field` names the field whose value selects the region's key --
	DTLS's epoch, QUIC's key-phase bit, WireGuard's receiver index."""
	parse_text(SEALING_AEAD +
	           "struct s {\n\tu16 epoch;\n\tu8 n[12];\n"
	           "\tsealed one(ae, nonce = n, key = epoch) { u8 a[4]; }\n"
	           "\ttag u8[16];\n}\n", path="s.situ")
	parse_text(SEALING_AEAD +
	           "struct s {\n\tu16 epoch;\n"
	           "\tsealed one(ae, key = epoch) { u8 a[4]; }\n"
	           "\ttag u8[16];\n}\n", path="s.situ")


def test_a_key_selector_gets_the_nonce_ordering_rule() -> None:
	"""The key is picked before anything it decrypts is decoded, so the
	selector has to be parsed strictly earlier -- the nonce's rule, for the
	nonce's reason."""
	text = rendered(SEALING_AEAD +
	                "struct s {\n\tu8 n[12];\n"
	                "\tsealed one(ae, nonce = n, key = late) { u8 a[4]; }\n"
	                "\tu16 late;\n\ttag u8[16];\n}\n")
	assert "unknown key selector field `late`" in text


def test_a_key_selector_must_carry_a_value() -> None:
	"""26.113's rule, met here as it was in run conditions: a byte run has
	no value to select by. QUIC's key-phase *bit* is the case that must
	pass, and does -- `bit` is integer-domain."""
	text = rendered(SEALING_AEAD +
	                'struct s {\n\tu8 r[] until "\\0";\n\tu8 n[12];\n'
	                "\tsealed one(ae, nonce = n, key = r) { u8 a[4]; }\n"
	                "\ttag u8[16];\n}\n")
	assert "no value to select by" in text


def test_a_derived_shift_register_must_say_what_only_the_emitter_reads() -> None:
	"""A signature and a generated implementation need different things.

	`shift_register` derives every property it reports from one word,
	`feedback`, so the derivation never looks at taps, width or seed. The
	emitter reads all three and defaulted two of them:

	    no seed   generated 0xFFFF, a different keystream
	    no width  generated a 16-bit register, where `taps = 0x1` is NRZI
	              at width 1 and something else entirely at 16
	    no taps   no implementation, and nothing naming the missing argument

	No committed schema omits any of them, so the defaults could only ever
	be wrong. This is the omission half of the same shape 26.156 closed for
	misspelling: an argument nothing reads, and an argument nothing wrote.
	"""
	whole = ("taps = 0xB400, width = 16, seed = 0xACE1, feedback = input")
	for missing, kernel in [
			("seed",  "taps = 0xB400, width = 16, feedback = input"),
			("width", "taps = 0xB400, seed = 0xACE1, feedback = input"),
			("taps",  "width = 16, seed = 0xACE1, feedback = input")]:
		text = rendered(f"endian big;\ncodec s {{ kernel = "
		                f"shift_register({kernel}); }}\n"
		                f"impl s derived;\nstruct t {{ u8 a; }}\n")
		assert f"does not say `{missing}`" in text, text
		assert "generates a different code in silence" in text, text

	# Stated in full it parses, which is the half a refusal test cannot show.
	parse_text(f"endian big;\ncodec s {{ kernel = "
	           f"shift_register({whole}); }}\n"
	           f"impl s derived;\nstruct t {{ u8 a; }}\n")


def test_a_signature_without_an_implementation_needs_none_of_that() -> None:
	"""13.1's normal case for a protocol under design, and the reason this
	check hangs off the `impl` rather than off the derivation.

	A codec that declares a kernel and binds nothing generates nothing, so
	the arguments only the emitter reads are not missing -- they are not
	wanted. Putting the requirement in `kernels.derive` would refuse the
	derivation tests that state nothing but `feedback`, which is exactly what
	those tests are for.

	**An `extern` binding is the case the guard is actually for**, and the
	first version of this test did not reach it: a codec with no `impl` never
	enters the loop the check hangs off, so removing the `ImplKind.DERIVED`
	guard left it passing. The implementation is the caller's there, situ
	emits none, and the emitter's arguments are as unwanted as they are for a
	bare signature.
	"""
	from situc.parser import parse_text

	# No binding: never reaches the check.
	parse_text("endian big;\n"
	           "codec s { kernel = shift_register(taps = 5, "
	           "feedback = input); }\n")

	# Bound to somebody else's code: reaches it, and must pass.
	parse_text("endian big;\n"
	           "codec s { kernel = shift_register(taps = 5, "
	           "feedback = input); }\n"
	           "impl s extern \"my_scrambler\";\n")


def test_every_region_kind_refuses_an_argument_it_does_not_read() -> None:
	"""`sealed` refused one and its three neighbours did not, in this file.

	The rule and its reason were written for `sealed` -- "anything else would
	state what the generated code does not do" -- and `coded`, `indexed` and
	`tlv` went on accepting anything. What that cost is sharpest on
	`indexed`: `_index_base` scans the list for `base` and falls back to
	`IndexBase.REGION` when it does not find one, so `basse = page_type`
	measured every offset in the table from the region rather than from the
	named member, silently. Three readers stepped past it, and the attribute
	checker could not see it at all -- it walks `member.attrs`, and a region
	keeps its arguments in `.args`.

	Each is asked for the near miss as well as the refusal, because a message
	listing nine valid names without pointing at the one you meant makes the
	reader do the diff.
	"""
	cases = [
		("an indexed", "base",
		 "endian big;\nstruct s { u8 hdr[4]; "
		 "indexed (basse = hdr) { u8 a; } }\n", "basse"),
		("a tlv", "duplicate_tags",
		 "endian big;\nstruct s { "
		 "tlv t (tag_type = u8, duplicat_tags = allowed); }\n",
		 "duplicat_tags"),
		("a coded", "nonce",
		 "endian big;\ncodec c { length_preserving; }\n"
		 "struct s { coded b(c, noncee = 1) { u8 x[4]; } }\n", "noncee"),
	]

	for article, meant, source, written in cases:
		text = rendered(source)
		assert f"`{written}` is not an argument {article} region takes" in text, text
		assert f"did you mean `{meant}`?" in text, text
		assert "state what the generated code does not do" in text, text


def test_a_region_argument_that_is_read_still_parses() -> None:
	"""The other half, and the one that catches a vocabulary built too narrow.

	Closing the kernel argument vocabulary refused `symbol` -- a documented,
	implemented form that no schema and no test exercised (26.159) -- so each
	name in `REGION_ARGUMENTS` needs something that writes it. `coded` taking
	a nonce is the one that would have been lost here: the wellformed check
	only ever mentioned `sealed`, and it is `layout._region_argument`, shared
	between the two, that reads it.
	"""
	from situc.parser import parse_text

	parse_text("endian big;\nstruct s { u8 hdr[4]; "
	           "indexed (base = hdr) { u8 a; } }\n")
	parse_text("endian big;\n"
	           "codec c { length_preserving; seekable = linear; "
	           "granularity = byte; }\n"
	           "struct s { u8 iv[8]; coded b(c, nonce = iv) { u8 x[4]; } }\n")


def test_an_unknown_region_argument_is_refused() -> None:
	"""`sealed(ae, wibble = x)` was accepted with the argument read by
	nothing -- the same silence 26.117 closed for attributes, one construct
	over. The vocabulary is `nonce` and `key`, stated in the diagnostic."""
	text = rendered(SEALING_AEAD +
	                "struct s {\n\tu8 n[12];\n"
	                "\tsealed one(ae, wibble = n) { u8 a[4]; }\n"
	                "\ttag u8[16];\n}\n")
	assert "`wibble` is not an argument a sealed region takes" in text
	assert "`key = field`" in text


# -- the file target (0047) -------------------------------------------------


def test_an_unbounded_message_needs_append_on_a_file() -> None:
	"""A message with no end, in a medium that has one.

	The first struct is what a reader acquires, so its extent is the file's.
	Unbounded is coherent about a stream and incoherent about a file nobody
	is appending to: nothing would decide where it stops. `example/sqlite` is
	the one of the seven file formats measured for 0047 with an unbounded
	top-level extent, and it is exactly the format that grows.
	"""
	def built(source: str) -> None:
		"""The extent is known to `solve`, so the check is in `resolve` beside
		the other layout-dependent ones rather than in `wellformed`, which
		reads the AST."""
		schema = parse_text(source, path="s.situ")
		resolve(schema, solve(schema))

	with pytest.raises(SituError) as caught:
		built("target file;\nendian big;\n"
		      "struct s { u8 rest[remaining]; }\n")
	text = caught.value.diagnostic.render()
	assert "has no upper bound under `target file`" in text
	assert "`target file append`" in text

	# Both ways out, and the control: a buffer's extent is the caller's.
	for source in ("target file append;\nendian big;\n"
	               "struct s { u8 rest[remaining]; }\n",
	               "target file;\nendian big;\n"
	               "struct s { u16 n [max = 8]; u8 body[n]; }\n",
	               "target buffer;\nendian big;\n"
	               "struct s { u8 rest[remaining]; }\n"):
		built(source)


def test_a_register_still_needs_mmio_under_a_file() -> None:
	"""The refusal that already existed covers the new target, because it is
	keyed on `is not MMIO` rather than on `is BUFFER`."""
	text = rendered("target file;\nendian little;\nbit_order lsb_first;\n"
	                "register ctrl @ 0x00 {\n"
	                "\twidth        = 32;\n"
	                "\taccess_width = 32;\n"
	                "\tbit enable [rw];\n"
	                "\treserved u31;\n"
	                "}\n")
	assert "needs `target mmio`" in text


# -- an attribute that reads as nothing -------------------------------------


@pytest.mark.parametrize("name", sorted(wellformed.RELATION_ONLY_ATTRS))
def test_a_policy_attribute_on_a_member_is_refused(name: str) -> None:
	"""`[timeout_ms]` and `[retries]` are read from a `relation`'s attrs and
	from nowhere else, so on a field they are accepted and skipped.

	Worse than an ordinary misplacement, which is why it is a test rather
	than a note. A relation stating `retries` without `timeout_ms` is
	refused for stating half a retransmission policy -- situ will not invent
	an interval. On a member neither half means anything and nothing said
	so, so the author who wrote it got no policy and no complaint.
	"""
	assert "means nothing here" in rendered(
		"struct S { u32 a [%s = 3]; }" % name)


def test_a_policy_attribute_on_a_relation_is_still_read() -> None:
	"""The control for the refusal above: it must not reach the place these
	attributes belong, which is the one place a wrong `_attribute_place`
	entry would break."""
	schema = parse_text("""
		struct H { u16 id; }
		relation r(q: H, p: H) [timeout_ms = 5000, retries = 2] {
			must p.id == q.id;
		}
	""", path="s.situ")
	names = {attr.name for relation in schema.relations()
	         for attr in relation.attrs}
	assert {"timeout_ms", "retries"} <= names


@pytest.mark.parametrize("name", sorted(NUMERIC_BOUNDS))
def test_a_bound_with_no_value_is_refused(name: str) -> None:
	"""`[max]` parses, because the bracket syntax admits a bare name -- that
	is how `[secret]` is written -- and `Solver.constrain` skips any
	attribute whose value is `None`. So the field kept its full range while
	the schema said otherwise.

	Found by generating C with the attribute and without it and comparing:
	byte-identical output is the definition the refusal's own message uses.
	"""
	assert f"`[{name}]` needs a value" in rendered(
		"struct S { u32 a [%s]; }" % name)


@pytest.mark.parametrize("name", sorted(NUMERIC_BOUNDS))
def test_a_bound_with_a_value_is_still_accepted(name: str) -> None:
	"""The control: the refusal must be about the missing value and not
	about the attribute."""
	parse_text("struct S { u32 a [%s = 7]; }" % name, path="s.situ")


def test_a_flag_attribute_still_takes_no_value() -> None:
	"""`[secret]` is bare by design, so the refusal above must not be a rule
	against bare attributes generally."""
	parse_text("struct S { u32 a [secret]; }", path="s.situ")


def test_the_bound_check_reaches_inside_a_block() -> None:
	"""`_walk_members` descends, and a check that only saw a struct's top
	level would pass a schema whose blocks hid the fault."""
	assert "`[max]` needs a value" in rendered("""
		struct S {
			authenticated b { u32 a [max]; }
			checksum u8 c[2] covers(b);
		}
	""")


# -- a byte run pinned to a literal (0052) ----------------------------------


def test_a_byte_run_may_be_pinned_to_a_literal() -> None:
	"""The construct three schemas needed and none could write.

	Before this, `[must_eq]` on an array was refused outright, so a magic was
	one field per byte -- six loads, six branches, six invented member names,
	and comments rendering the bytes in decimal.
	"""
	parse_text('struct S { u8 sig[4] [must_eq = "WOZ2"]; }', path="s.situ")


def test_a_pinned_run_must_match_its_declared_length() -> None:
	"""The one mistake this construct invites and the per-byte spelling could
	not make: writing four fields, you count them."""
	assert "pins 5 byte(s) of a 4-byte run" in rendered(
		'struct S { u8 sig[4] [must_eq = "WOZ22"]; }')
	assert "pins 3 byte(s) of a 4-byte run" in rendered(
		'struct S { u8 sig[4] [must_eq = "WOZ"]; }')


def test_only_a_byte_element_may_be_pinned() -> None:
	"""A span of wider scalars has an endianness the literal does not, which
	is the confusion 0024 is about -- so `u16 sig[2] [must_eq = "BM"]` is
	refused rather than silently picking a byte order."""
	assert "means nothing here" in rendered(
		'struct S { u16 sig[2] [must_eq = "BM"]; }')


def test_a_numeric_bound_on_a_run_is_still_refused() -> None:
	"""The exception is `must_eq` against a literal, not arrays generally.
	An ordering on a span is not a thing this language defines."""
	assert "means nothing here" in rendered(
		"struct S { u8 sig[4] [must_eq = 7]; }")
	assert "means nothing here" in rendered(
		'struct S { u8 sig[4] [max = 7]; }')


# -- preamble: fixed bytes nobody may read (0052) ---------------------------


def test_a_preamble_pins_bytes_and_has_no_name() -> None:
	"""Anonymous is what makes it inaccessible: there is no name for an
	accessor to be called."""
	schema = parse_text('struct S { preamble u8[4] = "WOZ2"; u32 n; }',
	                    path="s.situ")
	member = list(schema.structs())[0].members[0]
	assert isinstance(member, ast.Reserved)
	assert member.pinned == b"WOZ2"


def test_a_preamble_may_omit_its_length() -> None:
	"""The literal already says how many bytes there are, so requiring the
	author to repeat the count is a second place to be wrong."""
	schema = parse_text('struct S { preamble u8 = "BM"; u32 n; }', path="s.situ")
	held = list(schema.structs())[0].members[0]
	assert isinstance(held, ast.Reserved)
	assert held.pinned == b"BM"


def test_a_preamble_length_must_agree_with_its_literal() -> None:
	assert "pins 3 byte(s) of a 4-byte run" in rendered(
		'struct S { preamble u8[4] = "WOZ"; }')


def test_a_preamble_is_a_run_of_bytes() -> None:
	"""A literal has no byte order to give a wider element (0024)."""
	assert "`preamble` is a run of bytes, found `u16`" in rendered(
		'struct S { preamble u16[2] = "BM"; }')


def test_a_preamble_needs_a_literal() -> None:
	assert "`preamble` is pinned to a literal" in rendered(
		"struct S { preamble u8[4] = 7; }")


def test_a_reserved_run_is_still_a_policy_not_a_value() -> None:
	"""The two vocabularies must not merge, which is 26.233. `preamble` is
	the spelling for stated content; `reserved` keeps its policies."""
	assert "a `reserved` member states its content as a policy" in rendered(
		"struct S { reserved u8[4] [must_eq = 3]; }")


# -- a byte-run enum (0052) -------------------------------------------------


def test_a_byte_run_enum_names_spans() -> None:
	"""`enum format : u8[2] { bmp = "BM" }` -- the construct the copyright
	holder asked for by name.

	Not sugar for a `u16`: `"BM"` as one is 0x424D or 0x4D42 depending on
	endianness, and an author writing a signature is not thinking about byte
	order at all. A span has none, so the arm means the same under both --
	which is why every format reference writes signatures as text.
	"""
	schema = parse_text('enum m : u8[2] { bmp = "BM", pe = "MZ" }\n'
	                    "struct S { m t; }", path="s.situ")
	enum = next(iter(schema.enums()))
	assert enum.width == 2


def test_a_byte_run_enum_is_the_run_it_denotes_inside_a_variant_arm(
		) -> None:
	"""The widening walks into variant arms, which it did not.

	`_widen_byte_enum_fields` recurses with `getattr(member, "members")`.
	Six `ast.Member` subclasses hold nested members and five spell the
	field `members` -- `Authenticated`, `Coded`, `Indexed`,
	`PositionalBlock`, `Sealed`. **`Variant` alone spells it `arms`**, so
	the walk reached five of the six and every variant arm in the tree
	kept `array=None`.

	What that cost is not a parser detail. `situc map` said
	`size=Fixed(1)` for a `u8[2]` enum arm, the struct was declared
	fixed-size at one byte too small, and a member after the variant was
	given a static offset that is wrong whenever the wide arm is present.
	All four backends, both walkers and the packer reported it faithfully:
	the Python walker answered `value=66` and the C walker `+1 = 66`,
	which is `0x42`, the first byte of `42 4D`.

	**No cross-check here could have caught it.** The four-way
	differential compares backends against each other and the two-walker
	sweep compares walkers against each other, and all six were wrong
	identically -- six witnesses, one error. What found it was asking the
	schema what it had declared.
	"""
	schema = parse_text(
		'enum m : u8[2] { bmp = "BM", pe = "MZ" }\n'
		"struct S {\n"
		"\tu8 kind;\n"
		"\tvariant held switch (kind) {\n"
		"\t\tcase 1:  m  marker;\n"
		"\t\tcase 2:  u8 flag;\n"
		"\t\tdefault: error;\n"
		"\t}\n"
		"}\n", path="s.situ")

	variant = list(schema.structs())[0].members[1]
	assert isinstance(variant, ast.Variant)
	arm = variant.arms[0].member
	assert isinstance(arm, ast.Field)
	assert arm.array is not None, "the byte-run enum arm was not widened"
	assert isinstance(arm.array.size, ast.IntLiteral)
	assert arm.array.size.value == 2

	# The control: the scalar arm beside it is untouched, so a widening
	# that fired on everything would fail here.
	other = variant.arms[1].member
	assert isinstance(other, ast.Field)
	assert other.array is None


def test_the_widening_reaches_a_container_inside_a_variant_arm() -> None:
	"""An arm may hold a container -- `parse_variant_arm` calls the full
	`parse_member`, so `positional { ... }` is legal there -- and the
	widening has to descend through it as well as into the arm.

	Asserted because the fix could have been one level deep: widening the
	arm's own member and not recursing would pass the test above and miss
	this. No corpus schema has either shape, so nothing else would say so.
	"""
	schema = parse_text(
		'enum m : u8[2] { bmp = "BM", pe = "MZ" }\n'
		"struct S {\n"
		"\tu8 kind;\n"
		"\tvariant held switch (kind) {\n"
		"\t\tcase 1:  positional { m marker; u8 pad; }\n"
		"\t\tcase 2:  u8 flag;\n"
		"\t\tdefault: error;\n"
		"\t}\n"
		"}\n", path="s.situ")

	variant = list(schema.structs())[0].members[1]
	assert isinstance(variant, ast.Variant)
	block = variant.arms[0].member
	inner = getattr(block, "members")[0]
	assert isinstance(inner, ast.Field)
	assert inner.array is not None, "not widened inside the arm's container"
	assert isinstance(inner.array.size, ast.IntLiteral)
	assert inner.array.size.value == 2


def test_a_byte_run_enum_field_is_the_run_it_denotes() -> None:
	"""The field declares no array and is two bytes, because the enum says
	how wide one of its values is."""
	schema = parse_text('enum m : u8[2] { bmp = "BM" }\nstruct S { m t; }',
	                    path="s.situ")
	field = list(schema.structs())[0].members[0]
	assert isinstance(field, ast.Field)
	assert field.array is not None
	assert isinstance(field.array.size, ast.IntLiteral)
	assert field.array.size.value == 2


def test_every_arm_is_as_wide_as_the_enum() -> None:
	"""An enum whose arms differ in length is a grammar, not a value."""
	assert "is 3 byte(s) of a 2-byte enum" in rendered(
		'enum m : u8[2] { bmp = "BMP" }\nstruct S { m t; }')


def test_a_byte_run_enum_is_backed_by_u8() -> None:
	assert "a byte-run enum is backed by `u8`" in rendered(
		'enum m : u16[2] { bmp = "BM" }\nstruct S { m t; }')


def test_a_byte_run_enum_arm_is_a_literal() -> None:
	assert "is not a byte string" in rendered(
		'enum m : u8[2] { bmp = 7 }\nstruct S { m t; }')


def test_an_ordinary_enum_still_refuses_a_string_arm() -> None:
	"""The brackets are what makes the arms bytes, so without them a string
	is still not an integer.

	Refused when the values are folded rather than in the front end, which
	is where it has always been -- the byte-run checks are earlier because
	they are about a construct's own vocabulary, and this is about an
	expression that does not evaluate.
	"""
	schema = parse_text('enum m : u16 { bmp = "BM" }\nstruct S { m t; }',
	                    path="s.situ")
	with pytest.raises(SituError) as caught:
		solve(schema)
	assert "a string is not an integer expression" in str(caught.value)


# -- a checksum that computes itself (0053) ---------------------------------


CODEC = """
codec crc32 {
	kernel = polynomial(width = 32, poly = 0x04C11DB7, init = 0xFFFFFFFF,
	                    xorout = 0xFFFFFFFF, reflect);
}
"""


def checksum_schema(impl: str = "impl crc32 derived;",
		clause: str = "is crc32", keyword: str = "checksum") -> str:
	return (f"target file append;\nendian little;\n{CODEC}{impl}\n"
	        f"struct S {{\n"
	        f"\t{keyword} u8 crc[4] covers(body) {clause};\n"
	        f"\tauthenticated body {{ u8 rest[remaining]; }}\n}}\n")


def test_a_checksum_may_name_a_derived_codec() -> None:
	"""respec's finding: `covers(R)` declares coverage and staleness and
	never the arithmetic, so a truncated image read as fine."""
	parse_text(checksum_schema(), path="s.situ")


def test_a_tag_may_not_name_a_codec() -> None:
	"""14.1 stands for tags: situ does not implement AEAD, and constant-time
	behaviour and key handling are not a layout compiler's to own."""
	assert "a `tag` does not name the codec that computes it" in rendered(
		checksum_schema(keyword = "tag"))


def test_the_codec_must_be_derived() -> None:
	"""`derived` is the tier situ already generates, which is what makes
	this a wiring change rather than a reversal of 14.1. An `extern` codec
	is the caller's function."""
	assert "is not a derived codec" in rendered(
		checksum_schema(impl = 'impl crc32 extern "my_crc";'))


def test_the_codec_must_have_an_implementation() -> None:
	assert "has no implementation" in rendered(checksum_schema(impl = ""))


def test_the_codec_must_exist() -> None:
	assert "no codec named `crc99`" in rendered(
		checksum_schema(clause = "is crc99"))


def test_a_checksum_without_a_codec_is_unchanged() -> None:
	"""The construct is opt-in: every checksum written before 0053 still
	means what it meant, with the arithmetic in the caller."""
	parse_text(checksum_schema(clause = ""), path="s.situ")


# -- a literal is bytes, not text (0052) ------------------------------------


@pytest.mark.parametrize("body,where", [
	('struct S { u8 sig[4] [must_eq = "\\x89PNG"]; }', "must_eq"),
	('struct S { preamble u8[4] = "\\x89PNG"; }',      "preamble"),
	('enum m : u8[4] { png = "\\x89PNG" }\nstruct S { m t; }', "enum"),
])
def test_a_high_byte_in_a_literal_is_one_byte(body: str, where: str) -> None:
	"""`\\xNN` is one byte, which is what the lexer's own docstring says.

	All three constructs encoded the literal as UTF-8, so `\\x89` became two
	bytes and a four-byte run was refused as five. It failed for exactly the
	bytes a magic is most likely to contain -- PNG's signature could not be
	written at all, and WOZ2's `\\x8d` counted double -- while every ASCII
	test passed.

	The tree already had the answer twice: `until` and the delimiter
	attribute have always used latin-1. Three new copies of a decision made
	twice is what `literal_bytes` now prevents.
	"""
	parse_text(body, path="s.situ")


def test_a_literal_that_is_not_bytes_is_refused() -> None:
	"""A code point above 255 is text, and text that needs an encoding is a
	different member with an `[encoding]` on it.

	Latin-1 is the boundary rather than ASCII: `\xe9` is one byte and fits,
	which is why the refusal has to be tested with something that does not.
	"""
	assert "bytes" in rendered('struct S { u8 s[1] [must_eq = "\u4e2d"]; }')
	assert "bytes" in rendered('struct S { preamble u8[1] = "\u4e2d"; }')


# -- a token set (0055) -----------------------------------------------------
#
# 0052 admitted a set of FIXED-width spellings and refused a set of differing
# ones, on the grounds that "an enum whose arms differ in length is a grammar,
# not a value". 0055 holds that line and reads it precisely: an enum decides
# its member's extent, so differing arms would mean a search. A token set
# decides nothing -- the delimiter has already ended the member -- so the
# refusals below are all about keeping it that way.


def _tokens(body: str, member: str = 'verb keyword until " " max 16;') -> str:
	return f"tokens verb {{ {body} }}\nstruct c {{ {member} }}"


def test_a_token_set_holds_spellings_of_differing_length() -> None:
	"""The whole construct, in one assertion: what an enum refuses."""
	schema = parse_text(_tokens('helo = "HELO", extended = "EXTENDED",'),
	                    path="s.situ")
	decl = next(iter(schema.token_sets()))
	assert [member.name for member in decl.members] == ["helo", "extended"]


def test_a_token_set_without_a_delimiter_is_the_grammar_case() -> None:
	"""The refusal that keeps 0052's rule rather than relaxing it.

	Nothing else says where the member ends, so admitting this would mean a
	reader trying arms until one fits -- which is the search an enum's
	equal-width rule exists to prevent.
	"""
	rendered_text = rendered(_tokens('helo = "HELO",', member="verb keyword;"))
	assert "has no end" in rendered_text
	assert "grammar rather than a value" in rendered_text


def test_a_token_set_refuses_a_declared_width() -> None:
	"""A fixed width is the enum's job, and the diagnostic says so."""
	assert "gives a width to a token set" in rendered(
		_tokens('helo = "HELO",', member='verb keyword[4] until " ";'))


def test_a_token_set_refuses_a_cap_shorter_than_its_longest_arm() -> None:
	"""An arm that the scan gives up before reaching can never match.

	This is the half a byte-run enum needs no check for: its arms are
	compared against a span it sized itself, so they always fit. A token
	set's arms are compared against a span the member framed, and the member
	can be framed too tightly to hold one.
	"""
	assert "stops before `extended` could be read" in rendered(
		_tokens('helo = "HELO", extended = "EXTENDED",',
		        member='verb keyword until " " max 5;'))


def test_a_token_set_refuses_an_arm_holding_the_delimiter() -> None:
	"""The other way to make an arm unreachable: the scan stops inside it."""
	assert "contains the delimiter" in rendered(
		_tokens('rcpt = "RCPT TO",'))


def test_a_token_set_refuses_two_arms_spelling_the_same_bytes() -> None:
	assert "are the same token" in rendered(
		_tokens('helo = "HELO", again = "HELO",'))


def test_a_case_insensitive_token_set_refuses_a_case_duplicate() -> None:
	assert "the same token ignoring case" in rendered(
		'tokens verb [case_insensitive] { helo = "HELO", lower = "helo", }\n'
		'struct c { verb keyword until " " max 16; }')


def test_a_case_sensitive_token_set_keeps_both_spellings() -> None:
	"""The control for the check above.

	Without it the duplicate test passes just as loudly against a check that
	refuses every pair, and nothing would say which.
	"""
	schema = parse_text(_tokens('helo = "HELO", lower = "helo",'),
	                    path="s.situ")
	decl = next(iter(schema.token_sets()))
	assert len(decl.members) == 2


def test_a_token_set_refuses_an_empty_arm() -> None:
	"""An empty token matches wherever the set is read, so it would answer
	for every message."""
	assert "is empty" in rendered(_tokens('nothing = "",'))


def test_a_token_set_arm_is_a_literal() -> None:
	assert "is not a token" in rendered(_tokens("one = 1,"))


def test_a_token_set_takes_only_case_insensitive() -> None:
	assert "is not a token set attribute" in rendered(
		'tokens verb [trim] { helo = "HELO", }\n'
		'struct c { verb keyword until " " max 16; }')


def test_a_case_insensitive_token_set_makes_its_member_non_canonical() -> None:
	"""The lattice must not claim a property the generated code lacks.

	`[case_insensitive]` on a MEMBER has always set `canonical =
	NonCanonical` -- `HELO` and `helo` are one value with two spellings, so
	the bytes do not follow from the value. A token set carries the flag on
	the DECLARATION instead, and the placement read only the member's
	attributes: the comparison folded case and the map said Canonical. The
	case-sensitive set below is the control, without which this would pass
	against a rule that weakened every token member.
	"""
	from situc.capability import Axis

	def canonical(source: str) -> str:
		schema   = parse_text(source, path="s.situ")
		resolved = resolve(schema, solve(schema))
		member   = next(entry for entry in resolved.structs["c"].entries
		                if entry.placement.name == "keyword")
		return str(member.vector.get(Axis.CANONICAL))

	folded = ('tokens verb [case_insensitive] { helo = "HELO", }\n'
	          'struct c { verb keyword until " " max 16; }')
	exact  = ('tokens verb { helo = "HELO", }\n'
	          'struct c { verb keyword until " " max 16; }')

	assert canonical(folded) == "NonCanonical"
	assert canonical(exact) != "NonCanonical"


@pytest.mark.parametrize("arm", ["unknown", "UNKNOWN", "arms", "which"])
def test_a_token_set_refuses_an_arm_named_after_its_own_members(
		arm: str) -> None:
	"""Every backend emits `unknown`, `arms` and `which` beside the arms.

	Found by the C++ affix guard rather than by thinking: it refuses an
	emitter suffix nothing has registered, which is what made the whole
	family visible. Three of the four languages would fail to compile, and
	Python would not fail at all -- the arm shadows the sentinel, and every
	unknown spelling then reads as that arm. That is the one that had to be
	refused in the front end rather than left to a compiler.
	"""
	assert "is a name the token set itself uses" in rendered(
		_tokens(f'{arm} = "AAA", helo = "HELO",'))


def test_a_token_set_keeps_an_arm_merely_containing_a_reserved_word() -> None:
	"""The control. Without it this would pass against a rule matching a
	substring, which would refuse `unknown_command` for no reason."""
	schema = parse_text(_tokens('unknown_command = "AAA", helo = "HELO",'),
	                    path="s.situ")
	decl = next(iter(schema.token_sets()))
	assert [member.name for member in decl.members] == ["unknown_command",
	                                                    "helo"]


# -- a scaled text number (0056) --------------------------------------------


def test_a_scaled_text_number_is_delimited_and_integer_typed() -> None:
	"""The type names the SIGNIFICAND's domain, which is why it is still an
	integer: the value is `significand * 10^exponent` and neither half is a
	float."""
	schema = parse_text('struct s { scaled i64 v until ","; u8 r[remaining]; }',
	                    path="s.situ")
	member = schema.structs()[0].members[0]
	assert isinstance(member, ast.Field)
	assert member.scaled and member.radix == 10


def test_a_float_text_number_now_names_the_construct_that_reads_it() -> None:
	"""The refusal 0056 was written against, which used to end "frame it as
	a byte run and let the reader parse it"."""
	rendered_text = rendered('struct s { decimal f64 v until ","; }')
	assert "its type must be an integer" in rendered_text
	assert "`scaled v`" in rendered_text
	assert "exact decimal rather than a float" in rendered_text


def test_a_scaled_text_number_refuses_a_fixed_width() -> None:
	"""The width says how many characters there are and not where the point
	goes, so `1.50` and `0.15` fit one field and are different numbers."""
	assert "scaled text number with a fixed width" in rendered(
		"struct s { scaled i64 v[8]; }")


def test_a_scaled_text_number_refuses_minimal() -> None:
	"""Refused rather than half-implemented, and no longer "for now".

	`situ_digits_minimal` forbids a leading zero, so run unchanged here it
	refuses `0.5`. And the rule it would be replaced by is not canonicality
	either: `10` and `1e1` are one value and no local rule separates them.

	**The name said `for_now` and the diagnostic said "does not yet", both
	of which 0063 settled.** The one format that asks for this construct is
	JSON, whose canonicalisation RFC 8785 defines through an IEEE-754
	double -- which a scaled number deliberately does not have -- and which
	requires a JSON string above 2^53, so 99 per cent of an `i64`
	significand's range has no canonical JSON number form at all. The
	refusal is permanent until a format asks with a rule situ can state
	exactly, which is a decision rather than a deferral.
	"""
	rendered_text = rendered(
		'struct s { scaled i64 v until "," [minimal]; u8 r[remaining]; }')
	assert "`[minimal]` is refused on one" in rendered_text
	assert "`10` and `1e1`" in rendered_text
	# The settled half, which is what 0063 added: a reader who meets this
	# should not go looking for the open question it used to name.
	assert "(0063)" in rendered_text


def test_minimal_still_works_on_an_integer_text_number() -> None:
	"""The control. Without it the refusal above would pass just as loudly
	against a rule that refused `[minimal]` on every text number."""
	schema = parse_text(
		'struct s { decimal u32 v until "," [minimal]; u8 r[remaining]; }',
		path="s.situ")
	member = schema.structs()[0].members[0]
	assert isinstance(member, ast.Field)
	assert any(attr.name == "minimal" for attr in member.attrs)


# -- names in an `at` expression --------------------------------------------


def test_an_unknown_name_in_an_at_expression_is_a_diagnostic() -> None:
	"""It was a traceback.

	The expression reaches the backends as SOURCE TEXT -- `_located_source`
	renders it and no solver evaluates it -- so the first thing to look at
	the names was a backend rewriting them, and one it did not know raised
	`UnknownName`. A size expression in the same schema is refused properly,
	which is what made this hole invisible: the good diagnostic exists and
	`at` never reached it.
	"""
	assert "`nope` is not in scope here" in rendered(
		"struct s { u8 a; u8 b[4] at nope; u8 r[remaining]; }")


def test_a_layout_builtin_in_an_at_expression_is_a_diagnostic() -> None:
	"""And this crashed past the check above.

	`invariant.paths_in` folds a call's ARGUMENTS into its result and drops
	the callee, so `at offset(a)` looked like `at a`, passed the scope check
	and crashed the backend anyway. The call is refused on its own terms:
	a layout builtin answers about the layout the solver is computing, and
	an `at` is an input to it.
	"""
	assert "is not something an `at` may call" in rendered(
		"struct s { u8 a; u8 b[4] at offset(a); u8 r[remaining]; }")


def test_an_at_expression_over_fields_and_constants_still_works() -> None:
	"""The controls. Without them the two refusals above would pass just as
	loudly against a rule that refused every `at`."""
	for body in ("struct s { u8 a; u8 b[4] at a; u8 r[remaining]; }",
	             "struct s { u8 a; u8 b[4] at a + 2; u8 r[remaining]; }",
	             "const WHERE = 8;\n"
	             "struct s { u8 a; u8 b[4] at WHERE; u8 r[remaining]; }"):
		schema = parse_text(body, path="s.situ")
		assert schema.structs()


# -- a non-consuming dispatch (0057) ----------------------------------------


def _peeked(body: str) -> str:
	return ("struct pair { u8 a; u8 b; }\n" + body)


def test_a_peeked_discriminant_parses() -> None:
	"""The construct: a member read at the cursor and not spent."""
	schema = parse_text(_peeked(
		"struct v { peek u8 k; variant b switch (k) "
		"{ case 'a': pair x; default: pair y; } }"), path="s.situ")
	member = schema.structs()[1].members[0]
	assert isinstance(member, ast.Field) and member.peek


def test_a_peeked_member_contributes_nothing_to_the_extent() -> None:
	"""The whole of the construct, as the solver sees it.

	The arm begins where the discriminant began, so the struct's members
	still partition its bytes: a member contributing zero owns none of
	them, and a partition admits an empty part.
	"""
	source = _peeked("struct v { peek u8 k; variant b switch (k) "
	                 "{ case 'a': pair x; default: pair y; } }")
	resolved = resolve(parse_text(source, path="s.situ"),
	                   solve(parse_text(source, path="s.situ")))
	entries = {entry.placement.path: entry.placement
	           for entry in resolved.structs["v"].entries}

	assert entries["v.k"].offset_bits == 0
	# The arm starts where the discriminant did, not one byte later.
	assert entries["v.b"].offset_bits == 0


def test_a_peeked_member_needs_a_variant_after_it() -> None:
	assert "no variant follows it" in rendered(
		_peeked("struct v { peek u8 k; pair rest; }"))


def test_a_peeked_member_needs_the_variant_next() -> None:
	"""Anything between them would own the bytes instead.

	A separate message from the one above, because it has a separate
	remedy -- the first version folded the three cases together and told a
	schema switching on the wrong field that no variant followed it.
	"""
	assert "the variant is not next" in rendered(
		_peeked("struct v { peek u8 k; u8 other; variant b switch (k) "
		        "{ case 'a': pair x; default: pair y; } }"))


def test_a_peeked_member_must_be_the_one_switched_on() -> None:
	assert "switches on something else" in rendered(
		_peeked("struct v { u8 j; peek u8 k; variant b switch (j) "
		        "{ case 'a': pair x; default: pair y; } }"))


@pytest.mark.parametrize("body, says", [
	("peek u8 k[2];", "is a run"),
	('peek u8 k until ",";', "framed by the data"),
	("peek pair k;", "is not a scalar"),
])
def test_a_peeked_member_is_a_scalar_read_at_the_cursor(
		body: str, says: str) -> None:
	"""Each of these would be a member whose extent is emptied and whose
	bytes are the data's to frame, which is the general overlap case rather
	than a dispatch."""
	assert says in rendered(_peeked(
		f"struct v {{ {body} variant b switch (k) "
		"{ case 'a': pair x; default: pair y; } }"))


def test_a_peeked_member_may_not_also_be_placed_by_at() -> None:
	assert "is placed by `at`" in rendered(
		_peeked("struct v { u8 n; peek u8 k at n; variant b switch (k) "
		        "{ case 'a': pair x; default: pair y; } }"))


# -- an encoding the data names (0058) --------------------------------------


DECLARED = ("tokens charset { utf8 = \"utf-8\", ascii = \"us-ascii\" }\n"
            "struct doc {\n"
            "\tcharset  d     until \";\";\n"
            "\tu8       body[]  until \"\\0\"  [encoding = from(d)];\n"
            "}\n")


# -- pad_random, decision 0045 ---------------------------------------------

PAD = "target buffer;\nendian big;\nbit_order msb_first;\n\nstruct s {\n\tu8 n;\n"


def test_a_pad_with_its_bounds_the_wrong_way_round_is_refused() -> None:
	"""The bounds are inclusive, so `pad_random(0, 64)` admits an empty pad
	and one of sixty-four bytes -- and no length satisfies `(64, 0)`."""
	text = rendered(PAD + "\tpad_random(64, 0) u8[remaining];\n}\n")
	assert "has a minimum above its maximum" in text
	assert "no length satisfies both" in text


def test_a_pad_with_a_negative_bound_is_refused() -> None:
	"""Each bound says which it is, rather than one message for both: a
	reader who wrote one of them wrong should be told which."""
	low  = rendered(PAD + "\tpad_random(-1, 64) u8[remaining];\n}\n")
	high = rendered(PAD + "\tpad_random(0, -4) u8[remaining];\n}\n")
	assert "literal minimum of zero or more" in low
	assert "literal maximum of zero or more" in high


def test_a_pad_bound_the_compiler_cannot_see_is_refused() -> None:
	"""`pad_random(0, n)` names a field. The bounds are what a reader checks
	a pad's length against, so both have to be numbers the compiler can
	see -- the same rule `pad_to(n)`'s alignment is held to."""
	text = rendered(PAD + "\tpad_random(0, n) u8[remaining];\n}\n")
	assert "literal maximum" in text


def test_a_pad_needs_a_scalar_run_like_any_reserved_one() -> None:
	"""A pad is a reserved run and takes the same shape. Its length comes
	from where a reserved run's already comes from -- the remainder of the
	frame, or a field -- because the construct adds the bounds and not a
	new way to size a run."""
	text = rendered(PAD + "\tpad_random(0, 64) s[remaining];\n}\n")
	assert "needs a scalar type" in text


def test_a_pad_with_equal_bounds_is_accepted() -> None:
	"""The control, and it is not a formality: `pad_random(8, 8)` is a pad of
	exactly eight bytes, which is a thing somebody means. A refusal keyed on
	`min >= max` rather than `min > max` would take it."""
	parse_text(PAD + "\tpad_random(8, 8) u8[remaining];\n}\n", path="s.situ")


def test_an_encoding_the_data_names_is_accepted() -> None:
	"""`[encoding = from(f)]`, where a token set is the mapping: its arms are
	text keywords with names (0055), which is what a charset declaration is,
	so the arm names are the encodings and nothing else declares it."""
	parse_text(BUFFER + DECLARED, path="s.situ")


def test_an_encoding_naming_a_field_that_follows_it_is_refused() -> None:
	"""An encoding read from the bytes it governs could not be read at all.

	The no-forward-reference rule every size expression has, which is what
	turns 26.330's circularity into a compile-time refusal rather than a
	surprise at run time.
	"""
	text = rendered(BUFFER + "tokens charset { utf8 = \"utf-8\" }\n"
	                "struct doc {\n"
	                "\tu8       body[4]  [encoding = from(d)];\n"
	                "\tcharset  d        until \";\";\n"
	                "}\n")
	assert "declared after the member it governs" in text


def test_an_encoding_naming_something_that_is_not_a_token_set_is_refused(
		) -> None:
	"""The mapping has to be a set of NAMES. A `u8` says a number, and
	nothing in the schema would say which encoding the number means."""
	text = rendered(BUFFER + "struct doc {\n\tu8  d;\n"
	                "\tu8  body[4]  [encoding = from(d)];\n}\n")
	assert "is not a token set" in text


def test_every_arm_of_a_declared_encoding_must_be_checkable() -> None:
	"""Which arm the message names is not the schema's to know, so an arm
	with no validator is a hole rather than a gap: half the messages would
	carry a claim nobody tests.

	`latin1` is the case, and it is in `TEXT_ENCODINGS` -- every byte is
	valid latin1, so there is nothing to check and no code for it.
	"""
	text = rendered(BUFFER
	                + "tokens charset { utf8 = \"utf-8\", latin1 = \"l1\" }\n"
	                "struct doc {\n\tcharset  d  until \";\";\n"
	                "\tu8  body[4]  [encoding = from(d)];\n}\n")
	assert "`latin1` is not an encoding situ validates" in text


def test_arms_of_differing_code_unit_width_are_refused() -> None:
	"""0058's second rule, made concrete: the extent must not depend on which
	arm the message names.

	`ENCODING_ELEMENT_BITS` already answers it -- utf16le reads two-byte code
	units and utf8 one -- so a set mixing them over a `u8` run would validate
	something other than what the schema means for half the messages, which
	is 0044's reason for refusing `utf16le` on a `u8` run outright.
	"""
	text = rendered(BUFFER
	                + "tokens charset { utf8 = \"utf-8\", utf16le = \"u16\" }\n"
	                "struct doc {\n\tcharset  d  until \";\";\n"
	                "\tu8  body[4]  [encoding = from(d)];\n}\n")
	assert "is a 16-bit encoding on a 8-bit element" in text


def test_a_declared_encoding_is_carried_as_two_rows() -> None:
	"""The image says where the encoding is named and what each arm means.

	This test used to assert the opposite -- that the struct DEFERS, because
	the packer could not express a runtime-resolved encoding and a struct is
	flagged validatable only where every check `traverse` says it makes is
	one the image carries. That was the honest state while the readers were
	being built and it stopped being true when they landed (26.351), so the
	assertion is rewritten rather than deleted: the same question, answered
	the other way.

	Two rows, because the question splits in two. `encoded_from` on the
	governed member says WHERE the answer is; `encoding_arm` on the source
	says what each arm MEANS, one per arm of the set in declaration order.
	The arms themselves are the pinned runs the set already wrote for its own
	membership check, so the mapping is read by position and needs no name.
	"""
	from situc import pack as packer
	from situc.layout import solve
	from situc.resolve import resolve
	from walker.image import load
	from walker.report import ENCODED_FROM, ENCODING_ARM, PINNED_RUN

	schema   = parse_text(BUFFER + DECLARED, path="s.situ")
	resolved = resolve(schema, solve(schema))
	image    = load(packer.pack(schema, resolved, metadata=True)[0])

	which = image.struct_names.index("doc")
	shape = image.structs[which]
	assert shape.validatable, "every check this struct makes is in the image"

	said, body = image.members(shape)
	assert [value for check, value in image.constraints[body]
	        if check == ENCODED_FROM] == [said], (
		"the governed member names the placement that says the encoding")
	assert [value for check, value in image.constraints[said]
	        if check == ENCODING_ARM] == [1, 0], (
		"utf8 then ascii, which is the set's declaration order")
	assert image.pinned_runs[said] == [b"utf-8", b"us-ascii"], (
		"and the arms they are read by position against")
	assert any(check == PINNED_RUN
	           for check, _ in image.constraints[said]), (
		"the membership check the arm lookup relies on having run first")


# ---------------------------------------------------------------------------
# `parameter`: an argument the caller supplies (0050)
# ---------------------------------------------------------------------------

PARAM = "target buffer;\nendian big;\nbit_order msb_first;\n"


def test_a_parameter_occupies_no_bytes() -> None:
	"""It is a member of zero width, so the cursor does not move for it and
	the member after it begins where it began.

	Asserted through the LAYOUT rather than the AST, because the claim is
	about what the bytes are: a two-byte argument in front of two one-byte
	members leaves a two-byte struct, not a four-byte one.
	"""
	schema   = parse_text(PARAM + "struct S { parameter u16 block; u8 a; u8 b; }")
	resolved = resolve(schema, solve(schema))
	struct   = resolved.structs["S"]

	assert struct.layout.size_bytes == 2
	assert struct.layout.is_fixed_size

	where = {entry.placement.path: entry.placement.offset_bits
	         for entry in struct.entries}
	assert where["S.a"] == 0 and where["S.b"] == 8


def test_a_parameter_may_decide_meaning() -> None:
	"""The half 0050 admits freely: a constraint, an enum's reading, whether
	a member is required. Nothing moves, so no description loses anything."""
	schema = parse_text(PARAM + "struct S { parameter u8 mode; u8 a [max = 3]; }")
	resolved = resolve(schema, solve(schema))
	assert resolved.structs["S"].layout.size_bytes == 1


def test_a_parameter_that_moves_a_member_needs_stream() -> None:
	"""0050's decision, and the reason is the fifth description.

	A per-message argument cannot reach a Lua dissector at all -- nothing in
	a capture carries it and no preference varies packet to packet -- so one
	that moves a member leaves the dissector unable to place anything after
	it. Refused at schema-writing time rather than lost silently in a
	description the author never runs.
	"""
	with pytest.raises(SituError) as refused:
		parse_text(PARAM + "struct S { parameter u8 n; u8 body[n]; }")

	said = str(refused.value)
	assert "[stream]" in said
	assert "n" in said


def test_a_stream_parameter_may_move_a_member() -> None:
	"""`[stream]` says the argument is fixed for a stream, which is exactly
	the shape a dissector can carry as a preference."""
	schema   = parse_text(PARAM + "struct S { parameter u8 n [stream]; u8 body[n]; }")
	resolved = resolve(schema, solve(schema))

	assert not resolved.structs["S"].layout.is_fixed_size


@pytest.mark.parametrize("body", [
	"struct S { parameter u8 n; u8 body[] until \"\\r\" max n; }",
	"struct S { parameter u8 at_; u8 body[2] at at_; }",
])
def test_every_moving_expression_is_covered(body: str) -> None:
	"""Not only an array size. An `at` offset says where a member sits and a
	scan cap says how far one reaches, so each decides where the next one
	begins -- and a check that covered the array alone would have let the
	other two through, which is the population question rather than the
	predicate one."""
	with pytest.raises(SituError):
		parse_text(PARAM + body)


def test_stream_on_an_ordinary_member_is_refused() -> None:
	"""`[stream]` says what an ARGUMENT is. A member's bytes arrive with the
	message either way, so the attribute would assert nothing."""
	with pytest.raises(SituError) as refused:
		parse_text(PARAM + "struct S { u8 a [stream]; }")
	assert "parameter" in str(refused.value)


@pytest.mark.parametrize("body", [
	"struct S { parameter u8 n until \",\"; }",
	"struct S { parameter u8 n at 4; }",
])
def test_a_parameter_cannot_be_given_a_position(body: str) -> None:
	"""Every form that asks where the bytes are, refused: there are none.

	At the parser rather than in `wellformed`, because each is a question
	about the declaration rather than about the schema around it.
	"""
	with pytest.raises(SituError):
		parse_text(PARAM + body)


def test_a_parameter_round_trips_through_the_unparser() -> None:
	"""The keyword is the member's KIND, so dropping it writes an ordinary
	member that occupies bytes -- which is the round-trip failure `peek`
	already paid for once."""
	source = (PARAM + "\nstruct S {\n\tparameter u8 n [stream];\n"
	          "\tu8 body[n];\n}\n")
	once = unparse(parse_text(source))

	assert "parameter u8 n [stream];" in once
	assert unparse(parse_text(once)) == once


#: Generators that still decline a schema carrying a `parameter`, and the
#: reason each one does: every module here emits a SECOND artifact over a
#: schema -- a differ, a harness, a derived encoder -- and builds calls of
#: its own that would each have to thread an argument through. None is on
#: a `situc build` path. Derived from the source rather than carried, so a
#: generator quietly gaining or losing the refusal fails this test.
#: The ONE written list of which generators still decline a schema
#: carrying a `parameter`, as importable module names. Two tests read it:
#: one compares it against the source, so a generator changing its mind
#: fails a test addressed to whoever changed it; the other imports each
#: and watches it actually raise, so a name here that has quietly stopped
#: refusing is caught too.
#:
#: It was two lists until 2026-09-17 -- this set and a `GENERATORS` list
#: 130 lines below -- and they had already drifted: `differ` called the
#: refusal and was in neither the older list nor anybody's mind. Two
#: written enumerations of one fact are two things to keep true, which is
#: the shape this file's own `evidence.md` calls one witness counted
#: twice.
REFUSING = {
	"situc.codegen.c.checks",
	"situc.codegen.c.fuzz",
	"situc.codegen.c.tamper",
	"situc.codegen.c.vectors",
	# The four that arrived on 2026-11-03, when `gen-tests` reached all
	# four languages (26.829) and `gen-checks` reached Python (26.831).
	# Each is the same kind as the `c.*` rows above -- a SECOND artifact
	# over a schema, with calls of its own that would each have to thread
	# an argument through, and none on a `situc build` path.
	#
	# They were unnamed for the length of that work because this file is
	# at the end of the suite's alphabet and the run that would have
	# reached it was killed by its own timeout at 91% under a load of 73.
	# A suite that does not finish is not a suite that passed, which is
	# the lesson worth more than the four names.
	"situc.codegen.cpp.vectors",
	"situc.codegen.python.checks",
	"situc.codegen.python.vectors",
	"situc.codegen.rust.vectors",
	# And four more the same day, as `gen-checks` reached C++ and Rust
	# (26.844, 26.845) and `gen-fuzz` reached Python and Rust (26.846).
	# The lesson above repeated itself exactly: this file is at the end of
	# the suite's alphabet, every run that would have reached it was
	# killed or superseded, and the four names went unwritten through the
	# same afternoon that recorded why the first four had.
	#
	# A list and a tree, kept in step by somebody noticing, drift once per
	# generator added. The test beside this compares them, which is what
	# makes the drift a failure rather than a silence -- so what this
	# needs is for the comparison to be REACHED, and that is a question
	# about how the suite is run rather than about this set.
	"situc.codegen.cpp.checks",
	"situc.codegen.python.fuzz",
	"situc.codegen.rust.checks",
	"situc.codegen.rust.fuzz",
	# And PicoLisp's vector suite (26.1635), refusing a struct with a
	# parameter as the four others do. Unnamed until the full gate a day
	# later: the targeted runs that held it picked tests by its language,
	# and this one is about every generator.
	"situc.codegen.picolisp.vectors",
}

#: What a generator DOES with a schema carrying a `parameter`, measured
#: by generating rather than by reading the source -- because what matters
#: is what a caller gets back.
#:
#: Three cells, and it was a dichotomy until 2026-09-17. The differ, and
#: then `c/checks` and `c/fuzz`, learned to SKIP the struct that takes an
#: argument and generate for the rest -- which is neither taking nor
#: refusing, so a test asserting "either takes or refuses" said nothing
#: about any of them. That is 26.400's own failure repeating in the test
#: written to avoid it: a partition asserted over a population that had
#: grown a cell nobody renamed.
#:
#: GENERATES for both a mixed schema and an all-parameterised one. Two
#: reasons live here and they are worth telling apart when reading:
#: the four backends and the packer take the argument; the three
#: `derived` emitters are simply unreachable by one (26.405).
TAKES = [
	("situc.codegen.c",            ("schema", "resolved", "name")),
	("situc.codegen.cpp",          ("schema", "resolved", "name")),
	("situc.codegen.python",       ("schema", "resolved", "name")),
	("situc.codegen.rust",         ("schema", "resolved", "name")),
	("situc.codegen.c.derived",    ("schema", "name")),
	("situc.codegen.rust.derived", ("schema", "name")),
	("situc.codegen.python.derived", ("schema", "name")),
]

#: GENERATES for a mixed schema, omitting the argued struct, and REFUSES
#: one whose every struct is argued -- because an artifact that compared,
#: checked or fuzzed nothing would pass exactly as loudly as a real one.
SKIPS = [
	("situc.codegen.c.checks",  ("schema", "resolved", "name")),
	("situc.codegen.c.fuzz",    ("schema", "resolved", "name")),
	("situc.codegen.differ",    ("schema", "resolved", "target")),
	("situc.codegen.c.tamper",  ("schema", "resolved", "name")),
]

#: REFUSES a struct a vector names, and any schema with nothing else in it.
#:
#: It once declined every schema holding a parameter, on the ground that a
#: refusal keyed on what a schema declares is one message where a refusal
#: keyed on the vectors is two (26.707). Then `example/mqtt` stated its packet
#: identifier and that ground cost the vector suites of two real protocols in
#: four languages, for a struct no vector names (26.912).
#:
#: `c/tamper` sat here once on the stated ground that nothing sweeps it
#: over the corpus, so a `parameter` in `edges.situ` would cost it
#: nothing. That was measured against `test_tamper.py` and
#: `test/generated/`, and missed
#: `test_cli.py::test_every_subcommand_runs_on_every_schema`, which runs
#: EVERY subcommand over every schema. The corpus struct is what found it
#: -- the construct landing in `edges.situ` turned a passing sweep red,
#: which is the whole reason for putting it there.
REFUSES: list[tuple[str, tuple[str, ...]]] = [
	(f"situc.codegen.{language}.vectors",
	 ("schema", "resolved", "cases", "name"))
	for language in ("c", "cpp", "python", "rust")
]

#: The old name, kept for `situc pack`, which is not a codegen module.
TAKING = ["c", "cpp", "python", "rust", "pack"]


def _argued(only: bool) -> tuple[ast.Schema, ResolvedSchema]:
	"""A schema whose structs are all argued, or only one of them.

	Both carry an `authenticated` region and a `tag`, which is not
	decoration: `c/tamper` emits nothing at all for a struct without one,
	so an untagged fixture leaves it returning `{}` in both cases and the
	cell tests below pass without it having done anything. A fixture that
	cannot make a generator act is a fixture that tests the harness.
	"""
	argued = ("struct argued { parameter u8 n [stream];"
	          " authenticated ab { u8 body[n]; }"
	          " tag u8[16] covers(ab); }\n")
	plain  = ("struct plain { authenticated pa { u8 a; u8 b; }"
	          " tag u8[16] covers(pa); }\n")
	schema = parse_text(PARAM + (argued if only else plain + argued))
	return schema, resolve(schema, solve(schema))


def _call(module: str, shape: tuple[str, ...], only: bool) -> object:
	schema, resolved = _argued(only)
	# `cases` empty on purpose: `c/vectors` refuses before it reads one,
	# and a fixture carrying vectors would not show that.
	held = {"schema": schema, "resolved": resolved, "name": "unit",
	        "target": "c", "cases": []}
	generate = __import__(module, fromlist=["generate"]).generate
	return generate(*[held[one] for one in shape])


@pytest.mark.parametrize("module,shape", TAKES,
                         ids=[one for one, _ in TAKES])
def test_a_generator_that_takes_an_argument_generates_for_either(
		module: str, shape: tuple[str, ...]) -> None:
	"""Both cases, because one of them passes for the wrong reason.

	A generator that skipped the argued struct would still generate for
	the MIXED schema -- it just would not mention it -- so asserting the
	mixed case alone cannot tell taking from skipping. The
	all-parameterised schema is what separates them: there is nothing left
	to skip TO.
	"""
	assert _call(module, shape, only=False) is not None
	assert _call(module, shape, only=True) is not None


@pytest.mark.parametrize("module,shape", SKIPS,
                         ids=[one for one, _ in SKIPS])
def test_a_generator_that_skips_refuses_when_the_skip_empties_it(
		module: str, shape: tuple[str, ...]) -> None:
	"""The `example/protobuf` lesson as an assertion.

	Each of these filters out the struct that takes an argument and
	generates for the rest. What that must NOT do is shrink to nothing
	quietly: an empty `LLVMFuzzerTestOneInput` ran 16 million executions
	at coverage 1 and looked fine from outside, and a differential harness
	comparing no structs goes green having compared nothing.

	So: generates for a mixed schema, refuses one it would have emptied.
	"""
	assert _call(module, shape, only=False) is not None

	with pytest.raises(SituError) as refused:
		_call(module, shape, only=True)
	assert "parameter n" in str(refused.value)


@pytest.mark.parametrize("module,shape", REFUSES,
                         ids=[one for one, _ in REFUSES])
def test_a_vector_naming_an_argued_struct_is_declined(
		module: str, shape: tuple[str, ...]) -> None:
	"""What a vector names decides, and a neighbour's parameter does not.

	A vector naming the argued struct cannot be generated at all: `validate`
	takes the argument tail, and nothing in a vector file supplies it. That
	stays a loud no. All three cases are asserted because each passes alone
	for a wrong reason: refusing everything passes the first and the third,
	refusing nothing passes the second (26.912, narrowing 26.707).
	"""
	generate = __import__(module, fromlist=["generate"]).generate

	def called(only: bool, names: list[str]) -> object:
		schema, resolved = _argued(only)
		held = {"schema": schema, "resolved": resolved, "name": "unit",
		        "cases": [SimpleNamespace(struct=one) for one in names]}
		return generate(*[held[one] for one in shape])

	with pytest.raises(SituError) as refused:
		called(False, ["argued"])
	assert "parameter n" in str(refused.value)
	assert any("decision 0050" in note
	           for note in refused.value.diagnostic.notes)

	assert called(False, []) is not None

	with pytest.raises(SituError):
		called(True, [])


def _parameter_schema() -> tuple[ast.Schema, ResolvedSchema]:
	schema = parse_text(PARAM + "struct S { parameter u8 n [stream]; "
	                    "u8 body[n]; }")
	return schema, resolve(schema, solve(schema))


def test_every_generator_is_either_taking_an_argument_or_refusing_one(
		) -> None:
	"""The population, not a list of cells -- because the list is empty now.

	This test used to name the backends that refused and assert each one
	did. Every one of them now takes its argument, so the cell that would
	decide the question holds nothing, and a test over an empty set reports
	success exactly as loudly as a real one.

	So it asserts the PARTITION instead: which generators refuse is read
	out of the source, which means a generator added to `situc/codegen`
	without either passing an argument or declining to is a failure
	addressed to whoever added it -- rather than being absorbed by a
	condition that would have handled it for the wrong reason.
	"""
	root = Path(__file__).resolve().parents[2]
	found = set()
	# All of `situc`, not `situc/codegen`: `situc/pack.py` refused until
	# 2026-09-17 and does not live under `codegen`, so a population scoped
	# to that directory would not have seen it come back. Scope chosen for
	# where a refusal CAN be, rather than for where they happen to be now.
	for one in (root / "situc").rglob("*.py"):
		# The AST rather than a grep: the first version of this read the
		# file as text, and a `# refuse_parameters(schema)` left behind
		# when somebody removed the call still matched it. A detector
		# that cannot tell live code from a comment reports the refusal
		# it was written to notice the absence of.
		tree = python_ast.parse(one.read_text(encoding="utf-8"))
		calls = (node for node in python_ast.walk(tree)
		         if isinstance(node, python_ast.Call))
		if one != root / "situc" / "codegen" / "__init__.py" and any(
				isinstance(call.func, python_ast.Name)
				and call.func.id in ("refuse_parameters",
				                     "refuse_only_arguments")
				for call in calls):
			found.add(str(one.relative_to(root))[:-len(".py")]
			          .replace("/", "."))

	assert found == REFUSING, (
		"a generator changed its mind about `parameter`. Added one that "
		"refuses? name it in REFUSING. Taught one to pass an argument? "
		"take it out, and assert it generates below."
	)


@pytest.mark.parametrize("target", TAKING)
def test_a_generator_that_takes_an_argument_generates_for_one(
		target: str) -> None:
	"""The control for the test above, and the half that says a refusal was
	REMOVED rather than a test deleted.

	Each of these refused until 2026-09-17, and what made the refusal right
	was that an accessor would have read the buffer at the parameter's
	offset -- which is where the member AFTER it begins. Measured before
	the refusal existed: `parameter u8 n [stream]; u8 body[n];` compiled
	cleanly in C and `situ_S_body_len` read `situ_base(view)[0]`, which is
	`body`'s own first byte. A wrong length, confidently, from code a
	compiler accepts.

	So this asserts the arrival rather than the absence of a refusal: the
	generator runs, and 26.393 to 26.397 hold that what it emits reads the
	right bytes.
	"""
	schema, resolved = _parameter_schema()

	if target == "pack":
		from situc import pack as packer
		assert packer.pack(schema, resolved) is not None
		return

	backend = __import__(f"situc.codegen.{target}", fromlist=["generate"])
	assert backend.generate(schema, resolved, "unit") is not None


def test_a_refusing_generator_still_names_the_record() -> None:
	"""A refusal whose message says only "not yet implemented" sends a
	reader to the phase table rather than to the record that explains it.

	`c/tamper` stands for the set, and the choice of stand-in is the
	point. This named the DIFFER until 2026-09-17, on the stated grounds
	that "they share `refuse_parameters`" -- and by then the differ had
	stopped sharing it, raising its own error from `structs_of` instead.
	The test stayed green, because that error also names the parameter and
	cites 0050, which is honest and is not the thing the docstring
	claimed. **A stand-in that has left the set it stands for tests one
	member and reports on a population.**

	`c/tamper` is the last whole-schema caller of `refuse_parameters`, so
	it is the shared message or nothing.
	"""
	from situc.codegen.c import tamper

	schema, resolved = _argued(only=True)
	with pytest.raises(SituError) as refused:
		tamper.generate(schema, resolved, "unit")

	assert "parameter n" in str(refused.value)
	assert any("decision 0050" in note
	           for note in refused.value.diagnostic.notes)

	# The control: it is the SHARED message being asserted, so the
	# source-scan set above and this must name the same module. A
	# stand-in quietly leaving that set is what this test just paid for.
	assert "situc.codegen.c.tamper" in REFUSING


def test_the_descriptions_that_need_no_view_still_work() -> None:
	"""The refusal is about generated code, not about the construct.

	A schema carrying a parameter still parses, still solves, still
	unparses and still has a layout -- so `situc doc` and `situc dump` can
	describe one today. Asserted so that widening the refusal later is a
	deliberate act rather than a side effect.
	"""
	schema   = parse_text(PARAM + "struct S { parameter u8 n [stream]; "
	                      "u8 body[n]; }")
	resolved = resolve(schema, solve(schema))

	assert "S" in resolved.structs
	assert "parameter u8 n [stream];" in unparse(schema)


#: Every generator that emits code reading bytes, by the module the CLI
#: reaches for. Listed rather than discovered, because what is being asserted
#: is that each has the refusal -- and a list derived from "modules with a
#: `generate`" would grow a new one already exempt.
#: How each generator's `generate` is called -- what its signature needs,
#: which no source scan can answer. NOT a second list of who refuses:
#: that is `REFUSING` above, and the parametrize below reads it.
#:
#: Entries may outlive a module's refusal. A call shape does not change
#: when a generator learns to pass an argument, and keeping the row means
#: the next person to add a refusal there does not have to rediscover it.
#:
#: The dissector is absent, and that is the point rather than an
#: exemption: it is the one description that can take a `[stream]`
#: argument, from a preference (26.392). It refuses a per-message one and
#: `test_dissector` asserts that, beside a test that a `[stream]` one
#: works -- so its absence is a capability arriving rather than a hole.
SHAPES = {
	"situc.codegen.c.fuzz":         ("schema", "resolved", "name"),
	"situc.codegen.c.checks":       ("schema", "resolved", "name"),
	"situc.codegen.c.tamper":       ("schema", "resolved", "name"),
	"situc.codegen.differ":         ("schema", "resolved", "name"),
	"situc.codegen.c.derived":      ("schema", "name"),
	"situc.codegen.rust.derived":   ("schema", "name"),
	"situc.codegen.python.derived": ("schema", "name"),
	# The one shape with a fourth argument. `cases` is where a vectors file
	# would go and the fixture leaves it empty, which is the point: the
	# refusal is about the schema and fires before a case is read.
	"situc.codegen.c.vectors":      ("schema", "resolved", "cases", "name"),
	# The four added 2026-11-03 with `gen-tests` for all four languages and
	# `gen-checks` for Python. Three take the vectors shape and the fourth
	# the plain one; each has a `prefix` after these with a default, which
	# the caller below does not pass.
	"situc.codegen.cpp.vectors":    ("schema", "resolved", "cases", "name"),
	"situc.codegen.python.vectors": ("schema", "resolved", "cases", "name"),
	"situc.codegen.rust.vectors":   ("schema", "resolved", "cases", "name"),
	"situc.codegen.python.checks":  ("schema", "resolved", "name"),
	# And the four from later the same day: `gen-checks` for C++ and Rust,
	# `gen-fuzz` for Python and Rust. All four take the plain shape --
	# `(schema, resolved, basename, prefix = "situ")` read off their own
	# signatures rather than assumed, since three of the rows above take a
	# fourth argument and guessing which is how the test beside this one
	# comes to call nothing.
	"situc.codegen.cpp.checks":     ("schema", "resolved", "name"),
	"situc.codegen.python.fuzz":    ("schema", "resolved", "name"),
	"situc.codegen.rust.checks":    ("schema", "resolved", "name"),
	"situc.codegen.rust.fuzz":      ("schema", "resolved", "name"),
	# PicoLisp's vector suite, the vectors shape (26.1635).
	"situc.codegen.picolisp.vectors": ("schema", "resolved", "cases", "name"),
}


def test_every_refusing_generator_has_a_call_shape() -> None:
	"""`SHAPES` must cover `REFUSING`, or the test below silently skips
	the one that was added -- a parametrize over a name it cannot call is
	not a test that passed, it is a test that never ran."""
	assert REFUSING <= set(SHAPES), (
		f"no call shape for {sorted(REFUSING - set(SHAPES))}; add one to "
		f"SHAPES so it can actually be invoked")


@pytest.mark.parametrize("module", sorted(REFUSING))
def test_every_generator_refuses_a_parameter(module: str) -> None:
	"""The four backends and the packer were refused first, and that left
	the other generators emitting what the backends would not.

	`situc gen-dissector` was the one that mattered: it emitted
	`situ_uint(tvb, 0, 1, false)` for a `[stream]` parameter sizing a
	member, reading that member's own first byte -- a parameter occupies
	nothing, so it sits at the offset of the member after it. Refusing four
	backends and leaving the fifth description is the divergence the
	four-way comparison exists to prevent, arriving in the one description
	that comparison does not cover.

	It has since learned to take one from a preference, which is why it is
	not in the list above.

	The fixture is the ALL-ARGUED one, and that is load-bearing. Every
	member of `REFUSING` now skips the argued struct and calls the shared
	refusal only for what the skip would have emptied, so a schema with an
	ordinary struct beside the argued one no longer raises anywhere -- and
	`c/tamper` needs a TAG as well, emitting nothing whatever without one.
	A fixture that cannot make a generator act does not test it: this
	passed for `c/tamper` against an untagged schema only while tamper
	declined the file outright.
	"""
	with pytest.raises(SituError) as refused:
		_call(module, SHAPES[module], only=True)

	assert "parameter n" in str(refused.value)


def test_a_rust_view_takes_the_argument_rather_than_refusing() -> None:
	"""The control for Rust leaving the list above (26.395)."""
	from situc.codegen import rust as backend

	schema   = parse_text(PARAM + "struct S { parameter u8 n [stream]; "
	                      "u8 body[n]; }")
	resolved = resolve(schema, solve(schema))
	module   = backend.generate(schema, resolved, "unit").module

	# `arg_n`, not `n`: every backend prefixes an argument now (26.706),
	# and this backend is where it mattered -- the view's own field for
	# the message is called `bytes`.
	assert "pub fn new(bytes: &'a [u8], arg_n: u8)" in module


def test_a_python_view_takes_the_argument_rather_than_refusing() -> None:
	"""The control for Python leaving the list above (26.393).

	A module dropping out of that list looks the same whether the backend
	gained the capability or somebody deleted a refusal, and the second is
	the silence the list exists to prevent.
	"""
	from situc.codegen import python as backend

	schema   = parse_text(PARAM + "struct S { parameter u8 n [stream]; "
	                      "u8 body[n]; }")
	resolved = resolve(schema, solve(schema))

	# `arg_n`, not `n`: prefixed since 26.706, because `at`'s own
	# parameter list already holds `cls`, `msg`, `offset` and `length`.
	assert "*, arg_n: int" in backend.generate(
		schema, resolved, "unit").module


def test_the_dissector_takes_a_stream_argument_rather_than_refusing() -> None:
	"""The control for the list above shrinking (26.392).

	Without this, dropping a module from `GENERATORS` looks the same
	whether the description gained the capability or somebody removed a
	refusal -- and the second is exactly the silence the list exists to
	prevent.
	"""
	from situc import dissector

	schema   = parse_text(PARAM + "struct S { parameter u8 n [stream]; "
	                      "u8 body[n]; }")
	resolved = resolve(schema, solve(schema))
	emitted  = dissector.generate(schema, resolved, "unit")

	assert "S.prefs.n = Pref.uint" in emitted


def test_the_map_names_a_parameter_rather_than_placing_it() -> None:
	"""A parameter's axes describe nothing in the buffer, so printing them
	is the map making a false claim -- the one thing a map must not do.

	It said `offset=AbsoluteStatic(0x00) size=Fixed(1)` for a member
	occupying no bytes: the same offset as the member after it, which a
	reader comparing two maps would have read as an overlap.

	Named rather than dropped, because the layout below it is described
	GIVEN this argument (0050). A map that omitted it would claim a layout
	that is static only under an assumption the map does not mention.
	"""
	from situc import capmap

	schema   = parse_text(PARAM + "struct S { parameter u8 n [stream]; "
	                      "u8 body[n]; u8 tail; }")
	resolved = resolve(schema, solve(schema))
	rendered = capmap.render(schema, resolved, "unit.situ")

	row = next(one for one in rendered.splitlines()
	           if one.strip().startswith("S.n"))
	assert row.split() == ["S.n", "parameter"], row

	# And the members that DO occupy bytes still carry their axes, so the
	# branch has not swallowed the ordinary case.
	body = next(one for one in rendered.splitlines()
	            if one.strip().startswith("S.body"))
	assert "offset=" in body and "size=" in body


# ---------------------------------------------------------------------------
# `[nul_terminated]` wants a count the schema states (26.459)
# ---------------------------------------------------------------------------

PREFIX = "target buffer;\nendian big;\n"


def test_nul_terminated_needs_a_count_the_schema_states() -> None:
	"""973 reads the declared size as a CAPACITY with the content running
	to the first zero, which needs the two to be different numbers.

	`name[n]` declares only the length the message gives, and that length
	already IS the content, so there is nothing for a terminator to be
	inside of. It was accepted and enforced by nobody: C skipped the path
	by design, C++ emitted a check over zero bytes that refused every
	message until 26.447, and the other two emitted nothing.
	"""
	with pytest.raises(SituError) as raised:
		parse_text(PREFIX + "struct s { u8 n; u8 name[n] [nul_terminated]; }")

	# The rendered diagnostic, not `str(exc)`: the headline alone is the
	# generic "means nothing here" that every misplaced attribute gets,
	# so asserting on it would pass for a refusal about something else.
	text = raised.value.diagnostic.render()
	assert "`[nul_terminated]` means nothing here" in text
	assert "COUNT THE SCHEMA STATES" in text
	assert "worse than one that states nothing" in text


def test_nul_terminated_on_remaining_is_refused_too() -> None:
	"""`[remaining]` is the same absence of a capacity, spelled shorter."""
	with pytest.raises(SituError):
		parse_text(PREFIX
		           + "struct s { u8 name[remaining] [nul_terminated]; }")


def test_nul_terminated_on_a_literal_count_is_still_accepted() -> None:
	"""The control, and it is the whole of what the refusal must not cost.

	A literal count IS a capacity: sixteen bytes of room for a name that
	may be shorter, with the terminator somewhere inside. Every use in
	the corpus and in this suite is this shape, which is why the refusal
	cost one schema line rather than a rewrite.
	"""
	schema = parse_text(PREFIX + "struct s { u8 name[16] [nul_terminated]; }")
	assert schema is not None

	# And the pairing with an encoding, which is the other corpus shape.
	both = parse_text(
		PREFIX + "struct s { u8 name[16] [nul_terminated, encoding = utf8]; }")
	assert both is not None


def test_a_delimited_member_is_still_refused_for_its_own_reason() -> None:
	"""The refusal that was already there, which the new one sits beside.

	`until` has no declared size to be the capacity of, so it is refused
	as a PLACEMENT rather than for the count -- a different sentence, and
	this is what says the narrowing did not swallow it.
	"""
	with pytest.raises(SituError) as raised:
		parse_text(PREFIX
		           + 'struct s { u8 name[] until "\\n" [nul_terminated]; }')

	assert "nul_terminated" in str(raised.value)


def test_the_refusal_reaches_a_variant_arm() -> None:
	"""A refusal that misses an arm ACCEPTS a schema the language forbids,
	which is this tree's most productive defect class -- six instances in
	five layers on 2026-09-19 alone, all of them a loop over
	`struct.members` that a variant's arm is not in.

	Measured rather than assumed: the arm form of the message-sized case
	is refused, and the arm form of the LITERAL case is still accepted,
	so the walk reaches arms without the narrowing swallowing them.
	"""
	arm = (PREFIX + "struct s { u8 n; u8 pick; variant v switch (pick) {\n"
	       "  case 1: u8 name[n] [nul_terminated];\n  default: error;\n} }")
	with pytest.raises(SituError) as raised:
		parse_text(arm)
	assert "COUNT THE SCHEMA STATES" in raised.value.diagnostic.render()

	legal = (PREFIX + "struct s { u8 pick; variant v switch (pick) {\n"
	         "  case 1: u8 name[4] [nul_terminated];\n  default: error;\n} }")
	assert parse_text(legal) is not None


# ---------------------------------------------------------------------------
# An `authenticated` region has to hold something (26.460)
# ---------------------------------------------------------------------------

REGION_AEAD = """codec region_aead {
	length_preserving; seekable; authenticated; invertible; deterministic;
}
impl region_aead extern "my_aead";
"""


def test_an_empty_authenticated_region_is_refused() -> None:
	"""It covers zero bytes, so the tag over it cannot tell one message
	from another -- which is the whole of what a tag is for.

	26.448 found the empty case computed wrongly in all four backends: C
	handed the tag the WHOLE FRAME including its own bytes, and the
	other three an empty range at the frame's end. Fixing that was
	right; the construct having no meaning is a separate question and
	the holder settled it here.
	"""
	with pytest.raises(SituError) as raised:
		parse_text(PREFIX + REGION_AEAD + "struct s { u8 n; authenticated body { } "
		           "tag u8 mac[4] covers(body); }")

	text = raised.value.diagnostic.render()
	assert "authenticates nothing" in text
	assert "a range of zero length" in text


def test_a_region_with_members_is_still_accepted() -> None:
	"""The control, and the whole of what the refusal must not cost.

	Both positions: a region the message places, and one at a static
	offset. Every `authenticated` region in the corpus is this shape,
	which is why the refusal cost no schema at all.
	"""
	dynamic = parse_text(
		PREFIX + REGION_AEAD + "struct s { u8 n; u8 v[n]; "
		"authenticated body { u8 x; } tag u8 mac[4] covers(body); }")
	static = parse_text(
		PREFIX + REGION_AEAD + "struct s { u8 n; authenticated body { u8 x; } "
		"tag u8 mac[4] covers(body); }")

	assert dynamic is not None and static is not None


def test_an_empty_sealed_region_is_not_refused() -> None:
	"""Deliberately out of scope, and the difference is real rather than
	an omission.

	A `sealed` region's interior is the CODEC's output, so an empty one
	can still occupy bytes wherever the codec expands -- there is
	something there to seal even when the schema put nothing in. An
	`authenticated` region transforms nothing and is zero bytes by
	construction. Pinned so that widening the refusal later is a
	decision somebody makes rather than a tidy-up.
	"""
	assert parse_text(
		PREFIX + REGION_AEAD + "struct s { u8 n; sealed body(region_aead) { } "
		"tag u8 mac[4] covers(body); }") is not None


#: One schema per member kind that carries attributes and was NOT reached by
#: the unknown-attribute walk. Each is the smallest schema of its kind with a
#: made-up attribute on it, and each compiled before the walk derived its
#: population (26.544).
ESCAPED_THE_ATTRIBUTE_WALK = {
	"pad_to":         "struct b { u8 lead; pad_to(4) [wibble]; u8 tail; }\n",
	"variant":        "struct b { u8 lead;\n"
	                  " variant v switch (lead) [wibble] { default: error; } }\n",
	"opaque":         "struct b { u8 lead; opaque o[4] [wibble]; }\n",
	"endian_marker":  "endian_marker em : u16 { little = 0x1234, big = 0x3412 }\n"
	                  "struct b { endian_marker em [wibble]; u8 tail; }\n",
	"authenticated":  "struct b { authenticated r [wibble] { u8 z; }\n"
	                  " tag u8 t[16] covers(r); }\n",
}


@pytest.mark.parametrize("kind", sorted(ESCAPED_THE_ATTRIBUTE_WALK))
def test_an_unknown_attribute_is_refused_on_every_member_that_carries_one(
		kind: str) -> None:
	"""The walk enumerated three member kinds and thirteen nodes carry attrs.

	`check_attribute_names` recursed with
	`isinstance(member, (ast.Field, ast.Reserved, ast.TagField))`, so nine
	kinds escaped it. Measured before the fix: `pad_to(4) [wibble];`,
	`variant v switch (k) [wibble]`, `opaque o[4] [wibble];`,
	`endian_marker em [wibble];` and `coded c(x) [wibble]` were all accepted
	by the whole front end -- parse, layout and resolve -- which is the one
	thing this check exists to refuse.

	`evidence.md` calls it a name claiming exhaustiveness over a
	hand-maintained enumeration, and `_attrs_of` is the remedy it names:
	derive the population, so a node that grows an `attrs` field is covered
	the day it grows one.

	The sibling check `check_attribute_places` already asked
	`getattr(member, "attrs", ())`, so the two halves of one rule disagreed
	about which members have attributes -- which is why a `[stream]` on a pad
	was refused by name while a `[wibble]` beside it was not.
	"""
	assert "unknown attribute `wibble`" in rendered(
		BUFFER + ESCAPED_THE_ATTRIBUTE_WALK[kind])


def test_every_ast_node_that_carries_attributes_is_one_the_walk_reaches()\
		-> None:
	"""The population, asserted rather than enumerated a second time.

	A behavioural test needs a fixture per kind, and a kind nobody writes a
	fixture for is a kind nobody notices. This counts the nodes instead, so a
	fourteenth attribute-bearing node fails here and sends whoever added it
	to the list above.
	"""
	import dataclasses

	from situc import ast as ast_module

	bearing = {name for name, node in vars(ast_module).items()
	           if dataclasses.is_dataclass(node) and isinstance(node, type)
	           and "attrs" in {f.name for f in dataclasses.fields(node)}}

	# `RegistryEntry` carries a vocabulary of its own -- `REGISTRY_ATTRS` and
	# the schema's declared policies -- which `check_registries` walks and
	# refuses against, rather than the member vocabulary above (0070).
	# `Replay` carries its own vocabulary too, `parser.REPLAY_ATTRIBUTES`,
	# which `check_replays` refuses against as a whole form (26.1120); an
	# unknown name on it is still refused by `check_attribute_names`. And
	# `Reassemble`, `parser.REASSEMBLE_ATTRIBUTES`, which
	# `check_reassemblies` holds to its own list (26.1123). And `Let`,
	# whose only words are `time`, `duration` and `epoch` -- `check_lets`
	# refuses any other as meaning nothing on a value of no bytes (26.1165).
	# And `Join`, whose one word is `max`, which `check_joins` holds it to
	# (26.1508).
	assert bearing == {
		"Authenticated", "Coded", "Field", "Follow", "Join", "Let",
		"MarkerField",
		"Opaque",
		"Pad", "Identify", "Reassemble", "RegistryEntry", "Relation", "Replay",
		"Reserved",
		"Sealed", "StructDecl", "TagField", "Tlv", "Variant",
	}, f"the attribute-bearing nodes have moved: {sorted(bearing)}"


def test_every_attribute_the_compiler_reads_is_one_the_parser_accepts() -> None:
	"""The direction `test_every_attribute_is_accounted_for` cannot look.

	That test starts from `ATTRIBUTE_NAMES` and asks whether each name has a
	place. An attribute the compiler READS and the parser does not list is
	invisible to it: there is no name to account for, so both tables are
	silently complete.

	`tag_order` was exactly that. `resolve._check_transform_tag_order` reads
	it and raises three diagnostics of its own, and it appeared in no
	vocabulary -- for however long, since nothing could have said. It survived
	because 0006 disambiguates a bracket containing `=` without consulting
	this set, and `tag_order` always carries a value; a bare `[tag_order]`
	would not have been read as an attribute at all.

	What found it was widening the unknown-attribute walk, which then refused
	the construct seven tests exercise (26.544) -- a fix in one place
	surfacing an omission in another, rather than any check noticing.

	The population is derived from the source each run, so an attribute
	compared against in a new module is in it the day it is written.
	"""
	root = Path(__file__).resolve().parents[2]

	compared: set[str] = set()
	for path in sorted((root / "situc").rglob("*.py")):
		for blob in re.findall(
				r'attr\.name (?:==|in) \(?((?:"[a-z_]+"(?:,\s*)?)+)\)?',
				path.read_text(encoding="utf-8")):
			compared |= set(re.findall(r'"([a-z_]+)"', blob))

	# The instrument first: a regex that stopped matching would report a
	# clean tree, which is the finding this test exists to make impossible.
	assert len(compared) >= 25, (
		f"only {len(compared)} attribute names found in situc/; the pattern "
		"has probably stopped matching")

	# A registry entry's vocabulary is its own and `check_registries` holds
	# it (0070); a name in it is accounted for there.
	from situc.wellformed import REGISTRY_ATTRS
	missing = sorted(compared - set(ATTRIBUTE_NAMES) - set(REGISTRY_ATTRS))
	assert not missing, (
		"the compiler reads attributes the parser does not list, so they are "
		f"in no vocabulary and no table accounts for them: {missing}")


#: `[min]`, `[max]` and `[must_eq]` compare a value. These are the members
#: that have one, and each is an exception the rule earns rather than a
#: default: a text number's brackets are a width, and a byte run's equality
#: is one span comparison (0052).
BOUND_BELONGS = {
	"a plain scalar":       "struct b { u8 a [max = 3]; }\n",
	"a text number":        "struct b { decimal u32 n[6] [must_eq = 1]; }\n",
	"a byte-run equality":  'struct b { u8 s[4] [must_eq = "WOZ2"]; }\n',
	"a parameter":          "struct b { parameter u8 blk [min = 1]; u8 a; }\n",
}

#: And the members that have no value. Everything below `a reserved run` was
#: ACCEPTED before the rule asked whether the member is a field at all
#: (26.545) -- the branch tests a field's radix, its brackets, its `until`
#: and its type, so a member with none of those passed every test and fell
#: out of the function as correctly placed.
BOUND_DOES_NOT = {
	"a pad":                "struct b { u8 a; pad_to(4) [max = 3]; u8 t; }\n",
	"a variant":            "struct b { u8 k;\n"
	                        " variant v switch (k) [max = 3]"
	                        " { default: error; } }\n",
	"an opaque region":     "struct b { u8 a; opaque o[4] [max = 3]; }\n",
	"an endian marker":     "struct b { endian_marker em [max = 3]; u8 t; }\n",
	"a coded region":       "struct b { u8 a;\n"
	                        " coded c(doubling) [max = 3] { u8 z; } }\n",
	"an authenticated one": "struct b { authenticated r [max = 3] { u8 z; }\n"
	                        " tag u8 t[16] covers(r); }\n",
	# The sharp one: a `tag u8 t[16]` was refused by the ARRAY branch, which
	# is incidental, and a sub-byte checksum has no array to be refused by.
	"a sub-byte checksum":  "struct b { authenticated r { u8 z; }\n"
	                        " checksum u5 crc covers(r) [max = 3]; }\n",
	"a tag with a length":  "struct b { authenticated r { u8 z; }\n"
	                        " tag u8 t[16] covers(r) [max = 3]; }\n",
	"a reserved run":       "struct b { u8 a; reserved u8[2] [max = 3]; u8 t; }\n",
	"a struct-typed one":   "struct inner { u8 z; }\n"
	                        "struct b { inner i [max = 3]; }\n",
	"a delimited run":      'struct b { u8 v[] until " " [max = 3]; u8 t; }\n',
}

BOUND_PREAMBLE = (BUFFER
	+ "endian_marker em : u16 { little = 0x1234, big = 0x3412 }\n"
	+ "codec doubling { expansion = ratio_exact(2, 1); invertible; }\n"
	+ 'impl doubling extern "my_doubling";\n')


@pytest.mark.parametrize("case", sorted(BOUND_BELONGS))
def test_a_numeric_bound_is_kept_where_a_value_is(case: str) -> None:
	"""The exceptions, first, because they are what the rule costs.

	A rule refusing a bound everywhere but a plain scalar would refuse
	cpio's constrained magic, which is a six-character text number with one
	value, and 0052's `[must_eq = "WOZ2"]`, which is one span comparison.
	Both are read, and a `parameter` is an `ast.Field` carrying a flag, so
	the caller-supplied value stays bounded by construction.
	"""
	schema = parse_text(BOUND_PREAMBLE + BOUND_BELONGS[case], path="s.situ")
	resolve(schema, solve(schema))


@pytest.mark.parametrize("case", sorted(BOUND_DOES_NOT))
def test_a_numeric_bound_is_refused_where_there_is_no_value(case: str) -> None:
	"""And refused on every member that has no single value to compare.

	Settled 2026-10-01 on the copyright holder's instruction, and derived
	rather than chosen: the question was which members a bound is READ on,
	and three consumers answer it. The solver's `record_interval` takes an
	`ast.Field | ast.Reserved`, `traverse` returns early unless
	`placement.kind == "field"`, and `wire` publishes the bound into the
	signature for anything.

	That last one is why this is a refusal and not a tidying. Measured
	per member kind, comparing the generated C, the capability map and the
	wire signature with and against `[max = 3]`: on a pad, a variant, an
	`opaque` region, an `endian_marker` and a `coded` region the C and the
	map are byte-identical and **the wire signature changes**. So the bound
	was not inert -- it was published into the committed contract while
	nothing enforced it, which is 17.0's failure in the one artifact that
	exists to be diffed by a peer.
	"""
	text = rendered(BOUND_PREAMBLE + BOUND_DOES_NOT[case])
	assert "means nothing here" in text
	assert "ordinary field" in text or "policy" in text or "scalar field" in text


#: What a struct DECLARATION may carry, and nothing else. Derived from the
#: readers of `decl.attrs` rather than from a list anybody maintains, and
#: `[bit_order]` and `[encoding]` are in it because `Scope.narrow` reads
#: them -- conditionally, so an artifact sweep reports them inert and
#: `edges.situ` is what caught them (26.546).
#: `limit` is paired with `depth` because this struct does not recurse, and
#: a `[limit]` alone on such a struct is refused on its own terms (26.1047).
STRUCT_KEEPS = ("depth = 4", "depth = 4, limit = 2", "endian = little",
                "bit_order = lsb_first", "encoding = ascii",
                "allow_straddle", "allow_host_dependent", "version = ver")

#: And a sample of what it may not: member attributes, accepted on a struct
#: and read by nothing. 45 of the 53 names were in this state.
STRUCT_REFUSES = ("secret", "max = 3", "rw", "nul_terminated", "minimal",
                  "self_as = 0", "truncated = 8", "timeout_ms = 10")


@pytest.mark.parametrize("group", STRUCT_KEEPS)
def test_a_struct_keeps_the_attributes_it_narrows_with(group: str) -> None:
	schema = parse_text(
		BUFFER + "struct b [%s] { u8 ver; u8 a; }\n" % group, path="s.situ")
	resolve(schema, solve(schema))


@pytest.mark.parametrize("group", STRUCT_REFUSES)
def test_a_struct_refuses_an_attribute_nothing_reads_on_it(group: str) -> None:
	"""`struct b [secret] { ... }` parsed, resolved and changed no byte.

	The spelling check accepts any known name and the placement table only
	ever looked at MEMBERS, so a struct declaration took member attributes
	and dropped them. Measured per name against the four backends' emitted
	files, the capability map, the wire signature and the documentation:
	45 of 53 changed nothing anywhere (26.546).
	"""
	assert "means nothing here" in rendered(
		BUFFER + "struct b [%s] { u8 ver; u8 a; }\n" % group)


def test_since_is_read_on_a_field_and_a_reserved_run() -> None:
	for member in ("u8 late [since = 2];", "reserved u8[2] [since = 2];"):
		schema = parse_text(
			BUFFER + "struct b [version = ver] { u8 ver; u8 a; %s }\n" % member,
			path="s.situ")
		resolve(schema, solve(schema))


@pytest.mark.parametrize("member", [
	"pad_to(4) [since = 2]; u8 t;",
	"variant v switch (a) [since = 2] { default: error; }",
	"opaque o[4] [since = 2];",
])
def test_since_is_refused_where_the_version_machinery_does_not_look(
		member: str) -> None:
	"""A versioned region is a reasonable thing to want and is not this.

	`check_versions` and the emitters' skip both walk a field or a reserved
	run. On a pad, a variant, an `opaque`, an `endian_marker`, a `coded`
	region, an `authenticated` one, a `sealed` one and a tag, `[since = 2]`
	was accepted and every artifact stayed byte-identical -- measured with a
	`[version]` field present so the machinery could engage. The schema said
	the member arrived in version 2 and every reader ignored it.
	"""
	text = rendered(
		BUFFER + "struct b [version = ver] { u8 ver; u8 a; %s }\n" % member)
	assert "means nothing here" in text
	assert "version machinery" in text


def test_an_unimplemented_attribute_is_refused_on_every_member() -> None:
	"""`_check_member_attrs` is `_check_member_attr_names`'s twin and 26.544
	derived only one of them.

	Both carried the same `isinstance(member, (ast.Field, ast.Reserved,
	ast.TagField))`, so a DUPLICATE attribute and an UNIMPLEMENTED one went
	unchecked on the same nine member kinds that entry had just fixed for
	spelling. Measured: `u8 a [trusted]` was refused as not implemented and
	`authenticated r [trusted] { ... }` was accepted.
	"""
	text = rendered(BUFFER + "struct b { authenticated r [trusted] { u8 z; }\n"
	                         " tag u8 t[16] covers(r); }\n")
	assert "`trusted` is not implemented" in text


def test_a_duplicate_attribute_is_refused_on_every_member() -> None:
	"""The other half of the same walk: `[max = 1, max = 2]` has no reading."""
	text = rendered(BUFFER + "struct b { u8 k;\n"
	                         " variant v switch (k) [equalize, equalize]"
	                         " { default: error; } }\n")
	assert "declared twice" in text or "redeclar" in text.lower()


#: The last five cells of the placement matrix (26.547), all on an
#: `authenticated` region and all the same shape: each attribute's own check
#: runs only on the member kind that reads it, and a region reaches none of
#: them. `Scope.narrow` is called for a struct declaration and for a field or
#: a reserved run, `_narrow_bcd` needs a `type_ref`, `check_delimiters` wants
#: a delimiter, and `_check_transform_tag_order` walks `coded` regions.
REGION_ESCAPED = ("bit_order = lsb_first", "bits = 4", "quoted = '\"'",
                  "escape = '\\\\'", "tag_order = after")

REGION_PREAMBLE = (BUFFER
	+ "codec doubling { expansion = ratio_exact(2, 1); invertible; }\n"
	+ 'impl doubling extern "my_doubling";\n')


@pytest.mark.parametrize("group", REGION_ESCAPED)
def test_an_attribute_a_region_cannot_read_is_refused_on_one(group: str) -> None:
	"""Each was accepted on an `authenticated` region and acted on by nothing.

	The sweep that found them called all five READ on most member kinds, and
	that verdict was worthless: `doc.py` renders every attribute verbatim
	into the documentation, so any attribute on any member changes an
	artifact. Re-measured against the artifacts that would have to ACT on one
	-- the four backends' emitted files and the capability map -- **none of
	the 40 cells refused here changes either**.

	So the echo is a reason to refuse rather than to allow: the documentation
	was telling a reader `[bit_order = lsb_first]` on a region where nothing
	enforces it, which is 17.0's failure in the file somebody implements the
	format from.
	"""
	text = rendered(
		REGION_PREAMBLE + "struct b { authenticated r [%s] { u8 z; }\n"
		" tag u8 t[16] covers(r); }\n" % group)
	assert "means nothing here" in text


#: And what each of the five still keeps, on the kind that reads it. These are
#: what the rule costs, and three of them are refused by a FINER rule whose
#: message is better than the kind guard's -- `[bits]` on a `u8` says it is
#: for a packed-decimal field, not that it is on the wrong kind of member.
REGION_KEEPS = {
	"a bit-packed field":   "struct b { u3 f [bit_order = lsb_first]; u5 g; }\n",
	"a packed-decimal one": "struct b { u1 halt; bcd2 seconds [bits = 7]; }\n",
	"a coded region":       "struct b { u8 a;\n"
	                        " coded c(doubling) [tag_order = after] { u8 z; } }\n",
}


@pytest.mark.parametrize("case", sorted(REGION_KEEPS))
def test_the_kind_guard_keeps_what_actually_reads_the_attribute(
		case: str) -> None:
	schema = parse_text(REGION_PREAMBLE + REGION_KEEPS[case], path="s.situ")
	resolve(schema, solve(schema))


DELIMITED_REGION = (BUFFER
	+ "codec doubling { expansion = ratio_exact(2, 1); invertible; }\n"
	+ 'impl doubling extern "my_doubling";\n'
	+ "codec sealer { expansion = +16; authenticated; invertible;\n"
	+ " tag_bytes = 16; nonce_bytes = 12; }\n"
	+ 'impl sealer extern "my_sealer";\n')

SEVERAL_DELIMITERS = {
	"a coded region":  'struct b { u8 a;\n'
	                   ' coded c(doubling) until "a" | "b" { u8 z; } }\n',
	"a sealed region": 'struct b { u8 n[12];\n'
	                   ' sealed s(sealer, nonce = n) until "a" | "b" { u8 z; }\n'
	                   ' tag u8 t[16] covers(s); }\n',
}


@pytest.mark.parametrize("case", sorted(SEVERAL_DELIMITERS))
def test_a_coded_region_states_one_delimiter(case: str) -> None:
	"""The refusal existed and could not fire (26.548).

	It lived in `_check_one_delimiter`, keyed on `getattr(member, "codec",
	None) is not None` -- and that function is handed an `ast.Field |
	ast.Reserved`, neither of which has a codec. So the branch written for a
	coded region never saw one, and its message names a construct it could
	not reach.

	`until` is carried by `Coded`, `Field`, `Reserved` and `Sealed`, and the
	walk enumerated two of the four. `Sealed` gained its `until` in 26.535,
	which widened the gap without anybody looking at this check.

	It matters for the reason the note gives: the delimiter frames what the
	codec is given, so which alternative ended the region decides how many
	bytes are decoded. Two alternatives are two extents for one region.
	"""
	text = rendered(DELIMITED_REGION + SEVERAL_DELIMITERS[case])
	assert "several delimiters" in text


@pytest.mark.parametrize("body", [
	'struct b { u8 a; coded c(doubling) until "a" { u8 z; } }\n',
	'struct b { u8 a; coded c(doubling) { u8 z; } }\n',
	'struct b { u8 v[] until "\\r\\n" | "\\n"; u8 t; }\n',
])
def test_one_delimiter_or_none_is_kept(body: str) -> None:
	"""And a FIELD keeps its alternatives: `until "\\r\\n" | "\\n"` is the
	case the several-delimiter form exists for, and no codec frames it."""
	schema = parse_text(DELIMITED_REGION + body, path="s.situ")
	resolve(schema, solve(schema))


def test_a_member_may_not_take_an_arguments_generated_name() -> None:
	"""`u8 arg_n;` beside `parameter u8 n;` is one generated name (26.706).

	A hazard the prefix CREATED, which is why it is refused rather than
	left to each backend. Before every backend spelled the argument
	`arg_<name>`, this schema compiled everywhere: three backends put the
	value on the view under the schema's own `n`, and C's accessors are
	prefixed free functions in a namespace of their own.

	Afterwards there were three answers to one schema, measured: C++ would
	not compile -- *`arg_n` conflicts with a previous declaration* --
	Python's emitted module was refused by 0062's parse of it, C was
	unaffected, and **Rust compiled it**, a field and a method of one name
	being legal there. Refused at the schema line, where the author is.
	"""
	report = rendered(PARAM + "struct S { parameter u8 blk [stream];\n"
	                          "\tu8 arg_blk;\n"
	                          "\tu8 payload[blk];\n"
	                          "\tu16 tail; }")

	assert "`arg_blk` is the generated name of `parameter blk`" in report
	assert "rename this member" in report
	assert "Rust compiles it as a field and a method of one name" in report


def test_the_argument_name_refusal_reaches_a_variant_arm() -> None:
	"""`struct.members` has a hole in it where arms are (26.432).

	The same loop that missed `case 1: parameter u8 n;` would miss this,
	and the generated name is no less taken for being inside an arm.
	"""
	report = rendered(PARAM + "struct S { parameter u8 blk [stream];\n"
	                          "\tu8 kind;\n"
	                          "\tvariant held switch (kind) {\n"
	                          "\t\tcase 1:  u8 arg_blk;\n"
	                          "\t\tdefault: error;\n"
	                          "\t}\n"
	                          "\tu8 payload[blk]; }")

	assert "`arg_blk` is the generated name of `parameter blk`" in report


def test_only_the_arguments_own_name_is_taken() -> None:
	"""The control, and it has two halves.

	`arg_blk` is an ordinary member name in a struct with no `blk`
	argument, and a struct that takes one may still have members whose
	names merely begin with the prefix. A refusal keyed on the prefix
	alone would take both, and the prefix is not reserved -- only the
	spelling of an argument this struct actually declares.
	"""
	def fields(source: str) -> list[str]:
		parsed = parse_text(PARAM + source, path="s.situ")
		return [one.name for one in parsed.structs()[0].members
		        if isinstance(one, ast.Field)]

	assert fields("struct S { u8 arg_blk; u16 tail; }") \
		== ["arg_blk", "tail"]
	assert fields("struct S { parameter u8 blk [stream];\n"
	              "\tu8 arg_other;\n"
	              "\tu8 payload[blk];\n"
	              "\tu16 tail; }") \
		== ["blk", "arg_other", "payload", "tail"]
