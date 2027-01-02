"""`u8 a [must_eq = 300]`: a bound no value meets is refused (26.1457).

`validate` checks a field's bounds, so a field whose own bounds leave it no
value made every message wrong, and the schema was accepted. A schema no
message satisfies is refused (26.1455).
"""

from __future__ import annotations

import pytest

from situc.diagnostics import SituError
from situc.layout import solve
from situc.parser import parse_text

HEAD = "target buffer;\nendian big;\nbit_order msb_first;\n"


@pytest.mark.parametrize("member, said", [
	("u8 a [must_eq = 300];", "`a` must equal 300, and `u8` holds 0 to 255"),
	("u8 a [must_eq = -1];", "`a` must equal -1, and `u8` holds 0 to 255"),
	("i8 a [must_eq = 200];", "and `i8` holds -128 to 127"),
	("u16 a [must_eq = 70000];", "and `u16` holds 0 to 65535"),
	("u8 a [must_eq = 1, max = 0];", "its bounds allow 0 to 0"),
	("u8 a [min = 5, max = 3];", "at least 5 and at most 3"),
	("u8 a [min = 300];", "at least 300 and at most 255"),
	("bit a [must_eq = 2]; u7 b;", "and `bit` holds 0 to 1"),
	("decimal u16 a[3] [must_eq = 1000];", "and 3 digits holds 0 to 999"),
])
def test_no_value_is_refused(member: str, said: str) -> None:
	with pytest.raises(SituError) as caught:
		solve(parse_text(HEAD + f"struct s {{ {member} }}\n"))
	shown = caught.value.diagnostic.render()
	assert said in shown and "26.1457" in shown, shown


@pytest.mark.parametrize("member", [
	"u8 a [must_eq = 255];",
	"i8 a [must_eq = -128];",
	"u8 a [min = 3, max = 3];",
	# BCD is bounded in the decoded number, which the raw range holds.
	"bcd2 a [must_eq = 99];",
	# Fixed point in raw units (8.1).
	"q8_8 a [max = 25600];",
	# A bound naming a field is the data's to meet.
	"u8 n; u8 a [max = n];",
	"f32 a;",
])
def test_a_value_left_is_accepted(member: str) -> None:
	solve(parse_text(HEAD + f"struct s {{ {member} }}\n"))


@pytest.mark.parametrize("body", [
	"u8 a [must_eq = 1]; variant v switch (a) { case 2: u8 b;"
	" default: error; }",
	"u8 a [max = 3]; variant v switch (a) { case 7: u8 b; default: error; }",
])
def test_a_variant_no_value_selects_is_refused(body: str) -> None:
	with pytest.raises(SituError) as caught:
		solve(parse_text(HEAD + f"struct s {{ {body} }}\n"))
	shown = caught.value.diagnostic.render()
	assert "no case of variant `v`" in shown and "26.1457" in shown, shown


@pytest.mark.parametrize("body", [
	"u8 a [max = 3]; variant v switch (a) { case 3: u8 b; default: error; }",
	"u8 a [max = 3]; variant v switch (a) { case 7: u8 b; default: u16 c; }",
	"u8 a [max = 3]; variant v switch (a) { case 7: u8 b; default: opaque; }",
])
def test_a_variant_with_a_reachable_arm_is_accepted(body: str) -> None:
	solve(parse_text(HEAD + f"struct s {{ {body} }}\n"))


CLOSED = "enum e : u8 { x = 1, y = 5, default = error }\n"


@pytest.mark.parametrize("member", ["e a [must_eq = 2];", "e a [max = 0];",
                                    "e a [min = 2, max = 4];"])
def test_a_closed_enum_bound_no_member_meets_is_refused(member: str) -> None:
	with pytest.raises(SituError) as caught:
		solve(parse_text(HEAD + CLOSED + f"struct s {{ {member} }}\n"))
	shown = caught.value.diagnostic.render()
	assert "no member of `e` meets `a`'s bounds" in shown, shown
	assert "26.1457" in shown, shown


@pytest.mark.parametrize("member", ["e a [max = 4];", "e a [min = 2];",
                                    "e a [must_eq = 5];"])
def test_a_closed_enum_bound_a_member_meets_is_accepted(member: str) -> None:
	solve(parse_text(HEAD + CLOSED + f"struct s {{ {member} }}\n"))


def test_an_open_enum_takes_any_value() -> None:
	solve(parse_text(HEAD + "enum f : u8 { x = 1, default = pass }\n"
	                 "struct s { f a [must_eq = 2]; }\n"))


def test_a_variant_on_a_closed_enum_with_no_member_case_is_refused() -> None:
	with pytest.raises(SituError) as caught:
		solve(parse_text(HEAD + "enum k : u8 { a = 1, b = 2, default = error }\n"
		                 "struct s { k t; variant v switch (t) { case 7: u8 x;"
		                 " default: error; } }\n"))
	assert "holds 1, 2" in caught.value.diagnostic.render()


def test_a_variant_on_a_closed_enum_with_a_member_case_is_accepted() -> None:
	solve(parse_text(HEAD + "enum k : u8 { a = 1, b = 2, default = error }\n"
	                 "struct s { k t; variant v switch (t) { case k.a: u8 x;"
	                 " default: error; } }\n"))



def test_an_arm_another_arm_satisfies_is_accepted() -> None:
	"""The arm is one of several, so a message of another arm satisfies the
	schema: the rule is about schemas, as 26.1455's is."""
	solve(parse_text(HEAD + "struct s { u8 k; variant v switch (k) {"
	                 " case 1: u8 a [must_eq = 300]; default: u8 b; } }\n"))


@pytest.mark.parametrize("body, said", [
	("u8 a [must_eq = 1]; u8 b [must_eq = a + 300];", "`b` must equal 301"),
	("u8 a; u8 c [must_eq = a - 300];", "from -300 to -45"),
])
def test_a_bound_over_fields_no_value_reaches_is_refused(body: str,
		said: str) -> None:
	with pytest.raises(SituError) as caught:
		solve(parse_text(HEAD + f"struct s {{ {body} }}\n"))
	shown = caught.value.diagnostic.render()
	assert said in shown and "26.1457" in shown, shown


def test_a_bound_over_fields_some_value_reaches_is_accepted() -> None:
	solve(parse_text(HEAD + "struct s { u8 a; u8 b [must_eq = a + 200]; }\n"))


KINDS = ('enum kind : u8 { a = 1, c = 2 }\n'
         'enum mark : u8[2] { ab = "ab", cd = "cd" }\nconst one = 1;\n')


@pytest.mark.parametrize("read, cases", [
	("u8 k;", ("1", "1")), ("u8 k;", ("1", "0x01")), ("u8 k;", ("1", "one")),
	("kind k;", ("kind.a", "1")), ("kind k;", ("kind.a", "one")),
	("mark k;", ("mark.ab", '"ab"')),
])
def test_two_cases_for_one_value_are_refused(read: str,
		cases: tuple[str, str]) -> None:
	"""The second arm was dead in every reader and nothing said so
	(26.1973)."""
	with pytest.raises(SituError) as caught:
		solve(parse_text(HEAD + KINDS + f"struct s {{ {read} variant v switch"
		                 f" (k) {{ case {cases[0]}: u8 p; case {cases[1]}:"
		                 " u16 q; default: error; } }\n"))
	assert f"`case {cases[0]}` is read for it" in \
		caught.value.diagnostic.render()


@pytest.mark.parametrize("read, case, holds", [
	("u8 k;", "300", "0 to 255"), ("i8 k;", "200", "-128 to 127"),
	("u4 k; u4 j;", "16", "0 to 15"), ("kind k;", "256", "0 to 255"),
])
def test_a_case_past_the_fields_type_is_refused(read: str, case: str,
		holds: str) -> None:
	"""Dead beside arms that are read, and a warning in C (26.1973)."""
	with pytest.raises(SituError) as caught:
		solve(parse_text(HEAD + "bit_order msb_first;\n" + KINDS
		                 + f"struct s {{ {read} variant v switch (k) {{"
		                 f" case 1: u8 p; case {case}: u16 q; default: error;"
		                 " } }\n"))
	assert f"holds {holds}" in caught.value.diagnostic.render()


def test_a_case_apiece_is_accepted() -> None:
	solve(parse_text(HEAD + KINDS + "struct s { kind k; variant v switch (k)"
	                 " { case kind.a: u8 p; case kind.c: u16 q;"
	                 " default: error; } }\n"))
