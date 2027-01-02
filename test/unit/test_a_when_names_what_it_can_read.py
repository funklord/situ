"""What a `when` may name: a number, or a run of bytes where it is compared
with one (26.2047).

A tag of several bytes, a run inside an element and `s.m[].b` were written out
as if they were numbers, so that C called a getter that is not there and
Python's refusal never fired.
"""

from __future__ import annotations

from pathlib import Path

import pytest

import fourway
from situc.diagnostics import SituError
from situc.layout import solve
from situc.parser import parse_text
from situc.resolve import resolve
from test_walker_c import image_for, python_verdict

HEAD = """target buffer;
endian big;
enum wide : u16 { low = 1 }
enum mark : u8[2] { ab = "ab" }
struct point { u8 x; }
struct entry {
	u8 kind; u8 address[2]; u8 left[2]; decimal u8 digits[2];
	wide widths[2]; mark spelled; point where;
}
struct own { u8 n; authenticated held { u8 p; } tag u8[2] covers(held); }
struct list { u8 x; entry items[2]; own own; }
struct outer { u8 x; list held; }
"""


def _judged(rule: str) -> None:
	parsed = parse_text(HEAD + f'when {rule} refuse no "no";\n')
	resolve(parsed, solve(parsed))


@pytest.mark.parametrize("rule, said", [
	("own.tag == 2", "`own.tag` is a run, and a `when` reads numbers"),
	("list.own.tag == 2", "`list.own.tag` is a run"),
	("any(e in list.items: e.address == 2)", "`e.address` is a run"),
	("any(e in list.items: e.kind == 1 && e.address == e.left)",
	 "`e.address` is a run"),
	# An enum's names are numbers, and a run of them is a run (26.2132).
	("any(e in list.items: e.widths == 1)", "`e.widths` is a run"),
	("list.items[1].widths == 1", "`list.items[1].widths` is a run"),
	("any(e in list.items: e.where == 1)",
	 "`e.where` is a struct, and a `when` reads numbers"),
	("list.items[1].address == list.items[0].address",
	 "`list.items[1].address` is a run"),
	("list.items[].kind == 2", "`list.items[].kind` names no one element"),
	("!unique(e in list.items: e.digits)", "`unique` cannot walk"),
	("any(e in outer.held.items: 1 == 2)",
	 "`outer.held.items` is in a struct that is itself a member"),
])
def test_what_has_no_number_is_refused_by_name(rule: str, said: str) -> None:
	with pytest.raises(SituError) as refused:
		_judged(rule)
	assert said in str(refused.value)


@pytest.mark.parametrize("rule", [
	"list.own.n == 2", "list.items[1].kind == 2",
	"any(e in list.items: size(e.address) == e.kind)",
	"any(e in list.items: e.digits == 12)",
	"any(e in list.items: e.spelled == mark.ab)",
	"any(e in list.items: e.where.x == 1)",
	"!unique(e in list.items: e.address)"])
def test_what_has_one_is_not(rule: str) -> None:
	_judged(rule)


def _alike(text: str, tmp_path: Path, cases: list[tuple[str, str, str]]) -> None:
	schema = tmp_path / "unit.situ"
	schema.write_text(text, encoding="ascii")
	four  = fourway.build(tmp_path, schema)
	image = image_for(schema)
	names = list(solve(parse_text(text)).structs)
	for message, struct, verdict in cases:
		data = bytes.fromhex(message)
		for name, command in four.items():
			part = fourway.answers(command, data, tmp_path) \
				.split(f"-- {struct}\n")[1].split("\n-- ")[0]
			assert f"validate {verdict}\n" in part + "\n", (name, message)
		assert python_verdict(image, data, names.index(struct)) == verdict, \
			message


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs all four toolchains")
def test_a_key_of_one_length_is_compared(tmp_path: Path) -> None:
	_alike("target buffer;\nendian big;\n"
	       "struct entry { u8 kind; u8 address[2]; }\n"
	       "struct list { entry items[2]; }\n"
	       "when !unique(e in list.items: e.address) refuse no \"no\";\n",
	       tmp_path, [("01aabb02aabc", "list", "0"),
	                  ("01aabb02aabb", "list", "2")])


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs all four toolchains")
def test_an_arm_is_its_own_structs(tmp_path: Path) -> None:
	"""`outer` holds an `inner` whose variant and arm are named as its own."""
	_alike("target buffer;\nendian big;\nstruct one { u8 n; }\n"
	       "struct inner { u8 k; variant body switch (k)"
	       " { case 1: one a; default: u8 o; } }\n"
	       "struct outer { u8 k; inner first; variant body switch (k)"
	       " { case 1: one a; default: u8 o; } }\n"
	       'when outer.body.a.n == 7 refuse no "no";\n',
	       tmp_path, [("01010702", "outer", "0"), ("01010207", "outer", "2"),
	                  ("02010707", "outer", "0")])
