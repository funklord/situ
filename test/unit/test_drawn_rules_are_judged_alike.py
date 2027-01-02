"""`when` rules drawn over the schemas `test_drawn_schemas_are_read_alike.py`
draws, judged alike by the four languages and both walkers (26.2010).

Each reader says which rules hold of a message beside what it reads, and the
committed schemas keep to a few shapes of rule. On 2027-01-01 the first two
thousand seeds found rules that did not compile in one language or another,
one that C++ judged over the wrong bytes, and reads past a short message. The
shapes are in FOUND and REFUSED. Set SITU_DRAWN to `FROM:TO` for others.
"""

from __future__ import annotations

import os
import random
import shutil
from pathlib import Path

import pytest

import test_drawn_schemas_are_read_alike as drawn
from situc import ast
from situc.diagnostics import SituError
from situc.layout import solve
from situc.parser import parse_text
from situc.resolve import resolve
from situc.versions import described

#: What holds of some messages and not of others, and has to be said alike.
Q = "struct q { u8 n; u8 m[n]; u8 b; }\n"
E = "struct e { u8 v; u8 w[v & 3]; }\n"
RUN = "struct s { u8 n; u8 t[n]; u8 x; e r[] until \";\"; }\n"
VARINT = ("varint_type uvar { encoding = leb128; max_bits = 32;"
          " transform = zigzag; }\n")
FOUND = {
	# C++ asked the holder how long what an arm's struct holds is (26.2099).
	"behind a length in an arm's struct":
		"struct g { u8 n; u8 d[n & 3]; }\n"
		"struct a { u8 v; g m; u8 e[v & 1]; i16 w; }\n"
		"struct b { u8 t; g m; variant x switch (t & 1)"
		" { case 1: a y; default: g z; } u8 q; }\n"
		'when b.x.y.w > 1 || b.x.z.n == 2 note r1 "x";',
	# C++ named the element's argument as the holder's, or nobody's (26.2099).
	"a struct of an element, behind what its argument chose":
		"struct g { u8 g; }\nstruct e { parameter u8 k [stream]; u8 n;"
		" variant v switch (n > 1 && k > 1) { case 1: u8 a; default: u16 b; }"
		" u8 m; g z; }\n"
		"struct s { parameter u8 k [stream]; u8 c; e(k = 1) r[c & 3];"
		" e(k = k) q[2]; }\nstruct t { s(k = 2) a; u8 z; }\n"
		'when !all(h, i in s.r: h.m <= i.z.g) note r1 "x";\n'
		'when any(i in s.q: i.z.g == s.c) note r2 "x";',
	# C said the region had no bytes, and three generators stopped (26.2097).
	"the size of what ends in items":
		"struct o { u8 n; u8 d[n & 3]; tlv m (tag_type = u8, tag_decode ="
		" { kind = tag & 7, more = tag >> 3 }, tag_identity = kind,"
		" value_size = switch (kind) { case 1: 1, default: prefixed(u8) },"
		" ); }\nstruct p { u8 n; o i; }\n"
		'when 9 - size(o) < o.n warn r "x";\n'
		'when p.n > size(p) warn q "x";',
	"a struct behind a counted run":
		Q + 'struct s { u8 v; q one; }\nwhen s.one.b < 3 refuse r "x";',
	"the same, of each element":
		Q + "struct e { q one; }\nstruct s { u8 c; e each[c]; }\n"
		'when any(i in s.each: i.one.b < 3) refuse r "x";',
	"the same, two deep":
		Q + "struct e { q one; }\nstruct s { u8 c; e two; }\n"
		'when s.two.one.b < 3 refuse r "x";',
	"the same, from the rule's own struct":
		Q + "struct e { u8 z; }\nstruct s { u8 c; q one; e each[c]; }\n"
		'when any(i in s.each: i.z == s.one.b) refuse r "x";',
	"a delimited run, any":
		E + RUN + 'when any(i in s.r: i.v == s.x) refuse r "x";',
	"a delimited run, one by position":
		E + RUN + 'when s.r[1].v == s.x refuse r "x";',
	"a delimited run, one beside each":
		E + RUN + 'when any(i in s.r: i.v == s.r[0].v + 1) refuse r "x";',
	"a delimited run, unique":
		"struct e { u8 v; }\n"
		'struct s { u8 n; u8 t[n]; u8 x; e r[] until ";" max 9; }\n'
		'when !unique(i in s.r: i.v) refuse r "x";',
	"two numbers in digits":
		"struct s { hex u8 a[2]; hex u8 b[2]; }\n"
		'when s.a == s.b note r "x";',
	"an enum by position":
		"enum c : u8 { a = 0, b = 1, default = pass }\n"
		"struct e { u8 w; c v; }\nstruct s { u8 t; u8 x; e m[t]; }\n"
		'when s.m[1].v == s.m[0].v refuse r "x";',
	"an enum in an arm, each and by position":
		"enum c : u8 { a = 0, b = 1, default = pass }\n"
		"struct q { u8 z; c v; }\nstruct e { u8 w; variant o switch (w & 1)"
		" { case 1: q a; default: u8 b; } }\n"
		"struct s { u8 t; u8 x; e m[t]; }\n"
		'when any(i in s.m: i.o.a.v == c.b) refuse r "x";\n'
		'when any(i in s.m: i.w == s.m[0].o.a.v) warn q "x";',
	"two varints by position, one after an own one":
		VARINT + "struct e { uvar v; u8 w; }\n"
		"struct s { u8 t; uvar z; e m[t]; }\n"
		'when s.m[1].v == s.m[0].v refuse r "x";\n'
		'when s.m[0].w == s.z warn q "x";',
	"two numbers in digits by position":
		'struct e { decimal u8 v until ","; decimal u8 w[2]; }\n'
		"struct s { u8 t; e m[t]; }\n"
		'when s.m[1].v == s.m[0].w refuse r "x";',
	"bytes counted past the end":
		'struct s { u8 a[] until ","; u8 b[3]; u8 c[2] [nul_terminated]; }\n'
		'when count(s.b) > 1 warn r "x";\nwhen count(s.c) > 0 warn q "x";',
	"bytes compared past the end":
		"struct s { u8 n; u8 p[n]; u8 a[3]; u8 b[3]; }\n"
		'when s.a == s.b warn r "x";',
	"a shift by a count":
		"struct e { u8 v; }\nstruct s { u8 n; u8 m; e r[3]; }\n"
		'when (1 << count(i in s.r: i.v > 3)) > 2 && s.m > 1 note r "x";',
}

P = "struct p { parameter u8 k [stream]; u8 v; u8 d[k & 1]; }\n"
LOW = "struct e { i8 v; }\nstruct s { u8 n; i16 low; e r[3]; }\n"
#: What no rule may ask, with what is said of it.
REFUSED = {
	"an argument of a struct held":
		(P + "struct s { u8 n; p(k = n) one; }\nwhen s.one.k > 3",
		 "which is handed to it"),
	"an argument of each element":
		(P + "struct s { u8 n; p(k = n) one[2]; }\n"
		 "when any(i in s.one: i.k > 3)", "which is handed to it"),
	"an argument of one element":
		(P + "struct s { u8 n; p(k = n) one[2]; }\nwhen s.one[0].k > 3",
		 "which is handed to it"),
	"where a holder starts":
		("struct s { u8 n; u8 m at 1 from t; }\nstruct t { s one; }\n"
		 "when s.t_start > 3", "is no name a rule can read"),
	"a negative number divided beside `offset`":
		(LOW + "when offset(s) > 3 || (s.low % 7) < 1", "may be negative"),
	"one divided beside a count":
		(LOW + "when count(s.r) > 1 || (s.low / 7) < 1", "may be negative"),
	"one element's, shifted":
		(LOW + "when (s.r[1].v >> 1) == 1", "may be negative"),
	"a sum that may be negative":
		(LOW + "when sum(i in s.r: i.v) % 3 == 1", "may be negative"),
	"a count, less something":
		(LOW + "when (count(i in s.r: i.v > 3) - 2) % 2 == 1",
		 "may be negative"),
}


def _taken(text: str) -> bool:
	try:
		parsed = parse_text(drawn.HEAD + text)
		described(parsed, resolve(parsed, solve(parsed)))
	except SituError:
		return False
	return True


def _rules(text: str, choose: random.Random, most: int = 6) -> str:
	"""Up to `most` rules over the structs of `text`, each one taken."""
	declared = {one.name: one for one in
	            parse_text(drawn.HEAD + text).structs()}

	def numbers(struct: str, path: str, deep: int = 0) -> list[str]:
		found: list[str] = []
		for member in declared[struct].members:
			if isinstance(member, ast.Let):
				found.append(f"{path}.{member.name}")
			if isinstance(member, ast.Variant) and deep < 2:
				# One step into an arm, which is as far as a rule reads.
				found += [
					f"{path}.{member.name}.{arm.member.name}.{one.name}"
					for arm in member.arms
					if isinstance(arm.member, ast.Field)
					and arm.member.array is None
					and arm.member.type_ref.name in declared
					for one in declared[arm.member.type_ref.name].members
					if isinstance(one, ast.Field) and one.array is None
					and one.type_ref.name not in declared]
			if not isinstance(member, ast.Field) or member.array is not None:
				continue
			of = member.type_ref.name
			if of in declared and deep < 2:
				found += numbers(of, f"{path}.{member.name}", deep + 1)
			elif of not in declared:
				found.append(f"{path}.{member.name}")
		return found

	def compared(reads: list[str], beside: list[str]) -> str:
		def one() -> str:
			held, kind = choose.choice(reads), choose.random()
			if kind < .25:
				return f"({held} {choose.choice('&%')} {choose.choice([1, 3, 7])})"
			if kind < .35:
				return (f"({held} {choose.choice('+*-')}"
				        f" {choose.choice([1, 2, 300, *beside, *reads])})")
			return f"({held} >> 1)" if kind < .4 else held
		other = choose.choice(beside or reads) if choose.random() < .45 \
			else choose.choice([0, 1, 2, 3, 5, 9, 59, 255])
		said = (f"{one()} {choose.choice(['==', '!=', '<', '>', '<=', '>='])}"
		        f" {other}")
		if choose.random() < .25:
			said += (f" {choose.choice(['&&', '||'])} {one()}"
			         f" {choose.choice(['==', '>', '<'])}"
			         f" {choose.choice([0, 1, 2, 3, 9])}")
		return f"!({said})" if choose.random() < .1 else said

	def worked(call: str) -> str:
		"""`call`, or arithmetic around it, which has to take it whole: of
		`10 - size(s)` Python took part (26.2093)."""
		return call if choose.random() < .5 else choose.choice([
			f"({choose.choice([3, 9, 60])} - {call})", f"({call} * 2)",
			f"({call} + 1)", f"({call} % 3)", f"({call} & 3)",
			f"(1 - {call} * 3)"])

	def over(run: str, each: list[str], own: list[str]) -> str:
		body  = compared(each, own if choose.random() < .5 else [])
		held  = choose.choice(each)
		last  = held.partition(".")[2]
		other = choose.choice([0, 1, 2, 3, *own])
		return choose.choice([
			f"any(i in {run}: {body})",
			f"all(i in {run}: {body})",
			f"{worked(f'count(i in {run}: {body})')} > {choose.randrange(3)}",
			f"{worked(f'sum(i in {run}: {held})')} > {other}",
			f"!unique(i in {run}: {held})",
			f"{run}[{choose.choice([0, 0, 1])}].{last}"
			f" {choose.choice(['==', '>', '!='])} {other}",
			f"!all(h, i in {run}: h.{last} <= {choose.choice(each)})",
			f"after(i in {run}: {body}, {compared(each, [])})",
			f"{worked(f'count({run})')} {choose.choice(['>', '=='])} {other}"])

	said: list[str] = []
	for at in range(60):
		if len(said) >= most:
			break
		struct  = choose.choice(list(declared))
		own     = numbers(struct, struct)
		arrays  = [one for one in declared[struct].members
		           if isinstance(one, ast.Field) and one.array is not None]
		rule    = ""
		sized   = [f"size({struct})", *(
			f"size({struct}.{name})" for one in declared[struct].members
			if (name := getattr(one, "name", None)))]
		if arrays and choose.random() < .7:
			held = choose.choice(arrays)
			run  = f"{struct}.{held.name}"
			of   = held.type_ref.name
			if of in declared:
				each = numbers(of, "i")
				rule = over(run, each, own) if each else ""
			else:
				rule = choose.choice([
					f"{worked(f'sum({run})')} > {choose.choice([3, 50, *own])}",
					f"{worked(f'size({run})')} > {choose.choice([0, 1, 2, *own])}",
					f"{run} == {struct}.{choose.choice(arrays).name}",
					f"count({run}) > 1", f"{run}[0] == 1"])
		elif own:
			rule = compared(own, [worked(choose.choice(sized))]
			                if choose.random() < .4 else [])
			if choose.random() < .1:
				rule = (f"{worked(f'offset({struct})')} >"
				        f" {choose.randrange(4)} && {rule}")
		line = (f"when {rule}\n"
		        f'\t{choose.choice(["refuse", "warn", "note"])} r{at} "x";\n')
		if rule and _taken("".join([text, *said, line])):
			said.append(line)
	return "".join(said)


def _ruled(choose: random.Random) -> tuple[str, str]:
	"""A schema and rules over it: about one schema in three is one."""
	for _ in range(60):
		text  = drawn._schema(choose)
		rules = _rules(text, choose) if _taken(text) else ""
		if rules:
			return text, rules
	raise AssertionError("sixty schemas and no rule")


@pytest.mark.parametrize("name", FOUND)
def test_a_rule_once_found_is_judged_alike(name: str, tmp_path: Path) -> None:
	choose = random.Random(name)
	assert drawn._read_alike(
		FOUND[name] + "\n", [drawn._message(choose) for _ in range(24)],
		tmp_path, through="parameter" in FOUND[name]) > 0


@pytest.mark.parametrize("name", REFUSED)
def test_what_no_rule_may_ask_is_refused_by_name(name: str) -> None:
	text, said = REFUSED[name]
	with pytest.raises(SituError) as refused:
		parsed = parse_text(drawn.HEAD + text + ' refuse r "x";\n')
		resolve(parsed, solve(parsed))
	assert said in refused.value.diagnostic.message


@pytest.mark.parametrize("seed", drawn._seeds()
                         if "SITU_DRAWN" in os.environ else range(12))
def test_a_drawn_rule_is_judged_alike(seed: int, tmp_path: Path) -> None:
	choose = random.Random(f"rules {seed}")
	text, rules = _ruled(choose)
	drawn._read_alike(text + rules,
	                  [drawn._message(choose) for _ in range(12)], tmp_path,
	                  through="parameter" in text)


def test_enough_rules_are_drawn() -> None:
	"""One whose rules are nearly all refused asks little and passes."""
	held = sum(_ruled(random.Random(f"rules {seed}"))[1].count("when ")
	           for seed in range(12))
	assert held >= 45, held


pytestmark = pytest.mark.skipif(shutil.which("cc") is None,
                                reason="needs a C compiler")
