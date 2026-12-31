"""A comparison in a `when` that a number decides whatever the message says
is refused (26.1974).

`when s.version == 0x300 refuse old "..."` over a `u8` was accepted, and
the refusal it states was made by no reader.
"""
from __future__ import annotations

import pytest

from situc.diagnostics import SituError
from situc.layout import solve
from situc.parser import parse_text
from situc.resolve import resolve

HEAD = """target buffer;
endian big;
enum kind : u8 { a = 1, b = 2, default = pass }
const late = 300;
struct one { u8 v; }
struct s { u8 n; u8 m [max = 5]; i8 i; u64 w; kind k; one h; one r[2]; let u16 t = n + m; }
"""


def judged(rule: str) -> None:
	schema = parse_text(HEAD + f'when {rule} refuse odd "no";\n')
	resolve(schema, solve(schema))


@pytest.mark.parametrize("rule, holds", [
	("s.n == 0x300", "0 to 255"), ("s.n == late", "0 to 255"),
	("300 != s.n", "0 to 255"), ("s.n < 0", "0 to 255"),
	("s.n >= 0", "0 to 255"), ("s.n > 255", "0 to 255"),
	("s.i == 200", "-128 to 127"), ("s.i > 127", "-128 to 127"),
	("s.n + s.m == 511", "0 to 510"), ("(s.n & 3) == 4", "0 to 3"),
	("s.h.v == 256", "0 to 255"), ("s.k == 256", "0 to 255"),
	("s.n == 1 && s.m == 700", "0 to 255"),
	("s.n == 1 || s.m == 700", "0 to 255"),
	("s.n >= 0 || s.m == 1", "0 to 255"), ("!(s.n <= 255)", "0 to 255"),
	("any(x in s.r: x.v == 256)", "0 to 255"),
])
def test_one_answer_for_every_message_is_refused(rule: str,
		holds: str) -> None:
	with pytest.raises(SituError) as caught:
		judged(rule)
	shown = caught.value.diagnostic.render()
	assert "one answer for every message" in shown
	assert f"what is read holds {holds}" in shown


@pytest.mark.parametrize("rule", [
	"s.n == 255", "s.n > 254", "s.n <= 0", "s.i < 0", "s.i == -128",
	"s.w == 0xffffffffffffffff", "s.w > 0x7fffffffffffffff",
	"s.k == kind.b", "s.t == 300", "s.n < s.m", "s.n + s.m == 510",
	# `[max = 5]` refuses it already, and the rule gives it a sentence.
	"s.m == 7", "any(x in s.r: x.v == 255)",
	# How a range is written, by hand and by `import-ksy`.
	"!(s.n >= 0 && s.n <= 12)", "s.n < 0 || s.n > 12",
])
def test_two_answers_are_accepted(rule: str) -> None:
	judged(rule)
