"""`variant v[EXPR]` is as long as EXPR says, so EXPR is a length (26.1811)."""

from __future__ import annotations

import pytest

from situc.diagnostics import SituError
from situc.layout import solve
from situc.parser import parse_text
from situc.resolve import resolve

SHAPE = """target buffer;
endian little;
struct absent {{ }}
struct r {{
	{0}
	u8 k;
	u8 lens[2];
	absent none;
	variant v[{1}] switch (k) {{ case 0: absent no; default: u8 b[remaining]; }}
}}
"""


def _resolved(held: str, size: str) -> None:
	schema = parse_text(SHAPE.format(held, size))
	resolve(schema, solve(schema))


@pytest.mark.parametrize("size", ["sum(k)", "sum(none)", "sum(nowhere)"])
def test_a_sum_adds_a_run_declared_earlier(size: str) -> None:
	with pytest.raises(SituError, match="`sum` takes a counted run"):
		_resolved("", size)
	_resolved("", "sum(lens)")


def test_a_parameter_in_it_is_the_streams() -> None:
	with pytest.raises(SituError, match=r"so it must be `\[stream\]`"):
		_resolved("parameter u8 p;", "p")
	_resolved("parameter u8 p [stream];", "p")
