"""A relation's key is a plain field of each message and nothing else
(26.1517).

`must a.ack == s.seq + 1` reads one field each side, and was taken for a
key part: the table held `seq` against `ack`, so the right reply was
refused and a wrong one accepted. Asked of the two questions every
consumer of a key asks -- the layout the tables and drivers build, and the
pairs the dissector and the fuzz harness read.
"""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from situc.layout import solve			# noqa: E402
from situc.parser import parse_text			# noqa: E402
from situc.relation import Refused, conversation_key, key_layout	# noqa: E402
from situc.resolve import resolve			# noqa: E402

SCHEMA = """target buffer;
endian big;
struct syn {{ u16 id; u32 seq; }}
struct synack {{ u16 id; u32 ack; }}
relation opens(s: syn, a: synack) {{
	{rules}
}}
"""


def _ask(rules: str) -> tuple[list[tuple[str, str]], int]:
	schema   = parse_text(SCHEMA.format(rules=rules))
	resolved = resolve(schema, solve(schema))
	relation = schema.relations()[0]
	return conversation_key(relation), key_layout(relation, resolved).total_bytes


@pytest.mark.parametrize("rule", [
	"must a.ack == s.seq + 1;", "must a.ack - 1 == s.seq;",
	"must a.ack > s.seq;",
])
def test_an_equation_is_no_part_of_the_key(rule: str) -> None:
	assert _ask("must a.id == s.id; " + rule) == ([("s.id", "a.id")], 2)


def test_an_identity_either_way_round_is() -> None:
	assert _ask("must a.id == s.id; must s.seq == a.ack;") == (
		[("s.id", "a.id"), ("s.seq", "a.ack")], 6)


def test_a_relation_of_equations_has_no_key() -> None:
	with pytest.raises(Refused, match="states no equality"):
		_ask("must a.ack == s.seq + 1;")
