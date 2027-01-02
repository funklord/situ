"""`flags & 8 == 0` is refused: in C's precedence, which situ keeps, it is
`flags & (8 == 0)`, and a `when` written so never fires (26.1501).

Found writing ZIP's local header rule, which compiled, packed and was
silently dead until a test asked it to refuse something. gcc warns of the
same shape under `-Wparentheses`; a schema's rule that guards nothing is
not a style point, so it is an error, and the parentheses say which
reading was meant.
"""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from situc.diagnostics import SituError				# noqa: E402
from situc.parser import parse_text				# noqa: E402
from situc.unparse import unparse					# noqa: E402


def _schema(rule: str) -> str:
	return ("target buffer;\nendian big;\n"
	        "struct s { u8 a; u8 b; u8 c; }\n"
	        f'when {rule} refuse r "r";\n')


@pytest.mark.parametrize("rule, op, bound", [
	("s.a & 8 == 0",       "&", "=="),
	("s.a == s.b & s.c",   "&", "=="),
	("s.a | s.b < s.c",    "|", "<"),
	("s.a ^ s.b != 0",     "^", "!="),
	# Parentheses around one side of the comparison are not around it.
	("(s.a) == s.b & s.c", "&", "=="),
])
def test_a_bare_comparison_beside_a_bitwise_operator_is_refused(
		rule: str, op: str, bound: str) -> None:
	with pytest.raises(SituError) as caught:
		parse_text(_schema(rule))
	said = caught.value.diagnostic.render()
	assert (f"`{op}` beside a comparison it does not bind: `{bound}` binds"
	        " tighter") in said, said
	assert "write `(a & b) == c` for the bits" in said, said


@pytest.mark.parametrize("rule", [
	"(s.a & 8) == 0",
	"s.a & (8 == 0)",
	"(s.a == s.b) & s.c",
	"s.a == s.b && s.c != 0",
	"s.a & s.b & s.c",
])
def test_either_reading_in_parentheses_is_accepted(rule: str) -> None:
	parse_text(_schema(rule))


@pytest.mark.parametrize("rule", [
	"s.a & (8 == 0)", "(s.a == s.b) & s.c", "(s.a < 1) | (s.b > 2)",
])
def test_the_parentheses_are_written_back(rule: str) -> None:
	"""`dump-ast --format source` left them out, and situ refused what it had
	written (26.2105)."""
	said = unparse(parse_text(_schema(rule)))
	assert f"when {rule} refuse" in said
	parse_text(said)


def test_no_schema_in_the_tree_was_written_so() -> None:
	"""Measured when the refusal arrived: none of the tree's own schemas
	parses differently from how it reads, so nothing was relying on it."""
	seen = 0
	for path in sorted((ROOT / "example").rglob("*.situ")) \
			+ sorted((ROOT / "std").rglob("*.situ")):
		seen += 1
		parse_text(path.read_text(encoding="utf-8"))
	assert seen > 60
