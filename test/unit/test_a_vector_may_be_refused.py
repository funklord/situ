"""A vector may state bytes that are no message, and why: `refused` and a
reason under a case, where others have values (26.2090)."""

from __future__ import annotations

from pathlib import Path

import pytest

from situc import verify
from situc.cli import analyse
from situc.codegen.c.vectors import parse_vectors
from situc.diagnostics import Source, SituError
from situc.parser import parse
from test_a_vector_states_a_named_value import LANGUAGES
from test_vector_suites_agree_on_drawn_schemas import _run

SCHEMA = """target buffer;
endian big;
codec sum8 { kernel = byte_sum(width = 8, negate); }
impl sum8 derived;
struct head { u8 version [must_eq = 1]; u8 kind; u16 length [max = 9]; }
struct body { u8 kind; u8 n; variant v switch (kind) {
              case 1: u8 text[n]; case 2: u16 number; default: error; } }
struct deep [depth = 5, limit = 3] { u8 more; variant v switch (more) {
              case 1: deep next; default: u8 last; } }
struct summed { authenticated whole { u8 a;
              checksum u8 sum[1] covers(whole) is sum8 [self_as = 0]; } }
struct points { u8 where; u8 there[2] at where; }
"""

VECTORS = """head good 01 02 00 03
	length = 3
head other 02 02 00 03
	refused constraint	# the version
head long 01 02 00 0A
	refused
head cut 01 02
	refused bounds
body text 01 02 41 42
	kind = 1
body cut 01 03 41 42
	refused bounds
body unknown 07 00
	refused version
deep enough 01 01 00 07
	more = 1
deep further 01 01 01 01 01 00 07
	refused depth
deep past 01 01 01 01 01 01 01 01 00 07
	refused
"""
SUMMED = "summed good 01 FF\nsummed bad 01 FE\n\trefused checksum\n"


def _schema(where: Path, vectors: str) -> Path:
	schema = where / "later.situ"
	schema.write_text(SCHEMA, encoding="ascii")
	schema.with_suffix(".vectors").write_text(vectors, encoding="ascii")
	return schema


def _verified(schema: Path) -> list[str | None]:
	source, resolved, _ = analyse(schema)
	beside = schema.with_suffix(".vectors")
	return [one.refusal for one in verify.check(
		parse(source), resolved, schema.stem,
		Source(str(beside), beside.read_text()))]


@pytest.mark.parametrize("target", LANGUAGES)
def test_every_suite_asks_that_it_is_refused(tmp_path: Path,
		target: str) -> None:
	text = _run(_schema(tmp_path, VECTORS + SUMMED), target, tmp_path / "out")
	assert "1 vector(s) only a checksum refuses" in text


@pytest.mark.parametrize("target", LANGUAGES)
@pytest.mark.parametrize("wrong", [
	"head good 01 02 00 03\n\trefused\n",
	"head other 02 02 00 03\n\trefused version\n",
	"body cut 01 03 41 42\n\trefused constraint\n"])
def test_every_suite_fails_where_it_is_not(tmp_path: Path, target: str,
		wrong: str) -> None:
	schema = _schema(tmp_path, wrong)
	assert None not in _verified(schema)
	if target == "picolisp" and "good" not in wrong:
		return	# its `validate` says no reason
	with pytest.raises(AssertionError):
		_run(schema, target, tmp_path / "out")


def test_verify_asks_it_too(tmp_path: Path) -> None:
	assert set(_verified(_schema(tmp_path, VECTORS + SUMMED))) == {None}


@pytest.mark.parametrize("vectors, said", [
	("summed good 01 FF\n\trefused\n", "every reader takes its bytes"),
	("summed bad 01 FE\n\trefused\n", "say `refused checksum`"),
	("head other 02 02 00 03\n\trefused version\n", "and ConstraintError"),
	# `validate` takes what only the member's own getter refuses.
	("points far 09\n\trefused bounds\n", "no reader's `validate` does so"),
])
def test_verify_says_what_is_wrong(tmp_path: Path, vectors: str,
		said: str) -> None:
	found = _verified(_schema(tmp_path, vectors))
	assert said in (found[-1] or "")


@pytest.mark.parametrize("lines, said", [
	("\trefused loudly\n", "no reader refuses by `loudly`"),
	("\ta = 1\n\trefused\n", "says nothing of its fields"),
	("\trefused\n\ta = 1\n", "says nothing of its fields"),
])
def test_what_it_may_not_say(lines: str, said: str) -> None:
	with pytest.raises(SituError, match=said):
		parse_vectors(Source("<vectors>", f"head one 01\n{lines}"))


def test_a_member_named_refused_is_still_stated() -> None:
	case, = parse_vectors(Source("<vectors>", "head one 01\n\trefused = 1\n"))
	assert case.refused is None and case.expectations == [("refused", "1")]
