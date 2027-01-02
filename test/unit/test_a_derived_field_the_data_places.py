"""An invariant maintaining a field after a member the data sizes (26.982).

`invariant s.z == size(s.v)` with `z` after `u8 v[n]` raised `offset is
dynamic` out of all four generators: the recompute stores at a static offset
and `z` has none. Each stores it where the message puts it since 26.2126,
which `test_a_builder_works_out_a_stated_length` holds to numbers worked out by
hand; asked here is that a contradicting one is refused.
"""

from __future__ import annotations

from pathlib import Path

import pytest

import fourway
from situc.codegen.c.emit import generate
from situc.diagnostics import SituError
from situc.layout import solve
from situc.parser import parse_text
from situc.resolve import resolve

SCHEMA = """target buffer;
endian big;
struct s {
	u8 n;
	u8 v[n];
	u8 z;
}
invariant s.z == size(s.v);
"""


@pytest.mark.skipif(not fourway.COMPLETE, reason = "needs gcc, g++ and rustc")
def test_all_four_build_and_refuse_a_contradiction(tmp_path: Path) -> None:
	source = tmp_path / "unit.situ"
	source.write_text(SCHEMA, encoding = "ascii")
	command = fourway.build(tmp_path, source)
	assert len(command) == 4
	for data, verdict in ((bytes([2, 9, 9, 2]), "0"),
	                      (bytes([2, 9, 9, 3]), "2")):
		for backend, argv in command.items():
			answer  = fourway.answers(argv, data, tmp_path)
			section = answer[answer.index("-- s\n"):].split("\n-- ")[0]
			line = next(one for one in section.splitlines()
			            if one.startswith("validate "))
			assert line.split()[1] == verdict, (data, backend, answer)


@pytest.mark.parametrize("text, told", [
	("struct s { u8 len[2]; u8 a; }\ninvariant s.len == offset(s.a);",
	 "`s.len` is a run, and an invariant maintains one number"),
	("struct s { u8 len; u8 a[200]; u8 b[200]; }\n"
	 "invariant s.len == size(s.a) + size(s.b);",
	 "`s.len` holds 255 at most, and this is 400 at least"),
])
def test_what_no_recompute_could_store_is_refused(text: str,
		told: str) -> None:
	"""The first wrote one byte of the run, the other never anything."""
	with pytest.raises(SituError) as refused:
		parsed = parse_text("target buffer;\nendian big;\n" + text, path="x.situ")
		resolve(parsed, solve(parsed))
	assert str(refused.value).startswith(told)


def test_what_is_not_stored_is_said() -> None:
	"""A later version's field was written into an older message, past its end,
	and one of digits was given a number's bytes."""
	parsed = parse_text(
		"target buffer;\nendian big;\n"
		"struct s [version = v] { u8 v; u8 a[3]; u8 late [since = 2]; }\n"
		"invariant s.late == offset(s.a);\n"
		"struct t { decimal u16 len[4]; u8 a[remaining]; }\n"
		"invariant t.len == size(t.a);\n", path="x.situ")
	header = generate(parsed, resolve(parsed, solve(parsed)), "x").header
	assert "_recompute(" not in header
	assert "`late` is in no message before version 2" in header
	assert "`len` is digits, and a recompute stores a number" in header


@pytest.mark.parametrize("text", [
	"struct s { u8 n; u8 a[n * 2]; }\ninvariant s.n == size(s.a);",
	"struct s { u8 n; u8 k; let u8 l = n + k; u8 a[l]; }\n"
	"invariant s.n == count(s.a) + 1;",
	"struct s { i8 n; variant v switch (n > 1) { case 1: u8 x; default: u16 y; }"
	" }\ninvariant s.n == size(s.v);",
	"struct s [version = n] { u8 n; u8 a; u8 b[2] [since = 2]; }\n"
	"invariant s.n == size(s);",
])
def test_what_says_the_size_is_not_worked_out_from_it(text: str) -> None:
	"""Storing it changed what it was worked out from, and the message that
	came of it contradicted itself (26.2129)."""
	with pytest.raises(SituError) as refused:
		parsed = parse_text("target buffer;\nendian big;\n" + text, path="x.situ")
		resolve(parsed, solve(parsed))
	assert str(refused.value).startswith("`s.n` cannot be ")


def test_an_offset_behind_what_it_sizes_is_worked_out() -> None:
	parsed = parse_text(
		"target buffer;\nendian big;\nstruct s { u8 n; u8 a[n]; }\n"
		"invariant s.n == offset(s.a);\n", path="x.situ")
	resolve(parsed, solve(parsed))
