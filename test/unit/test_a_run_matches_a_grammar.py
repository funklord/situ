"""A run's `[matches = g]` holds its bytes to a grammar (26.1473).

Plan D of 26.1464: about 21 of 26.1463's caller CVEs are text inside a
field -- a host name, an MQTT topic, an HTTP field value carrying CR or
LF. A `grammar` is a regular language over bytes, compiled to a minimal
DFA; every reader runs that one table over the run. Here the four
backends and both walkers are asked the same messages, a member of the
struct's own and an arm's, and the front end's refusals are each named.
"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "test" / "unit"))

import pytest							# noqa: E402

import fourway							# noqa: E402
from situc.diagnostics import SituError				# noqa: E402
from situc.layout import solve					# noqa: E402
from situc.parser import parse_text				# noqa: E402
from situc.unparse import unparse				# noqa: E402
from test_walker_c import (c_verdict, packed_text,		# noqa: E402
                           python_verdict, shape_named_text)

SCHEMA = """target buffer;
endian big;
grammar label = "[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?";
grammar host  = "<label>(\\\\.<label>)*";
struct named {
	u8 n;
	u8 host[n] [matches = host];
	u8 tag[3] [matches = label];
}
enum form : u8 { name = 1, word = 2, }
struct either {
	form f;
	u8   n;
	variant body[n] switch (f) {
		case form.name: u8 host[n] [matches = host];
		case form.word: u8 word[n] [matches = label];
	}
}
"""

#: (struct, bytes, verdict): 0 ok, 2 a byte string outside its grammar.
CASES = [
	("named", bytes([7]) + b"a.b-c.d" + b"abc", "0"),
	("named", bytes([4]) + b"a..b" + b"abc", "2"),
	("named", bytes([3]) + b"-ab" + b"abc", "2"),
	("named", bytes([1]) + b"a" + b"a-c", "0"),
	("named", bytes([1]) + b"a" + b"ab-", "2"),
	# A NUL inside, which a C string would have ended the name at.
	("named", bytes([3]) + b"a\x00b" + b"abc", "2"),
	("either", bytes([1, 3]) + b"a.b", "0"),
	# The other arm's grammar: a dot is no label.
	("either", bytes([2, 3]) + b"a.b", "2"),
	("either", bytes([1, 4]) + b"a..b", "2"),
	# An empty word is no label either.
	("either", bytes([2, 0]), "2"),
]


def _validate(said: str, struct: str) -> str:
	lines = said.splitlines()
	at = lines.index(f"-- {struct}")
	return next(line.split()[1] for line in lines[at + 1:]
	            if line.startswith("validate "))


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs all four toolchains")
def test_four_backends_hold_the_run_to_its_grammar(tmp_path: Path) -> None:
	schema = tmp_path / "named.situ"
	schema.write_text(SCHEMA, encoding="ascii")
	command = fourway.build(tmp_path, schema)
	assert set(command) == {"c", "cpp", "rust", "python"}, command
	for struct, raw, want in CASES:
		for name, argv in command.items():
			got = _validate(fourway.answers(argv, raw, tmp_path), struct)
			assert got == want, (name, struct, raw.hex(), got)


@pytest.mark.parametrize("struct, raw, want", CASES)
def test_both_walkers_hold_the_run_to_its_grammar(tmp_path: Path,
		struct: str, raw: bytes, want: str) -> None:
	blob  = packed_text(SCHEMA)
	shape = shape_named_text(SCHEMA, struct)
	assert python_verdict(blob, raw, shape) == want
	assert c_verdict(tmp_path, blob, raw, shape) == want


def test_the_schema_round_trips() -> None:
	again = unparse(parse_text(SCHEMA))
	assert 'grammar host = "<label>(\\\\.<label>)*";' in again, again
	assert "[matches = label]" in again, again
	solve(parse_text(again))


REFUSED = [
	('grammar g = "[a-z]+";\nstruct s { u8 n; u8 h[n] [matches = nope]; }',
	 "no grammar `nope`"),
	('grammar g = "[a-z]+";\nstruct s { u16 h [matches = g]; }',
	 "`[matches]` means nothing here"),
	('grammar g = "[a-z]+";\nstruct s { u8 n; u8 h[n] [matches = "g"]; }',
	 "`[matches]` names a grammar"),
	('grammar g = "[a-z";\nstruct s { u8 h[2] [matches = g]; }',
	 "expected `]`"),
	('grammar g = "<h>";\nstruct s { u8 h[2] [matches = g]; }',
	 "no grammar `h` declared before this"),
	('grammar g = "(a|b)*a(a|b){10}";\nstruct s { u8 h[2] [matches = g]; }',
	 "needs more than 1024 states"),
	('grammar g = "a";\ngrammar g = "b";\nstruct s { u8 h[1] [matches = g]; }',
	 "declared twice"),
	('grammar g = 3;\nstruct s { u8 h[1]; }', "a pattern in a string literal"),
]


@pytest.mark.parametrize("text, said", REFUSED)
def test_what_is_no_grammar_is_refused(text: str, said: str) -> None:
	with pytest.raises(SituError) as caught:
		solve(parse_text("endian big;\n" + text + "\n"))
	shown = caught.value.diagnostic.render()
	assert said in shown, shown
