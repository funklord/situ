"""A token arm is held to its set's spellings by both walkers (26.1676).

fuzznet's remote permit reads each word as `rule`, whose default arm is a
`rule_word` until a space, a set with `default = error`. The four readers
refuse a word no rule spells; the packer wrote the membership rows for a
token member and none for a token arm, so both walkers passed it.
"""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

import fourway							# noqa: E402
from test_walker_c import (COMPILER, _build_driver, VERDICT,	# noqa: E402
                           c_verdict, python_verdict)
from situc.diagnostics import Source			# noqa: E402
from situc.layout import solve					# noqa: E402
from situc.pack import pack					# noqa: E402
from situc.parser import parse					# noqa: E402
from situc.resolve import resolve				# noqa: E402

SCHEMA = """target buffer;
endian big;
tokens word { ab = "ab", zcd = "zcd", none = "none", default = error, }
tokens loose { ab = "ab", default = pass, }
struct by_default {
	peek u8 kind;
	variant body switch (kind) {
		case 0x68: u8 x;
		default: word w until " " | end;
	}
}
struct by_case {
	peek u8 kind;
	variant body switch (kind) {
		case 0x7a: word w until " " | end;
		case 0x6c: loose l until " " | end;
		default: error;
	}
}
"""

#: (message, verdict of `by_default`, of `by_case`).
CASES = [
	("7a7a7a", "2", "2"),		# no spelling
	("7a6364", "0", "0"),		# `zcd`
	("7a636420", "0", "0"),		# `zcd`, and its space
	("7a6364ff", "2", "2"),		# a byte more
	("6c6f6f", "2", "0"),		# anything, where the set passes it
	("6869", "0", "3"),		# the other arm
]


def _blob() -> bytes:
	schema = parse(Source("unit.situ", SCHEMA))
	return pack(schema, resolve(schema, solve(schema)))[0]


def _verdict(said: str, struct: str) -> str:
	section = said.split(f"-- {struct}\n")[1].split("\n-- ")[0]
	return section.split("validate ")[1].split("\n")[0]


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs all four toolchains")
def test_the_four_readers_say_so(tmp_path: Path) -> None:
	"""The verdicts below are the four readers' own."""
	path = tmp_path / "unit.situ"
	path.write_text(SCHEMA, encoding="ascii")
	command = fourway.build(tmp_path, path)
	for message, first, second in CASES:
		for name, argv in command.items():
			said = fourway.answers(argv, bytes.fromhex(message), tmp_path)
			verdicts = [_verdict(said, struct)
			            for struct in ("by_default", "by_case")]
			assert verdicts == [first, second], (name, message)


@pytest.mark.parametrize("message,first,second", CASES)
def test_the_python_walker_says_what_they_say(message: str, first: str,
		second: str) -> None:
	blob = _blob()
	data = bytes.fromhex(message)
	assert [python_verdict(blob, data, 0),
	        python_verdict(blob, data, 1)] == [first, second]


@pytest.mark.skipif(COMPILER is None, reason="needs a C compiler")
def test_the_c_walker_says_what_they_say(tmp_path: Path) -> None:
	blob  = _blob()
	drive = _build_driver(tmp_path, blob, VERDICT)
	for message, first, second in CASES:
		data = bytes.fromhex(message)
		assert [c_verdict(tmp_path, blob, data, 0, drive=drive),
		        c_verdict(tmp_path, blob, data, 1, drive=drive)] \
			== [first, second], message
