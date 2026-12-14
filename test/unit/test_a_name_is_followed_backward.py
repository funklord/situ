"""A `follow` walks a pointer chain within a bound (26.1475).

Plan B of 26.1464: a DNS name ends in a pointer to an earlier offset of
its message, and a resolver that follows one without a bound has a
decompression loop (c-ares's CVE-2026-69184 was the quadratic kind).
`follow name.labels when (form == 3) at (...) [hops = 127, total = 255]`
lets a pointer go only strictly backward, at most 127 of them and 255
bytes of name behind them, and `validate` refuses a chain that breaks
any of the three. The four backends are asked named cases and a mutation
sweep, and both walkers the named cases (26.1480).
"""
from __future__ import annotations

import random
import struct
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
from test_walker_c import (c_verdict, image_for,		# noqa: E402
                           python_verdict, shape_named)

SCHEMA = ROOT / "example" / "dnsname" / "dnsname.situ"


def header(questions: int) -> bytes:
	return struct.pack(">HHHHHH", 0x1234, 0x0100, questions, 0, 0, 0)


def labels(*parts: bytes) -> bytes:
	return b"".join(bytes([len(part)]) + part for part in parts) + b"\0"


def pointer(offset: int) -> bytes:
	return struct.pack(">H", 0xC000 | offset)


QUESTION = b"\0\1\0\1"


def chain(hops: int) -> bytes:
	"""`a.`, then `hops` names each a pointer to the one before."""
	out = header(hops + 1) + labels(b"a") + QUESTION
	before = 12
	for _ in range(hops):
		here = len(out)
		out += pointer(before) + QUESTION
		before = here
	return out


#: (message, verdict): 0 ok, 2 a chain the bound refuses.
CASES = {
	"compressed": (header(2) + labels(b"a", b"example", b"com") + QUESTION
	               + labels(b"www")[:-1] + pointer(14) + QUESTION, "0"),
	"to itself": (header(1) + pointer(12) + QUESTION, "2"),
	"forward": (header(2) + pointer(18) + QUESTION + labels(b"b")
	            + QUESTION, "2"),
	"127 hops": (chain(127), "0"),
	"128 hops": (chain(128), "2"),
	"254 bytes": (header(1) + labels(*[b"x" * 63] * 3, b"x" * 61)
	              + QUESTION, "0"),
	"256 bytes": (header(1) + labels(*[b"x" * 63] * 4) + QUESTION, "2"),
	# Into the header, where a 0x34 "length" runs off the message: a name
	# behind a pointer has to be there and end.
	"off the end": (header(2) + labels(b"a", b"example", b"com")
	                + QUESTION + labels(b"www")[:-1] + pointer(1)
	                + QUESTION, "2"),
	# A reserved label form behind the pointer is the label's own refusal.
	"reserved behind": (header(2) + b"\x40" + QUESTION + labels(b"w")[:-1]
	                    + pointer(12) + QUESTION, "3"),
}


def _validate(said: str, struct_name: str) -> str:
	lines = said.splitlines()
	at = lines.index(f"-- {struct_name}")
	return next(line.split()[1] for line in lines[at + 1:]
	            if line.startswith("validate "))


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs all four toolchains")
def test_four_backends_follow_within_the_bound(tmp_path: Path) -> None:
	command = fourway.build(tmp_path, SCHEMA)
	assert set(command) == {"c", "cpp", "rust", "python"}, command
	for label, (raw, want) in CASES.items():
		for name, argv in command.items():
			got = _validate(fourway.answers(argv, raw, tmp_path), "message")
			assert got == want, (label, name, got)
	# The vector this replaced: a name alone whose pointer leaves it.
	for name, argv in command.items():
		got = _validate(fourway.answers(argv, b"\xc0\x0c", tmp_path), "name")
		assert got == "2", (name, got)

	# And they agree off the named cases: mutants of compressed messages,
	# pointers landing anywhere, reserved forms, lengths that overrun.
	rng = random.Random(1475)
	bases = [CASES["compressed"][0], chain(20)]
	verdicts: set[str] = set()
	for _ in range(250):
		mutant = bytearray(rng.choice(bases))
		for _ in range(rng.randrange(1, 3)):
			at = rng.randrange(12, len(mutant))
			mutant[at] = rng.choice([rng.randrange(256), 0xC0, 0x40, 0x80, 0,
			                         rng.randrange(64)])
		said = {name: _validate(fourway.answers(argv, bytes(mutant),
		                                        tmp_path), "message")
		        for name, argv in command.items()}
		assert len(set(said.values())) == 1, (bytes(mutant).hex(), said)
		verdicts.update(said.values())
	# A sweep that saw one verdict compared nothing.
	assert {"0", "2"} <= verdicts, verdicts


@pytest.mark.parametrize("label", sorted(CASES))
def test_both_walkers_follow_within_the_bound(tmp_path: Path,
		label: str) -> None:
	"""The image's `follow` rows, walked by both (26.1480): the verdicts
	the four backends give."""
	blob = image_for(SCHEMA)
	raw, want = CASES[label]
	shape = shape_named(SCHEMA, "message")
	assert python_verdict(blob, raw, shape) == want
	assert c_verdict(tmp_path, blob, raw, shape) == want


def test_both_walkers_refuse_the_bare_pointer(tmp_path: Path) -> None:
	blob = image_for(SCHEMA)
	shape = shape_named(SCHEMA, "name")
	assert python_verdict(blob, b"\xc0\x0c", shape) == "2"
	assert c_verdict(tmp_path, blob, b"\xc0\x0c", shape) == "2"


def test_the_follow_round_trips() -> None:
	again = unparse(parse_text(SCHEMA.read_text(encoding="ascii")))
	assert "follow name.labels when (form == 3) at " in again, again
	assert "[hops = 127, total = 255];" in again, again
	solve(parse_text(again))


BASE = """endian big;
struct label { u2 form; u6 rest; variant body switch (form) {
	case 0: u8 text[rest]; case 3: u8 low; default: error; } }
struct name { label labels[] while (form == 0 && rest != 0) max 128; }
"""

REFUSED = [
	("follow name.labels when (form == 3) at (rest) [hops = 127];",
	 "`[total = N]`"),
	("follow name.labels when (form == 3) at (rest) [hops = 0, total = 9];",
	 "`[hops = N]`"),
	("follow name.labels when (form == 3) at (rest) "
	 "[hops = 1, total = 9, depth = 2];", "not a `follow` attribute"),
	("follow name.labels when (kind == 3) at (rest) [hops = 1, total = 9];",
	 "not a member of `label`"),
	("follow name.nope when (form == 3) at (rest) [hops = 1, total = 9];",
	 "names a run of structs"),
	("follow name.labels when (form == 3) at (rest) [hops = 1, total = 9];\n"
	 "follow name.labels when (form == 3) at (rest) [hops = 1, total = 9];",
	 "followed twice"),
]


@pytest.mark.parametrize("text, said", REFUSED)
def test_what_is_no_follow_is_refused(text: str, said: str) -> None:
	with pytest.raises(SituError) as caught:
		solve(parse_text(BASE + text + "\n"))
	shown = caught.value.diagnostic.render()
	assert said in shown, shown
