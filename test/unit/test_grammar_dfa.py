"""A grammar's DFA accepts what Python's `re` does (26.1464 plan D).

`situc/grammar.py` builds the minimal DFA a `[matches]` check runs. It is
held here to `re.fullmatch` on random strings drawn from each pattern's
own bytes and a few beyond them, which is the reference 26.1464 names;
the syntax was chosen so that, with `re.VERBOSE | re.DOTALL`, a pattern
without references is also a Python pattern of the same meaning.
"""
from __future__ import annotations

import random
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

import pytest							# noqa: E402

from situc.grammar import (STATES_MOST, Dfa, GrammarError,	# noqa: E402
                           TooManyStates, compile_pattern, parse)

PATTERNS = [
	b"abc",
	b"a|b|cd",
	b"(ab)*c?",
	b"a+b+",
	b"[a-c]{2,4}",
	b"[^a-c]{1,}x",
	b"x{3}",
	b"(a|b){0,3}a",
	b"[A-Za-z0-9]([A-Za-z0-9-]{0,10}[A-Za-z0-9])?",
	b"([^/+#]*|\\+)(/([^/+#]*|\\+))*(/\\#)?",
	b"[!#$%&'*+.^_`|~0-9A-Za-z-]+",
	b"(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])(\\.(25[0-5]|2[0-4][0-9]|"
	b"1[0-9][0-9]|[1-9]?[0-9])){3}",
	b"([A-Za-z0-9+/]{4})*([A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?",
	b"(\\.\\.|.)*",
	b"()",
	b"a b c",
	b"[]a]",
	b"\x00?",
]


def _alphabet(pattern: bytes) -> bytes:
	held = set(pattern) | set(b"aZ09-./ \x00\xff")
	return bytes(sorted(held))


@pytest.mark.parametrize("pattern", PATTERNS, ids=lambda p: p.decode("latin-1"))
def test_the_dfa_agrees_with_re(pattern: bytes) -> None:
	dfa = compile_pattern(pattern)
	# A pattern is bytes after a schema literal's escapes: `\x00` above
	# is already the byte, as it is to re.
	python = re.compile(pattern, re.VERBOSE | re.DOTALL)
	rng = random.Random(pattern)
	alphabet = _alphabet(pattern)
	accepted = 0
	for turn in range(3000):
		data = (bytes(rng.choice(alphabet) for _ in range(rng.randrange(0, 16)))
		        if turn % 2 else _walk(dfa, rng))
		want = python.fullmatch(data) is not None
		assert dfa.matches(data) == want, (pattern, data)
		accepted += want
	# A comparison that never saw an accepted string asked half a question.
	assert accepted > 100, (pattern, accepted)


def _walk(dfa: Dfa, rng: random.Random) -> bytes:
	"""Bytes the DFA's own edges spell, stopping at random once accepting:
	mostly strings it accepts, so `re` is asked about the accepted side."""
	state, out = 0, bytearray()
	for _ in range(64):
		if state in dfa.accepting and rng.random() < 0.3:
			break
		live = [klass for klass in range(dfa.class_count)
		        if dfa.table[state][klass] != dfa.dead]
		if not live:
			break
		klass = rng.choice(live)
		out.append(rng.choice([b for b in range(256)
		                       if dfa.classes[b] == klass]))
		state = dfa.table[state][klass]
	return bytes(out)


def test_a_reference_is_inlined() -> None:
	label = parse(b"[a-z]([a-z0-9-]{0,5}[a-z0-9])?")
	dfa = compile_pattern(b"<label>(\\.<label>)*", {"label": label})
	assert dfa.matches(b"a.bc.d-1")
	assert not dfa.matches(b"a..b")
	assert not dfa.matches(b"a.-b")


def test_the_table_is_minimal() -> None:
	# `[a-c]{2,4}`: start, one, two, three, four and the dead state.
	dfa = compile_pattern(b"[a-c]{2,4}")
	assert len(dfa.table) == 6
	assert dfa.dead is not None
	assert dfa.class_count == 2


def test_a_grammar_past_the_bound_is_refused() -> None:
	# The textbook blow-up: the n-th byte from the end is an `a`.
	compile_pattern(b"(a|b)*a(a|b){8}")
	with pytest.raises(TooManyStates):
		compile_pattern(b"(a|b)*a(a|b){10}", states_most=STATES_MOST)


REFUSED = [
	(b"a{3,1}", "counts down"),
	(b"a{300}", "past 255"),
	(b"(ab", "expected `)`"),
	(b"[ab", "expected `]`"),
	(b"[z-a]", "down to"),
	(b"<nobody>", "no grammar `nobody`"),
	(b"a)", "unexpected"),
	(b"{", "needs a `\\`"),
]


@pytest.mark.parametrize("pattern, said", REFUSED)
def test_what_is_no_pattern_is_refused(pattern: bytes, said: str) -> None:
	with pytest.raises(GrammarError) as caught:
		parse(pattern)
	assert said in str(caught.value), str(caught.value)


def test_the_check_is_linear() -> None:
	"""One table step per byte: a thousand times the input is a thousand
	times the steps, whatever the input is. Counted, not timed."""
	dfa = compile_pattern(b"(a|ab)*c")
	steps = 0

	class Counting(bytes):
		def __iter__(self):				# type: ignore[no-untyped-def]
			nonlocal steps
			for byte in bytes.__iter__(self):
				steps += 1
				yield byte

	dfa.matches(Counting(b"ab" * 10))
	small = steps
	steps = 0
	dfa.matches(Counting(b"ab" * 10000))
	assert steps == small * 1000
