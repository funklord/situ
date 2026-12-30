"""A run in an arm whose elements recurse is refused, naming the remedy
(26.1326).

`struct chunk { u8 n; variant c switch (n) { case 0: absent none;
default: chunk children[remaining]; } }` -- MagicaVoxel's chunk, its
children to the chunk's end -- is what the recursion is measured through,
and no backend counts the depth through a run in an arm. The four disagreed over it: C++
and Rust named `_count` and `extent` functions they never wrote and did
not compile, Python raised `AttributeError` from `validate`, and C's
one-pass check crashed `situc build` until 26.1318 made it fall back.
The run in a struct of its own, that struct in the arm, is built in all
four and judged alike, which is what the refusal says to write.
"""

from __future__ import annotations

from pathlib import Path

import pytest

import fourway
from situc.diagnostics import SituError
from situc.layout import solve
from situc.parser import parse_text
from situc.resolve import resolve

REFUSED = """target buffer;
endian little;
struct absent { }
struct chunk [depth = 4] {
	u8 n;
	variant c switch (n) {
		case 0:  absent none;
		default: chunk children[remaining];
	}
}
"""

#: The same chunk with its run in a struct of its own.
WRAPPED = """target buffer;
endian little;
struct absent { }
struct kids [depth = 4] {
	chunk items[remaining];
}
struct chunk [depth = 4] {
	u8 n;
	variant c switch (n) {
		case 0:  absent none;
		default: kids children;
	}
}
struct top {
	u8 v;
	chunk main;
}
"""


def test_the_run_is_refused_with_the_remedy() -> None:
	schema = parse_text(REFUSED)
	with pytest.raises(SituError, match=r"`chunk\.c\.children` is a run of "
	                   r"`chunk` in an arm") as raised:
		resolve(schema, solve(schema))
	assert any("put the run in a struct of its own" in note
	           for note in raised.value.diagnostic.notes)


def test_the_remedy_is_judged_alike_in_all_four(tmp_path: Path) -> None:
	source = tmp_path / "unit.situ"
	source.write_text(WRAPPED, encoding="ascii")
	command = fourway.build(tmp_path, source)
	cases = {"flat": (bytes([1, 0]), "validate 0"),
	         "three deep": (bytes([1, 1, 1, 0]), "validate 0"),
	         "past the bound": (bytes([1] * 11 + [0]), None)}
	for label, (packet, want) in cases.items():
		given = {name: [line for line in fourway.answers(argv, packet, tmp_path)
		                .split("-- top")[-1].splitlines()
		                if line.startswith("validate")]
		         for name, argv in command.items()}
		first = next(iter(given.values()))
		assert all(answer == first for answer in given.values()), \
			(label, given)
		if want is not None:
			assert first == [want], (label, given)
		else:
			assert first != ["validate 0"], (label, given)
