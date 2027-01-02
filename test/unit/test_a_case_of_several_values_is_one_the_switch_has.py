"""A value among a `case`'s others that the switch never is, is not compared
with, whatever says so; a `case` of nothing else is refused (26.2130).

A compiler asked about `(a > 3) == 2` says that it has one answer, which is an
error in the C built here. 26.2085 left such a value out under a mask alone.
"""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

import pytest

import fourway
from situc.diagnostics import SituError
from situc.layout import solve
from situc.parser import parse_text

HEAD = "target buffer;\nendian big;\n"


def _schema(switch: str, case: str) -> str:
	return (f"{HEAD}struct s {{ u8 a; u8 b; variant v switch ({switch}) {{ "
	        f"case {case}: u8 x; default: u16 y; }} }}\n")


@pytest.mark.parametrize("switch, case", [
	("a & 3", "59, 44"), ("a & 3", "5 .. 9, 12"), ("a > 3", "2, 3"),
	("a + 1", "0, 300"), ("a & b", "300 .. 400, 500"),
])
def test_one_of_nothing_the_switch_is_is_refused(switch: str,
		case: str) -> None:
	with pytest.raises(SituError, match="a case its switch never is"):
		solve(parse_text(_schema(switch, case)))


@pytest.mark.parametrize("switch, case", [
	("a > 3", "0 .. 5"), ("a & b", "0 .. 255, 400")])
def test_one_of_everything_it_is_is_refused(switch: str, case: str) -> None:
	with pytest.raises(SituError, match="a case of every value"):
		solve(parse_text(_schema(switch, case)))


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs all four toolchains")
def test_a_value_it_is_not_is_left_out(tmp_path: Path) -> None:
	"""Each compiled with warnings as errors, and the arm held to the one
	worked out here."""
	cases: list[tuple[str, str, Callable[[int, int], bool]]] = [
		("a > 3", "1, 2", lambda a, b: a > 3),
		("a > 3", "1 .. 5", lambda a, b: a > 3),
		("a & b", "300, 1", lambda a, b: a & b == 1),
		("a & b", "2 .. 300, 0", lambda a, b: a & b != 1),
		("3 & a", "1, 59, 44", lambda a, b: a & 3 == 1),
		("a + 1", "1 .. 20, 300 .. 400", lambda a, b: a < 20),
		("a & 3", "73: error; case 1, 2", lambda a, b: a & 3 in (1, 2)),
		("a > 3", "2, 3: error; case 1", lambda a, b: a > 3),
	]
	for at, (switch, case, chosen) in enumerate(cases):
		folder = tmp_path / str(at)
		folder.mkdir()
		schema = folder / "case.situ"
		schema.write_text(_schema(switch, case), encoding="ascii")
		for name, command in fourway.build(folder, schema).items():
			for a, b in ((0, 1), (1, 255), (5, 3), (20, 20), (255, 255)):
				# One byte behind the two is enough for `x` and not for `y`.
				said = fourway.answers(command, bytes([a, b, 7]), folder)
				assert ("v_x ok=1" in said) == chosen(a, b), \
					(switch, case, name, a, b, said)
