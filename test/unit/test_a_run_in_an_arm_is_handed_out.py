"""The records of a run that is a variant's arm, `case 1: row rows[n];`
(26.2064).

C, C++ and Rust checked such a run and handed out none of it; Python had
`<run>_count` and `<run>(index)` where the variant states its size, and walked
to the variant's end whatever the count. Each has the three accessors now, and
each is held to an answer known beforehand: what the run was built from.
"""

from __future__ import annotations

import random
import re
from pathlib import Path

import pytest

import fourway

from situc.layout import solve
from situc.pack import pack
from situc.parser import parse_text
from situc.resolve import resolve
from walker import report
from walker.image import load

#: What each arm holds, by the discriminant's value: the declaration, where
#: `c` is the bytes of the arm and `n` how many records it was given; whether
#: its records are of one size; and what stands behind them.
ARMS = (
	("row fixed[2];",               True,  b"", 2),
	("row counted[n];",             True,  b"", None),
	("row rest[remaining / 2];",    True,  b"", None),
	('row ended[] until ";";',      True,  b";", None),
	("row last[] while (a != 0);",  True,  b"", None),
	("var two[2];",                 False, b"", 2),
	("var some[n];",                False, b"", None),
	("var left[remaining];",        False, b"", None),
	('var up_to[] until ";";',      False, b";", None),
	('var before[] until ";" | end;', False, b"", None),
	("var goes_on[] while (n != 1);", False, b"", None),
	("nest tree[n];",               False, b"", None),
	("given(w = n) pairs[n];",          True,  b"", None),
)

SCHEMA = """\
target buffer;
endian big;
bit_order msb_first;

struct none { }
struct row { u8 a; u8 b; }
struct var { u8 n; u8 t[n]; }
struct given { parameter u8 w [stream]; u8 t[w]; }
struct nest [depth = 4] { u8 n; nest inner[n]; }
struct s {
	u8 k;
	u8 n;
	u8 c;
	u8 lead[n & 1];
	variant v%s switch (k) {
%s		default: none nothing;
	}
%s}
"""


def schema(sized: bool) -> str:
	"""Only a sized variant has an end a `[remaining]` run can stop at before
	the tail, so the other kind has no tail."""
	return SCHEMA % (
		"[c]" if sized else "",
		"".join(f"\t\tcase {at}: {one[0]}\n"
		        for at, one in enumerate(ARMS, 1)),
		"\tu8 tail;\n" if sized else "")


def name_of(arm: tuple[str, bool, bytes, int | None]) -> str:
	found = re.search(r" (\w+)\[", arm[0])
	assert found is not None
	return found[1]


def record(draw: random.Random, kind: int, count: int, last: bool) -> bytes:
	"""One record of that arm; `while` asks which is the last."""
	declared = ARMS[kind - 1][0]
	if "a != 0" in declared:
		return bytes((0 if last else draw.randrange(1, 9), draw.randrange(9)))
	if "n != 1" in declared:
		size = 1 if last else draw.choice((0, 2, 3))
		return bytes((size, *draw.randbytes(size)))
	if declared.startswith("nest"):
		inner = draw.randrange(3)
		return bytes((inner, *(0 for _ in range(inner))))
	if declared.startswith("var"):
		size = draw.randrange(4)
		return bytes((size, *draw.randbytes(size)))
	return draw.randbytes(count) if declared.startswith("given") \
		else bytes((draw.randrange(9), draw.randrange(9)))


def drawn(draw: random.Random, sized: bool) -> tuple[bytes, str, list[bytes]]:
	"""A message, the arm it has, and the records in it."""
	kind  = draw.randrange(1, len(ARMS) + 1)
	_, _, behind, exact = ARMS[kind - 1]
	count = exact if exact is not None else draw.randrange(1, 5)
	held  = [record(draw, kind, count, at == count - 1) for at in range(count)]
	body  = b"".join(held) + behind
	return (bytes((kind, count, len(body))) + bytes(count & 1) + body
	        + (b"!" if sized else b""), name_of(ARMS[kind - 1]), held)


@pytest.mark.parametrize("sized", [True, False], ids=["sized", "unsized"])
def test_every_language_hands_out_the_records(tmp_path: Path,
		sized: bool) -> None:
	path = tmp_path / "s.situ"
	path.write_text(schema(sized))
	commands = fourway.build(tmp_path, path)
	assert len(commands) == 4, sorted(commands)
	draw  = random.Random(2063)
	seen: set[str] = set()
	for _ in range(150):
		data, arm, held = drawn(draw, sized)
		# The driver reads every struct of the schema from the same bytes.
		for language, command in commands.items():
			said = fourway.answers(command, data, tmp_path)
			told = {found[1]: found[2] for found in re.finditer(
				r"^v_(\w+) (ok=\d count=.*)$", said, re.M)}
			assert set(told) >= {name_of(one) for one in ARMS
			                     if "given" not in one[0]}, (language, said)
			for name, line in told.items():
				wanted = ("ok=0 count=0 bytes=0 next=0 last=0" if name != arm
				          else f"ok=1 count={len(held)}"
				               f" bytes={len(b''.join(held))}"
				               f" next={len(held)} last={len(held[-1])}")
				assert line == wanted, (language, name, data.hex())
		seen.add(arm)
	assert len(seen) == len(ARMS)


@pytest.mark.parametrize("sized", [True, False], ids=["sized", "unsized"])
def test_every_language_says_the_same_of_damaged_messages(
		tmp_path: Path, sized: bool) -> None:
	path = tmp_path / "s.situ"
	path.write_text(schema(sized))
	commands = fourway.build(tmp_path, path)
	parsed   = parse_text(schema(sized))
	image    = load(pack(parsed, resolve(parsed, solve(parsed)),
	                     metadata=True)[0])
	draw = random.Random(3602)
	compared = 0
	for _ in range(200):
		data = bytearray(drawn(draw, sized)[0])
		if draw.random() < .7:
			data[draw.randrange(len(data))] = draw.choice((0, 1, 2, 59, 255))
		if draw.random() < .4:
			del data[draw.randrange(1, len(data)):]
		said = {language: fourway.answers(command, bytes(data), tmp_path)
		        for language, command in commands.items()}
		assert len(set(said.values())) == 1, (bytes(data).hex(), said)
		# And the walker, which has no accessor and answers the question
		# (26.2068).
		asked, walked = (
			{line for line in text.splitlines()
			 if re.match(r"v_\w+ ok=\d count=\d+ bytes=", line)}
			for text in (said["c"], report.listing(image, bytes(data))))
		assert asked <= walked, (bytes(data).hex(), asked - walked)
		compared += len(asked)
	assert compared > 150 * (len(ARMS) - 1)
