"""26.1842: a run or a float placed by `at` is held to its checks where the
message puts it, by the four languages and both walkers.

`validate` read such a run at its struct's own offset, which it does not
have: C and C++ named accessors nobody wrote, and Python and C++ compared
whatever bytes stood where the walk had come to. The digits of a packed-decimal
run and the bounds of a float were asked by nobody. Both walkers looked for
the run inside its struct's frame, so one in a nested struct went unchecked.

Every verdict below is counted by hand from the schema.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import fourway								# noqa: E402
import test_walker_c as wc						# noqa: E402

from situc.codegen.c import generate					# noqa: E402
from situc.layout import solve						# noqa: E402
from situc.parser import parse_text					# noqa: E402
from situc.resolve import resolve						# noqa: E402

HEAD = """target buffer;
endian big;
grammar num = "[0-9]+";
tokens word { ab = "ab", twelve = "12", }
tokens enc { ascii = "a", utf8 = "u", }
"""

#: The member alone, in a nested struct and in a run's element.
SHAPES = """struct r { u8 n; u8 o; %s; }
struct nested { u8 p[2]; r b; u8 z[remaining]; }
struct listed { u8 c; r b[c]; u8 z[remaining]; }
"""
PLACED_BY = ("struct i { parameter u32 b [stream]; u8 n; %s; }\n"
             "struct r { u8 o; i(b = o) q; u8 z[remaining]; }\n")

HELD, UNHELD, BROKEN = 0, 1, 2

#: A placed member; bytes it holds; bytes it does not. Two bytes of it are
#: counted by `n`, which is 2 throughout.
CHECKED = {
	"must_eq":	('u8 x[2] at o [must_eq = "ab"]', "6162", "6163"),
	"terminator":	("u8 x[2] at o [nul_terminated]", "6100", "6162"),
	"utf8":		("u8 x[n] at o [encoding = utf8]", "c3a9", "c361"),
	"ascii":	("u8 x[2] at o [encoding = ascii]", "6162", "61ff"),
	"utf16":	("u16 x[1] at o [encoding = utf16be]", "0061", "dc00"),
	"chars":	('u8 x[n] at o [chars = "a-z"]', "617a", "6141"),
	"matches":	("u8 x[n] at o [matches = num]", "3132", "3161"),
	"fixed token":	("word x[2] at o", "3132", "3133"),
	"counted token":	("word x[n] at o", "6162", "6163"),
	"ascending":	("u8 x[n] at o [ascending]", "0102", "0202"),
	"signed":	("i8 x[2] at o [ascending]", "ff01", "01ff"),
	"two checks":	('u8 x[n] at o [encoding = ascii, chars = "a-z"]',
			 "6162", "6131"),
	"stated size":	('u8 x[n] at o [size = 4, chars = "a-z"]', "6162", "6131"),
	"a scalar":	("u16 x at o [max = 700]", "02bc", "02bd"),
}

DIGITS = {
	"fixed":	("bcd2 x[2] at o", "1299", "129a"),
	"counted":	("bcd2 x[n] at o", "1299", "a912"),
	"wide":		("bcd4 x[1] at o", "1299", "12f0"),
}


def _messages(body: str) -> list[tuple[str, bytes]]:
	"""Each of `SHAPES` with the `body` at the end of the message, where the
	member is counted from the message's first byte and not its struct's."""
	run = bytes.fromhex(body)
	return [
		("r",      bytes([2, 5, 0xEE, 0xEE, 0xEE]) + run),
		("nested", bytes([0xEE, 0xEE, 2, 6, 0xEE, 0xEE]) + run),
		("listed", bytes([2, 2, 5, 2, 5]) + run),
	]


def _verdicts(tmp_path: Path, text: str,
		messages: list[tuple[str, bytes]]) -> list[dict[str, int]]:
	"""What each reader says of a struct over each message. A walker whose image
	does not carry the check says so, and is left out."""
	tmp_path.mkdir(exist_ok=True)
	schema = tmp_path / "unit.situ"
	schema.write_text(HEAD + text)
	commands = fourway.build(tmp_path, schema)
	blob  = wc.packed_text(HEAD + text)
	drive = wc._build_driver(tmp_path, blob, wc.VERDICT)
	said: list[dict[str, int]] = []
	for struct, message in messages:
		shape = wc.shape_named_text(HEAD + text, struct)
		held  = {}
		for name, command in commands.items():
			part = fourway.answers(command, message, tmp_path) \
				.split(f"-- {struct}\n")[1].split("\n-- ")[0]
			held[name] = int(next(
				line.split()[1] for line in part.splitlines()
				if line.startswith("validate ")))
		for name, verdict in (
				("walk.py", wc.python_verdict(blob, message, shape)),
				("situ_walk.c", wc.c_verdict(tmp_path, blob, message, shape,
				                             drive=drive))):
			if verdict != "cannot-say":
				held[name] = int(verdict)
		said.append(held)
	return said


def _same(held: dict[str, int], want: int) -> None:
	assert len(held) == 6, held
	assert set(held.values()) == {want}, held


@pytest.mark.skipif(not fourway.COMPLETE, reason="a backend is missing")
@pytest.mark.parametrize("name", CHECKED)
def test_a_placed_run_is_held_to_its_check(tmp_path: Path, name: str) -> None:
	"""And a message that ends inside it is BOUNDS, whatever it holds."""
	member, good, bad = CHECKED[name]
	held = _messages(good)
	said = _verdicts(tmp_path, SHAPES % member, [
		*held, *_messages(bad), *((one, message[:-1]) for one, message in held)])
	for one, want in zip(said, [HELD] * 3 + [BROKEN] * 3 + [UNHELD] * 3):
		_same(one, want)


@pytest.mark.skipif(not fourway.COMPLETE, reason="a backend is missing")
@pytest.mark.parametrize("name", DIGITS)
def test_the_digits_of_a_placed_run_are_digits(tmp_path: Path,
		name: str) -> None:
	"""One the message does not hold is not refused: nothing is stated of
	it, and its accessor refuses it."""
	member, good, bad = DIGITS[name]
	broken = _messages(bad)
	said   = _verdicts(tmp_path, SHAPES % member, [
		*_messages(good), *broken,
		*((one, message[:-1]) for one, message in broken)])
	for one, want in zip(said, [HELD] * 3 + [BROKEN] * 3 + [HELD] * 3):
		_same(one, want)


@pytest.mark.skipif(not fourway.COMPLETE, reason="a backend is missing")
def test_a_run_to_the_end_is_checked_to_the_message_end(
		tmp_path: Path) -> None:
	"""One that starts at the end is empty and held; past it, BOUNDS."""
	member = 'u8 x[remaining] at o [chars = "a-z"]'
	said = _verdicts(tmp_path, SHAPES % member, [
		("nested", bytes([0xEE, 0xEE, 0, 5, 0xEE, 0x61, 0x62])),
		("nested", bytes([0xEE, 0xEE, 0, 5, 0xEE, 0x61, 0x21])),
		("nested", bytes([0xEE, 0xEE, 0, 5, 0xEE])),
		("nested", bytes([0xEE, 0xEE, 0, 6, 0xEE])),
	])
	for one, want in zip(said, (HELD, BROKEN, HELD, UNHELD)):
		_same(one, want)


@pytest.mark.skipif(not fourway.COMPLETE, reason="a backend is missing")
def test_one_of_no_elements_is_somewhere_in_the_message(
		tmp_path: Path) -> None:
	"""At its end, but not past it, where the accessor refuses it."""
	member = 'u8 x[n] at o [chars = "a-z"]'
	said = _verdicts(tmp_path, SHAPES % member, [
		("r", bytes([0, 3, 0xEE])), ("r", bytes([0, 4, 0xEE]))])
	for one, want in zip(said, (HELD, UNHELD)):
		_same(one, want)


@pytest.mark.skipif(not fourway.COMPLETE, reason="a backend is missing")
def test_a_field_names_the_encoding_of_a_placed_run(tmp_path: Path) -> None:
	"""The field is the struct's and the run the message's."""
	text = ('struct r { u8 o; enc k until ";";'
	        " u8 x[2] at o [encoding = from(k)]; }\n")
	said = _verdicts(tmp_path, text, [
		("r", b"\3u;\xc3\xa9"), ("r", b"\3a;\xc3\xa9"), ("r", b"\3a;ab"),
		("r", b"\3u;\xc3")])
	for one, want in zip(said, (HELD, BROKEN, HELD, UNHELD)):
		_same(one, want)


@pytest.mark.skipif(not fourway.COMPLETE, reason="a backend is missing")
@pytest.mark.parametrize("place", ["", " at 1"], ids=["framed", "placed"])
def test_a_float_is_held_to_its_value(tmp_path: Path, place: str) -> None:
	"""2.0 is below 5 and its bits are not."""
	text = f"struct r {{ u8 n; f32 x{place} [min = -5, max = n]; }}\n"
	said = _verdicts(tmp_path, text, [
		("r", bytes.fromhex("05 40000000")),	# 2.0
		("r", bytes.fromhex("05 40b00000")),	# 5.5
		("r", bytes.fromhex("05 c0c00000")),	# -6.0
		("r", bytes.fromhex("05 c0a00000")),	# -5.0
	])
	for one, want in zip(said, (HELD, BROKEN, BROKEN, HELD)):
		_same(one, want)


@pytest.mark.skipif(not fourway.COMPLETE, reason="a backend is missing")
def test_a_placed_run_keeps_to_its_stated_size(tmp_path: Path) -> None:
	"""A length past `[size = N]` is refused as in the frame, and nothing is
	asked of the bytes the length leaves unused."""
	text = "struct r { u8 n; u8 o; u8 x[n] at o [size = 2]; }\n"
	said = _verdicts(tmp_path, text, [
		("r", bytes([2, 2, 9, 9])), ("r", bytes([3, 2, 9, 9, 9])),
		("r", bytes([1, 3, 9, 9]))])
	for one, want in zip(said, (HELD, UNHELD, HELD)):
		_same(one, want)


@pytest.mark.skipif(not fourway.COMPLETE, reason="a backend is missing")
def test_one_nothing_is_asked_of_may_lie_past_the_end(tmp_path: Path) -> None:
	said = _verdicts(tmp_path, SHAPES % "u8 x[n] at o",
	                 [("r", bytes([9, 200]))])
	_same(said[0], HELD)
	# Nor before the start: that it is a float is a row of the image.
	said = _verdicts(tmp_path / "float", SHAPES % "f32 x at o - 3",
	                 [("r", bytes([9, 200])), ("r", bytes([9, 1]))])
	for one in said:
		_same(one, HELD)


@pytest.mark.skipif(not fourway.COMPLETE, reason="a backend is missing")
def test_one_placed_by_an_argument_is_checked_there(tmp_path: Path) -> None:
	said = _verdicts(tmp_path, PLACED_BY % 'u8 x[2] at b [must_eq = "ab"]', [
		("r", b"\3\0\0ab"), ("r", b"\2\0\0ab"), ("r", b"\4\0\0ab")])
	for one, want in zip(said, (HELD, BROKEN, UNHELD)):
		_same(one, want)


def test_a_scalar_placed_by_an_argument_is_asked_its_value() -> None:
	"""C's check called a getter such a scalar did not have (26.1852)."""
	schema = parse_text(HEAD + PLACED_BY % "u16 x at b [max = 700]")
	made   = generate(schema, resolve(schema, solve(schema)), "unit")
	assert "situ_i_x_value(const situ_msg_t *msg" in made.header
	assert "&x_located, arg_b)" in made.header + made.source
