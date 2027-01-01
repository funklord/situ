"""A `when` reads a member of its struct's own variant arm (26.1551).

A header's field against one its body holds. The rule used to belong to the
arm's struct alone, which cannot see the header; a comparison reading an arm
that is not there is false.
"""
from __future__ import annotations

from pathlib import Path

import pytest

import fourway
from situc import dissector
from situc.diagnostics import SituError
from situc.layout import solve
from situc.parser import parse_text
from situc.resolve import resolve
from test_drawn_schemas_are_read_alike import messages_held
from test_walker_c import COMPILER, c_verdict, image_for, python_verdict
from walker.image import load

SCHEMA = """target buffer;
endian big;
struct frame { u8 at; i8 turn; }
struct large { u64 most; }
struct nested { u8 size; u8 data[size]; }
struct message {
	u8 limit;
	u8 kind;
	variant body switch (kind) {
		case 1:  frame  frame;
		case 2:  large  large;
		case 3:  nested nested;
		default: u8     rest[remaining];
	}
}
when message.body.frame.at > message.limit || message.body.frame.turn < 0
	refuse outside "a frame lies inside its limit";
when message.body.large.most > 9223372036854775807
	refuse too_large "a number with its top bit set";
when message.kind == 3 && message.body.nested.size * 2 > message.limit
	refuse too_long "half the limit at most";
"""

CASES = [
	("0a01 0a01", "0"), ("0a01 0b01", "2"), ("0a01 0aff", "2"),
	("ff01 ff00", "0"), ("0a01 01", "1"),
	("0002 7fffffffffffffff", "0"), ("0002 8000000000000000", "2"),
	("0a03 05 0102030405", "0"), ("0a03 06 010203040506", "2"),
	("0a03 05 01", "1"), ("0004 ffff", "0"), ("0004", "0"),
]


def _schema(tmp_path: Path, text: str = SCHEMA) -> Path:
	path = tmp_path / "unit.situ"
	path.write_text(text, encoding="ascii")
	return path


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs all four toolchains")
def test_four_backends_ask_it(tmp_path: Path) -> None:
	command = fourway.build(tmp_path, _schema(tmp_path))
	for text, want in CASES:
		for one, argv in command.items():
			said = fourway.answers(argv, bytes.fromhex(text), tmp_path) \
				.split("-- message\n")[1].split("\n-- ")[0].splitlines()
			assert f"validate {want}" in said, (one, text, said)


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs all four toolchains")
def test_an_argument_chooses_the_arm(tmp_path: Path) -> None:
	"""C's accessors take the struct's argument, and so do these."""
	text = SCHEMA.replace("	u8 kind;\n", "	parameter u8 kind;\n") \
		+ "struct outer { u8 k; message(kind = k) held; }\n"
	command = fourway.build(tmp_path, _schema(tmp_path, text))
	for data, want in (("01 0a 0a01", "0"), ("01 0a 0b01", "2"),
	                   ("04 0a 0b01", "0")):
		for one, argv in command.items():
			said = fourway.answers(argv, bytes.fromhex(data), tmp_path) \
				.split("-- outer\n")[1].split("\n-- ")[0].splitlines()
			assert f"validate {want}" in said, (one, data, said)


@pytest.mark.skipif(COMPILER is None, reason="no C compiler")
def test_both_walkers_ask_it(tmp_path: Path) -> None:
	blob = image_for(_schema(tmp_path))
	for text, want in CASES:
		data = bytes.fromhex(text)
		assert python_verdict(blob, data, 3) == want, text
		assert c_verdict(tmp_path, blob, data, 3) == want, text


WINDOW = """target buffer;
endian big;
struct pair { u8 a; u8 b; }
struct s { u8 n; u8 k; variant v[n] switch (k) { case 1: pair p; default: u8 z; } }
when s.v.p.b > 1 refuse large "over one";
"""


@pytest.mark.parametrize(("message", "holds"), [
	("0201 0005", ["0"]), ("0201 0001", []),
	("0101 0005", []),		# a window of one byte has no pair in it
	("0301 0005", []),		# nor has one the frame cuts
	("0301 000500", ["0"]),
])
def test_an_arm_out_of_its_window_is_not_there(message: str,
		holds: list[str], tmp_path: Path) -> None:
	"""The walker read it from the bytes all the same, where each backend's
	accessor refuses (26.2052). `validate` refuses the message either way."""
	image = load(image_for(_schema(tmp_path, WINDOW)))
	assert messages_held(image, bytes.fromhex(message), 1,
	                     ["large"])[0] == holds


def test_a_path_through_two_structs_is_no_arm() -> None:
	"""It has as many steps, and is read as it always was (26.915)."""
	from situc.traverse import ArmRead, RunRule, run_equalities
	parsed = parse_text("""target buffer;
endian big;
struct a { u8 x; }
struct b { a in; }
struct s { b mid; u8 limit; }
when s.mid.in.x > s.limit refuse over "over";
struct e { b mid; }
struct run { e all[remaining]; }
when any(one in run.all: one.mid.in.x > 4) refuse four "four";
""")
	resolved = resolve(parsed, solve(parsed))
	for when in parsed.whens():
		owner = resolved.structs["s" if when.name == "over" else "run"]
		_, held = run_equalities(when.expr, owner, resolved.structs)
		assert not any(isinstance(one, ArmRead)
		               or isinstance(one, RunRule) and one.inner
		               for one in held.values())


def test_the_dissector_asks_it() -> None:
	parsed = parse_text(SCHEMA)
	lua = dissector.generate(parsed, resolve(parsed, solve(parsed)), "unit")
	assert "if ((outside_situ_own0_found and 1 or 0) ~= 0)" in lua \
		or "outside_situ_own0_found" in lua and "message_e.outside)" in lua


@pytest.mark.parametrize("path", ["message.body.frame", "message.body.rest.x",
                                  "message.body.other.x"])
def test_what_is_no_number_of_an_arm_is_refused(path: str) -> None:
	with pytest.raises(SituError):
		parsed = parse_text(SCHEMA + f'when {path} > 1 refuse r "no";\n')
		solve(parsed)
