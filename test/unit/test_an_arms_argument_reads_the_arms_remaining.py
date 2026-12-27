"""`remaining` in an argument is the bytes from the member's start, and an
arm of a variant that states its size ends where the variant does (26.1770).

26.993 settled the first and 26.1110 the second. Together they were read
three ways: the four languages handed such an arm the rest of the PARENT's
frame, the C walker the variant's bytes, and the Python walker the whole
frame from the struct's start whichever member was asked, so BGP's UPDATE
was refused by one reader of the six. And a member handed `remaining` was
framed: Rust and Python died generating it, C++ named a view a static
function has not, and C measured the argument to the end of the prefix.
"""

from __future__ import annotations

from pathlib import Path

import pytest

import fourway
from situc.layout import solve
from situc.parser import parse_text
from situc.resolve import resolve
from situc.traverse import frameable
from test_walker_c import (COMPILER, VERDICT, _build_driver, _inline_image,
                           c_verdict, python_verdict, shape_named_text)

HEAD = """target buffer;
endian big;
struct value {
	parameter u32 room [stream];
	u8 count;
	u8 bytes[count];
}
when value.room != 3
	refuse room "the member was handed another room than three";
"""

#: Each struct, and `validate`'s code over a message of it: 0 where the
#: member is handed three, 2 where it is not.
SHAPES = {
	"a member": ("struct s { u16 n; value(room = remaining) v;"
	             " u8 rest[remaining]; }",
	             [("0000000000", "0"), ("000000000000", "2"),
	              ("0000010000", "0")]),
	"an arm": ("struct s { u16 n; variant b switch (n) {"
	           " default: value(room = remaining) v; } u8 rest[remaining]; }",
	           [("0000000000", "0"), ("000000000000", "2")]),
	"an arm of a sized variant": (
		"struct s { u16 n; variant b[n] switch (n) {"
		" default: value(room = remaining) v; } u8 rest[remaining]; }",
		[("0003000000", "0"), ("0001000000", "2"),
		 ("00030000000000", "0"), ("000200000000", "2")]),
	"the last arm": ("struct s { u16 n; variant b switch (n) {"
	                 " default: value(room = remaining) v; } }",
	                 [("0000000000", "0"), ("000000000000", "2")]),
	"a run": ("struct s { u16 n; value(room = remaining) v[2]; }",
	          [("0000000000", "0"), ("00000000", "2")]),
}


@pytest.mark.skipif(not fourway.COMPLETE, reason = "needs gcc, g++ and rustc")
@pytest.mark.parametrize("what", SHAPES)
def test_the_four_languages_hand_it_alike(what: str, tmp_path: Path) -> None:
	text, cases = SHAPES[what]
	source = tmp_path / "unit.situ"
	source.write_text(HEAD + text + "\n", encoding = "ascii")
	command = fourway.build(tmp_path, source)
	assert len(command) == 4
	for message, verdict in cases:
		for name, argv in command.items():
			said = fourway.answers(argv, bytes.fromhex(message), tmp_path)
			part = said.split("-- s\n")[1].split("\n-- ")[0].splitlines()
			assert f"validate {verdict}" in part, (name, message)


@pytest.mark.skipif(COMPILER is None, reason = "needs a C compiler")
@pytest.mark.parametrize("what", SHAPES)
def test_both_walkers_hand_it_alike(what: str, tmp_path: Path) -> None:
	text, cases = SHAPES[what]
	image = _inline_image(HEAD + text)
	shape = shape_named_text(HEAD + text, "s")
	drive = _build_driver(tmp_path, image, VERDICT)
	for message, verdict in cases:
		data = bytes.fromhex(message)
		assert python_verdict(image, data, shape) == verdict, message
		assert c_verdict(tmp_path, image, data, shape, drive) == verdict, \
			message


@pytest.mark.parametrize("what, framed", [
	("the last arm", False), ("a run", False),
	("an arm of a sized variant", False)])
def test_a_prefix_has_no_remaining_to_hand(what: str, framed: bool) -> None:
	"""How far the frame reaches is what `required` is asked."""
	parsed  = parse_text(HEAD + SHAPES[what][0])
	structs = resolve(parsed, solve(parsed)).structs
	assert frameable(structs, structs["s"]) is framed
	assert frameable(structs, structs["value"])
