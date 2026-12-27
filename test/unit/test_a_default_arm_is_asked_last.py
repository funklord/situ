"""`default` is every value no case names, wherever it is written (26.1771).

The arms were kept in the order they were written and each reader asked them
in it, so `default: pair v; case 1: u8 w;` took every message for a pair:
C, C++, Rust and Python refused a message whose `case 1` arm was whole, both
walkers took it, and the dissector was no Lua. A variant whose only arm is
`default` was no Lua either, an `else` with no `if` before it, and Wireshark
refuses the whole file for one.
"""

from __future__ import annotations

from pathlib import Path

import pytest

import fourway
from situc.dissector import generate
from situc.layout import solve
from situc.parser import parse_text
from situc.resolve import resolve
from test_dissector import LUA, read_back
from test_walker_c import (COMPILER, VERDICT, _build_driver, _inline_image,
                           c_verdict, python_verdict, shape_named_text)

SCHEMA = """target buffer;
endian big;
struct pair { u8 one; u8 two; }
struct first {
	u8 n;
	variant body switch (n) {
		default: pair both;
		case 1:  u8   only;
	}
	u8 rest[remaining];
}
struct alone {
	u8 n;
	variant body switch (n) {
		default: pair both;
	}
	u8 rest[remaining];
}
"""

#: A message of `first`, and `validate`'s code.
CASES = [("0102", "0"), ("0502", "1"), ("050203", "0"), ("01020304", "0")]


@pytest.mark.skipif(not fourway.COMPLETE, reason = "needs gcc, g++ and rustc")
def test_the_four_languages_ask_the_cases_first(tmp_path: Path) -> None:
	source = tmp_path / "unit.situ"
	source.write_text(SCHEMA, encoding = "ascii")
	command = fourway.build(tmp_path, source)
	assert len(command) == 4
	for message, verdict in CASES:
		for name, argv in command.items():
			said = fourway.answers(argv, bytes.fromhex(message), tmp_path)
			part = said.split("-- first\n")[1].split("\n-- ")[0].splitlines()
			assert f"validate {verdict}" in part, (name, message)


@pytest.mark.skipif(COMPILER is None, reason = "needs a C compiler")
def test_both_walkers_ask_the_cases_first(tmp_path: Path) -> None:
	image = _inline_image(SCHEMA)
	shape = shape_named_text(SCHEMA, "first")
	drive = _build_driver(tmp_path, image, VERDICT)
	for message, verdict in CASES:
		data = bytes.fromhex(message)
		assert python_verdict(image, data, shape) == verdict, message
		assert c_verdict(tmp_path, image, data, shape, drive) == verdict, \
			message


@pytest.mark.skipif(LUA is None, reason = "needs lua")
@pytest.mark.parametrize("struct, message, shown", [
	("first", "01020304", ["first.n", "first.body.only", "first.rest"]),
	("first", "05020304", ["first.n", "pair.one", "pair.two", "first.rest"]),
	("alone", "01020304", ["alone.n", "pair.one", "pair.two", "alone.rest"]),
])
def test_the_dissector_reads_the_arm(struct: str, message: str,
		shown: list[str], tmp_path: Path) -> None:
	parsed = parse_text(SCHEMA, path = "unit.situ")
	lua = tmp_path / "unit.lua"
	lua.write_text(generate(parsed, resolve(parsed, solve(parsed)), "unit"),
	               encoding = "ascii")
	rows = read_back(lua, struct, bytes.fromhex(message))[1]
	assert [row[0] for row in rows] == shown
