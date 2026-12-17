"""A getter walks to its member once, and `validate` fits a run once
(26.1211, 26.1528).

Python's rewrite that holds a repeated measure looked for a word boundary
after `self._walked()`, where a `)` has none, so it had never held one: each
read behind a member of varying length walked the record twice. And a counted
run the message places was asked whether the frame holds it twice in a row, in
Python and C++. Each is right by every comparison of answers, so this counts.
"""
from __future__ import annotations

import sys
from pathlib import Path
from types import ModuleType
from typing import Any

from situc.codegen.cpp import emit as cpp_emit
from situc.codegen.python import emit as python_emit
from situc.codegen.python.offset_once import rewrite
from situc.layout import solve
from situc.parser import parse_text
from situc.resolve import resolve

ROOT = Path(__file__).resolve().parents[2]

SCHEMA = """target buffer;
endian big;
struct one { u8 n [max = 9]; u8 v[n]; }
struct log {
	u8  user_len; u8 user[user_len];
	one held;
	u8  count [max = 3]; one causes[count];
	u8  more;     one others[more];
	u16 text_len [max = 9]; u8 text[text_len];
}
"""

HELD = b"\2ab" + b"\1c" + b"\2" + b"\1d\2ef" + b"\1" + b"\1g" + b"\0\3xyz"


def _module(text: str) -> ModuleType:
	sys.path.insert(0, str(ROOT / "runtime" / "python"))
	made = ModuleType("walked_once")
	exec(compile(text, "walked_once.py", "exec"), made.__dict__)
	return made


def test_python_walks_once_for_a_read_and_fits_a_run_once() -> None:
	parsed = parse_text(SCHEMA)
	text   = python_emit.generate(parsed, resolve(parsed, solve(parsed)),
	                              "log").module
	module: Any = _module(text)
	view = module.log.at(module.Message(bytearray(HELD)), 0, len(HELD))
	counts: dict[str, int] = {}

	def counted(name: str) -> None:
		real = getattr(module.log, name)

		def ask(self: object, *args: object) -> object:
			counts[name] = counts.get(name, 0) + 1
			return real(self, *args)

		setattr(module.log, name, ask)

	for name in ("_walked", "causes_fits", "others_fits"):
		counted(name)
	assert view.text_len == 3 and counts == {"_walked": 1}
	counts.clear()
	view.validate()
	assert counts["causes_fits"] == 1 and counts["others_fits"] == 1, counts
	assert bytes(view.text) == b"xyz"


def test_cpp_fits_a_run_once() -> None:
	parsed = parse_text(SCHEMA)
	text   = "\n".join(cpp_emit.generate(
		parsed, resolve(parsed, solve(parsed)), "log").files().values())
	for name in ("causes", "others"):
		assert text.count(f"if (!{name}_fits()) {{") == 1, name


def test_what_is_taken_out_is_the_repeat_and_its_comment() -> None:
	"""Two different runs keep a check each, and the line before a repeat
	that has no comment over it stays."""
	body = ["\tdef f(self) -> None:", "\t\t# a", "\t\tif not self.a_fits():",
	        "\t\t\traise X", "\t\tx = 1", "\t\tif not self.a_fits():",
	        "\t\t\traise X", "\t\t# b", "\t\tif not self.b_fits():",
	        "\t\t\traise X", "\t\t# again", "\t\tif not self.b_fits():",
	        "\t\t\traise X", "\t\ty = 2"]
	assert rewrite("\n".join(body)).split("\n") == [
		*body[:5], *body[7:10], body[-1]]
