"""A rule of some hundred alternatives is generated and compiled (26.2083).

Each term nested the one before in parentheses, in the text a layout carries
and in C, C++ and Rust: ninety ended `situc build --target python` with a
RecursionError, 256 are more than clang reads, and mypy took twice as long for
each, which was minutes for the seventeen of example/mqtt5.
"""

from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

import pytest

import fourway
from situc.codegen.python.emit import _pythonic
from situc.diagnostics import Source
from situc.parser import Parser
from situc.unparse import expr_to_source

ROOT  = Path(__file__).resolve().parents[2]
TERMS = 300


def _schema(op: str, compared: str) -> str:
	rule = f" {op} ".join(f"s.id {compared} {3 * one}" for one in range(TERMS))
	return ("target buffer;\nendian big;\nstruct s { u16 id; }\n"
	        f"when {rule}\nrefuse foreign \"none of ours\";\n")


def _nested(text: str) -> int:
	depth = most = 0
	for one in text:
		depth += (one == "(") - (one == ")")
		most = max(most, depth)
	return most


@pytest.mark.skipif(not fourway.COMPLETE, reason="a backend is missing")
def test_every_backend_builds_and_answers(tmp_path: Path) -> None:
	schema = tmp_path / "many.situ"
	schema.write_text(_schema("||", "=="), encoding="ascii")
	where = tmp_path / "out"
	where.mkdir()
	before = sys.getrecursionlimit()
	sys.setrecursionlimit(6000)			# what the command sets
	try:
		commands = fourway.build(where, schema)
	finally:
		sys.setrecursionlimit(before)
	assert len(commands) >= 4
	for packet, refused in ((3 * (TERMS - 1), True), (4, False)):
		said = {name: [line for line in fourway.answers(
			argv, packet.to_bytes(2, "big"), where).split("\n")
			if line.startswith("validate ")] for name, argv in commands.items()}
		assert len(set(map(tuple, said.values()))) == 1, said
		assert (said["c"] != ["validate 0"]) == refused, said


@pytest.mark.skipif(shutil.which("clang") is None, reason="needs clang")
@pytest.mark.parametrize("op, compared", [("||", "=="), ("&&", "!=")])
def test_clang_reads_it(tmp_path: Path, op: str, compared: str) -> None:
	schema = tmp_path / "many.situ"
	schema.write_text(_schema(op, compared), encoding="ascii")
	for target, name in (("c", "many.c"), ("cpp", "many.hpp"),
	                     ("rust", "many.rs"), ("python", "many.py")):
		done = subprocess.run(
			[sys.executable, "-m", "situc", "build", str(schema), "--target",
			 target, "--out", str(tmp_path)],
			capture_output=True, text=True, cwd=ROOT)
		assert done.returncode == 0, done.stderr[-500:]
		assert _nested((tmp_path / name).read_text()) < 20, name
	done = subprocess.run(
		["clang", "-std=c11", "-Wall", "-Wextra", "-Werror", "-fsyntax-only",
		 f"-I{ROOT / 'runtime' / 'c'}", str(tmp_path / "many.c")],
		capture_output=True, text=True)
	assert done.returncode == 0, done.stderr[-500:]


@pytest.mark.parametrize("text, flat", [
	("a == 1 && b == 2 && c == 3", "(a == 1) && (b == 2) && (c == 3)"),
	("a || b || c && d && e", "a || b || (c && d && e)"),
	("a && (b && c)", "a && (b && c)"),
	("(a || b) && c", "(a || b) && c"),
	("a - b - c", "(a - b) - c"),
	("a | b ^ c & d << e + f * g", "a | (b ^ (c & (d << (e + (f * g)))))"),
	("a == b < c << d", "a == (b < (c << d))"),
	("a * b + c << d < e == f", "((((a * b) + c) << d) < e) == f"),
])
def test_only_a_chain_of_one_is_flat(text: str, flat: str) -> None:
	"""Any other operator keeps its parentheses, the hosts' tables differing."""
	parser = Parser(Source("<expression>", text))
	assert expr_to_source(parser.parse_expr(), explicit=True) == flat
	assert _pythonic("(a || b) && c") == "(a or b) and c"


def test_one_past_what_is_followed_is_refused(tmp_path: Path) -> None:
	schema = tmp_path / "deep.situ"
	schema.write_text("target buffer;\nstruct s { u8 n; u8 b["
	                  + "(" * 5000 + "n" + ")" * 5000 + "]; }\n",
	                  encoding="ascii")
	done = subprocess.run(
		[sys.executable, "-m", "situc", "map", str(schema)],
		capture_output=True, text=True, cwd=ROOT)
	assert done.returncode == 1, done.stdout
	assert "nests deeper" in done.stderr and "Traceback" not in done.stderr
