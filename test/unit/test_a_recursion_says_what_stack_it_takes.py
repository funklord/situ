"""A recursion bounded in levels, answered for in stack (26.1585).

0054 has an author state "a stack to budget" as a number of levels, and
nothing said what a level is. A `[limit]` of 65535 overflowed C's 8 MB stack
on a message inside it, and Python raised `RecursionError`, no `SituError`,
before a thousand levels. The build says the stack now, and Python answers
`DepthError` where it follows no further.
"""
from __future__ import annotations

import importlib.util
import re
import resource
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

import fourway
from every_schema import SCHEMAS, load_schema
from situc import traverse
from situc.layout import solve
from situc.resolve import resolve

ROOT = Path(__file__).resolve().parents[2]
GCC  = shutil.which("gcc")

LIST = """target buffer;
endian big;
struct nothing {{ }}
struct node [limit = {limit}] {{
	u8 more;
	variant rest switch (more) {{ case 0: nothing end; default: node next; }}
}}
struct file {{ node first; u8 tail[remaining]; }}
"""

#: Two structs a turn, and a last member handed what is left, as a class
#: file's constant pool counts its slots.
SLOTS = """target buffer;
endian big;
struct nothing {{ }}
struct pool [limit = {limit}] {{
	parameter u16 left [stream];
	variant rest switch (left) {{ case 0: nothing end; default: slot(left = left) more; }}
}}
struct slot [limit = {limit}] {{
	parameter u16 left [stream];
	u8 tag;
	pool(left = max(left - 1 - (tag == 5), 0)) next;
}}
struct file {{ u16 count; pool(left = count) constants; u8 tail[remaining]; }}
"""


def _build(tmp_path: Path, target: str, schema: Path) -> str:
	done = subprocess.run([sys.executable, str(ROOT / "bin" / "situc"), "build",
	                       "--target", target, str(schema), "--out",
	                       str(tmp_path)], capture_output=True, text=True,
	                      timeout=300)
	assert done.returncode == 0, done.stderr
	return done.stderr


def _recursive() -> "list[Path]":
	found = []
	for path in SCHEMAS:
		if re.search(r"\[(depth|limit) =", path.read_text(encoding="utf-8")):
			parsed = load_schema(path)
			structs = resolve(parsed, solve(parsed)).structs
			if any(traverse.is_recursive(structs, name) for name in structs):
				found.append(path)
	return found


@pytest.mark.skipif(GCC is None, reason="needs gcc's -fstack-usage")
@pytest.mark.parametrize("optimise", ["-Os", "-O2"])
def test_no_frame_is_past_the_bytes_a_level_is_said_to_take(tmp_path: Path,
		optimise: str) -> None:
	schemas = _recursive()
	assert len(schemas) >= 4
	for text in (LIST, SLOTS):
		made = tmp_path / f"shape{len(schemas)}.situ"
		made.write_text(text.format(limit=100), encoding="ascii")
		schemas.append(made)
	seen = 0
	for schema in schemas:
		_build(tmp_path, "c", schema)
		subprocess.run([GCC or "gcc", "-std=c11", optimise, "-fstack-usage",
		                f"-I{ROOT / 'runtime' / 'c'}", "-c",
		                f"{schema.stem}.c", "-o", "unit.o"], cwd=tmp_path,
		               check=True, capture_output=True, timeout=300)
		usage = next(one for one in (tmp_path / "unit.su",
		                             tmp_path / f"{schema.stem}.su")
		             if one.exists())
		parsed    = load_schema(schema)
		structs   = resolve(parsed, solve(parsed)).structs
		recursive = [name for name in structs
		             if traverse.is_recursive(structs, name)]
		for line in usage.read_text().splitlines():
			where, size, _ = line.split("\t")
			function = where.rsplit(":", 1)[1]
			if any(function.startswith(f"situ_{name}_") for name in recursive):
				seen += 1
				assert int(size) <= traverse.STACK_PER_LEVEL, (schema, line)
		usage.unlink()
	assert seen > 50, seen


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs all four toolchains")
@pytest.mark.parametrize("text, message, levels", [
	(LIST,  b"\x01" * 3999 + b"\x00", 4000),
	(SLOTS, (1999).to_bytes(2, "big") + b"\x01" * 1999, 3999),
])
def test_the_compiled_readers_stay_inside_what_is_said(tmp_path: Path,
		text: str, message: bytes, levels: int) -> None:
	"""A message at its bound, read on the stack the build says and what a
	driver has of its own beside it."""
	path = tmp_path / "unit.situ"
	path.write_text(text.format(limit=4000), encoding="ascii")
	command = fourway.build(tmp_path, path)
	room = levels * traverse.STACK_PER_LEVEL + (512 << 10)
	for one in ("c", "cpp", "rust"):
		done = subprocess.run(
			[*command[one], message.hex()], capture_output=True, text=True,
			cwd=tmp_path, timeout=120, preexec_fn=lambda: resource.setrlimit(
				resource.RLIMIT_STACK, (room, resource.RLIM_INFINITY)))
		assert done.returncode == 0, (one, done.returncode, done.stderr[-300:])
		said = done.stdout.split("-- file\n")[1].split("\n-- ")[0]
		assert "validate 0" in said.splitlines(), (one, said[-300:])


@pytest.mark.parametrize("target", ["c", "cpp", "rust", "python"])
@pytest.mark.parametrize("limit", [64, 65535])
def test_the_build_says_the_stack_where_it_is_much(tmp_path: Path,
		target: str, limit: int) -> None:
	path = tmp_path / "unit.situ"
	path.write_text(SLOTS.format(limit=limit), encoding="ascii")
	said = _build(tmp_path, target, path)
	assert ("`slot`, `pool`: followed 65535 levels deep" in said
	        and "32767 KiB" in said) \
		== (limit == 65535 and target != "python"), said


@pytest.fixture(scope="module")
def unit(tmp_path_factory: pytest.TempPathFactory) -> Any:
	where = tmp_path_factory.mktemp("deep")
	path  = where / "unit.situ"
	path.write_text(LIST.format(limit=65535), encoding="ascii")
	_build(where, "python", path)
	sys.path.insert(0, str(ROOT / "runtime" / "python"))
	spec = importlib.util.spec_from_file_location("deep_generated",
	                                              where / "unit.py")
	assert spec is not None and spec.loader is not None
	module = importlib.util.module_from_spec(spec)
	spec.loader.exec_module(module)
	return module


@pytest.mark.parametrize("ask", [
	lambda module, data: _file(module, data).validate(),
	lambda module, data: _file(module, data).first,
	lambda module, data: _file(module, data).tail,
	lambda module, data: module.node.required(data),
	lambda module, data: _node(module, data).validate(),
	lambda module, data: _node(module, data).nesting,
	lambda module, data: _node(module, data).rest_next,
], ids=["validate", "member", "behind", "frame_node",
        "validate_node", "nesting", "next"])
def test_python_says_depth_where_it_follows_no_further(unit: Any,
		ask: Any) -> None:
	"""However the recursion is entered, and for any depth past its frames."""
	ask(unit, b"\x01" * 50 + b"\x00")
	for depth in (sys.getrecursionlimit() + 5, 20000):
		with pytest.raises(unit.DepthError):
			ask(unit, b"\x01" * depth + b"\x00")


def _file(module: Any, data: bytes) -> Any:
	return module.file.at(module.Message(bytearray(data)), 0, len(data))


def _node(module: Any, data: bytes) -> Any:
	return module.node.at(module.Message(bytearray(data)), 0, len(data))
