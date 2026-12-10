"""What a caller of generated code can see: its declarations and its answers.

For `test/unit/test_what_1_0_promised_still_holds.py` and `record.py` beside
this (26.1409). Text in, sets of text out, and nothing of the compiler: the
release's output and today's have to be read by the same hand, and the
compiler is what is under test.

Run as a program it reads messages through one generated Python module:

    surface.py DIRECTORY MODULE CASES.json     -> answers, as JSON

in a process of its own, since two releases' modules and runtimes have the
same names.
"""

from __future__ import annotations

import ast
import enum
import inspect
import json
import re
import sys
from collections.abc import Iterable
from pathlib import Path

#: A comment, or a string or character whose braces are not the code's. A
#: Rust lifetime is an apostrophe with no second one.
_NOT_CODE = re.compile(r"/\*.*?\*/|//[^\n]*|\"(?:\\.|[^\"\\])*\""
                       r"|'(?:\\[^']+|[^'\\])'", re.S)
_OPENS = re.compile(r"\b(?:class|namespace|impl(?:<[^>]*>)?|mod|trait"
                    r"|extern)\b(?:[^;(]*)$")
_HOLDS = re.compile(r"\b(?:enum|struct|union)\b[^;()]*$")


def _without_comments(text: str) -> str:
	return _NOT_CODE.sub(
		lambda found: '""' if found.group(0)[0] == '"'
		else "0" if found.group(0)[0] == "'" else " ", text)


def _squeezed(text: str) -> str:
	text = re.sub(r"\s+", " ", text).strip()
	return re.sub(r" ?([(),&*<>]) ?", r"\1", text)


def _closing(text: str, at: int) -> int:
	"""Where the brace opened at `at` is closed."""
	depth = 0
	for place in range(at, len(text)):
		if text[place] == "{":
			depth += 1
		elif text[place] == "}":
			depth -= 1
			if depth == 0:
				return place
	raise ValueError("an unclosed brace")


def _listed(text: str) -> list[str]:
	"""An enum's members, or a Rust struct's, at the commas between them."""
	out, depth, begin = [], 0, 0
	for at, one in enumerate(text):
		depth += (one in "([{<") - (one in ")]}>")
		if one == "," and depth == 0:
			out.append(text[begin:at])
			begin = at + 1
	return [_squeezed(one) for one in (*out, text[begin:]) if one.strip()]


def _declared(text: str, scope: str, found: set[str]) -> None:
	"""Every declaration of a C, C++ or Rust scope, a body's contents left
	out and a class's, a namespace's or an `impl`'s gone into."""
	hidden = False
	begin  = at = 0
	while at < len(text):
		if text[at] not in ";{}":
			at += 1
			continue
		head = text[begin:at]
		for access in re.findall(r"\b(public|private|protected)\s*:(?!:)", head):
			hidden = access != "public"
		head = _squeezed(re.sub(r"\b(?:public|private|protected)\s*:(?!:)", " ",
		                        head))
		if text[at] == "{":
			end = _closing(text, at)
			if _OPENS.search(head) and "enum" not in head:
				name = re.sub(r"\bfinal\b|:(?!:).*$", "", head).strip() \
					if head.startswith("class") else head
				_declared(text[at + 1:end], f"{scope}{name} / ", found)
			elif not hidden and head and _HOLDS.search(head) \
					and "(" not in head:
				# Member by member: one more is a longer copy and not a name
				# taken away. `typedef struct { ... } name;` says its own last.
				if head.startswith("typedef"):
					until = text.index(";", end)
					head  = f"{head} {text[end + 1:until].strip()}"
				found.add(f"{scope}{head}")
				if "enum" in head or head.startswith("pub "):
					found.update(f"{scope}{head} . {one}"
					             for one in _listed(text[at + 1:end]))
				else:
					_declared(text[at + 1:end], f"{scope}{head} . ", found)
				if head.startswith("typedef"):
					end = until
			elif not hidden and head:
				found.add(f"{scope}{head}")
			at = begin = end + 1
			continue
		if not hidden and head:
			found.add(f"{scope}{head}")
		at += 1
		begin = at


def _macros(text: str) -> set[str]:
	return {"#define " + _squeezed(found.group(1)) for found in re.finditer(
		r"^#define ((?:[^\n\\]|\\\n)+)$", text, re.M)}


def declarations(target: str, text: str) -> set[str]:
	"""What the generated file declares to whoever includes or imports it."""
	if target == "python":
		return _python(text)
	plain = _without_comments(text)
	found = _macros(plain) if target in ("c", "cpp") else set()
	code  = re.sub(r"^#(?:[^\n\\]|\\\n|\\)*$", "", plain, flags=re.M)
	if target == "rust":
		code = re.sub(r"#!?\[(?:[^\[\]]|\[[^\]]*\])*\]", " ", code)
	every: set[str] = set()
	_declared(code, "", every)
	if target == "rust":
		return {one for one in every if re.search(r"(?:^| / )pub\b", one)}
	if target == "cpp":
		# Defined out of its class, where it is declared already.
		every = {one for one in every
		         if not re.search(r"\binline\b.*\w::~?\w+\(", one)}
	return found | every


def _python(text: str) -> set[str]:
	found: set[str] = set()

	def go(body: list[ast.stmt], scope: str) -> None:
		for node in body:
			if isinstance(node, ast.ClassDef):
				if not node.name.startswith("_"):
					bases = ", ".join(map(ast.unparse, node.bases))
					found.add(f"{scope}class {node.name}({bases})")
					go(node.body, f"{scope}{node.name}.")
			elif isinstance(node, ast.FunctionDef):
				if node.name.startswith("_") and node.name not in (
						"__init__", "__iter__", "__len__", "__getitem__"):
					continue
				marks = "".join(f"@{ast.unparse(one)} "
				                for one in node.decorator_list)
				returns = "" if node.returns is None \
					else f" -> {ast.unparse(node.returns)}"
				found.add(f"{scope}{marks}{node.name}"
				          f"({ast.unparse(node.args)}){returns}")
			elif isinstance(node, (ast.Assign, ast.AnnAssign)):
				target = node.targets[0] if isinstance(node, ast.Assign) \
					else node.target
				if isinstance(target, ast.Name) \
						and not target.id.startswith("_") \
						and node.value is not None:
					found.add(f"{scope}{target.id} = {ast.unparse(node.value)}")

	go(ast.parse(text).body, "")
	return found


SUFFIXES = {"c": "h", "cpp": "hpp", "rust": "rs", "python": "py"}

# -- answers --------------------------------------------------------------

#: How deep a view is followed, and how many elements of a run.
DEPTH, ELEMENTS = 4, 6


def _answer(value: object, view: type, depth: int) -> object:
	if isinstance(value, view):
		return _reading(value, view, depth + 1) if depth < DEPTH else "..."
	if isinstance(value, (bytes, bytearray, memoryview)):
		return "0x" + bytes(value).hex()
	if isinstance(value, enum.Enum):
		return [type(value).__name__, value.name, value.value]
	if isinstance(value, bool) or value is None or isinstance(value, str):
		return value
	if isinstance(value, (int, float)):
		return repr(value)
	if isinstance(value, (list, tuple)):
		return [_answer(one, view, depth) for one in value[:ELEMENTS]] \
			+ [len(value)]
	if isinstance(value, Iterable):
		held = []
		for one in value:
			held.append(_answer(one, view, depth))
			if len(held) == ELEMENTS:
				break
		return held
	return type(value).__name__


def _reading(read: object, view: type, depth: int = 0) -> dict[str, object]:
	"""Everything the view answers without being asked for an argument but
	an index, refusals by the name of what was raised."""
	found: dict[str, object] = {}

	def ask(name: str, call: object) -> bool:
		try:
			found[name] = _answer(call(), view, depth)	# type: ignore[operator]
		except Exception as refused:				# noqa: BLE001
			found[name] = f"! {type(refused).__name__}"
			return False
		return True

	names: dict[str, object] = {}
	for kind in type(read).__mro__:
		if kind is view:
			break
		for name, held in vars(kind).items():
			names.setdefault(name, held)
	for name, held in sorted(names.items()):
		if name.startswith("_") or "finalize" in name:
			continue
		if isinstance(held, property):
			ask(name, lambda: getattr(read, name))
		elif inspect.isfunction(held):
			wants = [one for one in list(
				inspect.signature(held).parameters.values())[1:]
				if one.default is one.empty]
			if not wants:
				ask(f"{name}()", getattr(read, name))
			elif [one.name for one in wants] in (["index"], ["i"]):
				for index in range(ELEMENTS):
					if not ask(f"{name}({index})",
					           lambda: getattr(read, name)(index)):
						break
	return found


def answers(module: object, view: type, message: type,
		cases: list[list[str]]) -> dict[str, object]:
	"""By case, what every accessor says of those bytes."""
	out: dict[str, object] = {}
	for name, struct, data in cases:
		held = getattr(module, struct, None)
		if held is None:
			out[name] = "no such struct"
			continue
		raw   = bytes.fromhex(data)
		wants = inspect.signature(held.at).parameters
		if set(wants) - {"msg", "offset", "length"}:
			out[name] = "takes arguments"
			continue
		try:
			read = held.at(message(bytearray(raw)), 0,
			               *([len(raw)] if "length" in wants else []))
		except Exception as refused:				# noqa: BLE001
			out[name] = f"! {type(refused).__name__}"
			continue
		out[name] = _reading(read, view)
	return out


def build(root: Path, schema: Path, out: Path,
		calls: dict[str, int] | None = None) -> dict[str, set[str]]:
	"""The declarations of everything `root`'s situc writes for a schema, by
	language, with its copy and its builders. Into `calls`, where one is
	given, how many function calls each language's build took."""
	import subprocess
	found: dict[str, set[str]] = {}
	for target, suffix in SUFFIXES.items():
		where = out / target
		where.mkdir(parents=True, exist_ok=True)
		ran = [str(root / "bin/situc")] if calls is None else [
			str(Path(__file__).resolve()), "--count", str(root)]
		done = subprocess.run(
			[sys.executable, *ran, "build", str(schema), "--target", target,
			 "--layer", "edit", "--out", str(where)], cwd=root, check=True,
			capture_output=True, text=True, timeout=900)
		if calls is not None:
			calls[target] = int(done.stdout.split()[-1])
		found[target] = set().union(*(
			declarations(target, one.read_text(encoding="utf-8"))
			for one in sorted(where.glob(f"*.{suffix}"))))
	return found


def read(runtime: Path, module: Path,
		cases: list[list[str]]) -> dict[str, object]:
	"""`answers` of a generated module, in a process of its own."""
	import subprocess
	import tempfile
	with tempfile.NamedTemporaryFile("w", suffix=".json") as held:
		json.dump(cases, held)
		held.flush()
		done = subprocess.run(
			[sys.executable, str(Path(__file__).resolve()),
			 str(module.parent), module.stem, held.name],
			capture_output=True, text=True, timeout=300,
			env={"SITU_RUNTIME": str(runtime), "PATH": "/usr/bin:/bin"})
	if done.returncode:
		raise RuntimeError(f"{module}: {done.stderr}")
	answered: dict[str, object] = json.loads(done.stdout)
	return answered


def counted(root: str, asked: list[str]) -> int:
	"""How many calls one `situc` command makes: what it costs, and the same
	on a loaded machine as on an idle one."""
	import cProfile
	import pstats
	sys.path.insert(0, root)
	from situc.cli import main as situc

	profile = cProfile.Profile()
	profile.enable()
	status = situc(asked)
	profile.disable()
	print(pstats.Stats(profile).total_calls)	# type: ignore[attr-defined]
	return status


def main() -> int:
	if sys.argv[1] == "--count":
		return counted(sys.argv[2], sys.argv[3:])
	where, name, cases = sys.argv[1:4]
	# First: a module called `json` or `register` is a schema's as well.
	import importlib.util
	import os
	sys.path.insert(1, os.environ["SITU_RUNTIME"])
	runtime = __import__("situ_runtime")
	spec = importlib.util.spec_from_file_location(
		f"generated_{name}", Path(where) / f"{name}.py")
	assert spec is not None and spec.loader is not None
	module = importlib.util.module_from_spec(spec)
	sys.modules[spec.name] = module
	spec.loader.exec_module(module)
	json.dump(answers(module, runtime.View, runtime.Message,
	                  json.loads(Path(cases).read_text())), sys.stdout)
	return 0


if __name__ == "__main__":
	sys.exit(main())
