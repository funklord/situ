"""A rule asking `size(member)` is checked by the dissector (26.1622).

The dissector knew `size(s)`, the struct's own extent, and no member's: a
rule comparing a list's length field with the bytes of the list -- TLS's
`supported_groups`, fuzznet's one-character names -- was written out as a
comment. The body now measures a member a rule sizes as its cursor's move
across it.

Drawn structs hold members of every kind a cursor passes -- a scalar, a
fixed array, a delimited run, a counted run of bytes and of structs, a
struct of its own length, a run to the end -- in a random order, with
rules over their sizes. Each message the generated Python reader accepts
is handed to the dissector and to the walker, and the rules each says
hold are the same; Python's are the walker's too.

And `count(run)` of elements of more bytes than a number, which ask each element `1`
and read no field of it: the dissector took that as a body it could not
read (26.1623), and ICMPv6's `no_server` was a comment.
"""
from __future__ import annotations

import importlib.util
import inspect
import random
import subprocess
import sys
import tempfile
from pathlib import Path
from types import ModuleType

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "runtime" / "python"))
sys.path.insert(0, str(ROOT / "test" / "unit"))

from situc import pack as packer				# noqa: E402
from situc.diagnostics import SituError				# noqa: E402
from situc.dissector import generate				# noqa: E402
from situc.layout import solve					# noqa: E402
from situc.parser import parse_text				# noqa: E402
from situc.resolve import resolve				# noqa: E402
from test_dissector import LUA, read_back_experts		# noqa: E402
from walker import report					# noqa: E402
from walker.image import load					# noqa: E402
from walker.walk import acquire					# noqa: E402

MEMBERS = {
	"fixed":   "u16 fixed;",
	"arr":     "u8 arr[3];",
	"text":    'u8 text[] until "\\0" max 6;',
	"counted": "u8 counted[n];",
	"pairs":   "pair pairs[k];",
	"inner":   "inner inner;",
}
HEAD = """target buffer;
endian big;
struct pair { u8 x; u8 y; }
struct inner { u8 len [max = 4]; u8 body[len]; }
struct word { u8 bytes[9]; }
"""
SCHEMAS = 40
MESSAGES = 25


def _drawn(rng: random.Random) -> tuple[str, int]:
	order = rng.sample(list(MEMBERS), rng.randint(2, len(MEMBERS)))
	tail  = rng.choice([None, "u16 rest[remaining];", "u8 rest[remaining];",
	                    "word rest[remaining];"])
	names = order + (["rest"] if tail else [])
	rules = []
	for _ in range(8):
		other = rng.choice([str(rng.randint(0, 8)), "s.n", "s.k * 2",
		                    f"size(s.{rng.choice(names)})"])
		asked = (f"size(s.{rng.choice(names)})"
		         if tail is None or "word" not in tail or rng.random() < 0.6
		         else "count(s.rest)")
		rules.append(f"{asked} {rng.choice(['==', '!=', '<', '>='])} {other}")
	body = ["u8 n [max = 5];", "u8 k [max = 3];",
	        *(MEMBERS[name] for name in order), *([tail] if tail else [])]
	held  = HEAD + "struct s {\n" + "".join(f"\t{one}\n" for one in body) + "}\n"
	rules = [rule for rule in rules if _may_hold(held, rule)]
	return (held + "".join(f'when {rule} warn r{at} "r{at}";\n'
	                       for at, rule in enumerate(rules)),
	        len(rules))


def _may_hold(held: str, rule: str) -> bool:
	"""One no message can meet is refused (26.1974), and a draw makes some."""
	schema = parse_text(f'{held}when {rule} warn r "r";\n')
	try:
		resolve(schema, solve(schema))
	except SituError as refused:
		assert "one answer for every message" in str(refused), rule
		return False
	return True


def _python(text: str, where: Path) -> ModuleType:
	(where / "s.situ").write_text(text, encoding="ascii")
	subprocess.run([sys.executable, str(ROOT / "bin" / "situc"), "build",
	                str(where / "s.situ"), "--target", "python",
	                "--out", str(where)], check=True, capture_output=True)
	spec = importlib.util.spec_from_file_location(f"sized_{where.name}",
	                                              where / "s.py")
	assert spec is not None and spec.loader is not None
	module = importlib.util.module_from_spec(spec)
	spec.loader.exec_module(module)
	return module


@pytest.mark.skipif(LUA is None, reason="no Lua")
def test_a_members_size_is_read_as_the_walker_reads_it() -> None:
	import situ_runtime					# type: ignore[import-not-found]

	rng = random.Random(261622)
	compared = held = 0
	for _ in range(SCHEMAS):
		text, count = _drawn(rng)
		parsed   = parse_text(text)
		resolved = resolve(parsed, solve(parsed))
		lua_text = generate(parsed, resolved, "s")
		# Every rule is checked: a declined one would be a comment.
		emitted = {f"r{at}" for at in range(count)
		           if f"s_e.r{at})" in lua_text}
		assert len(emitted) == count, text
		image = load(packer.pack(parsed, resolved, metadata=True)[0])
		index = next(at for at in range(len(image.structs))
		             if image.struct_name(at) == "s")
		with tempfile.TemporaryDirectory() as where:
			module = _python(text, Path(where))
			lua = Path(where) / "s.lua"
			lua.write_text(lua_text, encoding="ascii")
			for _ in range(MESSAGES):
				data = bytes([rng.randint(0, 5), rng.randint(0, 3)]) + bytes(
					rng.choice([0, 1, 2, 3, 0x41])
					for _ in range(rng.randint(0, 24)))
				try:
					# A frame's length where the reader takes one.
					message = situ_runtime.Message(bytearray(data))
					view = (module.s.at(message, 0, len(data))
					        if len(inspect.signature(module.s.at).parameters)
					        > 2 else module.s.at(message, 0))
					view.validate()
				except situ_runtime.SituError:
					continue		# refused: no reader says more
				python = {f"r{at}" for at in view.messages()}
				walked = {name for _, name, _ in report.messages(
					image, acquire(image, data, index), index)}
				said = {abbrev.split(".", 1)[1] for abbrev, _, _
				        in read_back_experts(lua, "s", data)
				        if abbrev.startswith("s.")}
				assert python == walked, (text, data.hex())
				assert said == walked, (text, data.hex(), said, walked)
				compared += 1
				held += bool(walked)
	# Enough accepted, and enough with a rule holding, to be a differential.
	assert compared > SCHEMAS * MESSAGES / 4, compared
	assert held > compared / 2, held
