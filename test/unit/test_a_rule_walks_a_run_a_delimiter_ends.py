"""A rule over a run that ends at a delimiter (26.1992).

XZ's blocks follow each other until the byte that begins the index, which
says how many there were. A rule walked a counted run and a `while` run, and
a run like this one was refused: *count it, or end it by a condition*.

What each reader says is held to a model written here from the schema.
"""

from __future__ import annotations

import importlib
import random
import shutil
import sys
import zlib
from collections import Counter
from pathlib import Path
from types import ModuleType

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "test" / "unit"))

import fourway							# noqa: E402
from situc.cli import main					# noqa: E402
from situc.dissector import generate as dissector		# noqa: E402
from situc.layout import solve					# noqa: E402
from situc.parser import parse_text				# noqa: E402
from situc.resolve import resolve				# noqa: E402
from test_dissector import LUA, read_back_experts		# noqa: E402
from test_drawn_schemas_are_read_alike import _read_alike	# noqa: E402
from test_the_picolisp_reader_agrees_with_python import (	# noqa: E402
	_reads_as_python)

HEAD = "target buffer;\nendian big;\n"

ELEMENTS = {
	"sized": "struct e { u8 n; u8 d[n]; }",
	"fixed": "struct e { u8 n; u8 d; }",
}
#: How the run ends, and whether the frame may end it too.
ENDS = {
	'until "\\x00"': (b"\0", False),
	'until "\\x00\\x01"': (b"\0\1", False),
	'until "\\x00" | end': (b"\0", True),
	'before "\\x00"': (b"\0", True),
}
RULES = (
	("count", "s.k != count(s.h)"),
	("three", "any(p in s.h: p.n == 3)"),
	("above", "!all(p in s.h: p.n <= s.k)"),
	("falls", "!all(a, b in s.h: a.n <= b.n)"),
	("total", "sum(p in s.h: p.n) > 4"),
	("ones", "count(p in s.h: p.n == 1) > 1"),
	("second", "s.h[1].n == 2"),
)


def _schema(element: str, end: str) -> str:
	return f"{ELEMENTS[element]}\nstruct s {{ u8 k; e h[] {end};" \
		" u8 rest[remaining]; }\n" + "".join(
			f'when {rule} refuse {name} "{name}";\n' for name, rule in RULES)


def _broken(element: str, end: str, data: bytes) -> str | None:
	"""The first rule this message breaks, "" for none of them, and None
	where the run itself does not end as it must."""
	mark, framed = ENDS[end]
	at, held = 1, []
	while not data.startswith(mark, at):
		size = 2 if element == "fixed" else 1 + data[at] if at < len(data) \
			else 1
		if at + size > len(data):
			# With `| end` and `before` the run ends in front of what
			# the frame cuts (26.1702).
			if framed:
				break
			return None
		held.append(data[at])
		at += size
	broken = {
		"count": data[0] != len(held),
		"three": 3 in held,
		"above": any(one > data[0] for one in held),
		"total": sum(held) > 4,
		"ones": held.count(1) > 1,
		"falls": held != sorted(held),
		"second": held[1:2] == [2],
	}
	return next((name for name, _ in RULES if broken[name]), "")


def _messages() -> list[bytes]:
	rng, found = random.Random(1992), []
	for _ in range(1500):
		held = [rng.choice((1, 2, 2, 3)) for _ in range(rng.randrange(5))]
		if rng.random() < 0.5:
			held.sort()
		count = len(held) if rng.random() < 0.8 else rng.randrange(4)
		found.append(bytes([count]) + b"".join(
			bytes([one, *(rng.randrange(6) for _ in range(rng.choice((one, 1))))])
			for one in held) + rng.choice((b"\0", b"\0", b"\0\1", b""))
			+ bytes(rng.randrange(3) for _ in range(rng.randrange(3))))
	return found


def _module(text: str, where: Path, monkeypatch: pytest.MonkeyPatch
		) -> ModuleType:
	where.mkdir()
	name   = f"delimited_{zlib.crc32(text.encode()):08x}"
	schema = where / f"{name}.situ"
	schema.write_text(HEAD + text, encoding="ascii")
	assert main(["build", str(schema), "--target", "python", "--out",
	             str(where)]) == 0
	monkeypatch.syspath_prepend(str(ROOT / "runtime" / "python"))
	monkeypatch.syspath_prepend(str(where))
	return importlib.import_module(name)


@pytest.mark.parametrize("end", ENDS)
@pytest.mark.parametrize("element", ELEMENTS)
def test_the_rules_hold_what_they_say(element: str, end: str, tmp_path: Path,
		monkeypatch: pytest.MonkeyPatch) -> None:
	made = _module(_schema(element, end), tmp_path / "py", monkeypatch)
	seen: Counter[str | None] = Counter()
	for data in _messages():
		told = _broken(element, end, data)
		seen[told] += 1
		said: str | None = ""
		try:
			made.s.at(made.Message(bytearray(data)), 0, len(data)).validate()
		except made.ConstraintError as why:
			said = str(why).partition("s: ")[2] or "refused"
		except made.BoundsError:
			said = "refused"
		assert said == told if told is not None else said != "", \
			(data.hex(), told, said)
	assert all(seen[name] for name in ("", *(name for name, _ in RULES))), seen


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs all four toolchains")
@pytest.mark.parametrize("end", ENDS)
@pytest.mark.parametrize("element", ELEMENTS)
def test_six_readers_hold_them(element: str, end: str,
		tmp_path: Path) -> None:
	assert _read_alike(_schema(element, end), _messages()[:60], tmp_path) >= 60


@pytest.mark.skipif(shutil.which("pil") is None, reason="needs PicoLisp")
@pytest.mark.parametrize("element", ELEMENTS)
def test_picolisp_holds_them(element: str, tmp_path: Path) -> None:
	schema = tmp_path / "ended.situ"
	schema.write_text(HEAD + _schema(element, 'before "\\x00"'),
	                  encoding="ascii")
	assert "(de situ_s_validate" in _reads_as_python(schema, tmp_path)


@pytest.mark.skipif(LUA is None, reason="needs a Lua interpreter")
@pytest.mark.parametrize("element", ELEMENTS)
def test_the_dissector_holds_them(element: str, tmp_path: Path) -> None:
	schema = parse_text(HEAD + _schema(element, 'before "\\x00"'),
	                    path="s.situ")
	lua = tmp_path / "s.lua"
	lua.write_text(dissector(schema, resolve(schema, solve(schema)), "s"),
	               encoding="ascii")
	names, fired = {name for name, _ in RULES}, 0
	for data in _messages()[:60]:
		told = _broken(element, 'before "\\x00"', data)
		raised = {abbrev.split(".")[-1] for abbrev, _, _ in
		          read_back_experts(lua, "s", data)} & names
		assert (told in raised) if told else not raised, (data.hex(), raised)
		fired += bool(raised)
	assert fired > 20


def test_unique_asks_for_a_bound(tmp_path: Path) -> None:
	"""Every pair is compared, so a run nothing bounds is refused, as a
	`while` run is."""
	for bound, status in ((" max 40", 0), ("", 1)):
		schema = tmp_path / "keys.situ"
		schema.write_text(
			f"{HEAD}struct e {{ u8 n; u8 d; }}\nstruct s {{"
			f' e h[] until "\\x00"{bound}; }}\nwhen !unique(p in s.h: p.n)'
			' refuse twice "x";\n', encoding="ascii")
		assert main(["build", str(schema), "--target", "python", "--out",
		             str(tmp_path)]) == status
