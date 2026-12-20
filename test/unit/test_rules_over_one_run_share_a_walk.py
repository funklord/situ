"""The rules over one run are asked in one walk of it (26.1570).

Each used to walk the run by itself, so MQTT 5 walked a CONNACK's properties
nineteen times to validate them. What has to hold is that nothing a message is
told changed: here every kind of rule stands over one run, over elements whose
members are named as the walk's own variables are, and the answers are held to
those of the same rule stated alone, which walks by itself, and to both
walkers, which still ask each rule apart.
"""
from __future__ import annotations

import random
from pathlib import Path

import pytest

import fourway
from every_schema import ROOT, load_schema
from situc.layout import solve
from situc.resolve import resolve
from test_a_generated_inflate import _module, _situc
from test_walker_c import COMPILER, VERDICT, _build_driver, c_verdict, image_for, python_verdict

HEAD = """target buffer;
endian big;
struct pair { u8 hits; u8 n; }
struct item {
	u8 stage;
	u8 present;
	variant body switch (present) {
		case 1:  pair pair;
		case 2:  u8   hits;
		default: error;
	}
}
struct file { u8 total; item items[remaining]; }
"""

#: name -> the rule, each true of some messages and false of others.
RULES = {
	"none": "any(i in file.items: i.stage == 0)",
	"all": "all(i in file.items: i.stage < file.total) && file.total > 6",
	"count": "count(i in file.items: i.present == 2) > 2",
	"order": "after(i in file.items: i.stage == 1, i.stage == 2)",
	"chain": """after(i in file.items: i.stage == 3, i.present == 1,
	i.stage == 3)""",
	"first": "file.items[0].stage == 4",
	"second": "file.items[1].present == 2 && file.total == 3",
	"arm": "any(i in file.items: i.body.pair.hits > i.body.pair.n)",
	"of_first": """any(i in file.items: i.stage == 2
	&& file.items[0].body.pair.hits == 7)""",
	"of_second": "count(i in file.items: file.items[1].stage == i.stage) == 2",
}
#: Those that only warn, which `validate` does not ask.
WARNED = ("count", "order", "arm", "second")


def _schema(path: Path, names: "tuple[str, ...]") -> Path:
	path.write_text(HEAD + "".join(
		f"when {RULES[one]}\n\t{'warn' if one in WARNED else 'refuse'} "
		f'{one}_rule "{one}";\n' for one in names), encoding="ascii")
	return path


def _messages() -> "list[bytes]":
	draw  = random.Random(1570)
	found = [b"\0", b"\7"]
	for _ in range(400):
		items = b""
		for _ in range(draw.randrange(6)):
			kind = draw.choice((1, 1, 2))
			items += bytes([draw.randrange(5), kind,
			                draw.choice((0, 3, 7))]) \
				+ (bytes([draw.choice((0, 5))]) if kind == 1 else b"")
		found.append(bytes([draw.choice((3, 7))]) + items)
	return found


def test_each_rule_answers_as_it_does_alone(tmp_path: Path) -> None:
	names = tuple(RULES)
	_situc(tmp_path, "build", "--target", "python",
	       str(_schema(tmp_path / "shared.situ", names)))
	shared = _module(tmp_path / "shared.py")
	text   = (tmp_path / "shared.py").read_text(encoding="utf-8")
	assert text.count("run walked once for them all") == 2
	alone = {}
	for name in names:
		_situc(tmp_path, "build", "--target", "python",
		       str(_schema(tmp_path / f"{name}.situ", (name,))))
		alone[name] = _module(tmp_path / f"{name}.py")
	held: dict[str, set[bool]] = {name: set() for name in names}
	for data in _messages():
		def view(module: object) -> object:
			return module.file.at(  # type: ignore[attr-defined]
				module.Message(bytearray(data)),  # type: ignore[attr-defined]
				0, len(data))
		said = view(shared).messages()  # type: ignore[attr-defined]
		want = [at for at, name in enumerate(names)
		        if view(alone[name]).messages()]  # type: ignore[attr-defined]
		assert said == want, data.hex()
		for at, name in enumerate(names):
			held[name].add(at in said)
	assert all(one == {True, False} for one in held.values()), held


@pytest.mark.skipif(not fourway.COMPLETE or COMPILER is None,
                    reason="needs all four toolchains")
def test_six_readers_agree_on_a_shared_walk(tmp_path: Path) -> None:
	path    = _schema(tmp_path / "unit.situ", tuple(RULES))
	parsed  = load_schema(path)
	shape   = list(resolve(parsed, solve(parsed)).structs).index("file")
	blob    = image_for(path)
	drive = _build_driver(tmp_path, blob, VERDICT)
	command = fourway.build(tmp_path, path)
	seen    = set()
	for data in _messages()[:60]:
		want = python_verdict(blob, data, shape)
		seen.add(want)
		assert c_verdict(tmp_path, blob, data, shape, drive) == want, data.hex()
		said = {}
		for one, argv in command.items():
			said[one] = fourway.answers(argv, data, tmp_path) \
				.split("-- file\n")[1].split("\n-- ")[0]
			assert f"validate {want}" in said[one].splitlines(), \
				(one, data.hex())
		assert len(set(said.values())) == 1, data.hex()
	assert seen == {"0", "2"}


@pytest.mark.parametrize("target, name, loop", [
	("c", "mqtt5.c", "while (n < total"), ("rust", "mqtt5.rs", "while n < total"),
	("cpp", "mqtt5.hpp", "while (n < total"),
	("python", "mqtt5.py", "while n < total"),
])
def test_mqtt_walks_a_list_once(tmp_path: Path, target: str, name: str,
		loop: str) -> None:
	"""Nineteen rules over a CONNACK's properties were nineteen loops."""
	_situc(tmp_path, "build", "--target", target,
	       str(ROOT / "example" / "mqtt5" / "mqtt5.situ"))
	text  = (tmp_path / name).read_text(encoding="utf-8")
	loops = text.count(loop)
	assert 0 < loops <= 12, loops
