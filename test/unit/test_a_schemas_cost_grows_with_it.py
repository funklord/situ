"""Twice the schema is not four times the work, nor one level more twice it
(26.1410).

The corpus is too small to show a question asked once per path or once per
pair: every schema in it built in seconds while `gen-checks` of seventeen
structs, each holding the last, asked 131071 times whether zeros are a
message. Counted in calls, so that a loaded machine says the same.
"""

from __future__ import annotations

import random
import subprocess
import sys
from pathlib import Path

import pytest

from situc import traverse
from situc.codegen.c.emit import Emitter, generate
from situc.diagnostics import SituError
from situc.layout import solve
from situc.parser import parse_text
from situc.resolve import ResolvedStruct, resolve

ROOT  = Path(__file__).resolve().parents[2]
HEAD  = "target buffer;\nendian big;\nstruct t0 { u8 n; u8 d[n]; }\n"


def _chain(depth: int) -> str:
	"""Each struct holds the one before."""
	return HEAD + "".join(f"struct t{at} {{ t{at - 1} in; u8 x; }}\n"
	                      for at in range(1, depth + 1))


def _arms(depth: int) -> str:
	"""And twice over, in two arms: a row per path, so twice the rows a
	level, which is the map's own doing and not a question's."""
	return HEAD + "".join(
		f"struct t{at} {{ u8 k; variant b switch (k) {{ case 0: t{at - 1} p;"
		f" case 1: t{at - 1} q; default: error; }} }}\n"
		for at in range(1, depth + 1))


def _variants(many: int) -> str:
	"""One struct holding many variants."""
	return "target buffer;\nendian big;\nstruct x { u8 a; }\n" \
		"struct y { u16 a; }\nstruct s {\n" + "".join(
			f"\tu8 k{at};\n\tvariant b{at} switch (k{at}) {{\n"
			f"\t\tcase 0: x p{at};\n\t\tdefault: y q{at};\n\t}}\n"
			for at in range(many)) + "}\n"


def _calls(out: Path, text: str, command: str, target: str) -> int:
	schema = out / "grown.situ"
	schema.write_text(text, encoding="ascii")
	done = subprocess.run(
		[sys.executable, str(ROOT / "test/compat/surface.py"), "--count",
		 str(ROOT), command, str(schema), "--target", target, "--out",
		 str(out)], capture_output=True, text=True, check=True, timeout=240)
	return int(done.stdout.split()[-1])


@pytest.mark.parametrize("target", ["c", "cpp", "rust", "python"])
@pytest.mark.parametrize("command", ["build", "gen-checks"])
def test_a_level_more_is_not_twice_the_work(command: str, target: str,
		tmp_path: Path) -> None:
	shallow = _calls(tmp_path, _chain(10), command, target)
	deep    = _calls(tmp_path, _chain(20), command, target)
	assert deep < 6 * shallow, f"{shallow} calls at ten levels, {deep} at 20"


@pytest.mark.parametrize("target", ["c", "cpp", "rust", "python"])
def test_a_level_of_arms_costs_what_its_rows_do(target: str,
		tmp_path: Path) -> None:
	shallow = _calls(tmp_path, _arms(4), "build", target)
	deep    = _calls(tmp_path, _arms(6), "build", target)
	assert deep < 6 * shallow, f"{shallow} calls for 4 levels, {deep} for 6"


@pytest.mark.parametrize("target", ["c", "cpp", "rust", "python"])
def test_twice_the_variants_is_not_five_times_the_work(target: str,
		tmp_path: Path) -> None:
	few  = _calls(tmp_path, _variants(15), "build", target)
	many = _calls(tmp_path, _variants(30), "build", target)
	assert many < 3.6 * few, f"{few} calls for 15 variants, {many} for 30"


def test_c_writes_required_once_to_say_there_is_one(
		monkeypatch: pytest.MonkeyPatch) -> None:
	"""In a schema that holds no cycle, whatever path led to the struct:
	hull's manifest asked 30744 times of 69 (26.1887)."""
	asked: dict[str, int] = {}
	written = Emitter._renders_required

	def counted(self: Emitter, struct: ResolvedStruct) -> bool:
		asked[struct.name] = asked.get(struct.name, 0) + 1
		return written(self, struct)

	monkeypatch.setattr(Emitter, "_renders_required", counted)
	schema = parse_text(_arms(5) + "struct s { u8 n; t5 a[n]; u8 e; }\n")
	generate(schema, resolve(schema, solve(schema)), "grown")
	assert len(asked) > 4
	assert set(asked.values()) == {1}, asked


def _graph(choose: random.Random) -> str:
	"""Structs holding each other at random, round in circles included."""
	many = choose.randint(2, 6)
	out  = ["target buffer;", "endian big;"]
	for at in range(many):
		held = ["\tu8 k;"]
		for one in range(choose.randint(1, 3)):
			to = choose.randrange(many)
			held.append(choose.choice((
				f"\tt{to} m{one};", f"\tt{to} m{one}[k];",
				f"\tt{to} m{one}[] while (k != 0);",
				f'\tt{to} m{one}[] until "\\0";',
				f"\tu8 d{one}[k];", f'\tu8 d{one}[] until "\\n";',
				f"\tvariant v{one} switch (k) {{ case 0: t{to} a{one};"
				f" case 1: t{choose.randrange(many)} b{one};"
				f" default: {choose.choice(('error', 'opaque'))}; }}",
				f"\tvariant v{one} switch (k) {{ case 2: t{to} a{one};"
				f" default: u8 o{one}[remaining]; }}")))
		out.append(f"struct t{at} [depth = 8] {{\n" + "\n".join(held) + "\n}")
	return "\n".join(out) + "\n"


def _answers(structs: dict[str, ResolvedStruct]) -> list[bool]:
	"""Every question that cuts a cycle by the path it came by, of every
	struct, fresh and with each other struct already on the path."""
	said = []
	for one in structs.values():
		for seen in (frozenset[str](), *(frozenset({name}) for name in structs)):
			said += [traverse.ends_in_the_frame(structs, one, seen),
			         traverse.ends_in_the_frame(structs, one, seen, always=True),
			         traverse.has_computable_extent(structs, one, seen),
			         traverse.frameable(structs, one, seen),
			         traverse.may_be_empty(structs, one.name, seen)]
	return said


def test_what_is_kept_is_what_the_whole_path_says(
		monkeypatch: pytest.MonkeyPatch) -> None:
	"""An answer is kept by the part of the path a struct can lead back to.
	With all of the path kept, as it was, each answer is the same."""
	asked = 0
	for seed in range(120):
		schema = parse_text(_graph(random.Random(seed)), "graph.situ")
		try:
			kept = resolve(schema, solve(schema)).structs
		except SituError:
			continue		# no message ends it: refused, rightly
		trimmed = _answers(kept)
		with monkeypatch.context() as patch:
			patch.setattr(traverse, "leading_back",
			              lambda structs, name, seen: seen)
			whole = _answers(resolve(schema, solve(schema)).structs)
		assert trimmed == whole, _graph(random.Random(seed))
		asked += 1
	assert asked > 40
