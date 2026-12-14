"""A struct nothing recurses through is checked in one pass in Python too
(26.1208).

C's 26.1206 in this backend: a flat struct's `_check_fast` walks its
members once, each child of the set measured and checked by its own fast
check, and `_check_fast_rest` runs `validate`'s lines with what the walk
found put in -- `_walked()` as the walk's marks, a plain member's extent
as the span it measured, and a property still read the slow way lifted
into a helper that reads them. `validate` tries it only where a member is
placed behind one the walk descended into.

Held as C's is: every corpus schema with vectors, its vectors and
mutations of them, validated by the module generated with and without the
fast checks, raise alike -- type and `which` -- at every struct with a
`_check_fast`; where a fast check accepts, its span is the struct's
extent and the slow check accepts too.
"""

from __future__ import annotations

import importlib.util
import random
import re
import sys
from pathlib import Path
from types import ModuleType

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "runtime" / "python"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from situc.cli import read_source			# noqa: E402
from situc.codegen.c.vectors import parse_vectors	# noqa: E402
from situc.codegen.python import emit			# noqa: E402
from situc.layout import solve				# noqa: E402
from situc.parser import parse				# noqa: E402
from situc.resolve import resolve			# noqa: E402
from test_validation_walks_once import _mutated		# noqa: E402

STEMS = sorted(path.parent.name
               for path in ROOT.glob("example/*/*.vectors"))

#: Where the measurement was taken: `validate` tries the fast check there.
EXPECTED = {"dnsname": {"message", "question"}, "radiotap": {"radiotap"},
            "quic": {"initial"}, "gzip": {"member"}, "tls": {"client_hello"},
            "matroska": {"document"}}


def _module(tmp: Path, stem: str, fast: bool) -> tuple[str, ModuleType]:
	parsed   = parse(read_source(ROOT / "example" / stem / f"{stem}.situ"))
	resolved = resolve(parsed, solve(parsed))
	text = emit.generate(parsed, resolved, stem, one_pass=fast).module
	name = f"{stem}_{'fast' if fast else 'slow'}"
	path = tmp / f"{name}.py"
	path.write_text(text, encoding="utf-8")
	spec = importlib.util.spec_from_file_location(name, path)
	assert spec is not None and spec.loader is not None
	module = importlib.util.module_from_spec(spec)
	spec.loader.exec_module(module)
	return text, module


def _flat(text: str) -> list[str]:
	"""The classes with a fast check that are not a recursion's."""
	found = []
	for block in re.split(r"\n(?=class \w+\(View\):)", text):
		named = re.match(r"class (\w+)\(View\):", block)
		if named and "\tdef _check_fast(" in block \
				and "self.nesting" not in block:
			found.append(named.group(1))
	return found


def _tries(text: str, name: str) -> bool:
	block = text[text.index(f"class {name}(View):"):]
	check = block[block.index("\tdef validate(self) -> None:"):]
	return re.search(r'"""\n\t\tif self\._check_fast\(False', check) \
		is not None


def _ask(module: ModuleType, name: str, data: bytes) -> tuple[str, object]:
	refused = module.SituError
	try:
		view = getattr(module, name)(module.Message(bytearray(data)), 0,
		                             len(data))
	except refused as why:
		return ("noview", type(why).__name__)
	try:
		view.validate()
	except refused as why:
		return (type(why).__name__, getattr(why, "which", None))
	return ("ok", None)


def test_the_measured_schemas_try_it(tmp_path: Path) -> None:
	for stem, names in EXPECTED.items():
		text, _ = _module(tmp_path, stem, True)
		tried = {name for name in _flat(text) if _tries(text, name)}
		assert names <= tried, f"{stem}: {sorted(names - tried)} do not"


def test_a_run_is_walked_once(tmp_path: Path) -> None:
	"""A run of structs outside the set is validated where the walk
	measures it (26.1212). A DNS name's labels were walked three times --
	measured, asked whether they ended, then validated -- and a message's
	resources were validated in the walk and again by `validate`'s loop:
	1.2 ms for 134 bytes, 0.37 after."""
	_, module = _module(tmp_path, "dnsname", True)
	data = next(case.data for case in parse_vectors(read_source(
		ROOT / "example" / "dnsname" / "dnsname.vectors"))
		if case.struct == "message" and len(case.data) == 134)
	asked: dict[tuple[str, int], int] = {}

	def counted(cls: type, method: str) -> None:
		before = getattr(cls, method)

		def counting(self: object, *args: object) -> object:
			key = (f"{cls.__name__}.{method}", self._at)  # type: ignore[attr-defined]
			asked[key] = asked.get(key, 0) + 1
			return before(self, *args)
		setattr(cls, method, counting)

	counted(module.label, "validate")
	counted(module.resource, "_check_fast")
	counted(module.name, "_labels_check_fast")
	# The walk itself, without the `follow` (26.1475): each label once.
	following = module.name._follow
	module.name._follow = lambda self: None
	module.message(module.Message(bytearray(data)), 0, len(data)).validate()
	labels = [key for key in asked if key[0] == "label.validate"]
	assert len(labels) == 13, sorted(asked)
	assert {key[0] for key in asked} >= {"resource._check_fast",
	                                     "name._labels_check_fast"}
	assert set(asked.values()) == {1}, \
		[key for key, times in asked.items() if times > 1]

	# And the follow adds label checks behind pointers, and no second walk
	# of any run: what it re-asks is the labels a pointer reaches.
	module.name._follow = following
	asked.clear()
	module.message(module.Message(bytearray(data)), 0, len(data)).validate()
	again = {key for key, times in asked.items() if times > 1}
	assert again and {key[0] for key in again} == {"label.validate"}, again


def test_a_leaf_places_its_members_once(tmp_path: Path) -> None:
	"""A leaf whose members are placed behind one of no one size holds
	each offset the walk found (26.1213). Radiotap's checks spelled each
	field's offset out, a chain of every presence bit before it, and read
	1,633 to 1,948 bits per header; under 200 now."""
	_, module = _module(tmp_path, "radiotap", True)
	runtime = sys.modules[module.View.__module__]
	before = runtime.View._bits
	read = [0]

	def counted(self: object, *args: object, **named: object) -> object:
		read[0] += 1
		return before(self, *args, **named)
	runtime.View._bits = counted
	try:
		asked = 0
		for case in parse_vectors(read_source(
				ROOT / "example" / "radiotap" / "radiotap.vectors")):
			if case.struct != "radiotap" or not case.data:
				continue
			read[0] = 0
			module.radiotap(module.Message(bytearray(case.data)), 0,
			                len(case.data)).validate()
			assert read[0] < 200, f"{case.data.hex()}: {read[0]} bits read"
			asked += 1
	finally:
		runtime.View._bits = before
	assert asked >= 8


@pytest.mark.parametrize("stem", STEMS)
def test_the_fast_check_agrees(stem: str, tmp_path: Path) -> None:
	text, fast = _module(tmp_path, stem, True)
	names = _flat(text)
	if not names:
		pytest.skip(f"{stem}: no struct of the flat set")
	_, slow = _module(tmp_path, stem, False)
	vectors = [case.data for case in
	           parse_vectors(read_source(ROOT / "example" / stem
	                                     / f"{stem}.vectors"))
	           if case.data]
	rng = random.Random(1208)
	data = vectors + [_mutated(rng, rng.choice(vectors))
	                  for _ in range(300)]
	accepted = taken = 0
	for one in data:
		for name in names:
			old, new = _ask(slow, name, one), _ask(fast, name, one)
			assert old == new, f"{name} {one!r}: {old} became {new}"
			if old[0] == "noview":
				continue
			view = getattr(fast, name)(fast.Message(bytearray(one)), 0,
			                           len(one))
			span = view._check_fast(False, [0] * 8, 0)
			if span < 0:
				continue
			taken += 1
			assert old[0] == "ok", \
				f"{name} {one!r}: the fast check accepts a refusal"
			if hasattr(type(view), "_extent"):
				assert span == view._extent, f"{name} {one!r}: a span"
		accepted += 1
	assert accepted
	if stem in EXPECTED:
		assert taken, f"{stem}: the fast check never accepts"
