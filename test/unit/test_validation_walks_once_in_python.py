"""A recursive struct is validated in one pass, in Python too (26.1200).

The Python spelling of 26.1196, on the inputs `test_validation_walks_once.py`
makes: every class of the three corpus cycles has `_check_fast`,
`validate` tries it before the probe, and no fast method asks a child's
extent, probe or `validate_below`; generated with and without them, the
two raise alike -- type and `which` -- at every class of the cycle; where
the fast check accepts, its span is `_extent` and the slow check accepts
too, and it accepts everything the slow check does.
"""

from __future__ import annotations

import importlib.util
import re
import sys
from pathlib import Path
from types import ModuleType

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "runtime" / "python"))

from situc import traverse				# noqa: E402
from situc.cli import read_source			# noqa: E402
from situc.codegen.python import emit			# noqa: E402
from situc.layout import solve				# noqa: E402
from situc.parser import parse				# noqa: E402
from situc.resolve import resolve			# noqa: E402
from test_validation_walks_once import _inputs		# noqa: E402

DERIVED = ["json", "sexpr", "cbor"]


def _generate(stem: str, fast: bool,
		monkeypatch: pytest.MonkeyPatch) -> tuple[str, list[str]]:
	parsed   = parse(read_source(ROOT / "example" / stem / f"{stem}.situ"))
	resolved = resolve(parsed, solve(parsed))
	module = emit.generate(parsed, resolved, stem, one_pass=fast).module
	cycle = sorted(name for name in resolved.structs
	               if traverse.is_recursive(resolved.structs, name))
	return module, cycle


def _load(tmp: Path, name: str, text: str) -> ModuleType:
	path = tmp / f"{name}.py"
	path.write_text(text, encoding="utf-8")
	spec = importlib.util.spec_from_file_location(name, path)
	assert spec is not None and spec.loader is not None
	module = importlib.util.module_from_spec(spec)
	spec.loader.exec_module(module)
	return module


@pytest.mark.parametrize("stem", DERIVED)
def test_every_class_walks_once(stem: str,
		monkeypatch: pytest.MonkeyPatch) -> None:
	module, cycle = _generate(stem, True, monkeypatch)
	for name in cycle:
		start = module.index(f"class {name}(View):")
		check = module[module.index("\tdef validate(self) -> None:", start):]
		assert check.index("self._check_fast(False,") \
			< check.index("self.nesting >"), f"{name} probes before the pass"
	# The cycle's classes only: a flat struct's walk (26.1208) may measure
	# a struct outside its set, and is held by its own test.
	inside = "".join(
		block for block in re.split(r"\n(?=class \w+\(View\):)", module)
		if re.match(rf"class (?:{'|'.join(cycle)})\(View\):", block))
	# A class outside the cycle may be measured and validated where the walk
	# reaches it -- an arm's helper does exactly that (26.1223); nothing of
	# the cycle may be.
	outside = re.compile(r"\b(\w+)\(self\._msg, self\._at \+ at, "
	                     r"(?:self\._len - at|span)\)\.(?:_extent\b|validate\(\))")
	for body in re.findall(r"\tdef _\w+_fast(?:_rest)?\(.*?(?=\n\t(?:def|@)|\nclass|\Z)",
	                       inside, re.S):
		body = outside.sub(lambda found: "" if found.group(1) not in cycle
		                   else found.group(0), body)
		assert not re.search(r"\.(?:_extent_at|_extent_marked_at|_nesting_at"
		                     r"|validate_below)\(|\._extent\b|\.nesting\b",
		                     body), "a fast method still measures a child"



def _ask(module: ModuleType, name: str, data: bytes) -> tuple[str, object]:
	refused = module.SituError
	message = module.Message(bytearray(data))
	try:
		view = getattr(module, name)(message, 0, len(data))
	except refused as why:
		return ("noview", type(why).__name__)
	try:
		view.validate()
	except refused as why:
		return (type(why).__name__, getattr(why, "which", None))
	return ("ok", None)


@pytest.mark.parametrize("stem", DERIVED)
def test_the_fast_check_agrees(stem: str, tmp_path: Path,
		monkeypatch: pytest.MonkeyPatch) -> None:
	slow_text, cycle = _generate(stem, False, monkeypatch)
	fast_text, _     = _generate(stem, True, monkeypatch)
	slow = _load(tmp_path, f"{stem}_slow", slow_text)
	fast = _load(tmp_path, f"{stem}_fast", fast_text)
	accepted = taken = 0
	for data in _inputs(stem, 150):
		for name in cycle:
			old, new = _ask(slow, name, data), _ask(fast, name, data)
			assert old == new, f"{name} {data!r}: {old} became {new}"
			if old[0] == "noview":
				continue
			accepted += old[0] == "ok"
			view = getattr(fast, name)(fast.Message(bytearray(data)), 0,
			                           len(data))
			span = view._check_fast(False, [0] * 8, 0)
			if span >= 0:
				taken += 1
				assert span == view._extent, f"{name} {data!r}: a span"
				assert old[0] == "ok", \
					f"{name} {data!r}: the fast check accepts a refusal"
	# 40 rather than 50 since `example/json` closed its separators
	# (26.1202): 326 for seven structs, every generated document still
	# among them.
	assert accepted > len(cycle) * 40, f"{stem}: too little is accepted"
	assert taken == accepted, f"{stem}: {taken} of {accepted} taken fast"


def test_an_absent_arm_is_not_asked_for(tmp_path: Path,
		monkeypatch: pytest.MonkeyPatch) -> None:
	"""`validate` asks which arm is present rather than calling each arm's
	accessor and catching the refusal of every other (26.1214): a JSON
	value raised four `VersionError`s, each after a whitespace scan, and
	a document raised them at every value in it. A valid document now
	raises none."""
	text, _ = _generate("json", True, monkeypatch)
	module = _load(tmp_path, "json_arms", text)
	raised = [0]

	class Counted(module.VersionError):  # type: ignore[name-defined,misc]
		def __init__(self, *args: object, **named: object) -> None:
			raised[0] += 1
			super().__init__(*args, **named)

	monkeypatch.setattr(module, "VersionError", Counted)
	for data in (b'{"a":"b"}', b'[1, true, null, {"k": [false, "x"]}]'):
		view = module.value(module.Message(bytearray(data)), 0, len(data))
		view.validate()
		view.validate_below()
	assert raised[0] == 0, f"{raised[0]} absent arms asked for"
