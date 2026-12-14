"""A struct nothing recurses through is checked in one pass in Rust too
(26.1210).

C's 26.1206 in this backend: a flat view's `check_fast` walks its members
once, each child of the set measured and checked by its own fast check,
and `check_fast_rest` runs `check_which`'s lines with what the walk found
put in -- `self._walked(n)` as the walk's marks, a plain member's extent as
the span it measured, a method still called the slow way lifted into a
helper reading them. `check_which` tries it by C++'s measured rule
(26.1209).

Held as C's is: every corpus schema with vectors, its vectors and 1,200
mutations, checked by the module generated with and without the fast
checks, answer alike -- verdict and `which` -- at every view that tries
one; where a fast check accepts, its span is `extent()` and the slow check
accepts too.
"""

from __future__ import annotations

import random
import re
import struct as packing
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from situc.cli import read_source			# noqa: E402
from situc.codegen.c.vectors import parse_vectors	# noqa: E402
from situc.codegen.rust import emit			# noqa: E402
from situc.layout import solve				# noqa: E402
from situc.parser import parse				# noqa: E402
from situc.resolve import resolve			# noqa: E402
from test_validation_walks_once import _mutated		# noqa: E402
from test_validation_walks_once_in_rust import RUSTC, _pascal, _run	# noqa: E402

STEMS = sorted(path.parent.name
               for path in ROOT.glob("example/*/*.vectors"))

#: Where the measurement was taken: `check_which` tries it there.
#: dnsname's message, question and resource left the set with 26.1475: a
#: `follow` makes them take the message (`check_which_in`), and the one-pass
#: derivation does not carry it yet (26.1481, open).
EXPECTED = {"gzip": {"member"}, "matroska": {"document"}}


def _module(stem: str, fast: bool) -> str:
	parsed   = parse(read_source(ROOT / "example" / stem / f"{stem}.situ"))
	resolved = resolve(parsed, solve(parsed))
	return emit.generate(parsed, resolved, stem, one_pass=fast).module


def _flat(module: str) -> list[str]:
	"""The structs whose `check_which` tries a fast check with no probe."""
	found = []
	for name in re.findall(r"^/// One pass over `(\w+)` \(26\.1210\)\.$",
	                       module, re.M):
		start = module.index(f"impl<'a> {_pascal(name)}<'a> {{")
		check = module[module.index("pub fn check_which(&self", start):]
		if check.split("\n")[2] == "\t\t{":
			found.append(name)
	return found


def _checks(names: list[str], module: str | None) -> str:
	lines = []
	for name in names:
		view = f"unit::{_pascal(name)}"
		lines.extend([
			f"\t\tmatch {view}::new(&held) {{",
			"\t\t\tErr(_) => line.push_str(\"noview \"),",
			"\t\t\tOk(one) => {",
			"\t\t\t\tlet mut which = 0u32;",
			"\t\t\t\tlet got = one.check_which(&mut which);",
			"\t\t\t\tline.push_str(&format!(\"{}/{} \", match &got { "
			"Ok(()) => \"ok\".to_string(), Err(e) => format!(\"{:?}\", e) },"
			" which));",
		])
		if module is not None:
			start = module.index(f"impl<'a> {_pascal(name)}<'a> {{")
			extent = "pub fn extent(&self) -> usize" in \
				module[start:module.index("\n}\n", start)]
			lines.extend([
				"\t\t\t\tlet mut span = 0usize;",
				"\t\t\t\tlet mut marks = [0usize; 8];",
				"\t\t\t\tif one.check_fast(false, &mut span, &mut marks, 0) {",
				"\t\t\t\t\tline.push_str(\"fast \");",
				*(["\t\t\t\t\tif span != one.extent() {"
				   " line.push_str(\"SPAN \"); }"] if extent else []),
				"\t\t\t\t\tif got.is_err() { line.push_str(\"SLOWER \"); }",
				"\t\t\t\t}",
			])
		lines.extend(["\t\t\t}", "\t\t}"])
	return "\n".join(lines)


def test_the_measured_schemas_try_it() -> None:
	for stem, names in EXPECTED.items():
		got = set(_flat(_module(stem, True)))
		assert names <= got, f"{stem}: {sorted(names - got)} do not"


@pytest.mark.skipif(RUSTC is None, reason="no rustc")
@pytest.mark.parametrize("stem", STEMS)
def test_the_fast_check_agrees(stem: str, tmp_path: Path) -> None:
	fast = _module(stem, True)
	names = _flat(fast)
	if not names:
		pytest.skip(f"{stem}: no view tries the flat fast check")
	vectors = [case.data for case in
	           parse_vectors(read_source(ROOT / "example" / stem
	                                     / f"{stem}.vectors"))
	           if case.data]
	rng = random.Random(1210)
	data = vectors + [_mutated(rng, rng.choice(vectors))
	                  for _ in range(1200)]
	blob = tmp_path / "inputs"
	blob.write_bytes(b"".join(packing.pack("<I", len(one)) + one
	                          for one in data))
	before = _run(tmp_path / "slow", _module(stem, False),
	              _checks(names, None), blob)
	after  = _run(tmp_path / "fast", fast, _checks(names, fast), blob)
	assert len(before) == len(after) == len(data)
	accepted = taken = 0
	for at, (old, new) in enumerate(zip(before, after)):
		words = new.split()
		assert "SPAN" not in words, f"{data[at]!r}: a span not the extent"
		assert "SLOWER" not in words, \
			f"{data[at]!r}: the fast check accepts what check refuses"
		assert old.split() == [word for word in words if word != "fast"], \
			f"{data[at]!r}: {old} became {new}"
		accepted += old.split().count("ok/4294967295")
		taken += words.count("fast")
	assert accepted or stem not in EXPECTED, f"{stem}: nothing accepted"
	assert taken == accepted, f"{stem}: {taken} of {accepted} taken fast"
