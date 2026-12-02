"""A struct nothing recurses through is checked in one pass in C++ too
(26.1209).

C's 26.1206 in this backend: a flat struct's `check_fast` walks its
members once, each child of the set measured and checked by its own fast
check, and `check_fast_rest` runs `check`'s lines with what the walk found
put in -- `walked_(n)` as the walk's marks, a plain member's extent as the
span it measured, and a method still called the slow way lifted into a
helper reading them. `check` tries it where C's does: a run of the set's
structs, or a member behind a struct.

Held as C's is: every corpus schema with vectors, its vectors and 1,200
mutations, checked by the header generated with and without the fast
checks, answer alike -- verdict and `which` -- at every struct that tries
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
from situc.codegen.c.names import c_name		# noqa: E402
from situc.codegen.c.vectors import parse_vectors	# noqa: E402
from situc.codegen.cpp import emit			# noqa: E402
from situc.layout import solve				# noqa: E402
from situc.parser import parse				# noqa: E402
from situc.resolve import resolve			# noqa: E402
from test_validation_walks_once import HOST_CC, _mutated	# noqa: E402
from test_validation_walks_once_in_cpp import HOST_CXX, _run	# noqa: E402

STEMS = sorted(path.parent.name
               for path in ROOT.glob("example/*/*.vectors"))

#: Where the measurement was taken: `check` tries the fast check there.
EXPECTED = {"dnsname": {"message", "resource", "question"},
            "http": {"request_head", "response_head"},
            "gzip": {"member"}, "matroska": {"document"}}


def _header(stem: str, fast: bool) -> str:
	parsed   = parse(read_source(ROOT / "example" / stem / f"{stem}.situ"))
	resolved = resolve(parsed, solve(parsed))
	return emit.generate(parsed, resolved, stem, one_pass=fast).header


def _flat(header: str) -> list[str]:
	"""The classes whose `check` tries a fast check with no probe."""
	found = []
	for name in re.findall(r"^class (\w+) : ", header, re.M):
		start = header.index(f"class {name} : ")
		body = header[start:header.index("\n};\n", start)]
		if "\t\t\tif (check_fast(nullptr, false, &span" in body \
				and "nesting()" not in body:
			found.append(name)
	return found


def _checks(names: list[str], header: str | None) -> str:
	lines = []
	for name in names:
		lines.append(f"\t\t{{ const ::situ::{c_name(name)} one(view);"
		             " const auto got = one.check(&which);"
		             ' std::printf("%d/%u ", static_cast<int>(got), which);')
		if header is not None:
			marked = re.search(rf"{c_name(name)}::check_fast\(std::uint32_t"
			                   r" \*which_, bool narrow, std::uint32_t \*span,"
			                   r" std::uint32_t \*marks", header)
			marks = "std::uint32_t marks[8]; " if marked else ""
			start = header.index(f"class {c_name(name)} : ")
			body = header[start:header.index("\n};\n", start)]
			extent = ' if (span != one.extent()) std::printf("SPAN ");' \
				if "std::uint32_t extent() const noexcept" in body else ""
			lines.append(
				f"\t\t  {{ {marks}std::uint32_t span = 0u;"
				f" if (one.check_fast(nullptr, false, &span"
				f"{', marks' if marked else ''}, 0u) == ::situ::rt::err::ok) {{"
				f' std::printf("fast ");{extent}'
				' if (got != ::situ::rt::err::ok) std::printf("SLOWER ");'
				" } }")
		lines.append("\t\t}")
	return "\n".join(lines)


def test_the_measured_schemas_try_it() -> None:
	for stem, names in EXPECTED.items():
		got = set(_flat(_header(stem, True)))
		assert names <= got, f"{stem}: {sorted(names - got)} do not"


@pytest.mark.skipif(HOST_CXX is None or HOST_CC is None,
                    reason="no C and C++ compilers")
@pytest.mark.parametrize("stem", STEMS)
def test_the_fast_check_agrees(stem: str, tmp_path: Path) -> None:
	fast = _header(stem, True)
	names = _flat(fast)
	if not names:
		pytest.skip(f"{stem}: no struct tries the flat fast check")
	vectors = [case.data for case in
	           parse_vectors(read_source(ROOT / "example" / stem
	                                     / f"{stem}.vectors"))
	           if case.data]
	rng = random.Random(1209)
	data = vectors + [_mutated(rng, rng.choice(vectors))
	                  for _ in range(1200)]
	blob = tmp_path / "inputs"
	blob.write_bytes(b"".join(packing.pack("<I", len(one)) + one
	                          for one in data))
	slow = _header(stem, False)
	before = _run(tmp_path / "slow", stem, slow, _checks(names, None), blob)
	after  = _run(tmp_path / "fast", stem, fast, _checks(names, fast), blob)
	assert len(before) == len(after) == len(data)
	accepted = taken = 0
	for at, (old, new) in enumerate(zip(before, after)):
		words = new.split()
		assert "SPAN" not in words, f"{data[at]!r}: a span not the extent"
		assert "SLOWER" not in words, \
			f"{data[at]!r}: the fast check accepts what check refuses"
		assert old.split() == [word for word in words if word != "fast"], \
			f"{data[at]!r}: {old} became {new}"
		accepted += old.split().count("0/4294967295")
		taken += words.count("fast")
	assert accepted or stem not in EXPECTED, f"{stem}: nothing accepted"
	assert taken == accepted, f"{stem}: {taken} of {accepted} taken fast"
