"""A recursive struct is validated in one pass, in C++ too (26.1198).

The C++ spelling of 26.1196, held the way the C one is
(`test_validation_walks_once.py`, whose inputs this reuses): every class of
the three corpus cycles has `check_fast`, `check` tries it before the
probe, and no fast method asks a child's extent, probe or `check_below`;
with and without them the two `check`s answer every input alike, verdict
and `which`, at every class of the cycle; where the fast check accepts, the
span it reports is `extent()` and the slow check accepts too, and it accepts
everything the slow check does.
"""

from __future__ import annotations

import re
import shutil
import struct as packing
import subprocess
import sys
from pathlib import Path

import pytest

ROOT    = Path(__file__).resolve().parents[2]
RUNTIME = ROOT / "runtime"
sys.path.insert(0, str(ROOT))

from situc import traverse				# noqa: E402
from situc.cli import read_source			# noqa: E402
from situc.codegen.cpp import emit			# noqa: E402
from situc.layout import solve				# noqa: E402
from situc.parser import parse				# noqa: E402
from situc.resolve import resolve			# noqa: E402
from test_validation_walks_once import (HOST_CC, SANITIZE, SCHEMAS,  # noqa: E402
                                        _inputs)

HOST_CXX = shutil.which("g++")


def _generate(stem: str, fast: bool,
		monkeypatch: pytest.MonkeyPatch) -> tuple[str, list[str]]:
	parsed   = parse(read_source(ROOT / "example" / stem / f"{stem}.situ"))
	resolved = resolve(parsed, solve(parsed))
	header = emit.generate(parsed, resolved, stem, one_pass=fast).header
	cycle = sorted(name for name in resolved.structs
	               if traverse.is_recursive(resolved.structs, name))
	return header, cycle


def _class(header: str, name: str) -> str:
	start = header.index(f"class {name} : ")
	return header[start:header.index("\n};\n", start)]


@pytest.mark.parametrize("stem", SCHEMAS)
def test_every_class_walks_once(stem: str,
		monkeypatch: pytest.MonkeyPatch) -> None:
	header, cycle = _generate(stem, True, monkeypatch)
	for name in cycle:
		body = _class(header, name)
		check = body[body.index("::situ::rt::err check(std::uint32_t *which_)"):]
		assert check.index("check_fast(nullptr, false") \
			< check.index("nesting() >"), f"{name} probes before the pass"
	# The cycle's classes only: a flat struct's walk (26.1209) may measure
	# a struct outside its set, and is held by its own test.
	fast = [(owner, method) for owner, method in
	        re.findall(r"^inline .*? (\w+)::(\w+_fast(?:_rest)?)\(", header,
	                   re.M) if owner in cycle]
	assert {owner for owner, method in fast if method == "check_fast"} \
		== set(cycle)
	# A class outside the cycle may be measured and validated where the walk
	# reaches it -- an arm's helper does exactly that (26.1223); nothing of
	# the cycle may be.
	outside = re.compile(r"::situ::(\w+)\((?:rest|one)\)\.(?:extent|validate)\(\)")
	for owner, method in fast:
		start = header.index(f" {owner}::{method}(")
		body = header[start:header.index("\n}\n", start)]
		body = outside.sub(lambda found: "" if found.group(1) not in cycle
		                   else found.group(0), body)
		assert not re.search(r"\.(?:extent|extent_at|extent_marked_at|nesting"
		                     r"|check_below|validate_below)\(", body), \
			f"{owner}::{method} still measures a child"


DRIVER = """#include <cstdio>
#include <cstdlib>
#include <cstring>
#include "%(stem)s.hpp"

static std::uint8_t buf[1u << 16];

int main(int argc, char **argv)
{
	std::FILE *in = argc > 1 ? std::fopen(argv[1], "rb") : nullptr;
	std::uint32_t len;

	if (in == nullptr) {
		return 2;
	}
	while (std::fread(&len, 4, 1, in) == 1 && len <= sizeof buf
			&& std::fread(buf, 1, len, in) == len) {
		auto *held = static_cast<std::uint8_t *>(std::malloc(len ? len : 1u));
		situ_msg_t  msg;
		situ_view_t view;
		std::uint32_t which;

		if (held == nullptr) {
			return 3;
		}
		std::memcpy(held, buf, len);
		situ_msg_init(&msg, held, len);
		if (situ_view_at(&msg, 0, len, &view) != SITU_OK) {
			std::printf("noview\\n");
			std::free(held);
			continue;
		}
%(checks)s
		std::printf("\\n");
		std::free(held);
	}
	std::fclose(in);
	return 0;
}
"""


def _checks(cycle: list[str], header: str | None) -> str:
	lines = []
	for name in cycle:
		lines.append(f"\t\t{{ const ::situ::{name} one(view);"
		             " const auto got = one.check(&which);"
		             ' std::printf("%d/%u ", static_cast<int>(got), which);')
		if header is not None:
			marked = re.search(rf"{name}::check_fast\(std::uint32_t \*which_,"
			                   r" bool narrow, std::uint32_t \*span,"
			                   r" std::uint32_t \*marks", header)
			marks = "std::uint32_t marks[8]; " if marked else ""
			lines.append(
				f"\t\t  {{ {marks}std::uint32_t span = 0u;"
				f" if (one.check_fast(nullptr, false, &span"
				f"{', marks' if marked else ''}, 0u) == ::situ::rt::err::ok) {{"
				' std::printf("fast ");'
				' if (span != one.extent()) std::printf("SPAN ");'
				' if (got != ::situ::rt::err::ok) std::printf("SLOWER ");'
				" } }")
		lines.append("\t\t}")
	return "\n".join(lines)


def _run(tmp: Path, stem: str, header: str, checks: str,
		blob: Path) -> list[str]:
	tmp.mkdir()
	(tmp / f"{stem}.hpp").write_text(header)
	(tmp / "driver.cpp").write_text(DRIVER % {"stem": stem, "checks": checks})
	assert HOST_CXX is not None and HOST_CC is not None
	runtime = subprocess.run([HOST_CC, "-std=c11", "-O1", *SANITIZE, "-c",
	                          f"-I{RUNTIME / 'c'}", str(RUNTIME / "c" / "situ.c"),
	                          "-o", "situ.o"],
	                         cwd=tmp, capture_output=True, text=True)
	assert runtime.returncode == 0, runtime.stderr[-2000:]
	made = subprocess.run([HOST_CXX, "-std=c++17", "-O1", "-Wall", "-Wextra",
	                       "-Werror", *SANITIZE, f"-I{RUNTIME / 'c'}",
	                       f"-I{RUNTIME / 'cpp'}", "-I.", "driver.cpp",
	                       "situ.o", "-o", "driver"],
	                      cwd=tmp, capture_output=True, text=True)
	assert made.returncode == 0, made.stderr[-3000:]
	ran = subprocess.run(["./driver", str(blob)], cwd=tmp, capture_output=True,
	                     text=True, timeout=300)
	assert ran.returncode == 0, ran.stderr[-2000:]
	return ran.stdout.splitlines()


@pytest.mark.skipif(HOST_CXX is None or HOST_CC is None,
                    reason="no C and C++ compilers")
@pytest.mark.parametrize("stem", SCHEMAS)
def test_the_fast_check_agrees(stem: str, tmp_path: Path,
		monkeypatch: pytest.MonkeyPatch) -> None:
	data = list(_inputs(stem, 300))
	blob = tmp_path / "inputs"
	blob.write_bytes(b"".join(packing.pack("<I", len(one)) + one
	                          for one in data))
	slow, cycle = _generate(stem, False, monkeypatch)
	fast, _     = _generate(stem, True, monkeypatch)
	before = _run(tmp_path / "slow", stem, slow, _checks(cycle, None), blob)
	after  = _run(tmp_path / "fast", stem, fast, _checks(cycle, fast), blob)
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
	# 80 rather than 100 since `example/json` closed its separators
	# (26.1202): the mutations it accepted dropped to 653 for seven
	# structs, every generated document still among them.
	assert accepted > len(cycle) * 80, f"{stem}: too little is accepted"
	assert taken >= accepted, f"{stem}: {taken} of {accepted} taken fast"
