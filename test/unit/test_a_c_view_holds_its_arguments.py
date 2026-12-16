"""C's view of a struct with `parameter`s holds them (26.1521).

They were passed behind every accessor: five on each of qtview's HEIF
calls, all of one type, so two swapped compiled and read the wrong bytes.
The view is made with them, or handed out by a parent filled in with what
the schema says it passes, and no function taking a view takes one loose.
Asked by walking records whose element layout two arguments decide, with
the values worked by hand, and over every corpus schema that has such a
struct, whose C is compiled as a consumer compiles it.
"""
from __future__ import annotations

import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT  = Path(__file__).resolve().parents[2]
SITUC = [sys.executable, str(ROOT / "bin" / "situc")]
CC    = shutil.which("gcc") or shutil.which("cc")
CXX   = shutil.which("g++") or shutil.which("c++")
FLAGS = ["-Wall", "-Wextra", "-Werror", "-Wconversion", "-Wsign-conversion",
         f"-I{ROOT / 'runtime' / 'c'}"]

SCHEMA = """target buffer;
endian big;
struct piece {
	parameter u8 lead [stream];
	parameter u16 size [stream];
	u8  skipped[lead];
	u8  data[size];
	u16 last;
}
struct record {
	u8 lead;
	u8 size;
	u8 count;
	piece(lead = lead, size = size + 1) pieces[count];
}
"""

PROBE = """
#include <stdio.h>
#include "r.h"
int main(void)
{
	/* lead 1, size 2 (so three bytes of data), two pieces */
	static uint8_t data[] = {1, 2, 2,  9, 10, 11, 12, 0, 5,  8, 20, 21, 22, 1, 0};
	situ_msg_t m;
	situ_view_t r;
	situ_piece_view_t p;
	situ_cursor_t c = {0};

	situ_msg_init(&m, data, sizeof data);
	if (situ_record_view(&m, 0u, sizeof data, &r) != SITU_OK) return 1;
	while (situ_record_pieces_next(r, &c, &p) == SITU_OK) {
		printf("%u/%u:%u,%u,%u ", p.arg_lead, p.arg_size,
		       situ_piece_data_len(p), situ_piece_data_ptr(p)[0],
		       situ_piece_last_get(p));
	}
	/* The second alone: by its place, and made by hand. */
	if (situ_record_pieces_at(r, 1u, &p) != SITU_OK) return 2;
	if (situ_piece_validate(p) != SITU_OK) return 3;
	printf("at:%u ", situ_piece_last_get(p));
	if (situ_piece_view(&m, 9u, 6u, 1u, 3u, &p) != SITU_OK) return 4;
	situ_piece_last_set(p, 513u);
	printf("made:%u %u\\n", situ_piece_last_get(p), data[14]);
	return 0;
}
"""


def _build(schema: Path, out: Path, *more: str) -> None:
	done = subprocess.run([*SITUC, "build", "--target", "c", *more, str(schema),
	                       "--out", str(out)], capture_output=True, text=True,
	                      timeout=600)
	assert done.returncode == 0, done.stderr[-2000:]


def _sized_by_arguments() -> list[Path]:
	found = [*sorted((ROOT / "example").glob("*/*.situ")),
	         *sorted((ROOT / "test" / "schema").glob("*.situ"))]
	return [path for path in found
	        if re.search(r"\bparameter [ui]\d", path.read_text(encoding="utf-8"))]


@pytest.mark.skipif(CC is None, reason="needs cc")
def test_a_parent_hands_its_child_out_with_its_arguments(tmp_path: Path) -> None:
	(tmp_path / "r.situ").write_text(SCHEMA, encoding="ascii")
	_build(tmp_path / "r.situ", tmp_path)
	(tmp_path / "probe.c").write_text(PROBE, encoding="ascii")
	built = subprocess.run(
		[CC or "cc", "-std=c11", *FLAGS, f"-I{tmp_path}", "probe.c", "r.c",
		 str(ROOT / "runtime" / "c" / "situ.c"), "-o", "probe"],
		cwd=tmp_path, capture_output=True, text=True, timeout=300)
	assert built.returncode == 0, built.stderr[-3000:]
	said = subprocess.run([str(tmp_path / "probe")], capture_output=True,
	                      text=True, timeout=60)
	assert said.returncode == 0, said.returncode
	assert said.stdout == "1/3:3,10,5 1/3:3,20,256 at:256 made:513 1\n"


def test_there_are_such_schemas() -> None:
	assert len(_sized_by_arguments()) >= 9


@pytest.mark.skipif(CC is None or CXX is None, reason="needs cc and c++")
@pytest.mark.parametrize("schema", _sized_by_arguments(), ids=lambda p: p.stem)
def test_no_function_of_a_view_takes_one_loose(schema: Path,
		tmp_path: Path) -> None:
	"""Built at every rung with the arena beside it, each file compiled
	strictly, the header as C++ too: and no public function that takes a
	view still takes an argument."""
	_build(schema, tmp_path, "--layer", "drive", "--arena")
	for path in sorted([*tmp_path.glob("*.h"), *tmp_path.glob("*.c")]):
		done = subprocess.run(
			[CC or "cc", "-std=c11", *FLAGS, f"-I{tmp_path}", "-fsyntax-only",
			 "-x", "c", str(path)], capture_output=True, text=True, timeout=300)
		assert done.returncode == 0, f"{path.name}: {done.stderr[-2000:]}"
	header = tmp_path / f"{schema.stem}.h"
	done = subprocess.run(
		[CXX or "c++", "-std=c++17", "-Wall", "-Wextra", "-Werror",
		 f"-I{ROOT / 'runtime' / 'c'}", f"-I{tmp_path}", "-fsyntax-only", "-x",
		 "c++", str(header)], capture_output=True, text=True, timeout=300)
	assert done.returncode == 0, done.stderr[-2000:]
	text  = re.sub(r"/\*.*?\*/", "", header.read_text(encoding="ascii"),
	               flags=re.S)
	loose = [held.group(1) for held in re.finditer(
		r"^(?:static inline )?[\w \*]+?(\w+)\((?:[^(){};]*, )?situ_view_t view"
		r"[^(){};]*\barg_[^(){};]*\)", text, re.M)
		if not held.group(1).endswith("_given")]
	assert loose == []
