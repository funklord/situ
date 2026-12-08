"""C's accessors take the arguments they read and void the rest (26.1337).

Two shapes from Kaitai's gallery, whose structs take several parameters
each:

- a member sized by one of a struct's parameters: `_len` and `_ptr` take
  the struct's whole argument tail, as every accessor that reads one
  does, and read one of four -- three unused parameters under
  `-Werror` (uf2, and seven other imports in other accessor families).
  A last pass over the generated text voids what a body never names,
  the rule `_argument_unused` states, where an emitter forgot it;
- a delimited run in an arm behind a member a parameter sizes: the
  arm's `_len`, `_span` and `_terminated` took no argument and named
  one, placed by it (uf2's file name).
"""

from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
CC = shutil.which("cc") or shutil.which("gcc")

SCHEMA = """target buffer;
endian little;
struct absent { }
struct block {
	parameter u32 n [stream];
	parameter u8 has_name [stream];
	parameter u8 unread [stream];
	u8 payload[n];
	variant name_if switch (has_name) {
		case 0:  absent none;
		default: u8 name[] until "\\x00";
	}
}
"""


@pytest.mark.skipif(CC is None, reason="no C compiler")
def test_it_compiles(tmp_path: Path) -> None:
	(tmp_path / "unit.situ").write_text(SCHEMA, encoding="ascii")
	built = subprocess.run(
		[sys.executable, "-m", "situc", "build", str(tmp_path / "unit.situ"),
		 "--target", "c", "--out", str(tmp_path)],
		capture_output=True, text=True, cwd=ROOT)
	assert built.returncode == 0, built.stderr[-1500:]
	assert CC is not None
	done = subprocess.run(
		[CC, "-std=c11", "-Wall", "-Wextra", "-Werror", "-c",
		 f"-I{ROOT / 'runtime' / 'c'}", "unit.c", "-o", "unit.o"],
		capture_output=True, text=True, cwd=tmp_path)
	assert done.returncode == 0, done.stderr[-2000:]


def test_the_pass_voids_only_what_a_body_never_names() -> None:
	from situc.codegen.c.emit import void_unused_arguments

	text = ("static inline uint32_t f(situ_view_t view, uint32_t arg_a,"
	        " uint32_t arg_b)\n{\n\treturn arg_a;\n}\n")
	assert void_unused_arguments(text) == (
		"static inline uint32_t f(situ_view_t view, uint32_t arg_a,"
		" uint32_t arg_b)\n{\n\t(void)view;\n\t(void)arg_b;\n"
		"\treturn arg_a;\n}\n")
	declared = "static inline uint32_t f(situ_view_t view);\n"
	assert void_unused_arguments(declared) == declared
