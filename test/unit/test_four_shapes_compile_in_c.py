"""Four shapes from Kaitai's gallery compile in C under `-Werror` (26.1330).

Compiling the C generated for every schema `import-ksy` made of the
gallery found four valid schemas whose C did not compile, none of them
a shape the corpus has:

- a run its parameter counts, of elements wider than a byte: `_count`
  called `_len(view)` without the argument `_len` takes, and the element
  getter beside it took the argument and read nothing (rpm);
- a `let` that reads no field, a constant mask, left its view unread
  (gettext);
- a sized variant's arm read one of its struct's two parameters and took
  both (android_sparse);
- the one-pass check measured a delimited run in an arm by a `_span_from`
  an arm never has, behind a member of no fixed size (gzip): the check
  falls back to the ordinary one for such a variant.
"""

from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
CC = shutil.which("cc") or shutil.which("gcc")

SHAPES = {
	"counted_by_a_parameter": """target buffer;
endian little;
struct r { parameter u32 n [stream]; u16 values[n]; }
""",
	"a_constant_let": """target buffer;
endian little;
struct h { u32 raw; let u64 mask = 2147483648; let i64 v = raw & mask; }
""",
	"a_sized_arm_beside_a_parameter": """target buffer;
endian little;
struct inner { u8 a; }
struct s {
	parameter u16 hlen [stream];
	parameter u32 bsize [stream];
	variant f[hlen] switch (hlen) { default: inner h; }
	u8 data[bsize];
}
""",
	"a_delimited_arm_behind_a_variable_member": """target buffer;
endian little;
struct absent { }
struct x { u8 a; u8 b[a]; }
struct t {
	u8 f;
	x hdr;
	variant n switch (f) {
		case 0:  absent none;
		default: u8 name[] until "\\x00";
	}
	u8 last;
}
""",
}


def _build(tmp_path: Path, name: str) -> Path:
	(tmp_path / f"{name}.situ").write_text(SHAPES[name], encoding="ascii")
	built = subprocess.run(
		[sys.executable, "-m", "situc", "build", str(tmp_path / f"{name}.situ"),
		 "--target", "c", "--out", str(tmp_path)],
		capture_output=True, text=True, cwd=ROOT)
	assert built.returncode == 0, built.stderr[-1500:]
	return tmp_path / f"{name}.c"


@pytest.mark.skipif(CC is None, reason="no C compiler")
@pytest.mark.parametrize("name", sorted(SHAPES))
def test_it_compiles(name: str, tmp_path: Path) -> None:
	source = _build(tmp_path, name)
	assert CC is not None
	done = subprocess.run(
		[CC, "-std=c11", "-Wall", "-Wextra", "-Werror", "-c",
		 f"-I{ROOT / 'runtime' / 'c'}", str(source), "-o",
		 str(tmp_path / "unit.o")], capture_output=True, text=True)
	assert done.returncode == 0, done.stderr[-2000:]


@pytest.mark.skipif(CC is None, reason="no C compiler")
def test_the_counted_run_reads_its_elements(tmp_path: Path) -> None:
	"""The count is the argument's, and the elements are where it says."""
	source = _build(tmp_path, "counted_by_a_parameter")
	(tmp_path / "main.c").write_text(
		'#include <stdio.h>\n#include "counted_by_a_parameter.h"\n'
		"int main(void) {\n"
		"\tstatic uint8_t bytes[] = {1, 0, 2, 0, 3, 0};\n"
		"\tsitu_msg_t msg;\n"
		"\tsitu_view_t view;\n"
		"\tsitu_msg_init(&msg, bytes, sizeof bytes);\n"
		"\tif (situ_r_view(&msg, 0u, sizeof bytes, &view) != SITU_OK) return 1;\n"
		'\tprintf("%u %u %u %u\\n", (unsigned)situ_r_values_count(view, 3u),\n'
		"\t       (unsigned)situ_r_values_get(view, 3u, 0u),\n"
		"\t       (unsigned)situ_r_values_get(view, 3u, 1u),\n"
		"\t       (unsigned)situ_r_values_get(view, 3u, 2u));\n"
		"\treturn 0;\n}\n", encoding="ascii")
	assert CC is not None
	built = subprocess.run(
		[CC, "-std=c11", "-Wall", "-Wextra", "-Werror", f"-I{tmp_path}",
		 f"-I{ROOT / 'runtime' / 'c'}", str(tmp_path / "main.c"), str(source),
		 str(ROOT / "runtime" / "c" / "situ.c"), "-o", str(tmp_path / "main")],
		capture_output=True, text=True)
	assert built.returncode == 0, built.stderr[-2000:]
	ran = subprocess.run([str(tmp_path / "main")], capture_output=True,
	                     text=True)
	assert ran.stdout.split() == ["3", "1", "2", "3"], ran.stdout + ran.stderr
