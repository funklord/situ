"""An action writes a `reserved [must_be_one]` run as ones (26.1278).

26.1270 wrote each sibling of a clear, set or trigger at the value that
leaves it alone, and 26.1271's update the same; a reserved run took 0
unless it was `[preserve]`. A run the datasheet says must be written as
ones was written as zeros by every action in every language, and the
generated checks agreed, since they derive their expectation from the
same `register_action`. The words below are worked out by hand from
the schema, not from that derivation.
"""

from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from every_schema import ROOT
from situc import ast
from situc.codegen import register_action
from situc.codegen.c import generate as generate_c
from situc.codegen.python import generate as generate_py
from situc.layout import solve
from situc.parser import parse_text
from situc.resolve import ResolvedSchema, resolve

CC = shutil.which("gcc") or shutil.which("cc")

SCHEMA = """target mmio;
endian little;
bit_order lsb_first;

register st @ 0x10 {
	width = 32; access_width = 32;
	bit en  [rw];
	bit err [w1c];
	reserved u2  [must_be_one];
	reserved u28 [must_be_zero];
}
"""

#: From a register reading all ones. Clearing `err` reads first and
#: carries `en` (1), writes err 1, bits 2-3 as ones and bits 4-31 as
#: zeros: 0xF. Updating `en` to 0 needs no read -- nothing else is kept
#: -- and writes en 0, err 0 (leave it), bits 2-3 ones: 0xC.
CLEARED = 0x0000000F
UPDATED = 0x0000000C


def _built() -> tuple[ast.Schema, ResolvedSchema]:
	schema = parse_text(SCHEMA)
	return schema, resolve(schema, solve(schema))


def test_the_derivation_writes_the_ones() -> None:
	"""The shared derivation every backend emits from."""
	_, resolved = _built()
	struct = resolved.structs["st"]
	full = 0xFFFFFFFF
	held = register_action.action(struct, "err", True)
	assert ((full & held.keep) | held.ones if held.read else held.ones) \
		== CLEARED
	update = register_action.update(struct, "en")
	assert update is not None and not update.read
	assert update.ones & ~0x1 == UPDATED
	keep, ones = register_action.unchanged(struct)
	assert ((full & keep) | ones) & ~0x1 == UPDATED


@pytest.mark.skipif(CC is None, reason="no C compiler")
def test_c(tmp_path: Path) -> None:
	schema, resolved = _built()
	(tmp_path / "reg.h").write_text(
		generate_c(schema, resolved, "reg").header, encoding="ascii")
	(tmp_path / "main.c").write_text("""#include <stdio.h>
#include <string.h>
#include "reg.h"
int main(void)
{
	static uint8_t block[20];
	memset(block, 0xFF, sizeof block);
	situ_st_err_clear(block);
	printf("%08x ", (unsigned)situ_st_read(block));
	memset(block, 0xFF, sizeof block);
	situ_st_en_update(block, 0);
	printf("%08x\\n", (unsigned)situ_st_read(block));
	return 0;
}
""", encoding="ascii")
	built = subprocess.run(
		[CC or "cc", "-std=c11", "-Wall", "-Wextra", "-Werror",
		 f"-I{ROOT / 'runtime' / 'c'}", "main.c", "-o", "run"],
		cwd=tmp_path, capture_output=True, text=True, timeout=300)
	assert built.returncode == 0, built.stderr[-3000:]
	ran = subprocess.run([str(tmp_path / "run")], capture_output=True,
	                     text=True, timeout=60)
	assert ran.stdout.strip() == f"{CLEARED:08x} {UPDATED:08x}", ran.stdout


def test_python(tmp_path: Path) -> None:
	schema, resolved = _built()
	emitted = generate_py(schema, resolved, "reg")
	(tmp_path / "reg.py").write_text(
		str(getattr(emitted, "module", emitted)), encoding="ascii")
	ran = subprocess.run(
		[sys.executable, "-I", "-c",
		 "import sys; sys.path[:0] = [sys.argv[1], sys.argv[2]]\n"
		 "import reg\n"
		 "w = reg.st.word(0xffffffff)\n"
		 "print(f'{w.clear_err().raw:08x} "
		 "{w.unchanged().with_en(0).raw:08x}')",
		 str(tmp_path), str(ROOT / "runtime" / "python")],
		cwd=tmp_path, capture_output=True, text=True, timeout=120)
	assert ran.stdout.strip() == f"{CLEARED:08x} {UPDATED:08x}", ran.stderr
