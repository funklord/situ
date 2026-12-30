"""The C harness hands a float to its sink as a comparison, not as an integer.

`(uint64_t)held` of a float below nought, or past 2^64, is undefined, and the
harness is built with UBSan: the first negative one a run drew stopped it, and
reported a fault in code that had none (26.1892).
"""

from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT     = Path(__file__).resolve().parents[2]
COMPILER = shutil.which("cc") or shutil.which("gcc")

#: Every place the harness reads a scalar: a plain member, a fixed run, an
#: arm's, an arm's run, and a later version's.
SCHEMA = """target buffer;
endian big;
bit_order msb_first;
struct s [version = v] {
	u8   v;
	f32  plain;
	f64  run[2];
	u8   k;
	variant arm switch (k) {
		case 1: f32 one;
		case 2: f32 two[2];
		default: error;
	}
	f32  late [since = 2];
}
"""


@pytest.mark.skipif(COMPILER is None, reason="no C compiler")
def test_a_negative_float_everywhere(tmp_path: Path) -> None:
	schema = tmp_path / "unit.situ"
	schema.write_text(SCHEMA, encoding="ascii")
	for command in ("build", "gen-fuzz"):
		done = subprocess.run(
			[sys.executable, "-m", "situc", command, str(schema), "--out",
			 str(tmp_path)], cwd=ROOT, capture_output=True, text=True)
		assert done.returncode == 0, done.stderr
	runtime = ROOT / "runtime" / "c"
	built = subprocess.run(
		[COMPILER or "cc", "-std=c11", "-O1", "-DSITU_FUZZ_STANDALONE",
		 "-Wall", "-Wextra", "-Werror",
		 "-fsanitize=float-cast-overflow,undefined",
		 "-fno-sanitize-recover=all",
		 f"-I{runtime}", f"-I{tmp_path}", str(tmp_path / "unit_fuzz.c"),
		 str(tmp_path / "unit.c"), str(runtime / "situ.c"), "-o",
		 str(tmp_path / "fuzz")], capture_output=True, text=True)
	assert built.returncode == 0, built.stderr

	minus = bytes.fromhex("BF800000")
	wide  = bytes.fromhex("BFF0000000000000")
	for arm in (b"\x01" + minus, b"\x02" + minus * 2):
		ran = subprocess.run(
			[str(tmp_path / "fuzz")],
			input=b"\x00\x02" + minus + wide * 2 + arm + minus,
			capture_output=True, timeout=60)
		assert ran.returncode == 0, ran.stderr
