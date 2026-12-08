"""`[endian]` on a float states its byte order (26.1351).

A float is a scalar of its width, and the check that `[endian]` sits on a
scalar of more than one byte read widths off `u` and `i` names only, so
`f64 min [endian = big]` was refused as if it had no byte order. Kaitai's
`f8be` in a little-endian file says exactly that -- shapefile's bounding
box, pickle's BINFLOAT -- and both imports failed to compile. And
`[bit_order]` on a float, which nothing reads, was accepted for the same
reason; it is refused as on any whole-byte scalar.
"""
from __future__ import annotations

import shutil
import struct
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from situc.diagnostics import SituError			# noqa: E402
from situc.parser import parse_text				# noqa: E402

SCHEMA = """target buffer;
endian little;
struct s {
	f64 a [endian = big];
	f32 b [endian = big];
	f64 c;
}
"""

BYTES = struct.pack(">d", 1.5) + struct.pack(">f", -2.25) + struct.pack("<d", 3.0)


def test_python_reads_each_in_its_order(tmp_path: Path) -> None:
	(tmp_path / "unit.situ").write_text(SCHEMA, encoding="ascii")
	built = subprocess.run(
		[sys.executable, "-m", "situc", "build", str(tmp_path / "unit.situ"),
		 "--target", "python", "--out", str(tmp_path)],
		capture_output=True, text=True, cwd=ROOT)
	assert built.returncode == 0, built.stderr[-1500:]
	shutil.copy(ROOT / "runtime" / "python" / "situ_runtime.py", tmp_path)
	probe = ("import unit\n"
	         f"data = bytearray({BYTES!r})\n"
	         "v = unit.s.at(unit.Message(data))\n"
	         "print(v.a, v.b, v.c)\n")
	done = subprocess.run([sys.executable, "-c", probe], capture_output=True,
	                      text=True, cwd=tmp_path)
	assert done.returncode == 0, done.stderr[-1500:]
	assert done.stdout == "1.5 -2.25 3.0\n", done.stdout


def test_bit_order_on_a_float_is_refused() -> None:
	with pytest.raises(SituError, match="means nothing here"):
		parse_text("target buffer;\nendian little;\n"
		           "struct s { f32 a [bit_order = lsb_first]; }\n")
