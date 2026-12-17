"""A struct named `property`, as MQTT 5 has one, is importable in Python
(26.1535).

Every generated class decorates with `@property`, `@classmethod` and
`@staticmethod`, and a class of that name is what each later one found: the
module raised a TypeError on import. 26.1413 had mended it for a member of
the name. Read, refused and imported beside its edit and build modules.
"""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]

READ = """
import sys
import named as m, named_edit, named_build
data = bytearray([1, 1, 1, 65, 0, 2, 0, 5, 65, 120])
view = m.outer.at(m.Message(data), 0, len(data))
view.validate()
assert bytes(view.items(0).d) == b"A" and view.t == 5
assert bytes(view.s) == b"A" and view.one.kind == m.k.b
data[7] = 200
try:
	view.validate()
except m.ConstraintError:
	print("read")
"""


@pytest.mark.parametrize("name", ["property", "classmethod", "staticmethod",
                                  "bytes", "range"])
def test_every_module_imports_and_reads(tmp_path: Path, name: str) -> None:
	(tmp_path / "named.situ").write_text(f"""target buffer;
endian big;
enum k : u8 {{ a = 1, b = 2 }}
struct {name} {{ u8 n; k kind; u8 d[n]; }}
struct outer {{ u8 c; {name} items[c]; {name} one; u16 t [max = 9];
	u8 s[] until "x"; }}
""", encoding="ascii")
	subprocess.run([sys.executable, str(ROOT / "bin" / "situc"), "build",
	                str(tmp_path / "named.situ"), "--target", "python",
	                "--layer", "edit", "--out", str(tmp_path)], check=True,
	               capture_output=True, timeout=300)
	(tmp_path / "read.py").write_text(READ, encoding="ascii")
	ran = subprocess.run([sys.executable, "read.py"], cwd=tmp_path,
	                     capture_output=True, text=True, timeout=60,
	                     env={"PYTHONPATH": str(ROOT / "runtime" / "python")})
	assert ran.stdout == "read\n", ran.stderr[-800:]
