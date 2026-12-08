"""A struct argument nothing reads compiles in Rust (26.1338).

A struct may declare a parameter and read it nowhere -- `import-ksy`
declares one per `_root` path a struct reads, and a member reading it
may be one the import could not say. Rust's `required` takes the
struct's arguments where any member is variable, and took this one and
read it nowhere: `unused variable` under `-D warnings`, five schemas
imported from Kaitai's gallery. As C's `void_unused_arguments` does
(26.1337), a last pass binds each argument a body never reads.
"""

from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
RUSTC = shutil.which("rustc")

SCHEMA = """target buffer;
endian little;
struct x { u8 n; u8 d[n]; }
struct t { parameter u8 v [stream]; x r; u16 a; }
"""


@pytest.mark.skipif(RUSTC is None, reason="no rustc")
def test_it_compiles_under_deny_warnings(tmp_path: Path) -> None:
	(tmp_path / "unit.situ").write_text(SCHEMA, encoding="ascii")
	built = subprocess.run(
		[sys.executable, "-m", "situc", "build", str(tmp_path / "unit.situ"),
		 "--target", "rust", "--out", str(tmp_path)],
		capture_output=True, text=True, cwd=ROOT)
	assert built.returncode == 0, built.stderr[-1500:]
	(tmp_path / "situ_rt.rs").write_text(
		(ROOT / "runtime" / "rust" / "situ_rt.rs").read_text(encoding="ascii")
		.replace("#![no_std]\n", ""), encoding="ascii")
	(tmp_path / "main.rs").write_text(
		"mod situ_rt;\n#[allow(dead_code)]\nmod unit;\nfn main() {}\n",
		encoding="ascii")
	assert RUSTC is not None
	done = subprocess.run(
		[RUSTC, "--edition", "2021", "-D", "warnings", "main.rs", "-o",
		 "main"], capture_output=True, text=True, cwd=tmp_path)
	assert done.returncode == 0, done.stderr[-2000:]
