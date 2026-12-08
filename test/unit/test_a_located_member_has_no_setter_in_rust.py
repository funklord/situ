"""Rust emits no setter for a member placed by `at` (26.1364).

A located member is the message's, at an offset from its start, and a view
holds only its own bytes: C, C++ and Python emit no setter for one. Rust
emitted `set_v` as for any member at a dynamic offset, and it stored at the
member's nominal place in the frame -- `u8 v at off` wrote the element's
byte 1, whatever sat there. Found reading the Rust beside 26.1362.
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
struct idx { u8 off; u8 v at off [max = 5]; u8 tail; }
"""


@pytest.mark.skipif(RUSTC is None, reason="no rustc")
def test_there_is_no_setter_and_the_module_compiles(tmp_path: Path) -> None:
	(tmp_path / "unit.situ").write_text(SCHEMA, encoding="ascii")
	built = subprocess.run(
		[sys.executable, "-m", "situc", "build", str(tmp_path / "unit.situ"),
		 "--target", "rust", "--out", str(tmp_path)],
		capture_output=True, text=True, cwd=ROOT)
	assert built.returncode == 0, built.stderr[-1500:]
	text = (tmp_path / "unit.rs").read_text(encoding="utf-8")
	assert "fn set_v(" not in text, "a setter for a located member"
	assert "fn set_tail(" in text, "the member beside it lost its setter"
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
