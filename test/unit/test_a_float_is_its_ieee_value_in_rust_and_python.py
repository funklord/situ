"""A float field's accessors carry its IEEE 754 value in Rust and Python
(26.1350).

8.1 says `f32` and `f64` are IEEE 754. C and C++ declare `float` and
`double` and, since 26.1349, return the value; Rust returned the bit
pattern as `u64` and Python as `int`, so one field was two different things
depending on the language read from. Rust now has `f32`/`f64` through
`from_bits`/`to_bits`, Python `float` through the runtime's
`float_from_bits`/`float_to_bits`. `f16` stays its bits in all four: C has
no type for it, and Rust none that is stable.
"""
from __future__ import annotations

import shutil
import struct
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
RUSTC = shutil.which("rustc")

SCHEMA = """target buffer;
endian big;
struct s {
	f64 a;
	f32 b;
	u8  n;
	f64 w[n];
}
"""

#: 1.5, -2.25, then a run of two: 3.0 and -0.125.
BYTES = (struct.pack(">d", 1.5) + struct.pack(">f", -2.25) + bytes([2])
         + struct.pack(">d", 3.0) + struct.pack(">d", -0.125))

RUST_MAIN = """mod situ_rt;
mod unit;
fn main() {
	let mut bytes: Vec<u8> = vec![%s];
	{
		let v = unit::S::new(&bytes).unwrap();
		println!("{} {} {} {}", v.a(), v.b(), v.w(0).unwrap(), v.w(1).unwrap());
	}
	{
		let mut m = unit::SMut::new(&mut bytes).unwrap();
		m.set_a(-0.5);
	}
	let v = unit::S::new(&bytes).unwrap();
	println!("{} {:02x}{:02x}", v.a(), bytes[0], bytes[1]);
}
"""


def _build(tmp_path: Path, target: str) -> None:
	(tmp_path / "unit.situ").write_text(SCHEMA, encoding="ascii")
	built = subprocess.run(
		[sys.executable, "-m", "situc", "build", str(tmp_path / "unit.situ"),
		 "--target", target, "--out", str(tmp_path)],
		capture_output=True, text=True, cwd=ROOT)
	assert built.returncode == 0, built.stderr[-1500:]


@pytest.mark.skipif(RUSTC is None, reason="no rustc")
def test_rust_reads_and_writes_the_value(tmp_path: Path) -> None:
	_build(tmp_path, "rust")
	(tmp_path / "situ_rt.rs").write_text(
		(ROOT / "runtime" / "rust" / "situ_rt.rs").read_text(encoding="ascii")
		.replace("#![no_std]\n", ""), encoding="ascii")
	listed = ", ".join(str(byte) for byte in BYTES)
	(tmp_path / "main.rs").write_text(RUST_MAIN % listed, encoding="ascii")
	assert RUSTC is not None
	done = subprocess.run(
		[RUSTC, "--edition", "2021", "-D", "warnings", "-A", "dead_code",
		 "main.rs", "-o", "main"], capture_output=True, text=True, cwd=tmp_path)
	assert done.returncode == 0, done.stderr[-2000:]
	ran = subprocess.run([str(tmp_path / "main")], capture_output=True,
	                     text=True)
	assert ran.stdout == "1.5 -2.25 3 -0.125\n-0.5 bfe0\n", ran.stdout


def test_python_reads_and_writes_the_value(tmp_path: Path) -> None:
	_build(tmp_path, "python")
	shutil.copy(ROOT / "runtime" / "python" / "situ_runtime.py", tmp_path)
	probe = ("import unit\n"
	         f"data = bytearray({BYTES!r})\n"
	         "v = unit.s.at(unit.Message(data), 0, len(data))\n"
	         "print(v.a, v.b, v.w(0), v.w(1))\n"
	         "v.a = -0.5\n"
	         "print(v.a, data[:2].hex())\n")
	done = subprocess.run([sys.executable, "-c", probe], capture_output=True,
	                      text=True, cwd=tmp_path)
	assert done.returncode == 0, done.stderr[-1500:]
	assert done.stdout == "1.5 -2.25 3.0 -0.125\n-0.5 bfe0\n", done.stdout
