"""The `edit` layer's owned copy holds the view's values, and says what it
does not hold (26.1388).

The view's getters came to return floats (26.1349, 26.1350) and the copies
went on declaring the integer of that width: C and C++ converted, an `f32`
of 1.5 copied out as 1, Rust did not compile, and Python's annotation was
an `int`. And a nested struct or a fixed array was absent from every copy
with nothing said.
"""
from __future__ import annotations

import os
import shutil
import struct as wire
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

import pytest							# noqa: E402

SCHEMA = """target buffer;
endian little;
struct pair { u8 x; u16 y; }
struct sample {
	u8   n;
	f32  f;
	f64  d;
	i24  a;
	bcd2 b;
	pair p;
	u16  w[2];
	u8   body[n];
}
"""

MESSAGE = (bytes([2]) + wire.pack("<fd", 1.5, -2.25)
           + (-3).to_bytes(3, "little", signed=True) + bytes([0x42])
           + bytes(3) + bytes(4) + b"hi")
SPELT   = ", ".join(f"0x{byte:02X}" for byte in MESSAGE)
WANTED  = "1.5 -2.25 -3 42 hi"

C = """#include "unit_edit.h"
#include <stdio.h>
int main(void)
{
	static uint8_t sent[] = { %s };
	uint8_t            store[8];
	situ_msg_t         msg;
	situ_sample_edit_t held;

	situ_msg_init(&msg, sent, sizeof sent);
	if (situ_sample_edit_decode(&msg, sizeof sent, store, sizeof store,
	                            &held) != SITU_OK) {
		return 1;
	}
	printf("%%g %%g %%d %%u %%.2s\\n", (double)held.f, held.d, (int)held.a,
	       (unsigned)held.b, (const char *)held.body);
	return 0;
}
"""


def _situc(target: str, out: Path, schema: Path) -> None:
	for extra in ([], ["--layer", "edit"]):
		done = subprocess.run(
			[sys.executable, str(ROOT / "bin" / "situc"), "build",
			 "--target", target, *extra, "--out", str(out), str(schema)],
			capture_output=True, text=True)
		assert done.returncode == 0, done.stderr


def _schema(tmp_path: Path) -> Path:
	schema = tmp_path / "unit.situ"
	schema.write_text(SCHEMA, encoding="ascii")
	return schema


@pytest.mark.skipif(shutil.which("cc") is None, reason="no C compiler")
def test_c(tmp_path: Path) -> None:
	_situc("c", tmp_path, _schema(tmp_path))
	(tmp_path / "main.c").write_text(C % SPELT, encoding="ascii")
	runtime = ROOT / "runtime" / "c"
	built = subprocess.run(
		["cc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-Wconversion",
		 f"-I{runtime}", f"-I{tmp_path}", str(tmp_path / "main.c"),
		 str(tmp_path / "unit.c"), str(runtime / "situ.c"),
		 "-o", str(tmp_path / "run")], capture_output=True, text=True)
	assert built.returncode == 0, built.stderr
	assert subprocess.run([str(tmp_path / "run")], capture_output=True,
	                      text=True).stdout.strip() == WANTED


@pytest.mark.skipif(shutil.which("c++") is None, reason="no C++ compiler")
def test_cpp_declares_what_the_getter_returns(tmp_path: Path) -> None:
	_situc("cpp", tmp_path, _schema(tmp_path))
	text = (tmp_path / "unit_edit.hpp").read_text(encoding="ascii")
	assert "\tfloat f;" in text and "\tdouble d;" in text
	(tmp_path / "use.cpp").write_text(
		'#include "unit_edit.hpp"\nint main() { return 0; }\n',
		encoding="ascii")
	built = subprocess.run(
		["c++", "-std=c++17", "-Wall", "-Wextra", "-Werror", "-Wconversion",
		 "-fsyntax-only", f"-I{ROOT / 'runtime' / 'c'}",
		 f"-I{ROOT / 'runtime' / 'cpp'}", f"-I{tmp_path}",
		 str(tmp_path / "use.cpp")], capture_output=True, text=True)
	assert built.returncode == 0, built.stderr


@pytest.mark.skipif(shutil.which("rustc") is None, reason="no rustc")
def test_rust_compiles(tmp_path: Path) -> None:
	_situc("rust", tmp_path, _schema(tmp_path))
	(tmp_path / "situ_rt.rs").write_text(
		(ROOT / "runtime" / "rust" / "situ_rt.rs").read_text(
			encoding="utf-8"), encoding="utf-8")
	text = (tmp_path / "unit_edit.rs").read_text(encoding="ascii")
	assert "pub f: f32," in text and "pub d: f64," in text
	(tmp_path / "main.rs").write_text("""mod situ_rt;
mod unit;
mod unit_edit;

fn main() {
	let sent = [%s];
	let mut store = [0u8; 8];
	let held = unit_edit::%s::decode(&sent, &mut store).unwrap();
	println!("{} {} {} {} {}", held.f, held.d, held.a, held.b,
		core::str::from_utf8(held.body).unwrap());
}
""" % (SPELT, next(line.split()[2].split("<")[0] for line in text.splitlines()
                 if line.startswith("pub struct "))), encoding="ascii")
	built = subprocess.run(
		["rustc", "--edition", "2021", "-A", "dead_code", "-o",
		 str(tmp_path / "run"), str(tmp_path / "main.rs")],
		capture_output=True, text=True)
	assert built.returncode == 0, built.stderr
	assert subprocess.run([str(tmp_path / "run")], capture_output=True,
	                      text=True).stdout.strip() == WANTED


def test_python(tmp_path: Path) -> None:
	_situc("python", tmp_path, _schema(tmp_path))
	(tmp_path / "main.py").write_text(f"""import unit, unit_edit
from situ_runtime import Message
raw  = bytes([{SPELT}])
held = unit_edit.sample_owned.decode(unit.sample.at(Message(bytearray(raw)), 0, len(raw)))
print(held.f, held.d, held.a, held.b, held.body.decode())
""", encoding="ascii")
	ran = subprocess.run(
		[sys.executable, str(tmp_path / "main.py")], capture_output=True,
		text=True, env={**os.environ, "PYTHONPATH": os.pathsep.join(
			[str(tmp_path), str(ROOT / "runtime" / "python")])})
	assert ran.stdout.strip() == WANTED, ran.stderr
	assert "\tf: float" in (tmp_path / "unit_edit.py").read_text(
		encoding="ascii")


@pytest.mark.parametrize("target, suffix", [
	("c", "h"), ("cpp", "hpp"), ("rust", "rs"), ("python", "py")])
def test_what_is_left_out_is_named(tmp_path: Path, target: str,
		suffix: str) -> None:
	_situc(target, tmp_path, _schema(tmp_path))
	text = (tmp_path / f"unit_edit.{suffix}").read_text(encoding="ascii")
	assert "`p`, a pair, is not copied" in text
	assert "`w`, a fixed array, is not copied" in text
