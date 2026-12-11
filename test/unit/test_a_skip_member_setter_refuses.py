"""A setter of a member read past leading whitespace refuses a whitespace value.

`u8 open skip` is read past any leading whitespace. Set to a tab, it was
written, and the reader then passed over the tab and took the next byte for
`open` -- a message `validate` accepts and every reader reads as another.
The builders refuse such a value (26.1430); the setters do too, as the holder
decided (2026-12-11, 26.1432): C's and C++'s, which have no error channel,
write nothing, Python's raises `ConstraintError` and Rust's panics -- the
Rust form of raising that keeps the setter's 1.0 signature, which a
`Result` would have broken (`test_what_1_0_promised_still_holds`).

Over `(AB`: a tab leaves `28 41 42`, and `[` makes it `5b 41 42`.
"""

from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from situc.cli import main

ROOT = Path(__file__).resolve().parents[2]
RUNTIME = ROOT / "runtime"

SCHEMA = ("target buffer;\nendian big;\nwhitespace ' ' | '\\t';\n"
          "struct opened { u8 open skip; u8 d[remaining]; }\n")

MESSAGE = b"(AB"
#: After a tab, then after `[`.
WANT = ["284142", "5b4142"]


def _build(tmp_path: Path, target: str) -> Path:
	schema = tmp_path / "opened.situ"
	schema.write_text(SCHEMA, encoding="ascii")
	out = tmp_path / target
	assert main(["build", str(schema), "--target", target,
	             "--out", str(out)]) == 0
	return out


@pytest.mark.skipif(shutil.which("gcc") is None, reason="no C compiler")
def test_c_writes_nothing(tmp_path: Path) -> None:
	out = _build(tmp_path, "c")
	(out / "main.c").write_text(f'''#include <stdio.h>
#include "opened.h"
static void say(const uint8_t *b)
{{
	printf("%02x%02x%02x\\n", b[0], b[1], b[2]);
}}
int main(void)
{{
	uint8_t buf[] = {{{", ".join(str(b) for b in MESSAGE)}}};
	situ_msg_t msg;
	situ_view_t v;
	situ_msg_init(&msg, buf, sizeof buf);
	if (situ_opened_view(&msg, 0u, sizeof buf, &v) != SITU_OK) return 1;
	situ_opened_open_set(v, 9u);
	say(buf);
	situ_opened_open_set(v, 0x5bu);
	say(buf);
	return 0;
}}
''', encoding="ascii")
	built = subprocess.run(
		["gcc", "-std=c99", "-Os", "-Wall", "-Wextra", "-Werror",
		 f"-I{RUNTIME / 'c'}", f"-I{out}", str(out / "main.c"),
		 str(out / "opened.c"), str(RUNTIME / "c" / "situ.c"),
		 "-o", str(out / "r")], capture_output=True, text=True)
	assert built.returncode == 0, built.stderr
	ran = subprocess.run([str(out / "r")], capture_output=True, text=True)
	assert ran.stdout.split() == WANT, ran.stdout


@pytest.mark.skipif(shutil.which("g++") is None, reason="no C++ compiler")
def test_cpp_writes_nothing(tmp_path: Path) -> None:
	out = _build(tmp_path, "cpp")
	(out / "main.cpp").write_text(f'''#include <cstdio>
#include "opened.hpp"
static void say(const std::uint8_t *b)
{{
	std::printf("%02x%02x%02x\\n", b[0], b[1], b[2]);
}}
int main()
{{
	std::uint8_t buf[] = {{{", ".join(str(b) for b in MESSAGE)}}};
	situ_msg_t msg;
	situ_view_t raw;
	situ_msg_init(&msg, buf, sizeof buf);
	if (situ_view_at(&msg, 0u, sizeof buf, &raw) != SITU_OK) return 1;
	::situ::opened v(raw);
	v.set_open(9u);
	say(buf);
	v.set_open(0x5bu);
	say(buf);
	return 0;
}}
''', encoding="ascii")
	built = subprocess.run(
		["g++", "-std=c++17", "-Os", "-Wall", "-Wextra", "-Werror",
		 f"-I{RUNTIME / 'c'}", f"-I{RUNTIME / 'cpp'}", f"-I{out}",
		 str(out / "main.cpp"), str(RUNTIME / "c" / "situ.c"),
		 "-o", str(out / "r")], capture_output=True, text=True)
	assert built.returncode == 0, built.stderr
	ran = subprocess.run([str(out / "r")], capture_output=True, text=True)
	assert ran.stdout.split() == WANT, ran.stdout


@pytest.mark.skipif(shutil.which("rustc") is None, reason="no Rust compiler")
def test_rust_panics(tmp_path: Path) -> None:
	out = _build(tmp_path, "rust")
	shutil.copy(RUNTIME / "rust" / "situ_rt.rs", out / "situ_rt.rs")
	(out / "main.rs").write_text(f'''mod situ_rt;
#[allow(dead_code)]
mod opened;
fn main() {{
	let mut buf: Vec<u8> = vec![{", ".join(str(b) for b in MESSAGE)}];
	std::panic::set_hook(Box::new(|_| {{}}));
	{{
		let mut v = opened::OpenedMut::new(&mut buf).unwrap();
		let refused = std::panic::catch_unwind(std::panic::AssertUnwindSafe(
			|| v.set_open(9))).is_err();
		println!("{{}}", refused);
	}}
	println!("{{:02x}}{{:02x}}{{:02x}}", buf[0], buf[1], buf[2]);
	{{
		let mut v = opened::OpenedMut::new(&mut buf).unwrap();
		v.set_open(0x5b);
		println!("true");
	}}
	println!("{{:02x}}{{:02x}}{{:02x}}", buf[0], buf[1], buf[2]);
}}
''', encoding="ascii")
	built = subprocess.run(
		["rustc", "--edition", "2021", "-O", "-D", "warnings", "-A",
		 "unused-attributes", "-o", str(out / "r"), str(out / "main.rs")],
		capture_output=True, text=True)
	assert built.returncode == 0, built.stderr
	ran = subprocess.run([str(out / "r")], capture_output=True, text=True)
	assert ran.stdout.split() == ["true", WANT[0], "true", WANT[1]], \
		ran.stdout + ran.stderr


def test_python_raises(tmp_path: Path) -> None:
	out = _build(tmp_path, "python")
	shutil.copy(RUNTIME / "python" / "situ_runtime.py",
	            out / "situ_runtime.py")
	(out / "main.py").write_text(f'''import situ_runtime as rt
import opened
buf = bytearray({MESSAGE!r})
v = opened.opened.at(rt.Message(buf), 0, len(buf))
try:
	v.open = 9
	print("written")
except rt.ConstraintError:
	print("refused")
print(bytes(v._msg.buffer[:3]).hex())
v.open = 0x5b
print(bytes(v._msg.buffer[:3]).hex())
''', encoding="ascii")
	ran = subprocess.run([sys.executable, str(out / "main.py")],
	                     capture_output=True, text=True, cwd=out)
	assert ran.stdout.split() == ["refused", *WANT], ran.stdout + ran.stderr
