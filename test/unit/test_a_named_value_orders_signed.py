"""A named value's comparison orders signed where an operand may be negative.

A `let` computes modulo 2^64 (26.1056), and every reader cast its operands to
an unsigned 64-bit type, so a comparison inherited that order: `i32 x; let u8
neg = x < 0;` was 0 for x = -1, in all four languages, both walkers and the
dissector alike. The order now follows what the operands can be (26.1431):
signed where one may be negative, by an explicit `int64_t` or `i64` cast,
unsigned where neither may, and refused where one may be negative and the
other may reach 2^63.

The values are worked by hand: x = -1, b = 3, y = -2.
"""

from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from situc import pack as packer
from situc.cli import analyse, main
from situc.diagnostics import SituError
from situc.dissector import generate
from situc.parser import parse, parse_text
from test_dissector import LUA, _walked, read_back
from walker.image import load

ROOT = Path(__file__).resolve().parents[2]
RUNTIME = ROOT / "runtime"

SCHEMA = ("target buffer;\nendian big;\n"
          "struct ordered {\n"
          "\ti32 x;\n\tu8 b;\n\ti16 y;\n\ti8 z;\n"
          "\tlet u8 neg = x < 0;\n"
          "\tlet u8 gt = x > 5;\n"
          "\tlet u8 lt = x < b;\n"
          "\tlet u8 le = y <= x;\n"
          "\tlet u8 un = b >= 3;\n"
          "\tlet u8 diff = b - 4 < 0;\n"
          "\tlet i16 half = z / 2;\n"
          "\tlet i16 rest = z % 2;\n"
          "\tlet i16 by_b = z / b;\n"
          "\tlet i16 shifted = z >> 1;\n"
          "\tlet i64 far = z >> 70;\n"
          "\tlet u8 small = z / 2 < -2;\n"
          "\tlet u8 both = b > 2 && y;\n"
          "\tlet u8 either = b == 9 || x >= 0;\n"
          "\tlet u8 none = !b;\n"
          "\tlet u8 other = !(b == 4 || !both);\n"
          "\tlet i32 least = min(x, b);\n"
          "\tlet i32 most = max(y, b);\n"
          "\tlet u8 body = max(b, 12) - 12;\n"
          "\tlet u8 held = min(max(b, 7), 9);\n"
          "}\n")

MESSAGE = bytes.fromhex("ffffffff 03 fffe f9")
NAMES = ("neg", "gt", "lt", "le", "un", "diff", "half", "rest", "by_b",
         "shifted", "far", "small", "both", "either", "none", "other",
         "least", "most", "body", "held")
#: -1 < 0, -1 > 5, -1 < 3, -2 <= -1, 3 >= 3, 3 - 4 < 0; then with z = -7,
#: truncating as C does (26.1433): -7 / 2 = -3, -7 % 2 = -1, -7 / 3 = -2,
#: -7 >> 1 = -4 (the sign kept), -7 >> 70 = -1 (the sign itself), and
#: -3 < -2. And what 26.1982 lets a named value say: 3 > 2 and -2 is not 0;
#: neither 3 == 9 nor -1 >= 0; 3 is not 0; neither 3 == 4 nor `both` 0; the
#: lesser of -1 and 3, the greater of -2 and 3, 12 - 12, and 7 of 7 and 9.
WANT = ["1", "0", "1", "1", "1", "1", "-3", "-1", "-2", "-4", "-1", "1",
        "1", "0", "0", "1", "-1", "3", "0", "7"]


def _build(tmp_path: Path, target: str) -> Path:
	schema = tmp_path / "ordered.situ"
	schema.write_text(SCHEMA, encoding="ascii")
	out = tmp_path / target
	assert main(["build", str(schema), "--target", target,
	             "--out", str(out)]) == 0
	return out


@pytest.mark.skipif(shutil.which("gcc") is None, reason="no C compiler")
def test_c(tmp_path: Path) -> None:
	out = _build(tmp_path, "c")
	gets = ", ".join(f"(long long)situ_ordered_{name}_get(v)" for name in NAMES)
	(out / "main.c").write_text(f'''#include <stdio.h>
#include "ordered.h"
int main(void)
{{
	uint8_t buf[] = {{{", ".join(str(b) for b in MESSAGE)}}};
	situ_msg_t msg;
	situ_view_t v;
	situ_msg_init(&msg, buf, sizeof buf);
	if (situ_ordered_view(&msg, 0u, &v) != SITU_OK) return 1;
	printf("{"%lld " * len(NAMES)}\\n", {gets});
	return 0;
}}
''', encoding="ascii")
	built = subprocess.run(
		["gcc", "-std=c99", "-Os", "-Wall", "-Wextra", "-Werror",
		 f"-I{RUNTIME / 'c'}", f"-I{out}", str(out / "main.c"),
		 str(out / "ordered.c"), str(RUNTIME / "c" / "situ.c"),
		 "-o", str(out / "r")], capture_output=True, text=True)
	assert built.returncode == 0, built.stderr
	ran = subprocess.run([str(out / "r")], capture_output=True, text=True)
	assert ran.stdout.split() == WANT, ran.stdout


@pytest.mark.skipif(shutil.which("g++") is None, reason="no C++ compiler")
def test_cpp(tmp_path: Path) -> None:
	out = _build(tmp_path, "cpp")
	gets = ", ".join(f"(long long)v.{name}()" for name in NAMES)
	(out / "main.cpp").write_text(f'''#include <cstdio>
#include "ordered.hpp"
int main()
{{
	std::uint8_t buf[] = {{{", ".join(str(b) for b in MESSAGE)}}};
	situ_msg_t msg;
	situ_view_t raw;
	situ_msg_init(&msg, buf, sizeof buf);
	if (situ_view_at(&msg, 0u, sizeof buf, &raw) != SITU_OK) return 1;
	const ::situ::ordered v(raw);
	std::printf("{"%lld " * len(NAMES)}\\n", {gets});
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
def test_rust(tmp_path: Path) -> None:
	out = _build(tmp_path, "rust")
	shutil.copy(RUNTIME / "rust" / "situ_rt.rs", out / "situ_rt.rs")
	gets = ", ".join(f"v.{name}()" for name in NAMES)
	(out / "main.rs").write_text(f'''mod situ_rt;
#[allow(dead_code)]
mod ordered;
fn main() {{
	let buf: Vec<u8> = vec![{", ".join(str(b) for b in MESSAGE)}];
	let v = ordered::Ordered::new(&buf).unwrap();
	println!("{"{} " * len(NAMES)}", {gets});
}}
''', encoding="ascii")
	built = subprocess.run(
		["rustc", "--edition", "2021", "-O", "-D", "warnings", "-A",
		 "unused-attributes", "-o", str(out / "r"), str(out / "main.rs")],
		capture_output=True, text=True)
	assert built.returncode == 0, built.stderr
	ran = subprocess.run([str(out / "r")], capture_output=True, text=True)
	assert ran.stdout.split() == WANT, ran.stdout + ran.stderr


def test_python(tmp_path: Path) -> None:
	out = _build(tmp_path, "python")
	shutil.copy(RUNTIME / "python" / "situ_runtime.py",
	            out / "situ_runtime.py")
	gets = ", ".join(f"v.{name}" for name in NAMES)
	(out / "main.py").write_text(f'''import situ_runtime as rt
import ordered
v = ordered.ordered.at(rt.Message(bytearray({MESSAGE!r})), 0)
for x in ({gets},):
	print(x)
''', encoding="ascii")
	ran = subprocess.run([sys.executable, str(out / "main.py")],
	                     capture_output=True, text=True, cwd=out)
	assert ran.stdout.split() == WANT, ran.stdout + ran.stderr


def test_the_walkers_read_them_alike(tmp_path: Path) -> None:
	"""The packed program flips both operands' sign bit, which orders
	64-bit values signed with the walkers' unsigned comparison."""
	schema = tmp_path / "ordered.situ"
	schema.write_text(SCHEMA, encoding="ascii")
	source, resolved, _ = analyse(schema)
	parsed = parse(source)
	image = load(packer.pack(parsed, resolved, metadata=True)[0])
	_, read = _walked(image, "ordered", MESSAGE)
	assert [str(read[name]) for name in NAMES] == WANT, read


@pytest.mark.skipif(LUA is None, reason="no Lua interpreter")
def test_the_dissector_shows_them_alike(tmp_path: Path) -> None:
	schema = tmp_path / "ordered.situ"
	schema.write_text(SCHEMA, encoding="ascii")
	source, resolved, _ = analyse(schema)
	lua = tmp_path / "ordered.lua"
	lua.write_text(generate(parse(source), resolved, "ordered"),
	               encoding="ascii")
	_, rows = read_back(lua, "ordered", MESSAGE)
	shown = {field.rpartition(".")[2]: value
	         for field, _, _, value in rows if field.startswith("ordered.")}
	assert [shown.get(name) for name in NAMES] == WANT, rows


def test_no_64_bit_order_is_refused() -> None:
	"""A value that may be negative against one that may be 2^63 or more."""
	with pytest.raises(SituError, match="no 64-bit order holds both|"
	                                    "may be 2\\^63 or more"):
		parse_text("target buffer;\nendian big;\nstruct s { i8 a; u64 big; "
		           "let u8 c = a < big; }\n", path="s.situ")


def test_a_comparison_of_unsigned_values_is_spelled_as_it_was(
		tmp_path: Path) -> None:
	"""Neither side negative: no cast, so a schema that was right reads
	the same and its generated code is unchanged."""
	schema = tmp_path / "plain.situ"
	schema.write_text("target buffer;\nendian big;\nstruct plain { u8 a; "
	                  "u16 b; let u8 c = a < b; }\n", encoding="ascii")
	out = tmp_path / "c"
	assert main(["build", str(schema), "--target", "c",
	             "--out", str(out)]) == 0
	assert "int64_t)" not in (out / "plain.h").read_text().replace(
		"(uint64_t)", "").replace("(uint64_t", "")
