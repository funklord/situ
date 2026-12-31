"""A schema's name that a language or its headers already use (26.1962).

`linux` and `unix` are 1 to gcc and g++ unless told `-std=c..`, `errno` is a
call once its header is read, `class` is what ASN.1 names the top of a tag,
and `std` is the namespace the C++ is written with. Each is compiled where
it means that, by a consumer who includes what defines it.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT    = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from situc.diagnostics import SituError				# noqa: E402
from situc.parser import parse_text				# noqa: E402

RUNTIME = ROOT / "runtime"

SCHEMA = """target buffer;
endian big;
enum host : u8 { linux = 1, unix = 3, NULL = 4, errno = 5, default = pass, }
enum mark : u8[2] { unix = "ab", errno = "cd", default = error, }
struct m { host unix; u8 linux; u8 stdin; mark i386; u8 n; u8 EOF[n]; }
struct std { u8 rt; }
struct rt { std std; }
struct errno { u8 errno; }
struct extent { u8 extent; }
struct holds { std a; rt b; errno c; extent d; }
struct item {
	tlv f (
		tag_type     = u8,
		tag_decode   = { class = tag >> 6, def = tag & 0x3f },
		tag_extend   = { def = switch (def) { case 63: u8 + 63 } },
		tag_running  = { while = previous + def },
		tag_identity = while,
		value_size   = switch (class) {
			case 0: 4, case 1: prefixed(u8), default: error },
		known = {
			1 : { name = unix, wire = 0, type = u32, form = number },
			2 : { name = NULL, wire = 1, type = u16, form = run },
		},
		duplicate_tags = allowed,
		unknown = skip
	);
}
"""

HEADERS = ("errno", "stdio", "stddef", "assert")


def _build(target: str, out: Path) -> None:
	(out / "names.situ").write_text(SCHEMA, encoding="ascii")
	layer = [] if target == "picolisp" else ["--layer", "edit"]
	subprocess.run(
		[sys.executable, "-m", "situc", "build", str(out / "names.situ"),
		 "--target", target, *layer, "--out", str(out)],
		check=True, capture_output=True, cwd=ROOT, timeout=120)


@pytest.mark.parametrize("target, compiler", [("c", "gcc"), ("cpp", "g++")])
@pytest.mark.parametrize("included", [(), HEADERS])
def test_it_compiles_in_the_mode_the_compiler_is_in(target: str, compiler: str,
		included: tuple[str, ...], tmp_path: Path) -> None:
	if shutil.which(compiler) is None:
		pytest.skip(f"no {compiler}")
	_build(target, tmp_path)
	end    = "hpp" if target == "cpp" else "h"
	source = tmp_path / f"uses.{'cpp' if target == 'cpp' else 'c'}"
	source.write_text(
		"".join(f"#include <{one}.h>\n" for one in included)
		+ f'#include "names.{end}"\n#include "names_build.{end}"\n',
		encoding="ascii")
	mode = "gnu++20" if target == "cpp" else "gnu11"
	done = subprocess.run(
		[compiler, f"-std={mode}", "-Wall", "-Werror", "-fsyntax-only",
		 f"-I{RUNTIME / 'c'}", f"-I{RUNTIME / 'cpp'}", f"-I{tmp_path}",
		 str(source)], capture_output=True, text=True, timeout=120, check=False)
	assert done.returncode == 0, done.stderr


@pytest.mark.skipif(shutil.which("rustc") is None, reason="no rustc")
def test_it_compiles_in_rust(tmp_path: Path) -> None:
	_build("rust", tmp_path)
	shutil.copy(RUNTIME / "rust" / "situ_rt.rs", tmp_path / "situ_rt.rs")
	(tmp_path / "lib.rs").write_text(
		"#![allow(dead_code)]\npub mod situ_rt;\npub mod names;\n",
		encoding="ascii")
	done = subprocess.run(
		["rustc", "--edition", "2021", "--crate-type", "lib", "--emit",
		 "metadata", "-o", str(tmp_path / "lib.rmeta"),
		 str(tmp_path / "lib.rs")],
		capture_output=True, text=True, timeout=120, check=False)
	assert done.returncode == 0, done.stderr


#: What a writer, a reader or an item has a name for already.
PARTS = ("class", "value", "out", "cap", "self", "len", "view", "head",
         "bytes", "nonneg", "this", "int")

PART = """struct a_%s {
	tlv f (
		tag_type = u8,
		tag_decode = { %s = tag >> 6, key = tag & 0x3f },
		tag_identity = key,
		value_size = switch (%s) {
			case 0: 4, case 1: prefixed(u8), default: error },
		duplicate_tags = allowed, unknown = skip
	);
}
struct b_%s {
	tlv f (
		tag_type = u8,
		tag_decode = { %s = tag >> 4, key = tag & 15 },
		tag_extend = { %s = switch (%s) { case 15: u8 + 15 } },
		tag_identity = key,
		value_size = switch (key) { default: %s },
		duplicate_tags = allowed, unknown = skip
	);
}
"""


@pytest.mark.parametrize("target", ["c", "cpp", "rust", "python"])
def test_a_part_may_have_the_name_of_an_argument(target: str,
		tmp_path: Path) -> None:
	"""A part `len` built in Python and failed when an item was written."""
	schema = "target buffer;\nendian big;\n" + "".join(
		PART.replace("%s", one) for one in PARTS)
	(tmp_path / "parts.situ").write_text(schema, encoding="ascii")
	subprocess.run(
		[sys.executable, "-m", "situc", "build", str(tmp_path / "parts.situ"),
		 "--target", target, "--out", str(tmp_path)],
		check=True, capture_output=True, cwd=ROOT, timeout=120)
	includes = [f"-I{RUNTIME / 'c'}", f"-I{RUNTIME / 'cpp'}"]
	if target in ("c", "cpp"):
		(tmp_path / "uses.cpp").write_text('#include "parts.hpp"\n',
		                                   encoding="ascii")
		command = (["gcc", "-Wall", "-Werror", "-fsyntax-only", *includes,
		            str(tmp_path / "parts.c")] if target == "c" else
		           ["g++", "-std=c++20", "-Wall", "-Werror", "-fsyntax-only",
		            *includes, str(tmp_path / "uses.cpp")])
	elif target == "rust":
		shutil.copy(RUNTIME / "rust" / "situ_rt.rs", tmp_path / "situ_rt.rs")
		(tmp_path / "lib.rs").write_text(
			"#![allow(dead_code)]\npub mod situ_rt;\npub mod parts;\n",
			encoding="ascii")
		command = ["rustc", "--edition", "2021", "--crate-type", "lib",
		           "--emit", "metadata", "-o", str(tmp_path / "lib.rmeta"),
		           str(tmp_path / "lib.rs")]
	else:
		(tmp_path / "ask.py").write_text(
			"import parts\n"
			+ "".join(
				f"assert parts.a_{one}.f_write(1, 2, b'xy') == b'\\x42\\x02xy'\n"
				f"held = parts.b_{one}.f_write(20, 3, bytes(20))\n"
				f"assert held == b'\\xf3\\x05' + bytes(20)\n"
				f"view = parts.b_{one}.at("
				"parts.Message(bytearray(held)), 0, len(held))\n"
				"assert [x.value_len for x in view.f()] == [20]\n"
				for one in PARTS), encoding="ascii")
		command = [sys.executable, str(tmp_path / "ask.py")]
	if shutil.which(command[0]) is None:
		pytest.skip(f"no {command[0]}")
	done = subprocess.run(
		command, capture_output=True, text=True, timeout=120, check=False,
		env={**os.environ, "PYTHONPATH": str(RUNTIME / "python")})
	assert done.returncode == 0, done.stderr


@pytest.mark.parametrize("name", ["at", "next", "tag", "value_at",
                                  "value_len", "previous"])
def test_a_part_may_not_have_the_name_of_what_an_item_has(name: str) -> None:
	with pytest.raises(SituError) as refused:
		parse_text("target buffer;\nendian big;\n"
		           + PART.replace("%s", name), path="unit.situ")
	assert f"tag part `{name}` is a name every item has" in str(refused.value)


def test_a_part_that_is_a_keyword_is_written_and_read(tmp_path: Path) -> None:
	_build("python", tmp_path)
	(tmp_path / "ask.py").write_text(
		"from names import Message, item\n"
		"one = item.f_write(0, 1, bytes(4))\n"
		"two = item.f_write(1, 200, b'\\x00\\x07')\n"
		"held = one + two\n"
		"view = item.at(Message(bytearray(held)), 0, len(held))\n"
		"print(held.hex())\n"
		"print([(x.class_, x.def_, x.while_) for x in view.f()])\n",
		encoding="ascii")
	done = subprocess.run(
		[sys.executable, str(tmp_path / "ask.py")], capture_output=True,
		text=True, timeout=60, check=False,
		env={"PYTHONPATH": str(RUNTIME / "python")})
	assert done.stdout == ("01000000007f89020007\n"
	                       "[(0, 1, 1), (1, 200, 201)]\n"), done.stderr
