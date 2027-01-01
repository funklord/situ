"""Two Python crashes hull's agent protocol met under `situc verify` (26.992).

hull bisected both to 1cae66fc, which made `validate` measure the arm a
variant selects -- reaching two latent faults in the generated Python:

- a struct named like a local of the method that builds it: `start`, met
  by `start = 1` in the property measuring its arm, and called as the int;
- a walk that measured a variant's arm through its property, whose start
  reads the discriminant the walk exists to find: a RecursionError, where
  a second variant follows a first and a read follows both.

Both shapes are hull's, cut down. Every vector here is read by all four
backends as well as checked by `verify`, which reads through Python.
"""

from __future__ import annotations

import importlib.util
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

import fourway

ROOT = Path(__file__).resolve().parents[2]

SCHEMA = """target buffer;
endian big;
struct start { u8 n; u8 v[n]; }
struct data { u8 k; }
struct entry { u8 len; u8 text[len]; }
struct absent { }
struct m {
	u8 kind;
	variant body switch (kind) {
		case 1: start start;
		case 2: data data;
		default: absent none;
	}
}
struct e {
	entry command;
	peek u8 after;
	variant first switch (after) {
		case 3: entry has_first;
		default: absent no_first;
	}
	peek u8 later;
	variant second switch (later) {
		case 3: entry has_second;
		default: absent no_second;
	}
	u8 n;
	u8 rest[n];
	u8 close [must_eq = 0];
}
"""

VECTORS = """m one 01 02 07 08
m two 02 05
e both 01 41 03 61 62 63 03 64 65 66 01 7a 00
e none 01 41 00 00
e second 01 41 03 64 65 66 02 79 7a 00
"""


def test_verify_reads_every_vector(tmp_path: Path) -> None:
	(tmp_path / "h.situ").write_text(SCHEMA, encoding = "ascii")
	(tmp_path / "h.vectors").write_text(VECTORS, encoding = "ascii")
	ran = subprocess.run([sys.executable, "-m", "situc", "verify",
	                      str(tmp_path / "h.situ"), str(tmp_path / "h.vectors")],
	                     capture_output = True, text = True, cwd = ROOT)
	assert ran.returncode == 0, ran.stderr
	assert "5 vectors conform" in ran.stdout + ran.stderr


@pytest.mark.skipif(not fourway.COMPLETE, reason = "needs gcc, g++ and rustc")
def test_all_four_agree_on_them(tmp_path: Path) -> None:
	source = tmp_path / "h.situ"
	source.write_text(SCHEMA, encoding = "ascii")
	command = fourway.build(tmp_path, source)
	assert len(command) == 4
	for line in VECTORS.splitlines():
		struct, label, *hexes = line.split()
		data = bytes.fromhex("".join(hexes))
		said = {name: fourway.answers(argv, data, tmp_path)
		        for name, argv in command.items()}
		assert len(set(said.values())) == 1, (label, said)
		section = said["c"][said["c"].index(f"-- {struct}\n"):]
		assert "validate 0" in section.split("\n-- ")[0], (label, section)


def test_both_walkers_read_them(tmp_path: Path) -> None:
	from test_walker_c import (COMPILER, _inline_image, c_verdict,
	                           python_verdict, shape_named_text)
	image = _inline_image(SCHEMA)
	for line in VECTORS.splitlines():
		struct, label, *hexes = line.split()
		data  = bytes.fromhex("".join(hexes))
		shape = shape_named_text(SCHEMA, struct)
		assert python_verdict(image, data, shape) == "0", label
		if COMPILER is not None:
			assert c_verdict(tmp_path, image, data, shape) == "0", label


#: A struct named as an argument of the method that makes one, which a class
#: that takes an argument of its own annotates its view with.
HANDED = """target buffer;
endian big;
struct offset { parameter u8 size [stream]; u8 v[size]; }
struct length { parameter u8 size [stream]; u8 n; u8 v[n + size]; }
struct holder { u8 size; offset(size = size) each[2]; length(size = size) l; }
"""


@pytest.mark.skipif(importlib.util.find_spec("mypy") is None,
                    reason = "no mypy")
def test_a_class_named_as_an_argument_type_checks(tmp_path: Path) -> None:
	"""CFF's `offset`, whose `at` takes an `offset`: `view: "offset"` was read
	by mypy as the integer (26.1984)."""
	(tmp_path / "h.situ").write_text(HANDED, encoding = "ascii")
	subprocess.run([sys.executable, "-m", "situc", "build",
	                str(tmp_path / "h.situ"), "--target", "python", "--out",
	                str(tmp_path / "out")], check = True, cwd = ROOT,
	               capture_output = True)
	shutil.copy(ROOT / "runtime" / "python" / "situ_runtime.py",
	            tmp_path / "out")
	ran = subprocess.run([sys.executable, "-m", "mypy", "--strict",
	                      "--cache-dir", str(tmp_path / "cache"), "h.py"],
	                     capture_output = True, text = True,
	                     cwd = tmp_path / "out")
	assert ran.returncode == 0, ran.stdout


#: Names the generated module binds for itself, an `except`'s among them, and
#: what a classmethod calls its class.
TAKEN = ("short", "data", "size", "at", "have", "pos", "probe", "total", "index",
         "count", "cursor", "self", "cls", "start", "view", "which")

READ = """target buffer;
endian big;
struct NAME { u8 n; u8 b[n]; }
struct top [version = v] {
	u8 v;
	u8 k;
	NAME one;
	NAME runs[k];
	NAME till[] until ";" max 9;
	variant held switch (k) { case 1: NAME a; default: u8 z; }
	NAME late [since = 2];
}
struct tree [depth = 4] { u8 k; variant v switch (k) { case 1: tree t; default: NAME z; } }
"""


def test_every_such_name_reads_as_another_does(tmp_path: Path) -> None:
	"""`struct short` raised UnboundLocalError out of `required` (26.2054)."""
	said: dict[str, list[str]] = {}
	for name in ("plain", *TAKEN):
		where = tmp_path / name
		where.mkdir()
		source = where / "u.situ"
		source.write_text(READ.replace("NAME", name), encoding = "ascii")
		command = fourway.build_python(where, source)
		said[name] = [
			fourway.answers(command, data, where).replace(f"-- {name}\n", "-- plain\n")
			for data in (b"", b"\2", b"\1\1\1\2", b"\2\1\1\7\0\0;\0\0",
			             b"\1\2\0\1a\1b\1c;\3", b"\1\1\0\1a\0;\0", b"\0\2ab",
			             b"\2\1\0\1a\1b;\1c\2de")]
	assert "required" in said["plain"][-1]
	for name in TAKEN:
		assert said[name] == said["plain"], name


#: A `let` and a member are read as properties, and each of these names is
#: one the module writes for itself below it.
NAMED = """target buffer;
endian big;
struct pair { u8 k; }
struct held { u8 n; HELD u8 b[NAME]; u8 r[n]; u16 w[n]; pair z[] until ";;"; }
struct top { u8 k; held one; held r[k]; variant v switch (k) { case 1: u8 q; default: pair g; } }
"""


@pytest.mark.skipif(importlib.util.find_spec("mypy") is None,
                    reason = "no mypy")
def test_a_named_value_hides_no_builtin(tmp_path: Path) -> None:
	"""`let u32 bytes`, as MPEG's frame has, made every annotation below it
	the property, and `let u32 property` a module that would not import
	(26.2055)."""
	names = ("bytes", "int", "list", "str", "bool", "property", "classmethod",
	         "memoryview")
	for said in ("let u32 NAME = n * 2;", "u8 NAME;"):
		for name in names:
			where = tmp_path / f"{name}_{said[:2]}"
			where.mkdir()
			source = where / "u.situ"
			source.write_text(NAMED.replace("HELD", said).replace("NAME", name),
			                  encoding = "ascii")
			command = fourway.build_python(where, source)
			assert "-- top" in fourway.answers(command, b"\\1\\0;;\\1\\2\\2\\2\\2",
			                                   where), (said, name)
			read = subprocess.run(
				[sys.executable, "-m", "mypy", "--strict", "--no-pretty",
				 "unit.py"], capture_output = True, text = True, cwd = where)
			assert read.returncode == 0, (said, name, read.stdout)
