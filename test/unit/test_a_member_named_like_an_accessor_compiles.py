"""A member named like an accessor its class has compiles in C++ and Rust.

`u8 x_count; inner x[x_count]` gave C++ and Rust two `x_count()` -- the
member's and the run's count -- and neither compiler took it; a member called
`validate`, `required`, `size_min` or `extent` met the backend's own method
the same way. Decision 0062 kept those refusals, fuzznet's `asked_count` and
`proof_count` and hull's `extent` met them, and the holder settled it the
other way (2026-12-12): such a member's accessors take a trailing `_` in the
language whose class already binds the name, as a keyword's do, and the
backend's names stay what every caller writes (`situc/codegen/mangle.py`).

Which members move is read from the emitted code, so these hold three
things: that the shapes compile, generated checks included, that the
renamed accessor reads the member (C, which never renames, is the
reference), and that a name which does NOT collide -- `x_count` beside a
run of bytes, which has no count accessor -- keeps its spelling.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

import fourway
from situc.cli import main
from situc.codegen.cpp import generate as generate_cpp
from situc.codegen.python import generate as generate_py
from situc.codegen.rust import generate as generate_rust
from situc.layout import solve
from situc.parser import parse_text
from situc.resolve import resolve

ROOT    = Path(__file__).resolve().parents[2]
RUNTIME = ROOT / "runtime"
HEAD    = ("target buffer;\nendian big;\n"
           "struct inner { u8 a; u8 b; }\n")
MMIO    = "target mmio;\nendian little;\nbit_order lsb_first;\n"

#: One per shape the sweep found renaming something, and what each language
#: renames -- C++, Rust, Python -- the member of the name, never the
#: backend's method.
CASES = {
	"validate":        (HEAD + "struct s { u8 validate; u16 t; }",
	                    {"validate"}, {"validate"},
	                    {"validate"}),
	"required":        (HEAD + "struct s { u8 n; u8 d[n]; u8 required; }",
	                    set(), {"required"},
	                    {"required"}),
	"size_bytes":      (HEAD + "struct s { u8 size_bytes; u16 t; }",
	                    {"size_bytes"}, set(),
	                    set()),
	"no_check":        (HEAD + "struct s { u8 n; u8 d[n]; u8 no_check; }",
	                    {"no_check"}, set(),
	                    set()),
	"driver":          (HEAD + "struct s { u8 x_count; inner x[x_count]; }",
	                    {"x_count"}, {"x_count"},
	                    {"x_count"}),
	"beside_a_run":    (HEAD + "struct s { u8 n; inner x[n]; u8 x_offset; }",
	                    {"x_offset"}, {"x_offset"},
	                    {"x_offset"}),
	"terminated":      (HEAD + 'struct s { u8 x[] until "\\n";'
	                    " u8 x_terminated; }",
	                    {"x_terminated"}, {"x_terminated"},
	                    {"x_terminated"}),
	"check_prefix":    (HEAD + "struct s { inner x; u8 check_x; }",
	                    {"check_x"}, set(),
	                    set()),
	"let":             (HEAD + "struct s { u8 n; inner x[n];"
	                    " let u8 x_count = n; }",
	                    {"x_count"}, {"x_count"},
	                    {"x_count"}),
	"constructor":     (HEAD + "struct s { u8 new; u16 t; }",
	                    set(), {"new"},
	                    set()),
	"register_field":  (MMIO + "register r @ 0x00 {\n\twidth = 32;\n"
	                    "\taccess_width = 32;\n\tbit word [rw];\n"
	                    "\tu31 rest [rw];\n}",
	                    {"word"}, set(),
	                    set()),
	# The word's own `raw()` renames the field to `raw_`, which was the
	# word's storage until the storage learned to move (26.1461).
	"register_raw":    (MMIO + "register r @ 0x00 {\n\twidth = 32;\n"
	                    "\taccess_width = 32;\n\tbit raw [rw];\n"
	                    "\tu31 rest [rw];\n}",
	                    {"raw"}, {"raw"},
	                    {"raw"}),
	# And a field already spelled like the storage's first escape.
	"register_raw_2":  (MMIO + "register r @ 0x00 {\n\twidth = 32;\n"
	                    "\taccess_width = 32;\n\tbit raw [rw];\n"
	                    "\tbit raw_2 [rw];\n\tu30 rest [rw];\n}",
	                    {"raw"}, {"raw"},
	                    {"raw"}),
	# An arm's getter and a run's count both take a `std::uint32_t &`, which
	# is one overload twice; a `u8` beside it is another (26.2064).
	"run_in_an_arm":   (HEAD + "struct s { u8 k; variant v switch (k) {"
	                    " case 1: inner x[2]; case 2: u32 x_count;"
	                    " default: u8 x_next; } }",
	                    {"v_x_count"}, {"v_x_count", "v_x_next"},
	                    {"v_x_count", "v_x_next"}),
	# Python's word has `unchanged()` and a `clear_` per write-one-to-clear
	# field, which C++ and Rust put elsewhere; a property of either name
	# replaced the method, and the generated checks called an int.
	"register_word_methods": (MMIO + "register r @ 0x00 {\n\twidth = 32;\n"
	                    "\taccess_width = 32;\n\tbit unchanged [rw];\n"
	                    "\tbit en [w1c];\n\tbit clear_en [rw];\n"
	                    "\tu29 rest [rw];\n}",
	                    set(), set(),
	                    {"unchanged", "clear_en"}),
}


def _resolved(text: str):  # type: ignore[no-untyped-def]
	schema = parse_text(text + "\n", "unit.situ")
	return schema, resolve(schema, solve(schema))


@pytest.mark.parametrize("case", sorted(CASES))
def test_the_colliding_member_is_the_one_renamed(case: str) -> None:
	text, cpp, rust, python = CASES[case]
	schema, resolved = _resolved(text)
	generate_cpp(schema, resolved, "unit")
	generate_rust(schema, resolved, "unit")
	generate_py(schema, resolved, "unit")
	assert getattr(resolved, "_mangled") == {"cpp": cpp, "rust": rust,
	                                         "python": python}


def test_a_name_that_does_not_collide_keeps_its_spelling() -> None:
	"""A run of bytes has no `_count`, so `x_count` beside one is free and
	nothing moves -- the output is what it was. A list of affixes would have
	renamed it, which is why the emitted code is asked instead."""
	schema, resolved = _resolved(
		HEAD + "struct s { u8 n; u8 x[n]; u8 x_count; }")
	header = generate_cpp(schema, resolved, "unit").header
	module = generate_rust(schema, resolved, "unit").module
	python = generate_py(schema, resolved, "unit").module
	assert getattr(resolved, "_mangled") == {"cpp": set(), "rust": set(),
	                                         "python": set()}
	assert "x_count()" in header and "x_count_" not in header
	assert "fn x_count(" in module and "x_count_" not in module
	assert "def x_count(" in python and "x_count_" not in python


def test_the_backend_keeps_its_own_names() -> None:
	"""The member moves, not the method every caller writes."""
	schema, resolved = _resolved(CASES["driver"][0])
	header = generate_cpp(schema, resolved, "unit").header
	module = generate_rust(schema, resolved, "unit").module
	assert "std::uint8_t x_count_() const" in header
	assert "std::uint32_t x_count() const" in header
	assert "fn x_count_(&self) -> u8" in module
	assert "fn x_count(&self) -> usize" in module
	python = generate_py(schema, resolved, "unit").module
	assert "def x_count_(self) -> int" in python
	assert "def x_count(self) -> int" in python
	schema, resolved = _resolved(CASES["required"][0])
	assert "required_" not in generate_cpp(schema, resolved, "unit").header
	assert "fn required_(&self)" in \
		generate_rust(schema, resolved, "unit").module


def _run(command: list[str], where: Path) -> str:
	done = subprocess.run(command, cwd=where, capture_output=True, text=True,
	                      timeout=600)
	assert done.returncode == 0, (done.stdout + done.stderr)[-3000:]
	return done.stdout


def _python(where: Path, *arguments: str) -> str:
	"""Python run beside the generated modules, the runtime on its path."""
	done = subprocess.run(
		[sys.executable, *(["-c"] if arguments[0].startswith("import")
		                   else []), *arguments],
		cwd=where, capture_output=True, text=True, timeout=600,
		env={**os.environ,
		     "PYTHONPATH": f"{RUNTIME / 'python'}:{where}"})
	assert done.returncode == 0, (done.stdout + done.stderr)[-3000:]
	return done.stdout + done.stderr


def _situc(where: Path, *arguments: str) -> None:
	assert main([arguments[0], str(where / "unit.situ"), *arguments[1:],
	             "--out", str(where)]) == 0


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs gcc, g++ and rustc")
@pytest.mark.parametrize("case", sorted(CASES))
def test_every_layer_compiles(case: str, tmp_path: Path) -> None:
	(tmp_path / "unit.situ").write_text(CASES[case][0] + "\n",
	                                    encoding="ascii")
	for target in ("cpp", "rust", "python"):
		_situc(tmp_path, "build", "--target", target, "--layer", "edit")
	_python(tmp_path, "import " + ", ".join(
		one for one in ("unit", "unit_edit", "unit_build")
		if (tmp_path / f"{one}.py").exists()))
	(tmp_path / "all.cpp").write_text("".join(
		f'#include "{one}"\n' for one in ("unit.hpp", "unit_edit.hpp",
		                                  "unit_build.hpp")
		if (tmp_path / one).exists()))
	(tmp_path / "lib.rs").write_text("mod situ_rt;\n" + "".join(
		f"pub mod {one};\n" for one in ("unit", "unit_edit", "unit_build")
		if (tmp_path / f"{one}.rs").exists()))
	shutil.copy(RUNTIME / "rust" / "situ_rt.rs", tmp_path)
	_run([str(fourway.HOST_CXX), "-std=c++17", "-Wall", "-Wextra", "-Werror",
	      "-fsyntax-only", f"-I{RUNTIME / 'c'}", f"-I{RUNTIME / 'cpp'}",
	      "all.cpp"], tmp_path)
	_run([str(fourway.RUSTC), "--edition", "2021", "-A", "warnings",
	      "--crate-type", "lib", "--emit", "metadata", "lib.rs"], tmp_path)


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs gcc, g++ and rustc")
@pytest.mark.parametrize("case", ["driver", "validate", "let",
                                  "register_raw", "register_raw_2",
                                  "register_word_methods"])
def test_the_generated_checks_pass(case: str, tmp_path: Path) -> None:
	"""`gen-checks` is generated in a process of its own, so it learns the
	renamed spelling the way any driver does, and its asserts read the
	member through it."""
	(tmp_path / "unit.situ").write_text(CASES[case][0] + "\n",
	                                    encoding="ascii")
	for target in ("cpp", "rust", "python"):
		_situc(tmp_path, "build", "--target", target, "--layer", "frame")
		_situc(tmp_path, "gen-checks", "--target", target)
	assert "\nOK" in _python(tmp_path, "unit_checks.py")
	_run([str(fourway.HOST_CC), "-std=c11", "-c", f"-I{RUNTIME / 'c'}",
	      str(RUNTIME / "c" / "situ.c"), "-o", "situ.o"], tmp_path)
	_run([str(fourway.HOST_CXX), "-std=c++17", "-Wall", "-Wextra",
	      f"-I{RUNTIME / 'c'}", f"-I{RUNTIME / 'cpp'}", f"-I{tmp_path}",
	      "unit_checks.cpp", "situ.o", "-o", "run_cpp"], tmp_path)
	_run([str(tmp_path / "run_cpp")], tmp_path)
	(tmp_path / "situ_rt.rs").write_text(
		(RUNTIME / "rust" / "situ_rt.rs").read_text(encoding="ascii")
		.replace("#![no_std]\n", ""), encoding="ascii")
	_run([str(fourway.RUSTC), "--edition", "2021", "--test", "-A", "warnings",
	      "unit_checks.rs", "-o", "run_rust"], tmp_path)
	_run([str(tmp_path / "run_rust")], tmp_path)


#: Twelve messages, short and long, so a renamed accessor that read the
#: wrong member, or the run's count in place of the field, says so.
MESSAGES = [bytes(range(size)) for size in range(0, 12)] \
	+ [bytes([2, 7, 9, 4, 5, 1]), bytes([0xFF] * 9)]


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs gcc, g++ and rustc")
@pytest.mark.parametrize("case", ["driver", "validate", "beside_a_run",
                                  "size_bytes", "check_prefix"])
def test_the_renamed_accessor_reads_what_c_reads(case: str,
		tmp_path: Path) -> None:
	"""C, which never renames, is the reference."""
	(tmp_path / "unit.situ").write_text(CASES[case][0] + "\n",
	                                    encoding="ascii")
	command = fourway.build(tmp_path, tmp_path / "unit.situ")
	assert sorted(command) == ["c", "cpp", "python", "rust"]
	for message in MESSAGES:
		answers = {name: fourway.answers(argv, message, tmp_path)
		           for name, argv in command.items()}
		assert len(set(answers.values())) == 1, (message.hex(), answers)
	member = {"driver": "x_count", "validate": "validate",
	          "beside_a_run": "x_offset", "size_bytes": "size_bytes",
	          "check_prefix": "check_x"}[case]
	assert f"\n{member} " in answers["c"], answers["c"]



#: A renamed member named in golden vectors: C++'s suite read `validate`
#: through `view.validate()`, the class's own check, and expected 7 of
#: `ok` -- a wrong answer rather than a compile error, which is why the
#: vectors are run and not only built.
VECTORS = """s  two  02 01 02 03 04
	x_count = 2

r  basic  07 09 00 05
	validate = 7
	required = 9
	t = 5
"""


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs gcc, g++ and rustc")
def test_the_vector_suites_read_the_renamed_member(tmp_path: Path) -> None:
	(tmp_path / "unit.situ").write_text(
		HEAD + "struct s { u8 x_count; inner x[x_count]; }\n"
		"struct r { u8 validate; u8 required; u16 t; }\n", encoding="ascii")
	(tmp_path / "unit.vectors").write_text(VECTORS, encoding="ascii")
	for target in ("cpp", "rust", "python"):
		assert main(["gen-tests", str(tmp_path / "unit.situ"),
		             str(tmp_path / "unit.vectors"), "--target", target,
		             "--out", str(tmp_path)]) == 0
		_situc(tmp_path, "build", "--target", target)
	_run([str(fourway.HOST_CXX), "-std=c++17", "-O1", "-I.",
	      f"-I{RUNTIME / 'c'}", f"-I{RUNTIME / 'cpp'}", "unit_vectors.cpp",
	      str(RUNTIME / "c" / "situ.c"), "-o", "vectors_cpp"], tmp_path)
	assert "0 of 2 vector(s) failed" in _run([str(tmp_path / "vectors_cpp")],
	                                         tmp_path)
	(tmp_path / "situ_rt.rs").write_text(
		(RUNTIME / "rust" / "situ_rt.rs").read_text(encoding="ascii")
		.replace("#![no_std]\n", ""), encoding="ascii")
	_run([str(fourway.RUSTC), "--edition", "2021", "-D", "warnings", "--test",
	      "unit_vectors.rs", "-o", "vectors_rust"], tmp_path)
	assert "2 passed" in _run([str(tmp_path / "vectors_rust")], tmp_path)
	assert "Ran 2 tests" in _python(tmp_path, "unit_vectors.py")


def test_a_word_field_sharing_an_enum_value_s_name_is_refused() -> None:
	"""A register field `raw` beside an enum value `raw` is not moved in
	Python -- the enum value is spelled by `py_name` too and would move
	with it (26.1451) -- so it is left to 0062's refusal. That refusal read
	top-level classes only, after the read-back had learned the nested
	word and its slot, and the module raised *'raw' in __slots__
	conflicts with class variable* at import instead (26.1461)."""
	from situc.diagnostics import SituError

	text = (MMIO + "enum e : u2 { off = 0, raw = 1 }\n"
	        "register r @ 0x00 {\n\twidth = 32;\n\taccess_width = 32;\n"
	        "\te raw [rc];\n\tu30 rest [rw];\n}")
	schema, resolved = _resolved(text)
	generate_cpp(schema, resolved, "unit")
	with pytest.raises(SituError) as refused:
		generate_py(schema, resolved, "unit")
	assert "`r.raw` and this backend's own `raw` are one name in `class r`" \
		in str(refused.value)
