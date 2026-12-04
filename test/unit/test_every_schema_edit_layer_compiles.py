"""Every schema's rung 2 compiles, in each target (26.1241).

`--layer edit` is the owned form and the builder (0032), and every rung
above it carries the same files. The frame layer has an every-schema
compile in all four backends; this rung had none in any. Built and compiled
for the first time over the corpus, it did not compile for 14 schemas in C,
27 in C++ and 20 in Rust; Python imported all of them. The faults were
classes, not one-offs: an enum field's getter assigned to the owned
integer, a pad or reserved member read through an accessor nobody emits, a
byte run handed over as a span where a pointer was taken, an argument the
call left out.

All of them compile now: unnamed members are left out, a run sized by an
expression is a run, a fixed struct's view is acquired without a length,
a varint, text number or enum is read by its infallible accessor, field
names take `bare_name`'s underscore and C++ assigns them through `this->`,
and a struct the copy cannot hold -- a member placed by `at`, a run of
elements wider than a byte -- is refused by name rather than emitted.

`EDIT_LAYER_APART` is where a pair that does not compile would be held, as
a strict expected failure, so that fixing it fails this until it is taken
off; it is empty.
"""

from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from every_schema import ROOT, SCHEMAS, ids
from test_codegen_cpp import WARNINGS
from test_generated_cpp_takes_stricter_warnings import STRICTER

CC    = shutil.which("gcc") or shutil.which("cc")
CXX   = shutil.which("g++") or shutil.which("clang++")
RUSTC = shutil.which("rustc")
CLANGXX = shutil.which("clang++")

C_FLAGS   = ["-std=c11", "-Wall", "-Wextra", "-Werror", "-Wconversion",
             "-Wsign-conversion"]
CPP_FLAGS = ["-std=c++17", "-Wall", "-Wextra", "-Werror", "-Wconversion",
             "-Wsign-conversion"]

EDIT_LAYER_APART: frozenset[tuple[str, str]] = frozenset()

TARGETS = {"c": CC, "cpp": CXX, "rust": RUSTC, "python": sys.executable}


def _cases() -> list[object]:
	cases: list[object] = []
	for path in SCHEMAS:
		if "STATUS: needs phase" in path.read_text(encoding="ascii"):
			continue
		for target in TARGETS:
			marks = [pytest.mark.xfail(strict=True,
			                           reason="does not compile yet (26.1241)")] \
				if (target, path.stem) in EDIT_LAYER_APART else []
			cases.append(pytest.param(path, target, marks=marks,
			                          id=f"{target}-{ids([path])[0]}"))
	return cases


def _run(command: list[str], cwd: Path) -> None:
	done = subprocess.run(command, capture_output=True, text=True,
	                      timeout=300, cwd=cwd)
	assert done.returncode == 0, f"{' '.join(command[:3])}:\n{done.stderr[-3000:]}"


@pytest.mark.parametrize(("path", "target"), _cases())
def test_the_edit_layer_compiles(path: Path, target: str,
		tmp_path: Path) -> None:
	tool = TARGETS[target]
	if tool is None:
		pytest.skip(f"no compiler for {target}")
	_run([sys.executable, "-m", "situc.cli", "build", str(path), "--target",
	      target, "--layer", "edit", "--out", str(tmp_path)], ROOT)
	runtime = ROOT / "runtime"
	if target == "c":
		for source in sorted(tmp_path.glob("*.c")):
			_run([tool, *C_FLAGS, f"-I{runtime / 'c'}", f"-I{tmp_path}", "-c",
			      str(source), "-o", str(tmp_path / "out.o")], tmp_path)
		for header in sorted(tmp_path.glob("*.h")):
			probe = tmp_path / "probe.c"
			probe.write_text(f'#include "{header.name}"\n', encoding="ascii")
			_run([tool, *C_FLAGS, f"-I{runtime / 'c'}", f"-I{tmp_path}", "-c",
			      str(probe), "-o", str(tmp_path / "probe.o")], tmp_path)
	elif target == "cpp":
		for header in sorted(tmp_path.glob("*.hpp")):
			probe = tmp_path / "probe.cpp"
			probe.write_text(f'#include "{header.name}"\nint main() {{ return 0; }}\n',
			                 encoding="ascii")
			_run([tool, *CPP_FLAGS, "-fsyntax-only", f"-I{runtime / 'c'}",
			      f"-I{runtime / 'cpp'}", f"-I{tmp_path}", str(probe)], tmp_path)
			# The header's own stricter flags (26.1239), and clang++'s
			# -Wshadow: the owned form's `backing` and `decode` named their
			# parameters `data` and `len`, which shadowed a field of that
			# name in 19 schemas (26.1250).
			if CLANGXX is not None:
				_run([CLANGXX, *WARNINGS, *STRICTER, "-Wshadow", "-fsyntax-only",
				      f"-I{runtime / 'c'}", f"-I{runtime / 'cpp'}",
				      f"-I{tmp_path}", str(probe)], tmp_path)
	elif target == "rust":
		modules = sorted(one.stem for one in tmp_path.glob("*.rs"))
		(tmp_path / "situ_rt.rs").write_text(
			(runtime / "rust" / "situ_rt.rs").read_text(encoding="ascii")
			.replace("#![no_std]\n", ""), encoding="ascii")
		(tmp_path / "lib.rs").write_text(
			"pub mod situ_rt;\n" + "".join(f"pub mod {one};\n" for one in modules),
			encoding="ascii")
		_run([tool, "--edition", "2021", "-D", "warnings", "--crate-type", "lib",
		      "lib.rs", "-o", "out"], tmp_path)
	else:
		for module in sorted(tmp_path.glob("*.py")):
			_run([tool, "-I", "-c", "import sys; sys.path[:0] = ['.', "
			      f"{str(runtime / 'python')!r}]; import {module.stem}"], tmp_path)


def test_the_python_owned_forms_decode_the_corpus(tmp_path: Path) -> None:
	"""Imported is not run, which is where Python finds a fault (26.1243).

	Every Python owned form imported, and decoding cpio's, id3's and ustar's
	raised AttributeError on `reserved0` -- the unnamed member the compiled
	backends failed to build over. So each `<struct>_owned.decode` is run on
	every corpus vector of its struct."""
	sys.path.insert(0, str(ROOT / "runtime" / "python"))
	import situ_runtime  # type: ignore[import-not-found]
	from situc.cli import read_source
	from situc.codegen.c.vectors import parse_vectors

	decoded = 0
	for vectors in sorted(ROOT.glob("example/*/*.vectors")):
		schema = vectors.with_suffix(".situ")
		if not schema.exists():
			continue
		out = tmp_path / schema.stem
		_run([sys.executable, "-m", "situc.cli", "build", str(schema),
		      "--target", "python", "--layer", "edit", "--out", str(out)], ROOT)
		if not (out / f"{schema.stem}_edit.py").exists():
			continue
		sys.path.insert(0, str(out))
		for name in (schema.stem, f"{schema.stem}_edit", f"{schema.stem}_build"):
			sys.modules.pop(name, None)
		try:
			generated = __import__(schema.stem)
			edit = __import__(f"{schema.stem}_edit")
			for case in parse_vectors(read_source(vectors)):
				owned = getattr(edit, f"{case.struct}_owned", None)
				if owned is None or not case.data:
					continue
				data = bytes(case.data)
				try:
					view = getattr(generated, case.struct).at(
						situ_runtime.Message(bytearray(data)), 0, len(data))
				except situ_runtime.SituError:
					continue
				owned.decode(view)
				decoded += 1
		finally:
			sys.path.remove(str(out))
			for name in (schema.stem, f"{schema.stem}_edit", f"{schema.stem}_build"):
				sys.modules.pop(name, None)
	# The population: a corpus where no vector reached an owned form would
	# pass this without running anything.
	assert decoded >= 15, f"only {decoded} vectors decoded"
