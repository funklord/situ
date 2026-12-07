"""A byte run the data sizes compares as bytes in every language (26.1311).

`u8 opts[hdr.length]` and `u8 trailer[remaining]` have no count in the
layout, so the shared helpers did not see them as byte runs. C declined
them (26.1183); C++, Rust and Python compared `trailer = 99` as the
NUMBER 99 against a slice, which never held, and declined `opts = AA BB
CC` without a word. `situc verify` read both as bytes. The first vector
to name one was example/message's, and its suites failed in three
languages.

Each suite is generated twice from example/message: as written, where it
must pass, and with both runs one byte wrong, where it must fail -- the
second half is what says the comparison happens at all.
"""

from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT   = Path(__file__).resolve().parents[2]
SCHEMA = ROOT / "example" / "message" / "message.situ"
RUSTC  = shutil.which("rustc")
CXX    = shutil.which("g++") or shutil.which("c++")
CC     = shutil.which("gcc") or shutil.which("cc")


def _vectors(where: Path, wrong: bool) -> Path:
	text = SCHEMA.with_suffix(".vectors").read_text(encoding="ascii")
	if wrong:
		for good, bad in (("opts          = AA BB CC", "opts          = AA BB CD"),
		                  ("trailer       = 99", "trailer       = 98")):
			assert text.count(good) == 1, good
			text = text.replace(good, bad)
	path = where / "message.vectors"
	path.write_text(text, encoding="ascii")
	return path


def _emit(target: str, where: Path, wrong: bool) -> None:
	where.mkdir(parents=True, exist_ok=True)
	vectors = _vectors(where, wrong)
	for command in (["gen-tests", str(SCHEMA), str(vectors)],
	                ["build", str(SCHEMA)]):
		done = subprocess.run(
			[sys.executable, "-m", "situc", *command, "--target", target,
			 "--out", str(where)],
			capture_output=True, text=True, cwd=ROOT)
		assert done.returncode == 0, done.stderr[-700:]


def _python(where: Path, wrong: bool) -> subprocess.CompletedProcess[str]:
	_emit("python", where, wrong)
	shutil.copy(ROOT / "runtime" / "python" / "situ_runtime.py", where)
	return subprocess.run([sys.executable, "-m", "unittest", "message_vectors"],
	                      capture_output=True, text=True, cwd=where)


def _c(where: Path, wrong: bool) -> subprocess.CompletedProcess[str]:
	_emit("c", where, wrong)
	assert CC is not None
	built = subprocess.run(
		[CC, "-std=c11", "-Wall", "-Wextra", "-Werror",
		 f"-I{ROOT / 'runtime' / 'c'}", "-I.", "message.c",
		 "message_vectors.c", str(ROOT / "runtime" / "c" / "situ.c"),
		 "-o", "vectors"],
		capture_output=True, text=True, cwd=where)
	assert built.returncode == 0, built.stderr[-2000:]
	return subprocess.run([str(where / "vectors")], capture_output=True,
	                      text=True, cwd=where)


def _cpp(where: Path, wrong: bool) -> subprocess.CompletedProcess[str]:
	_emit("cpp", where, wrong)
	assert CXX is not None
	built = subprocess.run(
		[CXX, "-std=c++17", "-O1", "-I.",
		 f"-I{ROOT / 'runtime' / 'c'}", f"-I{ROOT / 'runtime' / 'cpp'}",
		 "message_vectors.cpp", str(ROOT / "runtime" / "c" / "situ.c"),
		 "-o", "vectors"],
		capture_output=True, text=True, cwd=where)
	assert built.returncode == 0, built.stderr[-2000:]
	return subprocess.run([str(where / "vectors")], capture_output=True,
	                      text=True, cwd=where)


def _rust(where: Path, wrong: bool) -> subprocess.CompletedProcess[str]:
	_emit("rust", where, wrong)
	(where / "situ_rt.rs").write_text(
		(ROOT / "runtime" / "rust" / "situ_rt.rs")
		.read_text(encoding="ascii").replace("#![no_std]\n", ""),
		encoding="ascii")
	assert RUSTC is not None
	built = subprocess.run(
		[RUSTC, "--edition", "2021", "-D", "warnings", "--test",
		 "message_vectors.rs", "-o", "vectors"],
		capture_output=True, text=True, cwd=where)
	assert built.returncode == 0, built.stderr[-2000:]
	return subprocess.run([str(where / "vectors")], capture_output=True,
	                      text=True, cwd=where)


RUNNERS = {"python": (_python, None), "c": (_c, CC),
           "cpp": (_cpp, CXX), "rust": (_rust, RUSTC)}


@pytest.mark.parametrize("language", sorted(RUNNERS))
def test_an_unfixed_byte_run_is_compared(language: str, tmp_path: Path) -> None:
	run, tool = RUNNERS[language]
	if language != "python" and tool is None:
		pytest.skip(f"needs a compiler for {language}")
	good = run(tmp_path / "good", False)
	assert good.returncode == 0, (good.stdout + good.stderr)[-2000:]
	bad = run(tmp_path / "bad", True)
	assert bad.returncode != 0, "a wrong byte in `opts` and `trailer` passed"
	said = bad.stdout + bad.stderr
	assert "opts" in said, said[-2000:]
