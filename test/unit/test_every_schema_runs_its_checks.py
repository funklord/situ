"""Every schema's `gen-checks` suite builds and passes in C++ and Python
(26.1244); Rust's is `test_every_schema_runs_its_rust_checks.py`.

C's suites are built and run over the corpus by `make test-c`. The other
three targets of `gen-checks` -- section 1's test scaffolding, in each of
its languages -- were exercised only by a fixture here and there. Run over
the corpus when this was written, all 69 schemas' suites built and passed
in all three; this holds them there, because a generator nothing runs
looks exactly like one that works.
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

CXX = shutil.which("g++") or shutil.which("clang++")
CC  = shutil.which("gcc") or shutil.which("cc")


def _cases(targets: tuple[str, ...]) -> list[object]:
	return [pytest.param(path, target, id=f"{target}-{ids([path])[0]}")
	        for path in SCHEMAS
	        if "STATUS: needs phase" not in path.read_text(encoding="ascii")
	        for target in targets]


def run(command: list[str], cwd: Path, timeout: int = 600) -> None:
	done = subprocess.run(command, capture_output=True, text=True,
	                      timeout=timeout, cwd=cwd)
	assert done.returncode == 0, \
		f"{' '.join(command[:3])}:\n{(done.stdout + done.stderr)[-3000:]}"


def generate(path: Path, target: str, out: Path) -> None:
	"""The layers the suite reads, and the suite beside it: `converse`,
	which carries frame and relate too, since a relation's predicate and
	its conversation table are checked where a schema declares one
	(26.1313)."""
	run([sys.executable, "-m", "situc.cli", "build", str(path), "--target",
	     target, "--layer", "converse", "--out", str(out)], ROOT)
	run([sys.executable, "-m", "situc.cli", "gen-checks", str(path),
	     "--target", target, "--out", str(out)], ROOT)


@pytest.mark.parametrize(("path", "target"), _cases(("cpp", "python")))
def test_the_checks_build_and_pass(path: Path, target: str,
		tmp_path: Path) -> None:
	generate(path, target, tmp_path)
	runtime = ROOT / "runtime"
	if target == "cpp":
		if CXX is None or CC is None:
			pytest.skip("no C and C++ compiler")
		run([CC, "-std=c11", "-c", f"-I{runtime / 'c'}",
		     str(runtime / "c" / "situ.c"), "-o", "situ.o"], tmp_path)
		# The flags the header is held to (26.1239), and -Werror: under
		# -Wextra alone 50 suites warned `i >= 0u` is always true, which a
		# consumer's -Werror refuses (26.1248).
		run([CXX, *WARNINGS, *STRICTER, f"-I{runtime / 'c'}",
		     f"-I{runtime / 'cpp'}", f"-I{tmp_path}",
		     f"{path.stem}_checks.cpp", "situ.o", "-o", "run"], tmp_path)
		run([str(tmp_path / "run")], tmp_path, timeout=120)
	else:
		shutil.copy(runtime / "python" / "situ_runtime.py", tmp_path)
		run([sys.executable, f"{path.stem}_checks.py"], tmp_path, timeout=300)
