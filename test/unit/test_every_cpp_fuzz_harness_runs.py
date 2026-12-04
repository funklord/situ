"""Every schema's C++ fuzz harness compiles under the consumer's warnings and
runs without an engine (26.1246).

`gen-fuzz --target cpp` is the differential's C++ driver with libFuzzer's
entry behind `SITU_FUZZ`; without it the file is a program reading one
message as hex from its argument. The four-way harness compiles it with no
warnings asked, and `make fuzz-cpp` needs clang's libFuzzer, so nothing held
it to the flags `test_generated_cpp_takes_stricter_warnings` asks of the
header it includes. Under clang++'s -Wshadow 54 of 62 schemas did not
compile: the driver's message buffer and its count were named `held` and
`n`, and every probe's block declared a `held` or an `n` of its own.

Built here as a consumer's CI would -- g++ with every flag that test asks,
linked and run once on a fixed message, and clang++ with -Wshadow besides.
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

CC      = shutil.which("gcc") or shutil.which("cc")
GXX     = shutil.which("g++")
CLANGXX = shutil.which("clang++")


def _run(command: list[str], cwd: Path) -> None:
	done = subprocess.run(command, capture_output=True, text=True,
	                      timeout=600, cwd=cwd)
	assert done.returncode == 0, f"{' '.join(command[:3])}:\n{done.stderr[-3000:]}"


@pytest.mark.skipif(GXX is None or CC is None, reason="no g++ or C compiler")
@pytest.mark.parametrize("path", SCHEMAS, ids=ids(SCHEMAS))
def test_the_cpp_harness_builds_and_runs(path: Path, tmp_path: Path) -> None:
	if "STATUS: needs phase" in path.read_text(encoding="ascii"):
		pytest.skip("declares itself unbuildable")
	c_out = tmp_path / "c"
	for command in (["build", str(path), "--target", "cpp", "--out", str(tmp_path)],
	                ["gen-fuzz", str(path), "--target", "cpp", "--out", str(tmp_path)],
	                ["build", str(path), "--target", "c", "--out", str(c_out)],
	                ["gen-derived", str(path), "--out", str(c_out)]):
		_run([sys.executable, "-m", "situc.cli", *command], ROOT)
	# The harness includes a fixed name, as `make fuzz-cpp` arranges.
	(tmp_path / "unit.hpp").write_text(
		(tmp_path / f"{path.stem}.hpp").read_text(encoding="ascii"),
		encoding="ascii")
	harness = tmp_path / f"{path.stem}_cpp_fuzz.cpp"
	runtime = ROOT / "runtime"
	include = [f"-I{runtime / 'c'}", f"-I{runtime / 'cpp'}", f"-I{tmp_path}"]
	assert CC is not None and GXX is not None
	objects = []
	for source in (runtime / "c" / "situ.c", c_out / f"{path.stem}_derived.c"):
		if source.exists():
			obj = tmp_path / f"{source.stem}.o"
			_run([CC, "-std=c11", "-O1", f"-I{runtime / 'c'}", f"-I{c_out}", "-c",
			      str(source), "-o", str(obj)], tmp_path)
			objects.append(str(obj))
	_run([GXX, *WARNINGS, *STRICTER, *include, str(harness), *objects,
	      "-o", str(tmp_path / "run")], tmp_path)
	if CLANGXX is not None:
		_run([CLANGXX, *WARNINGS, *STRICTER, "-Wshadow", "-fsyntax-only",
		      *include, str(harness)], tmp_path)
	ran = subprocess.run([str(tmp_path / "run"), bytes(range(128)).hex()],
	                     capture_output=True, timeout=60, cwd=tmp_path)
	assert ran.returncode == 0, ran.stderr[-2000:]
	# The population: a driver with a struct to ask that printed nothing
	# asked no accessor. A register (26.27) and a schema of codecs alone
	# have none.
	if 'std::printf("-- ' in harness.read_text(encoding="ascii"):
		assert ran.stdout.count(b"-- ") >= 1, ran.stdout[-2000:]
