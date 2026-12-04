"""Every schema's Rust fuzz harness compiles and runs without an engine
(26.1245).

`gen-fuzz --target rust` puts libFuzzer's entry behind `cfg(fuzzing)` and
gives the harness a `main` reading one input from stdin, "which is what
keeps it from rotting between runs" -- but nothing in the gate built it;
`make fuzz-rust` needs cargo-fuzz and is run by hand. Under rustc's
`-D warnings` 17 of the corpus's harnesses did not compile: a struct whose
minimum is zero was guarded by `data.len() < 0`, `unused_comparisons`,
26.1240's comparison in another file. Built here as a consumer's CI
would, and run once on a fixed input.
"""

from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from every_schema import ROOT, SCHEMAS, ids

RUSTC = shutil.which("rustc")


@pytest.mark.skipif(RUSTC is None, reason="no rustc")
@pytest.mark.parametrize("path", SCHEMAS, ids=ids(SCHEMAS))
def test_the_rust_harness_builds_and_runs(path: Path, tmp_path: Path) -> None:
	if "STATUS: needs phase" in path.read_text(encoding="ascii"):
		pytest.skip("declares itself unbuildable")
	for command in (["build", str(path), "--target", "rust"],
	                ["gen-fuzz", str(path), "--target", "rust"]):
		done = subprocess.run(
			[sys.executable, "-m", "situc.cli", *command, "--out", str(tmp_path)],
			capture_output=True, text=True, timeout=300, cwd=ROOT)
		assert done.returncode == 0, done.stderr[-2000:]
	(tmp_path / "situ_rt.rs").write_text(
		(ROOT / "runtime" / "rust" / "situ_rt.rs").read_text(encoding="ascii")
		.replace("#![no_std]\n", ""), encoding="ascii")
	assert RUSTC is not None
	built = subprocess.run(
		[RUSTC, "--edition", "2021", "-D", "warnings", f"{path.stem}_fuzz.rs",
		 "-o", "run"], capture_output=True, text=True, timeout=900, cwd=tmp_path)
	assert built.returncode == 0, built.stderr[-3000:]
	ran = subprocess.run([str(tmp_path / "run")], input=bytes(range(64)),
	                     capture_output=True, timeout=60, cwd=tmp_path)
	assert ran.returncode == 0, ran.stderr[-2000:]
