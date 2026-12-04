"""Every schema's Rust `gen-checks` suite builds and passes (26.1244).

The Rust third of `test_every_schema_runs_its_checks.py`, in a file of its
own because `rustc --test` is the slow one and the gate runs files in
groups.
"""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from every_schema import ROOT
from test_every_schema_runs_its_checks import _cases, generate, run

RUSTC = shutil.which("rustc")


@pytest.mark.skipif(RUSTC is None, reason="no rustc")
@pytest.mark.parametrize(("path", "target"), _cases(("rust",)))
def test_the_rust_checks_build_and_pass(path: Path, target: str,
		tmp_path: Path) -> None:
	generate(path, target, tmp_path)
	(tmp_path / "situ_rt.rs").write_text(
		(ROOT / "runtime" / "rust" / "situ_rt.rs").read_text(encoding="ascii")
		.replace("#![no_std]\n", ""), encoding="ascii")
	assert RUSTC is not None
	run([RUSTC, "--edition", "2021", "-D", "warnings", "--test",
	     f"{path.stem}_checks.rs",
	     "-o", "run"], tmp_path, timeout=900)
	run([str(tmp_path / "run")], tmp_path, timeout=120)
