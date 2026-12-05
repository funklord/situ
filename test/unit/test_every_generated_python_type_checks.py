"""Every schema's generated Python passes `mypy --strict`: the rung modules
and the suites beside them, not only the base module (26.1249).

`test_codegen_python.test_every_generated_module_type_checks` holds the
base module there. The builder (`_build.py`, rung 2 upward) had nothing,
and in 60 of 62 schemas it did not pass: it imported `Message` from the
schema module, which only imports it from the runtime (`--strict`
refuses a name a module does not re-export); a variant arm's value came
out of the arm class as `object` and was measured, sliced and
`to_bytes`'d as though typed (174 errors); two runs of different
elements in one builder gave one local two types; and a stuffing
codec's `out` was annotated `bytearray` where the builder hands it a
`memoryview`.

Each schema's highest rung, its `gen-checks`, `gen-fuzz` and (with
vectors) `gen-tests` modules are checked together, as a consumer's CI
checks the files it vendored. mypy runs from outside the directory: run
inside it, `json.py` shadows the standard library's `json`, which mypy
imports itself, and it crashes.
"""

from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from every_schema import ROOT, SCHEMAS, ids

HAS_MYPY = subprocess.run([sys.executable, "-m", "mypy", "--version"],
                          capture_output=True).returncode == 0

LAYERS = ("drive", "converse", "frame", "relate", "edit", "view")


def _situc(arguments: list[str]) -> subprocess.CompletedProcess[str]:
	return subprocess.run([sys.executable, "-m", "situc.cli", *arguments],
	                      capture_output=True, text=True, timeout=300, cwd=ROOT)


@pytest.mark.skipif(not HAS_MYPY, reason="no mypy")
@pytest.mark.parametrize("path", SCHEMAS, ids=ids(SCHEMAS))
def test_the_generated_python_type_checks(path: Path, tmp_path: Path) -> None:
	if "STATUS: needs phase" in path.read_text(encoding="ascii"):
		pytest.skip("declares itself unbuildable")
	out = tmp_path / "gen"
	out.mkdir()
	for layer in LAYERS:
		if _situc(["build", str(path), "--target", "python", "--layer", layer,
		           "--out", str(out)]).returncode == 0:
			break
		for stale in out.iterdir():
			stale.unlink()
	else:
		pytest.fail("builds at no rung")
	for generator in ("gen-checks", "gen-fuzz", "gen-tamper"):
		done = _situc([generator, str(path), "--target", "python",
		               "--out", str(out)])
		assert done.returncode == 0, f"{generator}:\n{done.stderr[-2000:]}"
	vectors = path.with_suffix(".vectors")
	if vectors.exists():
		done = _situc(["gen-tests", str(path), str(vectors), "--target",
		               "python", "--out", str(out)])
		assert done.returncode == 0, f"gen-tests:\n{done.stderr[-2000:]}"
	shutil.copy(ROOT / "runtime" / "python" / "situ_runtime.py", out)
	checked = subprocess.run(
		[sys.executable, "-m", "mypy", "--strict", "--no-pretty",
		 "--no-error-summary", "--cache-dir", str(tmp_path / "cache"),
		 str(out)],
		capture_output=True, text=True, timeout=600, cwd=tmp_path)
	assert checked.returncode == 0, checked.stdout[-3000:] + checked.stderr[-1000:]
