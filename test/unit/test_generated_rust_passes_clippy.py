"""Every schema's generated Rust passes clippy with `-D warnings` (26.1240).

`test_codegen_rust` holds the generated module to rustc's `-D warnings`. A
consumer running `cargo clippy` met more: three lints clippy denies by
default -- `absurd_extreme_comparisons` (a length compared below a size of
zero, 234 sites in 31 schemas), `erasing_op` (a register field that is the
whole word, cleared before it was set) and `bad_bit_mask` (a shift amount
masked below 64 and guarded against 64) -- stopped the build outright, and
about 6500 warnings in 67 schemas failed it under `-D warnings`.

The three are fixed where they were emitted. Of the warnings, the `style`
and `complexity` groups are allowed in the generated module, as `dead_code`
already was: how generated code reads is the generator's to answer for.
What else fired -- a doc comment over a blank line, `suspicious` -- is
fixed, and so are the runtime's two, so `correctness`, `suspicious` and
`perf` are on and clean.
"""

from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from every_schema import ROOT, SCHEMAS, ids, load_schema
from situc.codegen.rust import generate
from situc.layout import solve
from situc.resolve import resolve

CLIPPY = shutil.which("clippy-driver")


@pytest.mark.skipif(CLIPPY is None, reason="no clippy-driver")
@pytest.mark.parametrize("path", SCHEMAS, ids=ids(SCHEMAS))
def test_the_rust_passes_clippy(path: Path, tmp_path: Path) -> None:
	if "STATUS: needs phase" in path.read_text(encoding="ascii"):
		pytest.skip("declares itself unbuildable")
	schema   = load_schema(path)
	resolved = resolve(schema, solve(schema))
	(tmp_path / "unit.rs").write_text(
		generate(schema, resolved, path.stem).module, encoding="ascii")
	(tmp_path / "situ_rt.rs").write_text(
		(ROOT / "runtime" / "rust" / "situ_rt.rs").read_text(encoding="ascii")
		.replace("#![no_std]\n", ""), encoding="ascii")
	(tmp_path / "lib.rs").write_text("pub mod situ_rt;\npub mod unit;\n",
	                                 encoding="ascii")
	assert CLIPPY is not None
	result = subprocess.run(
		[CLIPPY, "--edition", "2021", "--crate-type", "lib", "-D", "warnings",
		 "lib.rs", "-o", "out"],
		capture_output=True, text=True, timeout=600, cwd=tmp_path)
	assert result.returncode == 0, f"{path.stem}:\n{result.stderr[-3000:]}"


LAYERS = ("drive", "converse", "frame", "relate", "edit")


@pytest.mark.skipif(CLIPPY is None, reason="no clippy-driver")
@pytest.mark.parametrize("path", SCHEMAS, ids=ids(SCHEMAS))
def test_every_rung_passes_clippy(path: Path, tmp_path: Path) -> None:
	"""The rung modules too, at the highest rung the schema builds (26.1242).

	`_build.rs`, `_edit.rs` and the rest carried no allow, and about 330
	`complexity` warnings among them -- and in radiotap's builder a pad to a
	one-byte boundary, `x % 1`, which `modulo_one` denies -- failed a
	consumer's clippy as the module's own once had."""
	if "STATUS: needs phase" in path.read_text(encoding="ascii"):
		pytest.skip("declares itself unbuildable")
	for layer in LAYERS:
		built = subprocess.run(
			[sys.executable, "-m", "situc.cli", "build", str(path), "--target",
			 "rust", "--layer", layer, "--out", str(tmp_path)],
			capture_output=True, text=True, timeout=300, cwd=ROOT)
		if built.returncode == 0:
			break
		for stale in tmp_path.glob("*.rs"):
			stale.unlink()
	else:
		pytest.skip("builds at no rung above view")
	modules = sorted(one.stem for one in tmp_path.glob("*.rs"))
	(tmp_path / "situ_rt.rs").write_text(
		(ROOT / "runtime" / "rust" / "situ_rt.rs").read_text(encoding="ascii")
		.replace("#![no_std]\n", ""), encoding="ascii")
	(tmp_path / "lib.rs").write_text(
		"pub mod situ_rt;\n" + "".join(f"pub mod {one};\n" for one in modules),
		encoding="ascii")
	assert CLIPPY is not None
	result = subprocess.run(
		[CLIPPY, "--edition", "2021", "--crate-type", "lib", "-D", "warnings",
		 "lib.rs", "-o", "out"],
		capture_output=True, text=True, timeout=600, cwd=tmp_path)
	assert result.returncode == 0, f"{path.stem}:\n{result.stderr[-3000:]}"


@pytest.mark.skipif(CLIPPY is None, reason="no clippy-driver")
@pytest.mark.parametrize("path", SCHEMAS, ids=ids(SCHEMAS))
def test_every_suite_passes_clippy(path: Path, tmp_path: Path) -> None:
	"""The check, vector and fuzz suites too, as `cargo clippy --tests`
	reads them (26.1251).

	Each is a crate of its own and carried no allow. Two lints denied by
	default stopped the build outright: a check writing a whole byte as
	`(raw[i] & 0x00) | v`, `erasing_op`, in 35 schemas, and a harness of
	one struct dispatching on `data[0] as usize % 1`, `modulo_one`, in 10;
	about 1100 style and complexity warnings came with them, in 64 of the
	69 schemas."""
	if "STATUS: needs phase" in path.read_text(encoding="ascii"):
		pytest.skip("declares itself unbuildable")
	if subprocess.run(
			[sys.executable, "-m", "situc.cli", "build", str(path), "--target",
			 "rust", "--layer", "converse", "--out", str(tmp_path)],
			capture_output=True, text=True, timeout=300, cwd=ROOT).returncode:
		pytest.skip("builds no frame layer")
	commands = [["gen-checks", str(path)], ["gen-fuzz", str(path)]]
	vectors = path.with_suffix(".vectors")
	if vectors.exists():
		commands.append(["gen-tests", str(path), str(vectors)])
	for command in commands:
		done = subprocess.run(
			[sys.executable, "-m", "situc.cli", *command, "--target", "rust",
			 "--out", str(tmp_path)],
			capture_output=True, text=True, timeout=300, cwd=ROOT)
		assert done.returncode == 0, done.stderr[-2000:]
	(tmp_path / "situ_rt.rs").write_text(
		(ROOT / "runtime" / "rust" / "situ_rt.rs").read_text(encoding="ascii")
		.replace("#![no_std]\n", ""), encoding="ascii")
	suites = sorted(one for one in tmp_path.glob(f"{path.stem}_*.rs")
	                if one.stem.rsplit("_", 1)[-1] in ("checks", "fuzz", "vectors"))
	assert suites, "no suite generated"
	assert CLIPPY is not None
	for suite in suites:
		result = subprocess.run(
			[CLIPPY, "--edition", "2021", "--test", "-D", "warnings",
			 suite.name, "-o", "out"],
			capture_output=True, text=True, timeout=900, cwd=tmp_path)
		assert result.returncode == 0, f"{suite.name}:\n{result.stderr[-3000:]}"
