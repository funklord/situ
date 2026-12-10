"""A generated check breaks a member that is there (26.1398).

`struct p { u8 n; e x[n]; }` with a `[must_eq]` in `e`: the check for it
wrote at the offset `kind` has in `e`, which is no place in `p`, over a buffer
whose `n` is none. It failed, in all four languages, against a validator with
nothing wrong in it, and so did one over `e x[2]`. `e` has the check.

Four more asked for what is not so (26.1400): the last of a run of floats, compared with
its bits; what follows a run ended by a zero byte, in a buffer of zeroes; what
follows padding, as though there were none; and a view of a struct nothing can
measure, which is not emitted, so the checks did not compile (C).
"""
from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]

SCHEMA = """target buffer;
endian little;
struct e { u8 a; u8 kind [must_eq = 2]; }
struct counted { u8 n; e x[n]; }
struct summed  { u8 n; e x[n * 2]; }
struct written { u8 n; e x[2]; }
struct floats  { u8 n; f32 a[n]; f64 b[2]; }
struct ended   { u8 t; u8 d[] until "\0"; u8 z[remaining]; }
struct padded  { u8 n; u8 d[n]; reserved u8[align_up(n, 4) - n]; u8 t; u8 z[remaining]; }
struct open    { u8 k; variant v switch (k) { case 1: u32 a; default: opaque; } }
struct holds   { u8 c; u8 pre[c]; open held; }
"""

SUFFIX = {"c": "c", "cpp": "cpp", "rust": "rs", "python": "py"}


def _situc(out: Path, *command: str) -> None:
	(out / "unit.situ").write_text(SCHEMA, encoding="ascii")
	subprocess.run([sys.executable, str(ROOT / "bin" / "situc"), *command,
	                "--out", str(out), str(out / "unit.situ")],
	               check=True, capture_output=True)


@pytest.mark.parametrize("target", list(SUFFIX))
def test_which_runs_are_checked(target: str, tmp_path: Path) -> None:
	_situc(tmp_path, "gen-checks", "--target", target)
	text = (tmp_path / f"unit_checks.{SUFFIX[target]}").read_text(
		encoding="utf-8")
	named = [line for line in text.splitlines()
	         if "must_eq_is_enforced" in line]
	for struct, checked in (("e", True), ("written", False),
	                        ("counted", False), ("summed", False)):
		assert any(f"{struct}_x_kind" in line or
		           (struct == "e" and "e_kind" in line)
		           for line in named) is checked, (struct, named)


def test_a_float_is_compared_as_one(tmp_path: Path) -> None:
	"""`situ_check_eq` takes integers, and 0x81234567 is a float of none."""
	_situc(tmp_path, "gen-checks")
	text = (tmp_path / "unit_checks.c").read_text(encoding="utf-8")
	assert "situ_check_true(situ_floats_a_get(view, 1u) == -0x1.468ace" in text


@pytest.mark.skipif(shutil.which("cc") is None, reason="no C compiler")
def test_the_c_checks_pass(tmp_path: Path) -> None:
	_situc(tmp_path, "build", "--layer", "frame")
	_situc(tmp_path, "gen-checks")
	runtime = ROOT / "runtime" / "c"
	built = subprocess.run(
		["cc", "-std=c11", "-Wall", "-Wextra", "-Werror", f"-I{runtime}",
		 f"-I{tmp_path}", str(tmp_path / "unit_checks.c"),
		 str(tmp_path / "unit.c"), str(runtime / "situ.c"),
		 "-o", str(tmp_path / "run")], capture_output=True, text=True)
	assert built.returncode == 0, built.stderr
	done = subprocess.run([str(tmp_path / "run")], capture_output=True,
	                      text=True, timeout=60)
	assert done.returncode == 0, done.stdout[-600:]


def test_the_python_checks_pass(tmp_path: Path) -> None:
	_situc(tmp_path, "build", "--target", "python", "--layer", "frame")
	_situc(tmp_path, "gen-checks", "--target", "python")
	done = subprocess.run(
		[sys.executable, "-m", "unittest", "unit_checks"], cwd=tmp_path,
		env={"PYTHONPATH": f"{ROOT / 'runtime' / 'python'}:{tmp_path}",
		     "PATH": "/usr/bin:/bin"},
		capture_output=True, text=True, timeout=120)
	assert done.returncode == 0, done.stderr[-600:]
