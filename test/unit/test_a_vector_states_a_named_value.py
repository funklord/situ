"""A vector states a `let`, as it does a member (26.1988).

Every reader has a getter of a named value, and a vector that named one was
refused for naming no field of its message: what a schema works out from its
fields was the one thing it could not be held to.
"""

from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

import test_every_vector_target_builds_and_runs as suites	# noqa: E402

CC = shutil.which("cc") or shutil.which("gcc")

SCHEMA = """target buffer;
endian big;
struct in {
	u8 a;
	u8 b;
	let i16 less = a - 200;
	let u16 both = a << 8 | b;
}
struct out [version = n] {
	u8 n;
	in one;
	in all[n & 1];
	variant v switch (n) { case 1: in x; default: u8 y; }
	in later [since = 2];
	let u8  odd  = n == 1;
	let u64 size = n + one.a;
}
"""

SAID = """in low 05 06
	less = -195
	both = 0x0506
out odd 01 05 06 07 08 09 0A
	odd = 1
	size = 6
	one.both = 0x506
	one.less = -195
	v.x.both = 0x90A
out even 02 05 06 07 08 09
	odd = 0
	later.both = 0x809
"""

LANGUAGES = {"c": CC, "cpp": suites.CXX, "rust": suites.RUSTC,
             "python": sys.executable, "picolisp": shutil.which("pil")}


def _written(tmp_path: Path, said: str = SAID) -> Path:
	place = tmp_path / "from"
	place.mkdir()
	schema = place / "later.situ"
	schema.write_text(SCHEMA, encoding="ascii")
	schema.with_suffix(".vectors").write_text(said, encoding="ascii")
	return schema


def _suite(schema: Path, target: str, out: Path) -> None:
	from test_a_vector_states_a_later_versions_members import _c_suite

	if LANGUAGES[target] is None:
		pytest.skip(f"no compiler or interpreter for {target}")
	if target == "c":
		assert _c_suite(schema, out).returncode == 0
		return
	out.mkdir()
	{"python": suites.test_the_python_vector_suite_runs,
	 "cpp": suites.test_the_cpp_vector_suite_builds_and_runs,
	 "rust": suites.test_the_rust_vector_suite_builds_and_runs,
	 "picolisp": suites.test_the_picolisp_vector_suite_runs}[target](
		schema, out)
	text = "".join(one.read_text() for one in out.glob("later_vectors.*"))
	assert "NOT compared" not in text and "not asked" not in text


@pytest.mark.parametrize("target", LANGUAGES)
def test_a_suite_compares_every_one(tmp_path: Path, target: str) -> None:
	_suite(_written(tmp_path), target, tmp_path / "out")


@pytest.mark.parametrize("target", LANGUAGES)
@pytest.mark.parametrize("right, wrong", [
	("less = -195\n	both = 0x0506", "less = -194\n	both = 0x0506"),
	("v.x.both = 0x90A", "v.x.both = 0x90B"),
	("later.both = 0x809", "later.both = 0x80A")])
def test_a_wrong_one_fails(tmp_path: Path, target: str, right: str,
		wrong: str) -> None:
	assert SAID.count(right) == 1
	schema = _written(tmp_path, SAID.replace(right, wrong))
	with pytest.raises(AssertionError):
		_suite(schema, target, tmp_path / "out")
	done = subprocess.run(
		[sys.executable, "-m", "situc", "verify", str(schema),
		 str(schema.with_suffix(".vectors"))],
		capture_output=True, text=True, cwd=suites.ROOT)
	assert done.returncode != 0
	assert "expectations do not hold" in done.stdout + done.stderr
