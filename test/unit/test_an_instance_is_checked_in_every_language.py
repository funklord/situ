"""An unbounded struct's members are placed by one instance (26.1300).

C's `gen-checks` built one instance of a struct with no worst case --
every driver given two elements -- and asked each run and nested struct
where it starts, against offsets summed from the chosen sizes: the only
check of the offset functions such a struct exists for. The other
languages asked nothing; the arithmetic is shared now
(`codegen.instance`), and each language asks it of its own accessors.
"""

from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from every_schema import ROOT

CC    = shutil.which("gcc") or shutil.which("cc")
CXX   = shutil.which("g++") or shutil.which("clang++")
RUSTC = shutil.which("rustc")

SCHEMA = """endian big;
bit_order msb_first;
struct s {
	u8  n;
	u8  data[n];
	u16 count;
	u8  more[count];
	u8  rest[remaining];
}
"""


def _break_more(path: Path, old: str, new: str) -> None:
	"""`more`'s offset one byte off: the count it skips read as 3 wide."""
	text = path.read_text(encoding="ascii")
	head, tail = text.split("more_offset(", 1)
	assert old in tail, old
	path.write_text(head + "more_offset(" + tail.replace(old, new, 1),
	                encoding="ascii")


def _generate(target: str, out: Path) -> None:
	(out / "sb.situ").write_text(SCHEMA, encoding="ascii")
	for command in (["build", "--layer", "frame"], ["gen-checks"]):
		done = subprocess.run(
			[sys.executable, "-m", "situc.cli", command[0], str(out / "sb.situ"),
			 *command[1:], "--target", target, "--out", str(out)],
			cwd=ROOT, capture_output=True, text=True, timeout=300)
		assert done.returncode == 0, done.stderr[-2000:]


@pytest.mark.parametrize("broken", [False, True])
def test_python(broken: bool, tmp_path: Path) -> None:
	_generate("python", tmp_path)
	if broken:
		module = (tmp_path / "sb.py").read_text(encoding="ascii")
		head, tail = module.split("def more_offset", 1)
		assert "at = min(at + 2, self._len)" in tail
		(tmp_path / "sb.py").write_text(
			head + "def more_offset"
			+ tail.replace("at = min(at + 2, self._len)", "at = min(at + 3, self._len)", 1),
			encoding="ascii")
	shutil.copy(ROOT / "runtime" / "python" / "situ_runtime.py", tmp_path)
	ran = subprocess.run([sys.executable, "sb_checks.py", "-v"], cwd=tmp_path,
	                     capture_output=True, text=True, timeout=120)
	name = "test_s_places_its_members_in_one_instance"
	assert name in ran.stderr, ran.stderr
	if broken:
		assert ran.returncode != 0 and f"FAIL: {name}" in ran.stderr, ran.stderr
	else:
		assert ran.returncode == 0, ran.stderr


@pytest.mark.skipif(CC is None or CXX is None, reason="no C and C++ compiler")
@pytest.mark.parametrize("broken", [False, True])
def test_cpp(broken: bool, tmp_path: Path) -> None:
	_generate("cpp", tmp_path)
	if broken:
		_break_more(tmp_path / "sb.hpp", "situ_advance_u32(at, 2u, raw_.limit)",
		            "situ_advance_u32(at, 3u, raw_.limit)")
	runtime = ROOT / "runtime"
	for command in (
			[CC or "cc", "-std=c11", "-c", f"-I{runtime / 'c'}",
			 str(runtime / "c" / "situ.c"), "-o", "situ.o"],
			[CXX or "c++", "-std=c++17", "-Wall", "-Wextra", "-Werror",
			 f"-I{runtime / 'c'}", f"-I{runtime / 'cpp'}", f"-I{tmp_path}",
			 "sb_checks.cpp", "situ.o", "-o", "run"]):
		done = subprocess.run(command, cwd=tmp_path, capture_output=True,
		                      text=True, timeout=600)
		assert done.returncode == 0, done.stderr[-3000:]
	ran = subprocess.run([str(tmp_path / "run")], capture_output=True,
	                     text=True, timeout=60)
	assert "check_s_places_its_members_in_one_instance" in \
		(tmp_path / "sb_checks.cpp").read_text(encoding="ascii")
	if broken:
		assert ran.returncode != 0 and "FAIL s.more" in ran.stdout, ran.stdout
	else:
		assert ran.returncode == 0, ran.stdout


@pytest.mark.skipif(RUSTC is None, reason="no rustc")
@pytest.mark.parametrize("broken", [False, True])
def test_rust(broken: bool, tmp_path: Path) -> None:
	_generate("rust", tmp_path)
	if broken:
		_break_more(tmp_path / "sb.rs", "situ_rt::advance(at, 2, self.bytes.len())",
		            "situ_rt::advance(at, 3, self.bytes.len())")
	(tmp_path / "situ_rt.rs").write_text(
		(ROOT / "runtime" / "rust" / "situ_rt.rs").read_text(encoding="ascii")
		.replace("#![no_std]\n", ""), encoding="ascii")
	built = subprocess.run(
		[RUSTC or "rustc", "--edition", "2021", "--test", "-D", "warnings",
		 "-A", "dead_code", "sb_checks.rs", "-o", "run"],
		cwd=tmp_path, capture_output=True, text=True, timeout=600)
	assert built.returncode == 0, built.stderr[-3000:]
	ran = subprocess.run([str(tmp_path / "run")], capture_output=True,
	                     text=True, timeout=60)
	verdict = "FAILED" if broken else "ok"
	assert f"s_places_its_members_in_one_instance ... {verdict}" in \
		ran.stdout, ran.stdout
