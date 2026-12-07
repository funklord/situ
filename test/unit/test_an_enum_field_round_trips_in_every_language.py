"""An enum field's setter is round-tripped in every language (26.1306).

No language's `gen-checks` wrote an enum-typed field: its setter takes
the enum, and the round trip wrote the integer 1. Each writes a member
now, one whose value is not its position, so a setter that wrote the
member's index rather than its value would fail. Each language's suite
runs here as generated and over a setter that writes one less than it
was given -- `read = 1` written as 0, its position: the round trip must
fail then.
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

SCHEMA = """endian little;
enum op : u16 { read = 1, write = 7, }
struct pkt {
	u8 version;
	op kind;
	u8 tail;
}
"""


def _generate(target: str, out: Path) -> None:
	(out / "e.situ").write_text(SCHEMA, encoding="ascii")
	for command in (["build", "--layer", "frame"], ["gen-checks"]):
		done = subprocess.run(
			[sys.executable, "-m", "situc.cli", command[0], str(out / "e.situ"),
			 *command[1:], "--target", target, "--out", str(out)],
			cwd=ROOT, capture_output=True, text=True, timeout=300)
		assert done.returncode == 0, done.stderr[-2000:]


def _break(path: Path, old: str, new: str) -> None:
	text = path.read_text(encoding="ascii")
	assert text.count(old) == 1, old
	path.write_text(text.replace(old, new), encoding="ascii")


def _run(command: list[str], cwd: Path) -> None:
	done = subprocess.run(command, cwd=cwd, capture_output=True, text=True,
	                      timeout=600)
	assert done.returncode == 0, done.stderr[-3000:]


@pytest.mark.skipif(CC is None, reason="no C compiler")
@pytest.mark.parametrize("broken", [False, True])
def test_c(broken: bool, tmp_path: Path) -> None:
	_generate("c", tmp_path)
	if broken:
		_break(tmp_path / "e.h", "situ_put_le16(situ_base(view) + 1u, (uint16_t)value);",
		       "situ_put_le16(situ_base(view) + 1u, (uint16_t)(value - 1));")
	runtime = ROOT / "runtime" / "c"
	_run([CC or "cc", "-std=c11", "-Wall", "-Wextra", f"-I{runtime}",
	      f"-I{tmp_path}", *sorted(str(one) for one in tmp_path.glob("*.c")),
	      str(runtime / "situ.c"), "-o", "run"], tmp_path)
	ran = subprocess.run([str(tmp_path / "run")], capture_output=True,
	                     text=True, timeout=60)
	said = ran.stdout + ran.stderr
	if broken:
		assert ran.returncode != 0
		assert "[  FAILED  ] check_pkt_kind_round_trips_in_place" in said, said
	else:
		assert ran.returncode == 0, said
		assert "check_pkt_kind_round_trips_in_place" in said


@pytest.mark.skipif(CC is None or CXX is None, reason="no C and C++ compiler")
@pytest.mark.parametrize("broken", [False, True])
def test_cpp(broken: bool, tmp_path: Path) -> None:
	_generate("cpp", tmp_path)
	if broken:
		_break(tmp_path / "e.hpp", "static_cast<std::uint16_t>(value)));",
		       "static_cast<std::uint16_t>(value) - 1u));")
	runtime = ROOT / "runtime"
	_run([CC or "cc", "-std=c11", "-c", f"-I{runtime / 'c'}",
	      str(runtime / "c" / "situ.c"), "-o", "situ.o"], tmp_path)
	_run([CXX or "c++", "-std=c++17", "-Wall", "-Wextra",
	      f"-I{runtime / 'c'}", f"-I{runtime / 'cpp'}", f"-I{tmp_path}",
	      "e_checks.cpp", "situ.o", "-o", "run"], tmp_path)
	ran = subprocess.run([str(tmp_path / "run")], capture_output=True,
	                     text=True, timeout=60)
	if broken:
		assert ran.returncode != 0 and "pkt.kind" in ran.stdout, ran.stdout
	else:
		assert ran.returncode == 0, ran.stdout


@pytest.mark.skipif(RUSTC is None, reason="no rustc")
@pytest.mark.parametrize("broken", [False, True])
def test_rust(broken: bool, tmp_path: Path) -> None:
	_generate("rust", tmp_path)
	if broken:
		_break(tmp_path / "e.rs", "situ_rt::write_le(self.bytes, 1, 2, value as u64);",
		       "situ_rt::write_le(self.bytes, 1, 2, (value as u64) - 1);")
	(tmp_path / "situ_rt.rs").write_text(
		(ROOT / "runtime" / "rust" / "situ_rt.rs").read_text(encoding="ascii")
		.replace("#![no_std]\n", ""), encoding="ascii")
	_run([RUSTC or "rustc", "--edition", "2021", "--test", "-A", "warnings",
	      "e_checks.rs", "-o", "run"], tmp_path)
	ran = subprocess.run([str(tmp_path / "run")], capture_output=True,
	                     text=True, timeout=60)
	verdict = "FAILED" if broken else "ok"
	assert f"pkt_kind_round_trips_in_place ... {verdict}" in ran.stdout, \
		ran.stdout


@pytest.mark.parametrize("broken", [False, True])
def test_python(broken: bool, tmp_path: Path) -> None:
	_generate("python", tmp_path)
	if broken:
		_break(tmp_path / "e.py", "self._write(1, 2, int(value), signed=False, big=False)",
		       "self._write(1, 2, int(value) - 1, signed=False, big=False)")
	shutil.copy(ROOT / "runtime" / "python" / "situ_runtime.py", tmp_path)
	ran = subprocess.run([sys.executable, "e_checks.py", "-v"], cwd=tmp_path,
	                     capture_output=True, text=True, timeout=120)
	name = "test_pkt_kind_round_trips_in_place"
	assert name in ran.stderr, ran.stderr
	if broken:
		assert ran.returncode != 0 and f"FAIL: {name}" in ran.stderr, ran.stderr
	else:
		assert ran.returncode == 0, ran.stderr
