"""A tag's covered span is checked in every language (26.1308).

C's `gen-checks` bounds each tag's `_covered` span by the bytes the map
says it covers, on an instance that satisfies the schema: a span that
collapsed, or started past the first covered byte, is an authentication
gap no other check sees. C++, Rust and Python asked nothing. Each
language's suite runs here over IPv4, whose header checksum covers the
header, as generated and with the span starting one byte late: the
check must fail then.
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

SCHEMA = ROOT / "example" / "ipv4" / "ipv4.situ"


def _generate(target: str, out: Path) -> None:
	for command in (["build", "--layer", "frame"], ["gen-checks"]):
		done = subprocess.run(
			[sys.executable, "-m", "situc.cli", command[0], str(SCHEMA),
			 *command[1:], "--target", target, "--out", str(out)],
			cwd=ROOT, capture_output=True, text=True, timeout=300)
		assert done.returncode == 0, done.stderr[-2000:]


def _late(path: Path, old: str, new: str) -> None:
	text = path.read_text(encoding="ascii")
	assert text.count(old) == 1, old
	path.write_text(text.replace(old, new), encoding="ascii")


@pytest.mark.skipif(CC is None or CXX is None, reason="no C and C++ compiler")
@pytest.mark.parametrize("broken", [False, True])
def test_cpp(broken: bool, tmp_path: Path) -> None:
	_generate("cpp", tmp_path)
	if broken:
		_late(tmp_path / "ipv4.hpp", "const std::uint32_t start = 0;",
		      "const std::uint32_t start = 1;")
	runtime = ROOT / "runtime"
	for command in (
			[CC or "cc", "-std=c11", "-c", f"-I{runtime / 'c'}",
			 str(runtime / "c" / "situ.c"), "-o", "situ.o"],
			[CXX or "c++", "-std=c++17", "-Wall", "-Wextra",
			 f"-I{runtime / 'c'}", f"-I{runtime / 'cpp'}", f"-I{tmp_path}",
			 "ipv4_checks.cpp", "situ.o", "-o", "run"]):
		done = subprocess.run(command, cwd=tmp_path, capture_output=True,
		                      text=True, timeout=600)
		assert done.returncode == 0, done.stderr[-3000:]
	ran = subprocess.run([str(tmp_path / "run")], capture_output=True,
	                     text=True, timeout=60)
	if broken:
		assert ran.returncode != 0
		assert "does not cover what the map says" in ran.stdout, ran.stdout
	else:
		assert ran.returncode == 0, ran.stdout


@pytest.mark.skipif(RUSTC is None, reason="no rustc")
@pytest.mark.parametrize("broken", [False, True])
def test_rust(broken: bool, tmp_path: Path) -> None:
	_generate("rust", tmp_path)
	if broken:
		_late(tmp_path / "ipv4.rs", "\t\tlet start = 0;", "\t\tlet start = 1;")
	(tmp_path / "situ_rt.rs").write_text(
		(ROOT / "runtime" / "rust" / "situ_rt.rs").read_text(encoding="ascii")
		.replace("#![no_std]\n", ""), encoding="ascii")
	built = subprocess.run(
		[RUSTC or "rustc", "--edition", "2021", "--test", "-A", "warnings",
		 "ipv4_checks.rs", "-o", "run"],
		cwd=tmp_path, capture_output=True, text=True, timeout=600)
	assert built.returncode == 0, built.stderr[-3000:]
	ran = subprocess.run([str(tmp_path / "run")], capture_output=True,
	                     text=True, timeout=60)
	verdict = "FAILED" if broken else "ok"
	assert f"ipv4_header_header_checksum_covers_what_it_claims ... {verdict}" \
		in ran.stdout, ran.stdout


@pytest.mark.parametrize("broken", [False, True])
def test_python(broken: bool, tmp_path: Path) -> None:
	_generate("python", tmp_path)
	if broken:
		_late(tmp_path / "ipv4.py", "\t\tstart = 0\n", "\t\tstart = 1\n")
	shutil.copy(ROOT / "runtime" / "python" / "situ_runtime.py", tmp_path)
	ran = subprocess.run([sys.executable, "ipv4_checks.py", "-v"], cwd=tmp_path,
	                     capture_output=True, text=True, timeout=120)
	name = "test_ipv4_header_header_checksum_covers_what_it_claims"
	assert name in ran.stderr, ran.stderr
	if broken:
		assert ran.returncode != 0 and f"FAIL: {name}" in ran.stderr, ran.stderr
	else:
		assert ran.returncode == 0, ran.stderr


def test_a_covered_run_is_not_asked_for_where_its_elements_count_from(
		tmp_path: Path) -> None:
	"""`rec.n` is at 0 of its element and the run at 1 of the message: the
	check asked for a span from 0, over a reader that was right (26.1806)."""
	schema = tmp_path / "run.situ"
	schema.write_text("target buffer;\nendian big;\n"
	                  "struct rec { u8 n; u8 d[n]; }\n"
	                  "struct held {\n\tchecksum u8 c[1] covers(a);\n"
	                  "\tauthenticated a { rec all[remaining]; }\n}\n"
	                  "struct fixed {\n\tchecksum u8 c[1] covers(a);\n"
	                  "\tauthenticated a { u16 x; rec all[remaining]; }\n}\n",
	                  encoding="ascii")
	for command in (["build", "--layer", "frame"], ["gen-checks"]):
		subprocess.run([sys.executable, "-m", "situc.cli", command[0],
		                str(schema), *command[1:], "--target", "python",
		                "--out", str(tmp_path)], cwd=ROOT, check=True,
		               capture_output=True, timeout=300)
	ran = subprocess.run([sys.executable, "run_checks.py", "-v"],
	                     cwd=tmp_path, capture_output=True, text=True,
	                     timeout=120, env={"PATH": "/usr/bin:/bin", "PYTHONPATH":
	                     f"{ROOT / 'runtime' / 'python'}:{tmp_path}"})
	assert ran.returncode == 0, ran.stderr[-1500:]
	assert "test_fixed_c_covers_what_it_claims" in ran.stderr
