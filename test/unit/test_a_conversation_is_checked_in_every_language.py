"""A relation and its conversation table are checked in every language
(26.1313), and Rust checks its framing reader.

C's `gen-checks` runs a relation's predicate on a pair that agrees and a
pair that does not, and asks its conversation table to match a reply to
its request, forget it once matched, and refuse a reply nobody asked
for. C++, Rust and Python generated the predicate and the table and
checked neither; Rust also left its framing reader unchecked. A user
writing a relation in any of the three got no check of it.

Each suite is generated from example/dns at `--layer converse` and must
pass; then the layer is broken and a check must fail: the predicate made
to accept any pair, the table made to keep a matched request, and in
Rust the reader made never to report a message whole.
"""

from __future__ import annotations

import shutil
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path

import pytest

ROOT   = Path(__file__).resolve().parents[2]
SCHEMA = ROOT / "example" / "dns" / "dns.situ"
RUSTC  = shutil.which("rustc")
CXX    = shutil.which("g++") or shutil.which("c++")

#: Per language: the file, the text in it, and what it becomes -- each a
#: layer told to stop doing the one thing a check asks of it.
BREAKS = {
	"cpp": {
		"predicate": ("dns_relate.hpp", "if (!(", "if (false && !("),
		"table": ("dns_converse.hpp", "\t\t\t\tslots_[i].live = false;", ""),
	},
	"rust": {
		"predicate": ("dns_relate.rs", "if !(", "if false && !("),
		"table": ("dns_converse.rs", "\t\t\t\tslot.live = false;", ""),
		"reader": ("dns_frame.rs", "Framing::Complete(n) => Ok(n),",
		           "Framing::Complete(_) => Err(Error::Truncated),"),
	},
	"python": {
		"predicate": ("dns_relate.py", "if not (", "if False and not ("),
		"table": ("dns_converse.py", "return self._live.pop(key)",
		          "return self._live[key]"),
	},
}


def _emit(target: str, where: Path) -> None:
	for command in (["build", "--layer", "converse"], ["gen-checks"]):
		done = subprocess.run(
			[sys.executable, "-m", "situc", command[0], str(SCHEMA),
			 "--target", target, *command[1:], "--out", str(where)],
			capture_output=True, text=True, cwd=ROOT)
		assert done.returncode == 0, done.stderr[-700:]


def _cpp(where: Path) -> subprocess.CompletedProcess[str]:
	assert CXX is not None
	built = subprocess.run(
		[CXX, "-std=c++17", "-Wall", "-Wextra", "-Werror", "-I.",
		 f"-I{ROOT / 'runtime' / 'c'}", f"-I{ROOT / 'runtime' / 'cpp'}",
		 "dns_checks.cpp", str(ROOT / "runtime" / "c" / "situ.c"),
		 "-o", "checks"], capture_output=True, text=True, cwd=where)
	assert built.returncode == 0, built.stderr[-2000:]
	return subprocess.run([str(where / "checks")], capture_output=True,
	                      text=True, cwd=where)


def _rust(where: Path) -> subprocess.CompletedProcess[str]:
	(where / "situ_rt.rs").write_text(
		(ROOT / "runtime" / "rust" / "situ_rt.rs")
		.read_text(encoding="ascii").replace("#![no_std]\n", ""),
		encoding="ascii")
	assert RUSTC is not None
	built = subprocess.run(
		[RUSTC, "--edition", "2021", "-D", "warnings", "--test",
		 "dns_checks.rs", "-o", "checks"],
		capture_output=True, text=True, cwd=where)
	assert built.returncode == 0, built.stderr[-2000:]
	return subprocess.run([str(where / "checks")], capture_output=True,
	                      text=True, cwd=where)


def _python(where: Path) -> subprocess.CompletedProcess[str]:
	shutil.copy(ROOT / "runtime" / "python" / "situ_runtime.py", where)
	return subprocess.run([sys.executable, "-m", "unittest", "dns_checks"],
	                      capture_output=True, text=True, cwd=where)


RUNNERS: dict[str, tuple[Callable[[Path], subprocess.CompletedProcess[str]],
                         str | None]] = {
	"cpp": (_cpp, CXX), "rust": (_rust, RUSTC), "python": (_python, "python"),
}

CASES = [(language, layer) for language, breaks in BREAKS.items()
         for layer in breaks]


@pytest.mark.parametrize("language", sorted(BREAKS))
def test_the_checks_pass_as_generated(language: str, tmp_path: Path) -> None:
	run, tool = RUNNERS[language]
	if tool is None:
		pytest.skip(f"needs a compiler for {language}")
	_emit(language, tmp_path)
	done = run(tmp_path)
	assert done.returncode == 0, (done.stdout + done.stderr)[-2000:]


@pytest.mark.parametrize(("language", "layer"), CASES,
                         ids=[f"{language}-{layer}" for language, layer in CASES])
def test_a_broken_layer_fails_its_check(language: str, layer: str,
		tmp_path: Path) -> None:
	run, tool = RUNNERS[language]
	if tool is None:
		pytest.skip(f"needs a compiler for {language}")
	_emit(language, tmp_path)
	name, good, bad = BREAKS[language][layer]
	path = tmp_path / name
	text = path.read_text(encoding="utf-8")
	assert good in text, f"{name} no longer holds {good!r}"
	path.write_text(text.replace(good, bad), encoding="utf-8")
	done = run(tmp_path)
	assert done.returncode != 0, f"{language}: a broken {layer} passed"
