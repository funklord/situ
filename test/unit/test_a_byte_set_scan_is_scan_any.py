"""A scan for the first byte of a set answers as `scan_any` does (26.1230).

A delimited member whose alternatives are all one byte -- a JSON number
`before ',' | ']' | '}'` -- is scanned by `situ_scan_bytes` in C and C++ and
`scan_bytes` in Rust rather than by the general `scan_any`, whose length
check and match loop per alternative cost about twelve instructions per byte
per alternative. The claim is that the two give the same offset and the same
`took` for any bytes and any set of single bytes; held here by asking both,
in each runtime, of random buffers drawn from a small alphabet so that
delimiters are frequent, missing and repeated.
"""

from __future__ import annotations

import random
import shutil
import subprocess
from pathlib import Path

import pytest

from every_schema import ROOT

CC    = shutil.which("cc") or shutil.which("gcc")
RUSTC = shutil.which("rustc")


def _cases() -> list[tuple[bytes, bytes]]:
	rng = random.Random(1230)
	cases = [(b"", b",]}"), (b"12", b",]}"), (b",", b","), (b"]]", b"],")]
	for _ in range(2000):
		size = rng.randrange(0, 12)
		data = bytes(rng.choice(b"ab,]} \x00\xff") for _ in range(size))
		count = rng.randrange(2, 5)
		cases.append((data, bytes(rng.sample(b",]} \x00\xffa", count))))
	return cases


def _literal(data: bytes) -> str:
	return "{" + ", ".join(str(byte) for byte in data or b"\0") + "}"


@pytest.mark.skipif(CC is None, reason="no C compiler")
def test_the_c_runtime_answers_alike(tmp_path: Path) -> None:
	lines = []
	for data, chars in _cases():
		lines.append(
			"\t{\n"
			f"\t\tstatic const uint8_t data[] = {_literal(data)};\n"
			f"\t\tstatic const uint8_t set[] = {_literal(chars)};\n"
			f"\t\tstatic const uint8_t *const delims[] = {{"
			+ ", ".join(f"set + {i}" for i in range(len(chars))) + "};\n"
			f"\t\tstatic const uint8_t lens[] = {{"
			+ ", ".join("1u" for _ in chars) + "};\n"
			"\t\tuint32_t took_any = 9u, took_set = 9u;\n"
			f"\t\tuint32_t any = situ_scan_any(data, {len(data)}u, delims, lens,"
			f" {len(chars)}u, &took_any);\n"
			f"\t\tuint32_t one = situ_scan_bytes(data, {len(data)}u, set,"
			f" {len(chars)}u, &took_set);\n"
			"\t\tprintf(\"%u %u %u %u\\n\", any, took_any, one, took_set);\n"
			"\t}")
	(tmp_path / "scan.c").write_text(
		"#include <stdio.h>\n#include \"situ.h\"\n"
		"int main(void)\n{\n" + "\n".join(lines) + "\n\treturn 0;\n}\n",
		encoding="ascii")
	assert CC is not None
	built = subprocess.run(
		[CC, "-std=c11", "-Os", "-Wall", "-Wextra", "-Werror",
		 f"-I{ROOT / 'runtime' / 'c'}", str(tmp_path / "scan.c"),
		 "-o", str(tmp_path / "scan")],
		capture_output=True, text=True, timeout=300)
	assert built.returncode == 0, built.stderr
	ran = subprocess.run([str(tmp_path / "scan")], capture_output=True,
	                     text=True, timeout=60)
	answers = [line.split() for line in ran.stdout.splitlines()]
	assert len(answers) == len(_cases())
	found = 0
	for (data, chars), (any_at, any_took, at, took) in zip(_cases(), answers):
		assert (any_at, any_took) == (at, took), (data, chars)
		found += took == "1"
	# Both answers occur, or the comparison held only one of them.
	assert 0 < found < len(answers)


@pytest.mark.skipif(RUSTC is None, reason="no rustc")
def test_the_rust_runtime_answers_alike(tmp_path: Path) -> None:
	(tmp_path / "situ_rt.rs").write_text(
		(ROOT / "runtime" / "rust" / "situ_rt.rs").read_text(
			encoding="ascii").replace("#![no_std]\n", ""),
		encoding="ascii")
	calls = "".join(
		f"\tlet data: &[u8] = &{list(data)!r};\n"
		f"\tlet set: &[u8] = &{list(chars)!r};\n"
		"\tlet delims: Vec<&[u8]> = set.chunks(1).collect();\n"
		"\tlet any = situ_rt::scan_any(data, &delims);\n"
		"\tlet one = situ_rt::scan_bytes(data, set);\n"
		"\tprintln!(\"{} {}\", any == one, one.1);\n"
		for data, chars in _cases())
	(tmp_path / "main.rs").write_text(
		"mod situ_rt;\nfn main() {\n" + calls + "}\n", encoding="ascii")
	assert RUSTC is not None
	built = subprocess.run(
		[RUSTC, "--edition", "2021", "-D", "warnings", "-A", "dead_code",
		 "main.rs", "-o", "run"],
		cwd=tmp_path, capture_output=True, text=True, timeout=900)
	assert built.returncode == 0, built.stderr[-2000:]
	ran = subprocess.run([str(tmp_path / "run")], capture_output=True,
	                     text=True, timeout=60)
	answers = [line.split() for line in ran.stdout.splitlines()]
	assert len(answers) == len(_cases())
	assert all(same == "true" for same, _ in answers), \
		[case for case, (same, _) in zip(_cases(), answers) if same != "true"][:3]
	found = sum(took == "1" for _, took in answers)
	assert 0 < found < len(answers)
