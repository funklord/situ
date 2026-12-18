"""Every derived checksum's `_spans` in C against Python's (26.1567).

C fed each byte of a CRC or a byte sum through `situ_span_byte`, the hole
and both spans tested beside every table lookup; it feeds the spans as
plain memory now and the hole as its fill. Python's derived code still
walks byte by byte, so it is the reference: every `_spans` the standard
kernels derive, over drawn spans, splits and holes -- empty, past the end,
reaching past 2^32 -- answers the same in both.
"""
from __future__ import annotations

import importlib.util
import random
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT    = Path(__file__).resolve().parents[2]
KERNELS = ROOT / "std" / "kernels.situ"
CC      = shutil.which("gcc") or shutil.which("cc")


def _cases() -> list[tuple[bytes, int, int, int, int]]:
	draw = random.Random(1567)
	cases = []
	for _ in range(400):
		size = draw.randrange(70)
		data = bytes(draw.randrange(256) for _ in range(size))
		split = draw.randrange(size + 1)
		kind = draw.randrange(5)
		if kind == 0:
			at, length = 0, 0
		elif kind == 1:
			at, length = draw.randrange(size + 3), draw.randrange(size + 3)
		elif kind == 2:
			at, length = draw.randrange(size + 3), 0xFFFFFFFF - draw.randrange(3)
		elif kind == 3:
			at, length = 0xFFFFFFF0 + draw.randrange(16), draw.randrange(40)
		else:
			at, length = draw.randrange(size + 1), draw.randrange(4)
		cases.append((data, split, at, length, draw.randrange(256)))
	return cases


@pytest.mark.skipif(CC is None, reason="needs cc")
def test_c_feeds_spans_as_python_walks_them(tmp_path: Path) -> None:
	for command in (["gen-derived", "--target", "c"],
	                ["gen-derived", "--target", "python"],
	                ["build", "--target", "c"]):
		subprocess.run([sys.executable, str(ROOT / "bin" / "situc"), *command,
		                "--out", str(tmp_path), str(KERNELS)], check=True,
		               capture_output=True, timeout=300)
	derived = (tmp_path / "kernels_derived.c").read_text(encoding="ascii")
	spans = re.findall(r"(?m)^(uint\d+_t) (situ_(\w+)_spans)\(", derived)
	assert len(spans) >= 18, spans
	cases = _cases()
	rows = "\n".join(f"{split} {at} {length} {fill} {len(data)} {data.hex()}"
	                 for data, split, at, length, fill in cases)
	(tmp_path / "cases.txt").write_text(rows + "\n", encoding="ascii")
	calls = "\n".join(
		f'\t\tprintf("%llu ", (unsigned long long){name}(d, s, b, n - s, at,'
		" length, (uint8_t)fill));" for _, name, _ in spans)
	declared = "\n".join(
		f"{kind} {name}(const uint8_t *a, uint32_t alen, const uint8_t *b,"
		" uint32_t blen, uint32_t hole_at, uint32_t hole_len, uint8_t fill);"
		for kind, name, _ in spans)
	(tmp_path / "probe.c").write_text(f"""#include <stdio.h>
#include <stdint.h>
{declared}
int main(void)
{{
	unsigned s, at, length, fill, n;
	char hex[200];
	while (scanf("%u %u %u %u %u", &s, &at, &length, &fill, &n) == 5) {{
		static uint8_t d[80];
		if (n) {{
			if (scanf("%199s", hex) != 1) return 2;
			for (unsigned k = 0; k < n; k++) sscanf(hex + 2 * k, "%2hhx", &d[k]);
		}}
		const uint8_t *b = s == n ? NULL : d + s;
{calls}
		printf("\\n");
	}}
	return 0;
}}
""", encoding="ascii")
	runtime = ROOT / "runtime" / "c"
	subprocess.run([CC or "cc", "-std=c11", "-O2", f"-I{runtime}", "-I.",
	                "probe.c", "kernels_derived.c", "-o", "probe"],
	               cwd=tmp_path, check=True, capture_output=True, timeout=300)
	with open(tmp_path / "cases.txt", encoding="ascii") as given:
		ran = subprocess.run([str(tmp_path / "probe")], cwd=tmp_path,
		                     stdin=given, capture_output=True, text=True,
		                     timeout=120, check=True)
	said = [line.split() for line in ran.stdout.splitlines()]
	assert len(said) == len(cases)
	shutil.copy(ROOT / "runtime" / "python" / "situ_runtime.py", tmp_path)
	found = importlib.util.spec_from_file_location(
		"kernels_derived_reference", tmp_path / "kernels_derived.py")
	assert found is not None and found.loader is not None
	module = importlib.util.module_from_spec(found)
	sys.path.insert(0, str(tmp_path))
	try:
		found.loader.exec_module(module)
	finally:
		sys.path.remove(str(tmp_path))
	for (data, split, at, length, fill), answers in zip(cases, said):
		for (_, _, short), answer in zip(spans, answers):
			want = getattr(module, f"{short}_spans")(
				data[:split], data[split:], at, length, fill)
			assert int(answer) == want, (short, data.hex(), split, at,
			                             length, fill)


RUSTC = shutil.which("rustc")


@pytest.mark.skipif(RUSTC is None, reason="needs rustc")
def test_rust_feeds_spans_as_python_walks_them(tmp_path: Path) -> None:
	for command in (["gen-derived", "--target", "rust"],
	                ["gen-derived", "--target", "python"]):
		subprocess.run([sys.executable, str(ROOT / "bin" / "situc"), *command,
		                "--out", str(tmp_path), str(KERNELS)], check=True,
		               capture_output=True, timeout=300)
	derived = (tmp_path / "kernels_derived.rs").read_text(encoding="ascii")
	spans = re.findall(r"(?m)^pub fn (\w+)_spans\(", derived)
	assert len(spans) >= 18, spans
	cases = _cases()
	(tmp_path / "cases.txt").write_text("\n".join(
		f"{split} {at} {length} {fill} {data.hex()}."
		for data, split, at, length, fill in cases) + "\n", encoding="ascii")
	calls = "\n".join(
		f"\t\tsaid.push(u64::from(kernels_derived::{name}_spans(a, b, at,"
		" length, fill)).to_string());" for name in spans)
	(tmp_path / "situ_rt.rs").write_text(
		(ROOT / "runtime" / "rust" / "situ_rt.rs").read_text(encoding="ascii")
		.replace("#![no_std]\n", ""), encoding="ascii")
	(tmp_path / "main.rs").write_text(f"""#[allow(dead_code)]
mod situ_rt;
mod kernels_derived;
use std::io::BufRead;

fn main() {{
	for line in std::io::stdin().lock().lines() {{
		let line = line.expect("a line");
		let words: Vec<&str> = line.split(' ').collect();
		let split: usize = words[0].parse().expect("split");
		let at: usize = words[1].parse().expect("at");
		let length: usize = words[2].parse().expect("length");
		let fill: u8 = words[3].parse().expect("fill");
		let hex = words[4].trim_end_matches('.');
		let data: Vec<u8> = (0..hex.len() / 2)
			.map(|k| u8::from_str_radix(&hex[2 * k..2 * k + 2], 16).expect("hex"))
			.collect();
		let (a, b) = data.split_at(split);
		let mut said: Vec<String> = Vec::new();
{calls}
		println!("{{}}", said.join(" "));
	}}
}}
""", encoding="ascii")
	subprocess.run([RUSTC or "rustc", "--edition", "2021", "-O", "-D",
	                "warnings", "main.rs", "-o", "probe"], cwd=tmp_path,
	               check=True, capture_output=True, timeout=600)
	with open(tmp_path / "cases.txt", encoding="ascii") as given:
		ran = subprocess.run([str(tmp_path / "probe")], cwd=tmp_path,
		                     stdin=given, capture_output=True, text=True,
		                     timeout=120, check=True)
	said = [line.split() for line in ran.stdout.splitlines()]
	assert len(said) == len(cases)
	shutil.copy(ROOT / "runtime" / "python" / "situ_runtime.py", tmp_path)
	found = importlib.util.spec_from_file_location(
		"kernels_derived_rust_reference", tmp_path / "kernels_derived.py")
	assert found is not None and found.loader is not None
	module = importlib.util.module_from_spec(found)
	sys.path.insert(0, str(tmp_path))
	try:
		found.loader.exec_module(module)
	finally:
		sys.path.remove(str(tmp_path))
	for (data, split, at, length, fill), answers in zip(cases, said):
		for name, answer in zip(spans, answers):
			want = getattr(module, f"{name}_spans")(
				data[:split], data[split:], at, length, fill)
			assert int(answer) == want, (name, data.hex(), split, at,
			                             length, fill)
