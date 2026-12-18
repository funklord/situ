"""The generated Internet checksum sums its spans as memory (26.1566).

It read every byte through `situ_span_byte`, two spans and a hole tested
per byte, and IPv4's 20-byte header took 32 ns against 12 for a plain loop
(a reader's measurement). The sum before its fold is each byte weighted by
its position's parity, so it is summed in pieces now and the hole counted.
Held here against that per-byte definition, copied as it was generated,
over random lengths, splits between the two spans and holes -- empty, past
the end, wrapping 32 bits -- in C and in Rust.
"""
from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT  = Path(__file__).resolve().parents[2]
CC    = shutil.which("gcc") or shutil.which("cc")
RUSTC = shutil.which("rustc")
IPV4  = ROOT / "example" / "ipv4" / "ipv4.situ"

C_PROBE = r"""
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
uint16_t situ_internet_checksum_spans(const uint8_t *a, uint32_t alen,
	const uint8_t *b, uint32_t blen, uint32_t hole_at, uint32_t hole_len,
	uint8_t fill);
static uint8_t byte_at(const uint8_t *a, uint32_t alen, const uint8_t *b,
	uint32_t i, uint32_t ha, uint32_t hl, uint8_t f)
{
	if (i >= ha && (i - ha) < hl) {
		return f;
	}
	return i < alen ? a[i] : b[i - alen];
}
static uint16_t per_byte(const uint8_t *a, uint32_t alen, const uint8_t *b,
	uint32_t blen, uint32_t ha, uint32_t hl, uint8_t f)
{
	const uint32_t len = alen + blen;
	uint64_t sum = 0;
	uint32_t i;
	for (i = 0; i + 1u < len; i += 2u) {
		sum += ((uint32_t)byte_at(a, alen, b, i, ha, hl, f) << 8)
		       | byte_at(a, alen, b, i + 1u, ha, hl, f);
	}
	if (i < len) {
		sum += (uint32_t)byte_at(a, alen, b, i, ha, hl, f) << 8;
	}
	while (sum >> 16) {
		sum = (sum & 0xFFFFu) + (sum >> 16);
	}
	return (uint16_t)(~sum & 0xFFFFu);
}
static uint32_t draw(uint32_t n)
{
	return (uint32_t)rand() % n;
}
int main(void)
{
	static uint8_t data[80];
	long differ = 0;
	srand(1071);
	for (int t = 0; t < 300000; t++) {
		uint32_t len = draw(70), alen = draw(len + 1), ha, hl;
		for (uint32_t k = 0; k < len; k++) {
			data[k] = (uint8_t)rand();
		}
		switch (draw(5)) {
		case 0: ha = 0; hl = 0; break;
		case 1: ha = draw(len + 3); hl = draw(len + 3); break;
		case 2: ha = draw(len + 3); hl = 0xFFFFFFFFu - draw(3); break;
		case 3: ha = 0xFFFFFFF0u + draw(16); hl = draw(40); break;
		default: ha = draw(len + 1); hl = draw(4);
		}
		uint8_t fill = (uint8_t)rand();
		const uint8_t *b = len == alen ? NULL : data + alen;
		if (per_byte(data, alen, data + alen, len - alen, ha, hl, fill)
		    != situ_internet_checksum_spans(data, alen, b, len - alen, ha,
		                                    hl, fill)) {
			differ++;
		}
	}
	printf("%ld\n", differ);
	return 0;
}
"""


@pytest.mark.skipif(CC is None, reason="needs cc")
def test_c_sums_as_the_per_byte_definition_does(tmp_path: Path) -> None:
	for command in (["gen-derived", "--target", "c"], ["build", "--target", "c"]):
		subprocess.run([sys.executable, str(ROOT / "bin" / "situc"), *command,
		                "--out", str(tmp_path), str(IPV4)], check=True,
		               capture_output=True, timeout=300)
	derived = (tmp_path / "ipv4_derived.c").read_text(encoding="ascii")
	spans = derived[derived.index("uint16_t situ_internet_checksum_spans"):]
	assert "situ_span_byte" not in spans[:spans.index("\n}\n")]
	(tmp_path / "probe.c").write_text(C_PROBE, encoding="ascii")
	runtime = ROOT / "runtime" / "c"
	subprocess.run([CC or "cc", "-std=c11", "-O2", "-Wall", "-Wextra",
	                "-Werror", "-Wconversion", "-Wsign-conversion",
	                f"-I{runtime}", "-I.", "probe.c", "ipv4_derived.c",
	                "-o", "probe"], cwd=tmp_path, check=True,
	               capture_output=True, timeout=300)
	ran = subprocess.run([str(tmp_path / "probe")], cwd=tmp_path,
	                     capture_output=True, text=True, timeout=120,
	                     check=True)
	assert ran.stdout.strip() == "0"


RUST_PROBE = r"""mod ipv4_derived;

fn byte_at(a: &[u8], b: &[u8], i: usize, ha: usize, hl: usize, f: u8) -> u8 {
	if i >= ha && i - ha < hl { f } else if i < a.len() { a[i] } else { b[i - a.len()] }
}

fn per_byte(a: &[u8], b: &[u8], ha: usize, hl: usize, f: u8) -> u16 {
	let len = a.len() + b.len();
	let mut sum: u64 = 0;
	let mut i = 0;
	while i + 1 < len {
		sum += (u64::from(byte_at(a, b, i, ha, hl, f)) << 8) | u64::from(byte_at(a, b, i + 1, ha, hl, f));
		i += 2;
	}
	if i < len {
		sum += u64::from(byte_at(a, b, i, ha, hl, f)) << 8;
	}
	while sum >> 16 != 0 {
		sum = (sum & 0xFFFF) + (sum >> 16);
	}
	!(sum as u16)
}

fn main() {
	let mut state: u64 = 1071;
	let mut draw = |n: u64| -> u64 {
		state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
		(state >> 33) % n
	};
	let mut differ = 0;
	for _ in 0..300000 {
		let len = draw(70) as usize;
		let alen = draw(len as u64 + 1) as usize;
		let data: Vec<u8> = (0..len).map(|_| draw(256) as u8).collect();
		let (ha, hl) = match draw(5) {
			0 => (0, 0),
			1 => (draw(len as u64 + 3) as usize, draw(len as u64 + 3) as usize),
			2 => (draw(len as u64 + 3) as usize, usize::MAX - draw(3) as usize),
			3 => (usize::MAX - 15 + draw(16) as usize, draw(40) as usize),
			_ => (draw(len as u64 + 1) as usize, draw(4) as usize),
		};
		let fill = draw(256) as u8;
		let (a, b) = data.split_at(alen);
		if per_byte(a, b, ha, hl, fill) != ipv4_derived::internet_checksum_spans(a, b, ha, hl, fill) {
			differ += 1;
		}
	}
	println!("{}", differ);
}
"""


@pytest.mark.skipif(RUSTC is None, reason="needs rustc")
def test_rust_sums_as_the_per_byte_definition_does(tmp_path: Path) -> None:
	subprocess.run([sys.executable, str(ROOT / "bin" / "situc"), "gen-derived",
	                "--target", "rust", "--out", str(tmp_path), str(IPV4)],
	               check=True, capture_output=True, timeout=300)
	derived = (tmp_path / "ipv4_derived.rs").read_text(encoding="ascii")
	spans = derived[derived.index("pub fn internet_checksum_spans"):]
	assert "span_byte(" not in spans[:spans.index("\n}\n")]
	(tmp_path / "main.rs").write_text(RUST_PROBE, encoding="ascii")
	subprocess.run([RUSTC or "rustc", "--edition", "2021", "-O", "-D",
	                "warnings", "main.rs", "-o", "probe"], cwd=tmp_path,
	               check=True, capture_output=True, timeout=600)
	ran = subprocess.run([str(tmp_path / "probe")], cwd=tmp_path,
	                     capture_output=True, text=True, timeout=120,
	                     check=True)
	assert ran.stdout.strip() == "0"
