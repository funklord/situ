"""A number written as bytes that add up, each 255 but the last (26.2115).

LZ4's longer lengths, H.264's SEI type and size, Xiph's lacing. The numbers
here are the publications': LZ4's block format works 48, 280 and 15 through,
and ends each at the first byte that is not 255.
"""

from __future__ import annotations

import random
import subprocess
import sys
from pathlib import Path

import pytest

import fourway
import test_drawn_schemas_are_read_alike as drawn
from every_schema import ROOT
from situc.diagnostics import SituError
from situc.parser import parse_text
from test_nesting_costs_no_more_than_its_length import pack_text
from test_walker_c import VALUES, _build_driver, c_answers, python_answers

RUNTIME = ROOT / "runtime"

SHAPES = """
varint_type wide { encoding = lacing; max_bits = 32; minimal; }
varint_type some { encoding = lacing; max_bits = 9; }
struct message { wide kind; wide size; u8 body[size]; }
struct behind { u8 head; message first; some s; message each[remaining]; }
struct table { u8 n; wide size[n]; u8 rest[remaining]; }
struct named { some a; let u64 d = a * 2 + 1; u8 b[d & 7]; u16 e; }
"""


def _written(value: int) -> bytes:
	"""The rule, by another arithmetic than the runtimes': one byte at a
	time until what is left is below 255."""
	out = bytearray()
	while value >= 255:
		out.append(255)
		value -= 255
	return bytes(out + bytes([value]))


@pytest.fixture(scope="module")
def runtime() -> object:
	sys.path.insert(0, str(RUNTIME / "python"))
	import situ_runtime		# type: ignore[import-not-found]
	return situ_runtime


def test_the_numbers_lz4_works_through(runtime: object) -> None:
	"""15 is in the token, and the bytes add to it: 48 is 33, 280 is 255 and
	10, and 15 itself is a 0."""
	get = getattr(runtime, "varint_lacing_get")
	for spelled, value, used in (("21", 33, 1), ("ff0a", 265, 2), ("00", 0, 1),
	                             ("ff00", 255, 2), ("ffffbb07", 697, 3)):
		assert get(bytes.fromhex(spelled), 0, 32) == (value, used)
	for cut in ("", "ff", "ffff"):
		assert get(bytes.fromhex(cut), 0, 32) is None


@pytest.mark.parametrize("bits", [8, 9, 16])
def test_the_largest_is_the_last_that_is_read(runtime: object,
		bits: int) -> None:
	get, top = getattr(runtime, "varint_lacing_get"), (1 << bits) - 1
	assert get(_written(top), 0, bits) == (top, len(_written(top)))
	assert get(_written(top + 1), 0, bits) is None


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs gcc, g++ and rustc")
def test_six_readers_read_it_alike(tmp_path: Path) -> None:
	rng      = random.Random(2115)
	messages = [bytes(rng.choice((0, 1, 2, 3, 16, 0x0F, 0xF0, 0xFE, 0xFF, 0xFF,
	                              0xFF)) for _ in range(rng.randrange(1, 30)))
	            for _ in range(60)]
	# More than the image's one byte for the longest can say, and the end of
	# what nine bits hold.
	messages += [b"\xff" * n + bytes([last]) + bytes(300)
	             for n in (1, 2, 3, 300) for last in (0, 1, 2, 254)]
	assert drawn._read_alike(SHAPES, messages, tmp_path)


def test_both_walkers_read_past_the_image_s_one_byte(tmp_path: Path) -> None:
	"""90000 is 353 bytes, where the image's byte for the longest says 255."""
	text  = ("target buffer;\nendian big;\nvarint_type wide { encoding = lacing;"
	         " max_bits = 32; }\nstruct s { wide size; u8 last; }\n")
	blob  = pack_text(text)
	drive = _build_driver(tmp_path, blob, VALUES)
	for size in (697, 90000):
		message = _written(size) + b"\x07"
		assert python_answers(blob, message) == [str(size), "7"]
		assert c_answers(tmp_path, blob, message, 0, drive) == [str(size), "7"]


@pytest.mark.skipif(fourway.HOST_CC is None or fourway.RUSTC is None,
                    reason="needs gcc and rustc")
def test_three_runtimes_write_what_the_rule_says(runtime: object,
		tmp_path: Path) -> None:
	rng    = random.Random(2115)
	values = [0, 1, 254, 255, 256, 509, 510, 511, 697, 65535,
	          *(rng.randrange(1 << 16) for _ in range(60))]
	wanted = [_written(value).hex() for value in values]

	put    = getattr(runtime, "varint_lacing_put")
	length = getattr(runtime, "varint_lacing_len")
	for value, spelled in zip(values, wanted):
		out  = bytearray(300)
		used = put(out, 0, value)
		assert (out[:used].hex(), length(value)) == (spelled, used)
		assert put(bytearray(used - 1), 0, value) == 0

	c = tmp_path / "w.c"
	c.write_text("""#include "situ.h"
#include <stdio.h>
int main(void)
{
	static const uint64_t values[] = { %s };
	for (unsigned i = 0; i < sizeof values / sizeof *values; i++) {
		uint8_t out[300];
		const uint32_t n = situ_varint_lacing_len(values[i]);
		if (situ_varint_lacing_put(out, n - 1u, values[i]) != 0u
		    || situ_varint_lacing_put(out, n, values[i]) != n) {
			return 1;
		}
		for (uint32_t k = 0; k < n; k++) {
			printf("%%02x", out[k]);
		}
		printf("\\n");
	}
	return 0;
}
""" % ", ".join(f"{value}u" for value in values), encoding="ascii")
	subprocess.run([str(fourway.HOST_CC), f"-I{RUNTIME / 'c'}", str(c), "-o",
	                str(tmp_path / "wc")], check=True)
	rust = tmp_path / "w.rs"
	rust.write_text("""#[path = "%s"] mod situ_rt;
fn main() {
	for value in [%s] {
		let mut out = [0u8; 300];
		let n = situ_rt::varint_lacing_len(value);
		assert_eq!(situ_rt::varint_lacing_put(&mut out[..n - 1], value), 0);
		assert_eq!(situ_rt::varint_lacing_put(&mut out[..n], value), n);
		println!("{}", out[..n].iter().map(|b| format!("{:02x}", b))
			.collect::<String>());
	}
}
""" % (RUNTIME / "rust" / "situ_rt.rs", ", ".join(f"{value}u64"
	                                             for value in values)),
		encoding="ascii")
	subprocess.run([str(fourway.RUSTC), "--edition", "2021", "-A", "warnings",
	                str(rust), "-o", str(tmp_path / "wr")], check=True)
	for program in ("wc", "wr"):
		said = subprocess.run([str(tmp_path / program)], capture_output=True,
		                      text=True, check=True).stdout.splitlines()
		assert said == wanted, program


@pytest.mark.parametrize(("declared", "said"), [
	("max_bits = 7;", "cannot be 7 bits"),
	("max_bits = 33;", "cannot be 33 bits"),
	("max_bits = 16; max_bytes = 4;", "declares `max_bytes`"),
])
def test_one_that_cannot_be_is_refused(declared: str, said: str) -> None:
	with pytest.raises(SituError, match=said):
		parse_text("target buffer;\nendian big;\nvarint_type v { encoding = "
		           f"lacing; {declared} }}\nstruct s {{ v a; }}\n")
