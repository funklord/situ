"""A byte the Python runtime reads is an index, and agrees with the slice
it replaced (26.1212).

`View._bits` assembled the bytes a field lives in with a slice and
`int.from_bytes` even where the field sits within one byte, as a DNS
label's two-bit form does; `_read` did the same for a single byte. A
134-byte DNS message validated in 1.19 ms, 0.90 with the index. Held
here against the assembly it replaced, for every field width and offset
up to three bytes, both bit orders, signed and not, and past the end of
the buffer, where the slice read nothing and answered zero.

And a buffer of wider items is a buffer of bytes: `Message` over a
memoryview of `H` counted two-byte items, so `len` and an index were
not a byte count and a byte.
"""

from __future__ import annotations

import array
import random
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "runtime" / "python"))

import situ_runtime as runtime  # type: ignore[import-not-found]  # noqa: E402


def _assembled(buffer: memoryview, at: int, offset_bits: int, width: int,
		msb: bool, signed: bool) -> int:
	"""The general assembly, as `_bits` does it for a field crossing a
	byte."""
	first = offset_bits // 8
	last  = (offset_bits + width - 1) // 8
	span  = (last - first + 1) * 8
	raw   = int.from_bytes(buffer[at + first:at + last + 1],
	                       "big" if msb else "little")
	skip  = offset_bits - first * 8
	shift = span - skip - width if msb else skip
	value = (raw >> shift) & ((1 << width) - 1)
	if signed and value >> (width - 1):
		value -= 1 << width
	return value


def test_a_bit_field_reads_as_assembled() -> None:
	rng = random.Random(1212)
	asked = 0
	for _ in range(4000):
		data = bytearray(rng.randrange(256) for _ in range(rng.randrange(6)))
		message = runtime.Message(data)
		at = rng.randrange(4)
		view = runtime.View(message, at, 8)
		offset_bits, width = rng.randrange(24), rng.randrange(1, 17)
		for msb in (True, False):
			for signed in (True, False):
				assert view._bits(offset_bits, width, msb=msb,
				                  signed=signed) == _assembled(
					message.buffer, at, offset_bits, width, msb, signed), \
					(bytes(data), at, offset_bits, width, msb, signed)
				asked += 1
		offset = rng.randrange(6)
		assert view._read(offset, 1, signed=False, big=True) == \
			int.from_bytes(message.buffer[at + offset:at + offset + 1], "big")
	assert asked == 16000


def test_a_buffer_of_wider_items_is_counted_in_bytes() -> None:
	words = array.array("H", [0x0102, 0x0304])
	message = runtime.Message(memoryview(words))
	assert len(message.buffer) == 4
	view = runtime.View(message, 0, 4)
	assert sorted(view._read(at, 1, signed=False, big=True)
	              for at in range(4)) == [1, 2, 3, 4]
