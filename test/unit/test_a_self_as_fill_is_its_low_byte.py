"""A `[self_as]` wider than a byte fills each hole byte with its low byte.

Every backend's `situ_span_byte` takes the fill as a `uint8_t`, and the C
walker reads `fill & 0xFF`; the Python walker built `bytes([fill])`, which
raised for openmlx4's `checksum u8 image_crc[2] ... [self_as = 0xFFFF]`, so
its whole `fs2_header` went unwalked (26.1440).
"""

from __future__ import annotations

from walker.derived import _filled


def test_each_byte_of_the_hole_is_the_fills_low_byte() -> None:
	assert _filled(b"\x01\x02\x03\x04", (1, 2), 0xFFFF) == b"\x01\xff\xff\x04"
	assert _filled(b"\x01\x02\x03", (0, 1), 0x1A5) == b"\xa5\x02\x03"
