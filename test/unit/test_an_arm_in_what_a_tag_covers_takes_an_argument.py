"""An arm of a variant a tag covers takes an argument, as one outside does
(26.2001).

Kafka's batch: how many records it has is a number beside the variant that
holds them or their compressed bytes, and a CRC covers all of it. It was
refused, as a shape not built yet, and every backend built it.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

import fourway	# noqa: E402
from test_drawn_schemas_are_read_alike import _read_alike	# noqa: E402

HEAD = """codec crc32c {
	kernel = polynomial(width = 32, poly = 0x1EDC6F41, init = 0xFFFFFFFF,
	                    xorout = 0xFFFFFFFF, reflect);
}
impl crc32c derived;
varint_type v { encoding = leb128; max_bits = 32; transform = zigzag; }
struct one  { v size [min = -1]; u8 of[max(size, 0)]; }
struct many { parameter u32 count [stream]; one each[count]; u8 end; }
"""

BODIES = {
	"covered": """u8 kind; i8 count [min = 0];
		variant held switch (kind) {
			case 0:  many(count = count) plain;
			default: u8 packed[count & 3];
		}""",
	"sized": """u8 kind; i8 count [min = 0]; u8 size;
		variant held[size] switch (kind) {
			case 0:  many(count = count) plain;
			default: u8 packed[remaining];
		}""",
	"two": """u8 kind; u8 count;
		variant held switch (kind & 1) {
			case 0: many(count = count) plain;
			case 1: many(count = count + 1) more;
		}""",
}

MESSAGES = [
	bytes.fromhex(text) for text in (
		"ccccccc0 00 02 02aa 01 7f", "ccccccc0 00 00 05", "ccccccc0 00 01",
		"ccccccc0 01 02 02aa 01 7f", "ccccccc0 00 02 04aa", "ccccccc0 00 03",
		"ccccccc0 00 02 05 02aa 01 7f 99", "ccccccc0 00 02 02 02aa 01 7f",
		"ccccccc0 01 01 03 02aa 01 7f", "ccccccc0 00 ff 03 02aa 01 7f",
		"ccccccc0 00 01 03 03 01 7f")]


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs all four toolchains")
@pytest.mark.parametrize("name", BODIES)
def test_every_reader_hands_it_over(tmp_path: Path, name: str) -> None:
	text = (f"{HEAD}struct s {{ checksum u8 crc[4] covers(whole) is crc32c;\n"
	        f"authenticated whole {{ {BODIES[name]} }} }}\n")
	assert _read_alike(text, MESSAGES, tmp_path) >= len(MESSAGES)
