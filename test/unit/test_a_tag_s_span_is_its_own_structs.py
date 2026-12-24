"""A tag's span is asked of its own struct's members alone (26.1678).

The walker asks each member between a tag's first and last covered
placement whether its declared length fits the frame (26.1058), and those
are placement indices: a sealed region's members are numbered after other
structs' arms, so SSH's `sealed_packet`, whose tag covers its length and its
sealed body, ran through `packet`'s payload arms, measured them in its own
view, found the key exchange's proposal past the frame and refused a span
all four readers answer. A sweep comparing the walker with the four on
every input found it.
"""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

import fourway						# noqa: E402
from situc import pack as packer			# noqa: E402
from situc.cli import analyse				# noqa: E402
from situc.parser import parse				# noqa: E402
from test_walker_c import COMPILER, _build_driver, _run_driver	# noqa: E402
from walker import report				# noqa: E402
from walker.image import load				# noqa: E402

#: `p`'s arm of 200 bytes is numbered between `s`'s own members and its
#: sealed body's, and is longer than any message here.
SCHEMA = """target buffer;
endian big;
codec sealing_aead {
	length_preserving;
	seekable;
	authenticated;
	invertible;
	deterministic;
}
impl sealing_aead extern "my_sealing_aead";
codec crc8_smbus {
	kernel = polynomial(width = 8, poly = 0x07);
}
impl crc8_smbus derived;
struct s {
	authenticated {
		u8 n;
	}
	sealed body(sealing_aead) {
		u8 d[n];
	}
	checksum u8 crc[1] is crc8_smbus;
}
struct p {
	u8 k;
	variant v switch (k) {
		case 1: u8 big[200];
		default: u8 x;
	}
}
"""

#: (message, covered, sum): the length and one or two bytes of body.
CASES = [("01aa1f", "crc.covered 0+2", "crc.sum 74"),
         ("02aabb00", "crc.covered 0+3", None)]

SUM = """uint32_t sum = 0;
		if (i != 2u) {
			continue;
		}
		if (situ_walk_sum(&image, msg, len, shape, first + i, &sum)
				== SITU_WALK_OK) {
			printf("crc.sum %u\\n", (unsigned)sum);
		} else {
			printf("refused\\n");
		}"""


def _image(path: Path) -> bytes:
	source, resolved, _ = analyse(path)
	return packer.pack(parse(source), resolved, metadata=True)[0]


def _section(text: str, struct: str) -> list[str]:
	return text.split(f"-- {struct}\n")[1].split("\n-- ")[0].splitlines()


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs all four toolchains")
def test_the_walker_covers_what_the_four_cover(tmp_path: Path) -> None:
	path = tmp_path / "unit.situ"
	path.write_text(SCHEMA, encoding="ascii")
	command = fourway.build(tmp_path, path)
	image = load(_image(path))
	for message, covered, summed in CASES:
		data = bytes.fromhex(message)
		walked = _section(report.listing(image, data), "s")
		assert covered in walked, (message, walked)
		for name, argv in command.items():
			said = _section(fourway.answers(argv, data, tmp_path), "s")
			assert covered in said, (name, message, said)
			if summed is not None:
				assert summed in said and summed in walked, (name, message)


@pytest.mark.skipif(COMPILER is None, reason="needs a C compiler")
def test_the_c_walker_sums_it(tmp_path: Path) -> None:
	path = tmp_path / "unit.situ"
	path.write_text(SCHEMA, encoding="ascii")
	drive = _build_driver(tmp_path, _image(path), SUM)
	assert _run_driver(drive, tmp_path, bytes.fromhex(CASES[0][0]), 0,
	                   True) == [CASES[0][2]]
