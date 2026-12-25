"""An arm a tag covers is held to the frame before the span is (26.1680).

Each reader's `_covered` asks every length a covered member declares to fit
the frame (26.1058), and `covered_members` leaves the arms out, being the
members that place the span's ends. A variant's own size was asked only
where the message declares one (26.1489), so the arm the discriminant
selects was asked by nobody: openmlx4's `gph_section`, a header declaring
more dwords than a 61-byte buffer holds, had its CRC summed over what was
there in the four readers, `crc.covered 0+61`, while both walkers refused
it and the same run outside a variant was refused by all six. The sweep
of 26.1675 found it.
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

#: Every kind of arm: a counted run of a wider scalar, a nested struct
#: with a run of its own, a scalar, a fixed run and a default arm whose
#: length is an expression. Nothing follows the variant in the span, as in
#: `gph_section`: a member after it is placed past the arm and asked
#: itself, which refused the span for another reason.
SCHEMA = """target buffer;
endian big;
codec crc8_smbus {
	kernel = polynomial(width = 8, poly = 0x07);
}
impl crc8_smbus derived;
struct inner {
	u8 m;
	u8 d[m];
}
struct s {
	authenticated body {
		u8 k;
		u8 n;
		variant v switch (k) {
			case 1: u16 w[n];
			case 2: inner i;
			case 3: u32 four;
			case 4: u8 fixed[6];
			default: u8 b[n * 2];
		}
	}
	checksum u8 crc[1] covers(body) is crc8_smbus;
}
"""

#: (message, covered, sum): whole arms summed, and each arm past the
#: frame refused.
CASES = [
	("0102aabbccddeeff", "crc.covered 0+6", "crc.sum 132"),
	("0102aabb", "crc.covered refused", "crc.sum refused"),
	("0203aabb", "crc.covered refused", "crc.sum refused"),
	("020003aabb", "crc.covered refused", "crc.sum refused"),
	("0300aabbcc", "crc.covered refused", "crc.sum refused"),
	("0400aabbccddeeff0011", "crc.covered 0+8", "crc.sum 98"),
	("0400aabbccdd", "crc.covered refused", "crc.sum refused"),
	("0002aabbccddee", "crc.covered 0+6", "crc.sum 173"),
	("0005aabb", "crc.covered refused", "crc.sum refused"),
]

SUM = """uint32_t sum = 0;
		const situ_walk_err rc = situ_walk_sum(&image, msg, len, shape,
		                                       first + i, &sum);
		if (rc == SITU_WALK_OK) {
			printf("crc.sum %u\\n", (unsigned)sum);
		} else if (rc != SITU_WALK_UNSUPPORTED) {
			printf("crc.sum refused\\n");
		}"""


def _image(path: Path) -> bytes:
	source, resolved, _ = analyse(path)
	return packer.pack(parse(source), resolved, metadata=True)[0]


def _section(text: str, struct: str) -> list[str]:
	return text.split(f"-- {struct}\n")[1].split("\n-- ")[0].splitlines()


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs all four toolchains")
def test_the_four_hold_the_arm_as_the_walker_does(tmp_path: Path) -> None:
	path = tmp_path / "unit.situ"
	path.write_text(SCHEMA, encoding="ascii")
	command = fourway.build(tmp_path, path)
	image = load(_image(path))
	for message, covered, summed in CASES:
		data = bytes.fromhex(message)
		walked = _section(report.listing(image, data), "s")
		assert covered in walked and summed in walked, (message, walked)
		for name, argv in command.items():
			said = _section(fourway.answers(argv, data, tmp_path), "s")
			assert covered in said and summed in said, (name, message, said)


@pytest.mark.skipif(COMPILER is None, reason="needs a C compiler")
def test_the_c_walker_holds_the_arm(tmp_path: Path) -> None:
	path = tmp_path / "unit.situ"
	path.write_text(SCHEMA, encoding="ascii")
	blob = _image(path)
	shape = load(blob).struct_names.index("s")
	drive = _build_driver(tmp_path, blob, SUM)
	for message, _covered, summed in CASES:
		assert _run_driver(drive, tmp_path, bytes.fromhex(message), shape,
		                   True) == [summed], message
