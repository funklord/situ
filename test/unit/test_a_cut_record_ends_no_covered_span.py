"""A counted run of records the frame cuts is no covered span (26.1716).

A run of records measures as far as its walk reached, which is what places
the member after it, so an element the frame cuts ended the run there and
both walkers summed the span up to it: `01 02 aa` under `n` and `items[n]`
covered `n` alone, `crc.covered 0+1`, where C, C++, Rust and Python refuse
it -- a sum over less than the sender covered is no checksum of the message
(26.1058). `validate` already asked the run whether every element fits; the
span asks it now too.
"""

from __future__ import annotations

from pathlib import Path

import pytest

import fourway
from situc import pack as packer
from situc.cli import analyse
from situc.parser import parse
from test_an_arm_in_a_covered_span_fits import SUM
from test_walker_c import COMPILER, _build_driver, _run_driver
from walker import report
from walker.image import load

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
		u8 n;
		inner items[n];
	}
	checksum u8 crc[1] covers(body) is crc8_smbus;
}
"""

#: (message, covered, sum): whole runs summed, with or without the tag's
#: byte; a run cut inside its first element, inside its second, and with no
#: room for the element it declares refused.
CASES = [
	("0100", "crc.covered 0+2", "crc.sum 21"),
	("010000", "crc.covered 0+2", "crc.sum 21"),
	("0201aa0100", "crc.covered 0+5", "crc.sum 8"),
	("0102aa", "crc.covered refused", "crc.sum refused"),
	("01ff", "crc.covered refused", "crc.sum refused"),
	("0201aa", "crc.covered refused", "crc.sum refused"),
	("020100", "crc.covered refused", "crc.sum refused"),
]


def _image(path: Path) -> bytes:
	source, resolved, _ = analyse(path)
	return packer.pack(parse(source), resolved, metadata=True)[0]


def _section(text: str) -> list[str]:
	return text.split("-- s\n")[1].split("\n-- ")[0].splitlines()


def test_the_walker_refuses_a_cut_record(tmp_path: Path) -> None:
	path = tmp_path / "unit.situ"
	path.write_text(SCHEMA, encoding="ascii")
	image = load(_image(path))
	for message, covered, summed in CASES:
		walked = _section(report.listing(image, bytes.fromhex(message)))
		assert covered in walked and summed in walked, (message, walked)


@pytest.mark.skipif(COMPILER is None, reason="needs a C compiler")
def test_the_c_walker_refuses_a_cut_record(tmp_path: Path) -> None:
	path = tmp_path / "unit.situ"
	path.write_text(SCHEMA, encoding="ascii")
	blob = _image(path)
	shape = load(blob).struct_names.index("s")
	drive = _build_driver(tmp_path, blob, SUM)
	for message, _covered, summed in CASES:
		assert _run_driver(drive, tmp_path, bytes.fromhex(message), shape,
		                   True) == [summed], message


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs all four toolchains")
def test_the_four_refuse_a_cut_record(tmp_path: Path) -> None:
	path = tmp_path / "unit.situ"
	path.write_text(SCHEMA, encoding="ascii")
	command = fourway.build(tmp_path, path)
	for message, covered, summed in CASES:
		data = bytes.fromhex(message)
		for name, argv in command.items():
			said = _section(fourway.answers(argv, data, tmp_path))
			assert covered in said and summed in said, (name, message, said)
