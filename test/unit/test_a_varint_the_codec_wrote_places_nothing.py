"""A varint inside a coded region places nothing in either walker
(26.1737).

Its width is in its continuation bits, and inside a sealed or coded region
those bytes are the codec's output: the region's extent, the tag after it
and everything else past it cannot be read from the plain view, and the
four readers decline them (26.570), holding the struct to its least size
and no more. Both walkers read the groups out of the ciphertext, placed the
tag from them, and refused edges' `sealed_self_sized` as BOUNDS where the
four said 0 -- and over an overlong one held it to nine bytes (26.1142).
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
from test_walker_c import (COMPILER, VERDICT, _build_driver,	# noqa: E402
                           _run_driver)
from walker import report				# noqa: E402
from walker.image import load				# noqa: E402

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

varint_type edge_varint {
	encoding  = be128;
	max_bits  = 64;
	max_bytes = 9;
}

struct sealed_self_sized {
	u8  kind;
	sealed body(sealing_aead) {
		edge_varint  n;
		u16          after;
	}
	tag u8  self_mac[16] covers(body);
}
"""

#: (message, validate): the least is twenty bytes, one varint byte.
CASES = [
	# The sweep's: two groups, which would put the tag one byte past.
	("3980017f35383031000180000137320038313431", "0"),
	# Nine groups, 26.1142's overlong case.
	("39" + "ff" * 19, "0"),
	("39" + "ff" * 30, "0"),
	# Short of the least, which needs no varint to say.
	("398001", "1"),
	("39" + "00" * 18, "1"),
]


def _validate(text: str) -> str:
	section = text.split("-- sealed_self_sized\n")[1].split("\n-- ")[0]
	return next((line.split()[1] for line in section.splitlines()
	             if line.startswith("validate ")), "1")


def _image(path: Path) -> bytes:
	source, resolved, _ = analyse(path)
	return packer.pack(parse(source), resolved, metadata=True)[0]


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs all four toolchains")
def test_the_four_and_the_walker_place_nothing_past_it(
		tmp_path: Path) -> None:
	path = tmp_path / "unit.situ"
	path.write_text(SCHEMA, encoding="ascii")
	command = fourway.build(tmp_path, path)
	image = load(_image(path))
	for message, want in CASES:
		data = bytes.fromhex(message)
		assert _validate(report.listing(image, data)) == want, \
			("walker", message)
		for name, argv in command.items():
			said = fourway.answers(argv, data, tmp_path)
			assert _validate(said) == want, (name, message)


@pytest.mark.skipif(COMPILER is None, reason="needs a C compiler")
def test_the_c_walker_places_nothing_past_it(tmp_path: Path) -> None:
	path = tmp_path / "unit.situ"
	path.write_text(SCHEMA, encoding="ascii")
	blob = _image(path)
	shape = load(blob).struct_names.index("sealed_self_sized")
	drive = _build_driver(tmp_path, blob, VERDICT)
	for message, want in CASES:
		assert _run_driver(drive, tmp_path, bytes.fromhex(message), shape,
		                   True) == [want], message
