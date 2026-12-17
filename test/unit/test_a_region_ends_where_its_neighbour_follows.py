"""A region ends where the next member in sequence starts (26.1556).

Not where a member placed by `at` is: its bytes are elsewhere. C named that
member's offset function, which nothing emits, and did not compile; the other
three gave a checksum over the header and body the located member's offset
as their end, and summed the wrong bytes. And such a member between two
regions no longer kept them from touching.
"""
from __future__ import annotations

from pathlib import Path

import pytest

import fourway
from test_walker_c import image_for
from walker import report
from walker.image import load

HEAD = """target buffer;
endian big;
codec ic { kernel = ones_complement(width = 16, complement); }
impl ic derived;
"""
SHAPES = {
	"located_after": "u8 at_; authenticated h { u8 n; u8 id[n]; }"
	                 " authenticated p { u8 d; } u8 far at at_;"
	                 " checksum u8 sum[2] covers(h, p) is ic;",
	"located_between": "u8 at_; authenticated h { u8 n; u8 id[n]; }"
	                   " u8 far at at_; authenticated p { u8 d; }"
	                   " checksum u8 sum[2] covers(h, p) is ic;",
}


def _sum(data: bytes) -> bytes:
	data += b"\0" * (len(data) % 2)
	total = sum(int.from_bytes(data[at:at + 2], "big")
	            for at in range(0, len(data), 2))
	while total >> 16:
		total = (total & 0xFFFF) + (total >> 16)
	return (~total & 0xFFFF).to_bytes(2, "big")


def _messages() -> list[tuple[bytes, int]]:
	"""`at_`, then n and n bytes, then d -- what is summed -- then the sum
	stored, and the sum the covered bytes come to."""
	found = []
	for covered in (bytes([2, 0x11, 0x22, 0x33]), bytes([0, 0x44]),
	                bytes([3, 1, 2, 3, 0xF0])):
		found.append((bytes([0]) + covered + b"\xee\xee",
		              int.from_bytes(_sum(covered), "big")))
	return found


def _schema(tmp_path: Path, name: str) -> Path:
	path = tmp_path / "unit.situ"
	path.write_text(HEAD + "struct s { " + SHAPES[name] + " }\n",
	                encoding="ascii")
	return path


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs all four toolchains")
@pytest.mark.parametrize("name", sorted(SHAPES))
def test_four_backends_sum_the_covered_bytes(name: str,
		tmp_path: Path) -> None:
	command = fourway.build(tmp_path, _schema(tmp_path, name))
	for data, want in _messages():
		for one, argv in command.items():
			said = fourway.answers(argv, data, tmp_path) \
				.split("-- s\n")[1].split("\n-- ")[0].splitlines()
			assert f"sum.covered 1+{len(data) - 3}" in said, (one, said)
			assert f"sum.sum {want}" in said, (one, said)


def test_the_walker_sums_the_covered_bytes(tmp_path: Path) -> None:
	for name in SHAPES:
		image = load(image_for(_schema(tmp_path, name)))
		for data, want in _messages():
			said = report.listing(image, data).splitlines()
			assert f"placement[5].covered 1+{len(data) - 3}" in said \
				or f"placement[4].covered 1+{len(data) - 3}" in said, said
			assert any(line.endswith(f".sum {want}") for line in said), said
