"""A delimited `decimal u64` packs, and the walker reads its ceiling unsigned.

The digits row carries the ceiling, and an unsigned one past a signed 64-bit
field -- `decimal u64`'s 2**64 - 1 -- is held as its two's complement, which
the walkers read unsigned (26.1083). One of the four places a row is packed
did that; the delimited member's packed the raw number, and `situc pack`
died on fuzznet's `node/permit.situ`, `decimal u64 id until "="`, so no
walker and no situ-edit could open it (26.1439). The arms' two deferred the
struct instead.
"""

from __future__ import annotations

from pathlib import Path

from situc import pack as packer
from situc.cli import analyse
from situc.parser import parse
from walker import report
from walker.image import Image, load

SCHEMA = ("target buffer;\nendian big;\n"
          "struct numeric { decimal u64 id until \"=\" max 21; u8 t; }\n")


def _verdict(image: Image, message: bytes) -> str:
	return next(line for line in report.listing(image, message).split("\n")
	            if line.startswith("validate"))


def test_it_packs_and_the_walker_takes_every_u64(tmp_path: Path) -> None:
	schema = tmp_path / "numeric.situ"
	schema.write_text(SCHEMA, encoding="ascii")
	source, resolved, _ = analyse(schema)
	image = load(packer.pack(parse(source), resolved, metadata=True)[0])
	# The largest u64, and one past it, worked by hand.
	assert _verdict(image, b"18446744073709551615=x") == "validate 0"
	assert _verdict(image, b"18446744073709551616=x") != "validate 0"
	assert _verdict(image, b"42=x") == "validate 0"
