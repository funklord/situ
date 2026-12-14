"""A covered variant's declared size is held to the frame (26.1489).

Each backend's `_covered` asks every length a covered member declares to
fit the frame before it answers (26.1058): a sum over bytes the sender
never covered is no checksum of the message. `covered_members` takes
fields, and arms not at all, so once PNG's chunk body became `variant
body[length]` (26.1468) its declared size was asked by nobody: a chunk
claiming 1.4 GB in a 776-byte buffer had its CRC summed over the bytes
there, in all four backends alike, while the walker refused. Found by
`test_the_walker_agrees_with_the_compiled_backends`.
"""
from __future__ import annotations

import sys
import zlib
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "test" / "unit"))

import fourway							# noqa: E402
from situc import pack as packer				# noqa: E402
from situc.layout import solve					# noqa: E402
from situc.parser import parse_text				# noqa: E402
from situc.resolve import resolve				# noqa: E402
from walker import report					# noqa: E402
from walker.image import load					# noqa: E402

SCHEMA = ROOT / "example" / "png" / "png.situ"


def _chunk(kind: bytes, body: bytes, length: int | None = None) -> bytes:
	crc = zlib.crc32(kind + body)
	return ((len(body) if length is None else length).to_bytes(4, "big")
	        + kind + body + crc.to_bytes(4, "big"))


#: (bytes, what `crc.sum` says): a whole chunk is summed, one whose length
#: runs past the buffer is refused -- through an arm and through the
#: default arm alike.
CASES = [
	(_chunk(b"tIME", bytes([7, 234, 12, 14, 19, 0, 0])), "sum"),
	(_chunk(b"tIME", bytes([7, 234, 12, 14, 19, 0, 0]), 300), "refused"),
	(_chunk(b"abCD", b"hello"), "sum"),
	(_chunk(b"abCD", b"hello", 0x544520FF), "refused"),
]


def _crc_lines(said: str) -> list[str]:
	lines = said.splitlines()
	at = lines.index("-- chunk")
	rest = lines[at + 1:]
	rest = rest[:next((i for i, line in enumerate(rest)
	                   if line.startswith("-- ")), len(rest))]
	return [line for line in rest if line.startswith("crc.")]


def _verdict(lines: list[str]) -> str:
	summed = next(line for line in lines if line.startswith("crc.sum "))
	return "refused" if summed.endswith("refused") else "sum"


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs all four toolchains")
def test_four_backends_hold_the_variant_to_the_frame(tmp_path: Path) -> None:
	command = fourway.build(tmp_path, SCHEMA)
	for raw, want in CASES:
		for name, argv in command.items():
			got = _crc_lines(fourway.answers(argv, raw, tmp_path))
			assert _verdict(got) == want, (name, raw.hex(), got)
			if want == "refused":
				assert "crc.covered refused" in got, (name, got)


def test_the_walker_holds_the_variant_to_the_frame() -> None:
	parsed = parse_text(SCHEMA.read_text(encoding="ascii"), str(SCHEMA))
	blob, _ = packer.pack(parsed, resolve(parsed, solve(parsed)),
	                      metadata=True)
	image = load(blob)
	for raw, want in CASES:
		section = report.listing(image, raw).split("-- chunk")[1]
		got = [line for line in section.splitlines()
		       if line.startswith("crc.")]
		assert _verdict(got) == want, (raw.hex(), got)
