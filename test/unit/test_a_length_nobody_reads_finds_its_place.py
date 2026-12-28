"""A varint nothing reads, between lengths the data places (26.1828).

Where a struct chains lengths, one walk finds each field a length reads. Such
a varint was no such field, so its own length asked that walk where it stands,
and the walk asked the varint how long it is: every language's reader of
QUIC's initial packet without its token overflowed the stack.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

import fourway						# noqa: E402


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs all four toolchains")
@pytest.mark.parametrize("between, taken", [
	("uleb v;", b"\x85\x01"), ("uleb v; uleb x;", b"\x05\x81\x01"),
	("uleb v[2];", b"\x81\x01\x05"),
])
def test_every_language_reads_past_it(tmp_path: Path, between: str,
		taken: bytes) -> None:
	schema = tmp_path / "unit.situ"
	schema.write_text(
		"target buffer;\nendian big;\n"
		"varint_type uleb { encoding = leb128; max_bits = 32; }\n"
		"struct r { u8 n; u8 a[n]; u8 m; u8 b[m]; " + between
		+ " u8 k; u8 c[k]; u8 z; }\n", encoding="ascii")
	message = b"\x01\x09\x01\x08" + taken + b"\x02\x06\x07\x09"
	for name, argv in fourway.build(tmp_path, schema).items():
		said = fourway.answers(argv, message, tmp_path).splitlines()
		for wanted in ("k 2", "c len=2 first=6", "z 9", "validate 0"):
			assert wanted in said, (name, wanted, said)
