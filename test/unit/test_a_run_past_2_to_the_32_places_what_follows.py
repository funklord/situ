"""A run whose bytes pass 2^32 places what follows past the frame
(26.1677).

C and C++ held a run's count to `SITU_LEAF_MAX` and multiplied it by the
element's width in 32 bits, which wraps from three bytes an element.
fuzznet's verify memo, `u32 count` then `digest digests[count]` of 32 bytes
then `u8 signature[64]`, was read with a count of 0x40000001: the run is
2^35 + 32 bytes, and C and C++ placed the signature at byte 37, inside the
frame, where Rust, Python and the walker place it past the frame. A sweep
of every scalar set to its edges, comparing the four with the walker, found
it.
"""

from __future__ import annotations

from pathlib import Path

import pytest

import fourway

SCHEMA = """target buffer;
endian big;
struct d {
	u8 x[32];
}
struct f {
	u8 v;
	u32 count;
	d ds[count];
	u8 sig[4];
}
struct g {
	u8 v;
	u32 count;
	u32 w[count];
	u8 sig[4];
}
"""


def _message(count: int) -> bytes:
	return bytes([1]) + count.to_bytes(4, "big") + bytes([0xab]) * 32 \
		+ bytes([0x5c]) * 8


#: (count, `sig` in `f`, `sig` in `g`): past 2^32 bytes, then within the
#: frame, where the run and the signature are there.
CASES = [
	(0x40000001, "sig len=0 first=-1", "sig len=0 first=-1"),
	(0xFFFFFFFF, "sig len=0 first=-1", "sig len=0 first=-1"),
	(0x08000000, "sig len=0 first=-1", "sig len=0 first=-1"),
	(1, "sig len=4 first=92", "sig len=4 first=171"),
]


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs all four toolchains")
def test_the_four_place_the_signature_alike(tmp_path: Path) -> None:
	path = tmp_path / "unit.situ"
	path.write_text(SCHEMA, encoding="ascii")
	command = fourway.build(tmp_path, path)
	for count, in_f, in_g in CASES:
		for name, argv in command.items():
			said = fourway.answers(argv, _message(count), tmp_path)
			held = {struct: said.split(f"-- {struct}\n")[1]
			        .split("\n-- ")[0].splitlines()
			        for struct in ("f", "g")}
			assert in_f in held["f"], (name, hex(count), held["f"])
			assert in_g in held["g"], (name, hex(count), held["g"])
