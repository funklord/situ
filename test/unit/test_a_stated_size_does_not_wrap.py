"""A variant's stated size is computed in 64 bits, its fields bounded first
(26.1536).

`variant body[n * 65536]` over a `u32` of 65536 is four gigabytes, and C++
computed it in 32 bits: nothing, which any frame holds, so it took a message
the other five readers refuse. A `u64` left 64 bits in C's and Rust's framing
reader. Each number below is one that came round to a size the frame has.
"""
from __future__ import annotations

from pathlib import Path

import pytest

import fourway
from test_walker_c import COMPILER, c_verdict, image_for, python_verdict

#: type -> (the size, the values that wrap to a small one)
SIZES = {
	"u16":   ("n * 65536 * 65536 + 2", ["0001", "ffff"]),
	"u32":   ("n * 65536 + 2", ["00010000", "ffff0000"]),
	"u64":   ("n * 65536 + 2", ["0001000000000000", "ffffffffffff0000"]),
	"shift": ("(n << 8) + 2", ["01000000", "ff000000"]),
	"alone": ("n", ["8000000000000000", "ffffffffffffffff",
	                "0000000100000000"]),
	"max":   ("max(n, k + 2) - k - 2", ["ffffffff", "80000000"]),
}
WIDTH = {"shift": "u32", "alone": "u64", "max": "u32"}


def _schema(tmp_path: Path, name: str) -> Path:
	path = tmp_path / "unit.situ"
	path.write_text(f"""target buffer;
endian big;
struct sized {{
	{WIDTH.get(name, name)} n;
	u8 k;
	variant body[{SIZES[name][0]}] switch (k) {{
		case 0:  u8  raw[remaining];
		default: u16 words[remaining];
	}}
}}
""", encoding="ascii")
	return path


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs all four toolchains")
@pytest.mark.parametrize("name", sorted(SIZES))
def test_four_backends_refuse_the_size_that_came_round(name: str,
		tmp_path: Path) -> None:
	command = fourway.build(tmp_path, _schema(tmp_path, name))
	for value in SIZES[name][1]:
		for kind in ("00", "01"):
			data = bytes.fromhex(value + kind + "aabbccdd")
			said = {one: fourway.answers(argv, data, tmp_path)
			        for one, argv in command.items()}
			assert len(set(said.values())) == 1, (value, said)
			assert "validate 1" in said["cpp"].splitlines(), (value, said["cpp"])


@pytest.mark.skipif(COMPILER is None, reason="no C compiler")
@pytest.mark.parametrize("name", sorted(SIZES))
def test_both_walkers_refuse_it(name: str, tmp_path: Path) -> None:
	blob = image_for(_schema(tmp_path, name))
	for value in SIZES[name][1]:
		data = bytes.fromhex(value + "00aabbccdd")
		assert python_verdict(blob, data, 0) == "1", value
		assert c_verdict(tmp_path, blob, data, 0) == "1", value
