"""A member read through a gate is held to the frame, in Python too
(26.1689).

The plain getter of a member behind a run the message sizes answers 0
where the frame does not reach it, in all four readers. Python's getter
through a sealed region's gate read whatever slice was there: edges'
`sealed_run` with fifteen `vals` in a 32-byte message put `trailer` at
byte 31, and the one byte left read as 32 where C, C++ and Rust say 0.
"""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

import fourway						# noqa: E402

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

struct sealed_run {
	u8  n [max = 4];
	sealed body(sealing_aead) {
		u16  vals[n];
		u16  trailer;
	}
	tag u8  seal_mac[16] covers(body);
}
"""

MAC = "00" * 16

#: (message, what the four print for `trailer`).
CASES = [
	# The sweep's message: fifteen `vals`, and one byte where `trailer`
	# starts.
	("0f424d000030347f373330803220ff37393301574f5a320d0a424d3437320020",
	 "0"),
	# Its first byte alone, and none of it.
	("09" + "11" * 18 + "cc", "0"),
	("0a" + "11" * 19, "0"),
	# Whole, and read.
	("01aabbccdd" + MAC, "52445"),
	("00ccdd" + MAC, "52445"),
]


def _trailer(text: str) -> str:
	section = text.split("-- sealed_run\n")[1].split("\n-- ")[0]
	return next(line.split()[1] for line in section.splitlines()
	            if line.startswith("trailer "))


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs all four toolchains")
def test_the_four_read_a_gated_member_past_the_frame_alike(
		tmp_path: Path) -> None:
	path = tmp_path / "unit.situ"
	path.write_text(SCHEMA, encoding="ascii")
	command = fourway.build(tmp_path, path)
	assert sorted(command) == ["c", "cpp", "python", "rust"]
	for message, want in CASES:
		data = bytes.fromhex(message)
		for name, argv in command.items():
			said = fourway.answers(argv, data, tmp_path)
			assert _trailer(said) == want, (name, message)
