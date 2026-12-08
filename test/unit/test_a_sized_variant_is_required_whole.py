"""A variant that states its size is required whole, in all four (26.1346).

`variant d[len] switch (...)` with a struct arm: C, C++ and Rust framed it
through the arm, so `required` asked for the arm's bytes and not `len` --
twelve bytes of a 64024-byte RIFF chunk read as a whole message, while
`validate` in all four refused the same bytes. Python framed it by the
size since 26.1157, whose entry said C and Rust did too: true of its run
arm, which their arm framing declines, and not of a struct arm. Found by
the six-reader differential over real WAV files imported from Kaitai
Struct's gallery.
"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "test" / "unit"))

import pytest							# noqa: E402

import fourway							# noqa: E402

SCHEMA = """target buffer;
endian little;
struct slot { u8 x; }
struct chunk {
	u32 id;
	u32 len_;
	variant d[len_] switch (len_) {
		default: slot s;
	}
}
"""


def _required(said: str) -> str:
	lines = said.splitlines()
	at = lines.index("-- chunk")
	return next(line for line in lines[at + 1:]
	            if line.startswith("required()"))


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs all four toolchains")
def test_four_backends_require_the_stated_size(tmp_path: Path) -> None:
	schema = tmp_path / "chunk.situ"
	schema.write_text(SCHEMA, encoding="ascii")
	command = fourway.build(tmp_path, schema)
	assert set(command) == {"c", "cpp", "rust", "python"}, command
	# One answer per prefix, 0 to the whole. A 20-byte body declared and
	# four of it arrived: past the header every prefix needs 28, and none
	# is whole -- the three answered `*9`, the header and one arm byte.
	declared = bytes([1, 0, 0, 0, 20, 0, 0, 0]) + bytes(4)
	# A 2-byte body declared and both arrived: whole at 10.
	whole = bytes([1, 0, 0, 0, 2, 0, 0, 0, 7, 7])
	cases = ((declared, ["8"] * 8 + ["28"] * 5),
	         (whole, ["8"] * 8 + ["10", "10", "*10"]))
	for raw, want in cases:
		for name, argv in command.items():
			got = _required(fourway.answers(argv, raw, tmp_path))
			assert got.split()[1:] == want, (name, raw, got)
