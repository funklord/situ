"""Rust reads a run element's located member from the message (26.1362).

A member placed by `at` sits at an offset from the start of the MESSAGE,
which a Rust view does not hold: a struct whose checks reach one takes the
message as `validate_in(msg)`, and passed it to a single nested member
only. A run's elements were validated with `validate()`, which hands them
their own bytes as the message -- so `idx items[n]` with
`u8 v at off [max = 5]` in `idx` read `v` against the element's two
bytes, and a value above the bound came back as a bounds error where C,
C++ and Python said the constraint.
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
struct idx { u8 off; u8 v at off [max = 5]; }
struct s { u8 n; idx items[n]; }
"""


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs all four toolchains")
def test_four_backends_agree_on_the_constraint(tmp_path: Path) -> None:
	schema = tmp_path / "located.situ"
	schema.write_text(SCHEMA, encoding="ascii")
	command = fourway.build(tmp_path, schema)
	for raw, want in ((bytes([1, 0]), "0"), (bytes([1, 2, 9]), "2"),
	                  (bytes([2, 3, 0, 9]), "2")):
		for name, argv in command.items():
			lines = fourway.answers(argv, raw, tmp_path).splitlines()
			at = lines.index("-- s")
			got = next(line for line in lines[at + 1:]
			           if line.startswith("validate ")).split()[1]
			assert got == want, (name, raw, got)
