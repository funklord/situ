"""A `[remaining] max N` cap counts elements, in all six readers (26.1469).

0059 settled that the cap counts elements. The walkers compared a frame
against the run's maximum in bytes; the four backends' per-run guard
(26.681) compared the bytes left against N itself, which is the same
number only for a `u8` run. PNG's `palette_entry entries[remaining] max
256` then refused every palette of more than 85 colours -- seventeen of
two hundred PNG files on one machine.
"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "test" / "unit"))

import pytest							# noqa: E402

import fourway							# noqa: E402
from test_walker_c import (c_verdict, packed_text,		# noqa: E402
                           python_verdict, shape_named_text)

SCHEMA = """target buffer;
endian big;
struct rgb {
	u8 r;
	u8 g;
	u8 b;
}
struct palette {
	u8  n;
	u8  name[n];
	rgb entries[remaining] max 2;
}
"""

#: (bytes, verdict). Two entries are six bytes, which a guard counting the
#: cap as bytes refuses; three are nine, which every reader must.
CASES = [
	(bytes.fromhex("00" "010203" "040506"), "0"),
	(bytes.fromhex("01" "41" "010203" "040506"), "0"),
	(bytes.fromhex("00" "010203"), "0"),
	(bytes.fromhex("00" "010203" "040506" "070809"), "1"),
	(bytes.fromhex("01" "41" "010203" "040506" "070809"), "1"),
]


def _validate(said: str, struct: str) -> str:
	lines = said.splitlines()
	at = lines.index(f"-- {struct}")
	return next(line.split()[1] for line in lines[at + 1:]
	            if line.startswith("validate "))


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs all four toolchains")
def test_four_backends_count_the_cap_in_elements(tmp_path: Path) -> None:
	schema = tmp_path / "palette.situ"
	schema.write_text(SCHEMA, encoding="ascii")
	command = fourway.build(tmp_path, schema)
	assert set(command) == {"c", "cpp", "rust", "python"}, command
	for raw, want in CASES:
		for name, argv in command.items():
			got = _validate(fourway.answers(argv, raw, tmp_path), "palette")
			assert got == want, (name, raw.hex(), got)


@pytest.mark.parametrize("raw, want", CASES)
def test_both_walkers_count_the_cap_in_elements(tmp_path: Path, raw: bytes,
		want: str) -> None:
	blob  = packed_text(SCHEMA)
	shape = shape_named_text(SCHEMA, "palette")
	assert python_verdict(blob, raw, shape) == want
	assert c_verdict(tmp_path, blob, raw, shape) == want
