"""The differential's C driver hands an element getter its arguments in
place (26.1345).

A struct taking a `parameter` is driven with invented arguments (26.1051),
appended to every call of a C function whose trailing parameters are
`arg_*`. An element getter takes them BEFORE its index --
`situ_r_values_get(view, arg_n, index)` -- so the tail read from the end
was empty, the call went out as `(view, 0u)`, and the driver did not
compile: every schema with a run its struct's argument counts, Kaitai's
PNG among them, could not be compared at all.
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
struct r { parameter u32 n [stream]; u16 values[n]; }
struct t { u8 count; r(n = count) body; }
"""


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs all four toolchains")
def test_the_drivers_build_and_agree(tmp_path: Path) -> None:
	schema = tmp_path / "argued.situ"
	schema.write_text(SCHEMA, encoding="ascii")
	command = fourway.build(tmp_path, schema)
	assert set(command) == {"c", "cpp", "rust", "python"}, command
	said = {name: fourway.answers(argv, b"\x02\x01\x00\x02\x00", tmp_path)
	        for name, argv in command.items()}
	assert len(set(said.values())) == 1, said
	assert "-- argued r" in said["c"], said["c"]
