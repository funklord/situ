"""C's `check` hands a located struct's `_view` the arguments its offset
reads (26.1360).

A struct placed by `at` is reached through `_view(msg, view, &out, ...)`,
whose arguments are the ones its offset and length read. `check` called it
with the view alone, so `r x at off * k` with `k` a parameter did not
compile in C -- ext2's inode tables, imported from Kaitai's gallery, sit at
a block number times the block size. Found compiling every gallery import.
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
struct r { parameter u8 n [stream]; u8 items[n]; }
struct s { parameter i64 k [stream]; u8 off; u8 cnt; r(n = cnt) x at off * k; }
struct top { u8 k; s(k = k) inner; }
"""


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs all four toolchains")
def test_four_backends_build_and_agree(tmp_path: Path) -> None:
	schema = tmp_path / "located.situ"
	schema.write_text(SCHEMA, encoding="ascii")
	command = fourway.build(tmp_path, schema)
	assert set(command) == {"c", "cpp", "rust", "python"}, command
	for raw in (bytes([1, 3, 2, 7, 8]), bytes([2, 2, 2, 7, 8, 9]),
	            bytes([1, 4, 3, 7, 8])):
		said = {name: fourway.answers(argv, raw, tmp_path)
		        for name, argv in command.items()}
		assert len(set(said.values())) == 1, (raw, said)
