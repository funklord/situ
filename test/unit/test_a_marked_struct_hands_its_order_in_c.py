"""C hands a marked struct's order argument at every call (26.1348).

A struct in the order its caller's marker states takes the marker as an
argument, and every accessor of a member read in that order takes it too.
Three call sites still called with the view alone, and ELF imported from
Kaitai's gallery (26.1343) did not compile in C:

- a `let` read its field as `raw_get(view)`, and was declared without the
  argument it then needs (ELF's `version_index`);
- a `let`'s setter stored into the field the same way;
- `required` measured a delimited byte run by its `_span_from`, declared
  with the member's tail and called with the narrower one every other
  caller hands (ELF's interpreter path).

Rust and C++ carry the argument in the view and Python on the object, so
only C met it. All six readers now agree over real ELF binaries.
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
endian_marker bo : u8 {
	little = 0x1,
	big    = 0x2,
}
struct v [endian = from(o)] {
	parameter bo o [stream];
	u16 raw;
	let u64 value = raw & 32767;
	let u64 whole = raw;
	u8 path[] until "\\x00";
}
struct t { endian_marker bo; v(o = bo) body; }
"""


def _block(said: str, struct: str) -> list[str]:
	lines = said.splitlines()
	at = lines.index(f"-- {struct}")
	end = next((index for index in range(at + 1, len(lines))
	            if lines[index].startswith("-- ")), len(lines))
	return lines[at + 1:end]


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs all four toolchains")
def test_four_backends_build_and_agree(tmp_path: Path) -> None:
	schema = tmp_path / "marked.situ"
	schema.write_text(SCHEMA, encoding="ascii")
	command = fourway.build(tmp_path, schema)
	assert set(command) == {"c", "cpp", "rust", "python"}, command
	for raw in (b"\x01\x34\x92ab\x00", b"\x02\x92\x34ab\x00", b"\x01\x34\x12ab"):
		said = {name: fourway.answers(argv, raw, tmp_path)
		        for name, argv in command.items()}
		assert len(set(said.values())) == 1, (raw, said)
		assert any(line.startswith("required()")
		           for line in _block(said["c"], "t")), said["c"]
