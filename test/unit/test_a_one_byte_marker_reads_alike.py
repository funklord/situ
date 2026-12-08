"""A one-byte endian marker compiles and reads alike in all four (26.1347).

ELF chooses its byte order by one byte, EI_DATA, and `import-ksy` maps it
to `endian_marker order : u8` (26.1343). C and C++ name the marker's read
`situ_get_be<bits>`, and the runtime had no 8-bit form, so neither
compiled; Python and Rust did, and `verify` -- which runs Python -- passed.
Found when the six-reader differential was pointed at real ELF binaries.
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
struct b [endian = from(o)] { parameter bo o [stream]; u16 v; }
struct t { endian_marker bo; b(o = bo) body; }
"""


def _said(said: str) -> list[str]:
	lines = said.splitlines()
	at = lines.index("-- t")
	end = next((index for index in range(at + 1, len(lines))
	            if lines[index].startswith("-- ")), len(lines))
	return [line for line in lines[at + 1:end]
	        if line.startswith(("bo ", "validate "))]


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs all four toolchains")
def test_four_backends_read_the_marker(tmp_path: Path) -> None:
	schema = tmp_path / "marked.situ"
	schema.write_text(SCHEMA, encoding="ascii")
	command = fourway.build(tmp_path, schema)
	assert set(command) == {"c", "cpp", "rust", "python"}, command
	cases = ((b"\x01\x34\x12", ["bo little=1", "validate 0"]),
	         (b"\x02\x12\x34", ["bo little=0", "validate 0"]),
	         (b"\x03\x00\x00", ["bo little=0", "validate 2"]))
	for raw, want in cases:
		for name, argv in command.items():
			got = _said(fourway.answers(argv, raw, tmp_path))
			assert got == want, (name, raw, got)
