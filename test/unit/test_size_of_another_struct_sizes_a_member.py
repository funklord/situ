"""`size(s)` of another struct in a member's length (26.1317).

Section 10 lets an expression name `size(X)`, and the solver reads `X` as
a struct first: `u8 ext[h.len - size(hdr)]`, a header that states its
length counting itself, is Kaitai Struct's `hdr._sizeof` and turned up in
a dozen of its gallery's formats. The solver sized it; C raised
`UnknownName` out of `situc build`, C++, Rust and Python left `ext`
without an accessor ("cannot resolve yet"), and the packer recorded the
member as unencodable, so both walkers could say nothing. Another struct
with one size is that number, in all six.
"""

from __future__ import annotations

from pathlib import Path

import pytest

import fourway
from test_walker_c import (COMPILER, c_verdict, packed_text, python_verdict,
                           shape_named_text)

SCHEMA = """target buffer;
endian little;
struct hdr {
	u32 magic;
	u32 len;
}
struct top {
	hdr h;
	u8 ext[max(h.len - size(hdr), 0)];
}
"""

#: The driver's line for `ext`, its verdict, and the bytes.
CASES = {
	"four past the header": ("ext len=4 first=170", "validate 0",
	                         bytes([1, 0, 0, 0, 12, 0, 0, 0,
	                                0xAA, 0xBB, 0xCC, 0xDD])),
	"the header alone":     ("ext len=0 first=-1", "validate 0",
	                         bytes([1, 0, 0, 0, 8, 0, 0, 0])),
	"a length inside it":   ("ext len=0 first=-1", "validate 0",
	                         bytes([1, 0, 0, 0, 3, 0, 0, 0])),
	"one byte of four":     ("ext len=1 first=170", "validate 1",
	                         bytes([1, 0, 0, 0, 12, 0, 0, 0, 0xAA])),
}


def test_all_four_size_the_member(tmp_path: Path) -> None:
	schema = tmp_path / "unit.situ"
	schema.write_text(SCHEMA, encoding="ascii")
	command = fourway.build(tmp_path, schema)
	for label, (line, verdict, packet) in CASES.items():
		given = {name: fourway.answers(argv, packet, tmp_path)
		         for name, argv in command.items()}
		for name, answer in given.items():
			lines = answer.split("-- top", 1)[-1].splitlines()
			assert line in lines, f"{label}, {name}: {answer!r}"
			assert verdict in lines, f"{label}, {name}: {answer!r}"


@pytest.mark.skipif(COMPILER is None, reason="no C compiler")
def test_both_walkers_take_it(tmp_path: Path) -> None:
	blob  = packed_text(SCHEMA)
	shape = shape_named_text(SCHEMA, "top")
	for label, (_line, verdict, packet) in CASES.items():
		want = verdict.split()[1]
		assert python_verdict(blob, packet, shape) == want, label
		assert c_verdict(tmp_path, blob, packet, shape) == want, label
