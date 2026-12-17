"""A `let` over a `parameter` of its struct (26.1545): what a reader was handed,
computed with like any field, in four backends, both walkers and a dissector."""
from __future__ import annotations

import re
from pathlib import Path

import pytest

import fourway
from situc import dissector
from situc.layout import solve
from situc.parser import parse_text
from situc.resolve import resolve
from test_walker_c import COMPILER, c_verdict, image_for, python_verdict

#: `bytes` and `class` are somebody's names in three of the languages.
SCHEMA = """target buffer;
endian big;
struct s {
	parameter u8  bytes;
	parameter i16 class;
	u8  n;
	u16 raw;
	let u32 total = n * bytes + raw;
	let i32 past  = class - raw;
	let u16 split = (bytes << 8) | n;
	u8  d[n];
}
when s.total > 1000
	refuse big "too large";
when s.past < -600
	refuse far "too far";
struct outer { u8 q; s(bytes = q, class = -5) held; }
"""

#: The message, and what `outer.validate` says: total is n * q + raw and past
#: is -5 - raw.
CASES = [("0301000a0b", "0"), ("ff05030001020304 05", "2"),
         ("c8050000" "0102030405", "0"), ("c9050000" "0102030405", "2"),
         ("01000253", "0"), ("01000254", "2")]


def _schema(tmp_path: Path) -> Path:
	path = tmp_path / "unit.situ"
	path.write_text(SCHEMA, encoding="ascii")
	return path


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs all four toolchains")
def test_four_backends_compute_it(tmp_path: Path) -> None:
	command = fourway.build(tmp_path, _schema(tmp_path))
	for text, want in CASES:
		data = bytes.fromhex(text)
		said = {one: fourway.answers(argv, data, tmp_path)
		        for one, argv in command.items()}
		assert len(set(said.values())) == 1, (text, said)
		assert f"validate {want}" in said["c"].split("-- outer\n")[1] \
			.split("\n-- ")[0], (text, said["c"])
	# And alone, handed 1 and 1.
	alone = fourway.answers(command["cpp"], bytes.fromhex("020100aabb"),
	                        tmp_path).split("-- argued s\n")[1].splitlines()
	assert {"total 258", "past -255", "split 258"} <= set(alone), alone


@pytest.mark.skipif(COMPILER is None, reason="no C compiler")
def test_both_walkers_compute_it(tmp_path: Path) -> None:
	blob = image_for(_schema(tmp_path))
	for text, want in CASES:
		data = bytes.fromhex(text)
		assert python_verdict(blob, data, 1) == want, text
		assert c_verdict(tmp_path, blob, data, 1) == want, text


def test_the_dissector_shows_it_and_nothing_writes_it() -> None:
	from situc.codegen.c import generate as generate_c
	parsed   = parse_text(SCHEMA)
	resolved = resolve(parsed, solve(parsed))
	lua = dissector.generate(parsed, resolved, "unit")
	for name in ("total", "past", "split"):
		assert re.search(rf"subtree:add\(s\.fields\.{name}, .*s_arg\.", lua), name
	assert "split_set" not in generate_c(parsed, resolved, "unit").header
