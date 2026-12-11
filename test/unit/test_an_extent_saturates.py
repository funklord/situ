"""A struct's extent saturates rather than wrapping, in C and C++.

A computed length saturates at `UINT32_MAX` so that it reads as past any
frame, and C added it to the struct's fixed bytes in 32 bits: `6 +
UINT32_MAX` is 5. So a nested struct of six fixed bytes and `u8 d[size *
4]`, with a `size` whose product passes 2^32, measured five bytes and fitted
in C and C++, where Rust, Python and both walkers -- which sum wider -- said
it did not. openmlx4's `gph_chain` and its section, and hull's manifest,
disagreed on random bytes for it (26.1445).
"""

from __future__ import annotations

from pathlib import Path

import pytest

import fourway

SCHEMA = ("target buffer;\nendian big;\n"
          "struct inner { u32 size; u8 d[size * 4]; u16 t; }\n"
          "struct outer { inner i; u8 z; }\n")

#: `size` 0x4520202e, whose times four is past 2^32, and twenty bytes.
MESSAGE = bytes.fromhex("4520202e") + bytes([0xAA]) * 20


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs gcc, g++ and rustc")
def test_the_four_agree_that_it_does_not_fit(tmp_path: Path) -> None:
	schema = tmp_path / "unit.situ"
	schema.write_text(SCHEMA, encoding="ascii")
	command = fourway.build(tmp_path, schema)
	said = {name: fourway.answers(argv, MESSAGE, tmp_path)
	        for name, argv in command.items()}
	outer = {name: text[text.index("-- outer\n"):].split("\n-- ")[0]
	         for name, text in said.items()}
	assert len(set(outer.values())) == 1, outer
	assert "i ok=0" in outer["c"], outer["c"]


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs gcc, g++ and rustc")
def test_a_u64_run_element_past_2_to_the_63_prints_its_value(
		tmp_path: Path) -> None:
	"""The differential's drivers printed a run's first element as a
	signed `long long` in C, C++ and Rust, and Python printed its value:
	openmlx4's `u64 guids[...]` disagreed for a GUID past 2^63, which is
	the driver, not the backend (26.1446)."""
	schema = tmp_path / "unit.situ"
	schema.write_text("target buffer;\nendian big;\n"
	                  "struct g { u8 n; u64 guids[n]; }\n", encoding="ascii")
	command = fourway.build(tmp_path, schema)
	packet = bytes([1]) + bytes.fromhex("9b8f0a0b0c0d0e0f")
	said = {name: fourway.answers(argv, packet, tmp_path)
	        for name, argv in command.items()}
	assert len(set(said.values())) == 1, said
	assert f"[0]={0x9b8f0a0b0c0d0e0f}" in said["c"], said["c"]


SHORT = ("target buffer;\nendian big;\n"
         "struct absent { }\nstruct d { u8 a; u8 b; }\n"
         "struct k { u8 n; u8 body[n]; u8 pad[20]; }\n"
         "struct e { preamble u8[8] = \"(5:entry\"; peek u32 first;"
         " variant dv switch (first) { case 1: d has; default: absent no; }"
         " k kind; }\n"
         "struct r { e items[] until \")\"; }\n")


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs gcc, g++ and rustc")
def test_an_extent_too_short_to_measure_is_the_least_it_can_be(
		tmp_path: Path) -> None:
	"""Nine bytes, no `)`, and an element that is 29 bytes at least
	(26.1447).

	Where the bytes its lengths are read from are not in the view, C's and
	C++'s extent returned the fixed bytes in front -- eight -- which a walk
	reads as an element that fits: hull's manifest counted one `entry` in
	nine bytes that Rust, Python and both walkers held empty. It returns
	the least the struct can be, which no frame that short holds."""
	schema = tmp_path / "unit.situ"
	schema.write_text(SHORT, encoding="ascii")
	command = fourway.build(tmp_path, schema)
	packet = bytes.fromhex("39380d39310d383935")
	said = {name: fourway.answers(argv, packet, tmp_path)
	        for name, argv in command.items()}
	assert len(set(said.values())) == 1, said
	assert "items count=0" in said["c"], said["c"]
