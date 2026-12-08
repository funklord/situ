"""A run to `remaining` placed by `at` reaches the end of the message
(26.1333).

`u8 payload[remaining] at off` -- LUKS's payload, Kaitai's `size-eos` at
a `pos` -- had no length two backends agreed on. C named a `_offset` a
located member never gets and did not compile; C++, Rust and Python
measured the frame past the member's frame offset, which a member placed
elsewhere does not have, and read that many bytes at `off`: none, in a
struct whose frame ends before it, except in Rust where the driver's
frame was the whole message. From `at` to the message's end is the one
reading a run to the end placed in the message can have, and all four
read it now: an empty run where `at` is the message's length, a refusal
past it.
"""

from __future__ import annotations

from pathlib import Path

import fourway

SCHEMA = """target buffer;
endian little;
struct s { u32 off; u8 payload[remaining] at off; }
"""

CASES = {
	"two bytes at four":        (bytes([4, 0, 0, 0, 0xAA, 0xBB]),
	                             "payload ok=1 len=2 first=170"),
	"over its own offset":      (bytes([2, 0, 0, 0, 0xAA]),
	                             "payload ok=1 len=3 first=0"),
	"at the end":               (bytes([6, 0, 0, 0, 0xAA, 0xBB]),
	                             "payload ok=1 len=0 first=-1"),
	"past the end":             (bytes([9, 0, 0, 0, 0xAA]),
	                             "payload ok=0 len=0 first=-1"),
}


def test_all_four_read_to_the_message_end(tmp_path: Path) -> None:
	schema = tmp_path / "unit.situ"
	schema.write_text(SCHEMA, encoding="ascii")
	command = fourway.build(tmp_path, schema)
	for label, (packet, line) in CASES.items():
		for name, argv in command.items():
			answer = fourway.answers(argv, packet, tmp_path)
			assert line in answer.split("-- s")[-1].splitlines(), \
				(label, name, answer)
