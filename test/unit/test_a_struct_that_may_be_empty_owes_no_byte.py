"""`required` asks for no byte a whole message has not (26.1775).

Before a nested struct's bytes arrive its least is owed already, and a struct
no fixed byte opens was credited with one: a varint is one at least. A
`number(bytes = 0)`, whose variant takes an empty arm, is none, so a
Zstandard frame of nine bytes was told eleven and a reader waited for two
that were never sent.
"""

from __future__ import annotations

from pathlib import Path

import pytest

import fourway

SCHEMA = """target buffer;
endian big;
struct none { }
struct maybe {
	parameter u8 there [stream];
	variant value switch (there) {
		case 0:  none absent;
		default: u8   present;
	}
}
struct two {
	u8 there;
	u8 count;
	u8 body[count];
	maybe(there = there) first;
	maybe(there = there) second;
	u8 last;
}
struct also {
	u8 count;
	u8 body[count];
	optional tail;
	u8 last;
}
struct optional {
	u8 text[] until "." max 9;
}
"""

#: A struct, a message of it, and what `required` says of each start of the
#: message, none of it first: never more than the message is.
CASES = [
	("two", "00010007", [3, 3, 4, 4, 4]),
	("two", "000007", [3, 3, 3, 3]),
	("two", "010100000007", [3, 3, 4, 5, 6, 6, 6]),
	# A delimiter is a byte at least, and is still owed.
	("also", "002e07", [3, 3, 3, 3]),
]


@pytest.mark.skipif(not fourway.COMPLETE, reason = "needs gcc, g++ and rustc")
def test_no_language_asks_past_a_whole_message(tmp_path: Path) -> None:
	source = tmp_path / "unit.situ"
	source.write_text(SCHEMA, encoding = "ascii")
	command = fourway.build(tmp_path, source)
	assert len(command) == 4
	for struct, message, told in CASES:
		for name, argv in command.items():
			said = fourway.answers(argv, bytes.fromhex(message), tmp_path)
			part = said.split(f"-- {struct}\n")[1].split("\n-- ")[0]
			# `*4`: whole, at four.
			need = [line.replace("*", "").split()[1:] for line in part.splitlines()
			        if line.startswith("required()")]
			assert need == [[str(one) for one in told]], (name, message)
