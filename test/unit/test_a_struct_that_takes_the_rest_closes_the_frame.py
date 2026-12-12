"""`rest r; u8 x;` with `rest` ending in `[remaining]`: no message (26.1455).

The run takes the rest of whatever frame holds the struct, so the struct does
too and `x` never has a byte. All six readers refused every message of such a
schema while `situc` accepted it (26.1420); it is refused now, where in place
`u8 r[remaining]; u8 x;` leaves `x` its byte (26.894).
"""

from __future__ import annotations

from pathlib import Path

import pytest

import fourway
from situc.diagnostics import SituError
from situc.layout import solve
from situc.parser import parse_text

HEAD = "target buffer;\nendian big;\n"
REST = "struct rest { u8 a; u8 r[remaining]; }\n"


def refusal(body: str) -> str:
	with pytest.raises(SituError) as caught:
		solve(parse_text(HEAD + REST + body, path="s.situ"))
	return caught.value.diagnostic.render()


@pytest.mark.parametrize("body, said", [
	("struct s { rest r; u8 x; }", "so `x` has no bytes"),
	("struct s { u8 f; rest r[3]; }", "so the second has no bytes"),
	# Through a struct that closes because a member of it does.
	("struct mid { u8 b; rest r; }\nstruct s { mid m; u16 x; }",
	 "a `mid` takes the rest of the frame, so `x` has no bytes"),
	# A run of at least one element closes the frame as one would.
	("struct s { u8 n [min = 1]; rest r[n]; u8 x; }", "so `x` has no bytes"),
])
def test_what_follows_has_no_bytes(body: str, said: str) -> None:
	shown = refusal(body)
	assert said in shown, shown
	assert "26.1455" in shown and "26.894" in shown, shown


def test_a_capped_run_closes_the_frame_too() -> None:
	"""`max 4` refuses a longer frame rather than stopping the run short, so
	the struct still reaches the end of whatever holds it."""
	with pytest.raises(SituError) as caught:
		solve(parse_text(HEAD + "struct rest { u8 a; u8 r[remaining] max 4; }\n"
		                 "struct s { u8 f; rest r; u8 x; }", path="s.situ"))
	assert "so `x` has no bytes" in caught.value.diagnostic.render()


ACCEPTED = {
	"the run in place": "struct s { u8 a; u8 r[remaining]; u8 x; }",
	"nothing after it": "struct s { u8 f; rest r; }",
	"one element, last": "struct s { u8 f; rest r[1]; }",
	"a run that may be empty": "struct s { u8 n; rest r[n]; u8 x; }",
	"a run the frame ends": "struct s { u8 n; rest r[remaining]; }",
	"placed by at": "struct s { u8 f; rest r; u8 g at 0; }",
	"a peek at the end": "struct s { u8 f; rest r; peek u8 k at end - 1; }",
	# Another arm's message satisfies the schema.
	"in one arm": "struct s { u8 f; variant v switch (f) { case 1: rest r; "
	              "default: u8 z; } u8 y; }",
}


@pytest.mark.parametrize("name", sorted(ACCEPTED))
def test_a_message_can_still_satisfy(name: str) -> None:
	solve(parse_text(HEAD + REST + ACCEPTED[name], path="s.situ"))


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs gcc, g++ and rustc")
@pytest.mark.parametrize("name", ["a run that may be empty", "placed by at",
                                  "a peek at the end"])
def test_the_readers_take_a_message_of_what_stays(tmp_path: Path,
		name: str) -> None:
	"""The positive control: each shape left accepted has a message every
	reader takes, so the refusal is not too wide."""
	schema = tmp_path / "unit.situ"
	schema.write_text(HEAD + REST + ACCEPTED[name], encoding="ascii")
	commands = fourway.build(tmp_path, schema)
	accepted = 0
	for message in (b"\0\x07", b"\x01\x02\x03", b"\0\x05\x06\x07",
	                b"\x01\x09\x08\x07\x06"):
		said = {language: fourway.answers(command, message, tmp_path)
		        for language, command in commands.items()}
		assert len(set(said.values())) == 1, (message, said)
		accepted += "validate 0" in said["c"]
	assert accepted, said
