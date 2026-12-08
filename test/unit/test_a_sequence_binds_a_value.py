"""A sequence binds a value from the trace and holds later accesses to it
(26.1314).

openmlx4's failsafe burn (its inbox 20261208T0032Z) is an order over the
VALUES written: every program into the slot the card is not booting
from, the boot pointer moved there afterwards. Which slot that is, the
trace says -- the boot pointer read at the start -- so a sequence has to
remember it. `[f -> name]` binds a field at the access that finishes the
step, `where (expr)` is a condition over the access's fields, the
bindings and the schema's constants, and a name bound twice is held to
what it holds, which states a value written and read back unchanged.

A slot here is every other 64 KB chunk, as openmlx4's zebra layout
makes it, so "in the other slot" is one address bit, not a range.
"""

from __future__ import annotations

import pytest

from situc import sequence, wellformed
from situc.diagnostics import SituError
from situc.layout import solve
from situc.parser import parse_text
from situc.resolve import resolve
from situc.unparse import step_to_source
from situc import ast

SCHEMA = """target mmio;
endian big;
bit_order lsb_first;

const LOG2CHUNK = 16;

register boot @ 0x00 {
	width = 32; access_width = 32;
	u32 addr [rw];
}
register flash_addr @ 0x10 {
	width = 32; access_width = 32;
	u32 addr [rw];
}
register flash_data @ 0x14 {
	width = 32; access_width = 32;
	u32 data [rw];
}
register token @ 0x20 {
	width = 32; access_width = 32;
	u32 value [rw];
}

sequence burn {
	read  boot [addr -> old];
	repeat {
		write flash_addr where (((addr >> LOG2CHUNK) & 1)
		                        != ((old >> LOG2CHUNK) & 1));
		write flash_data;
	}
	write boot where (((addr >> LOG2CHUNK) & 1) != ((old >> LOG2CHUNK) & 1));
}

sequence echo {
	write token [value -> sent];
	read  token [value -> sent];
}
"""

#: Booting from slot 0, two words programmed into slot 1, then the boot
#: pointer moved to slot 1.
GOOD = """R 0 0
W 10 10000
W 14 1
W 10 10004
W 14 2
W 0 10000
"""


def _check(trace: str, source: str = SCHEMA) -> tuple[list[str], int]:
	schema   = parse_text(source)
	wellformed.check(schema)
	resolved = resolve(schema, solve(schema))
	return sequence.check(schema, resolved, sequence.parse_trace(trace))


def test_a_burn_into_the_other_slot_passes() -> None:
	assert _check(GOOD) == ([], 1)
	# From slot 1 into slot 0: the binding is the trace's, not the schema's.
	assert _check("R 0 10000\nW 10 4\nW 14 1\nW 0 0\n") == ([], 1)


def test_a_write_into_the_running_slot_is_reported() -> None:
	problems, _ = _check(GOOD.replace("W 10 10004", "W 10 20004"))
	assert len(problems) == 1, problems
	assert problems[0].startswith("line 4: write of `flash_addr` (0x20004)")


def test_the_boot_pointer_left_on_the_running_slot_is_reported() -> None:
	problems, _ = _check(GOOD.replace("W 0 10000", "W 0 20000"))
	assert len(problems) == 1, problems
	assert problems[0].startswith("line 6: write of `boot` (0x20000)")


def test_a_name_bound_twice_is_held_to_its_value() -> None:
	assert _check("W 20 5\nR 20 5\n") == ([], 1)
	problems, _ = _check("W 20 5\nR 20 6\n")
	assert problems and problems[0].startswith("line 2: read of `token` (0x6)")


def test_bindings_end_with_their_instance() -> None:
	"""Each instance binds afresh: a second echo of another value is no
	conflict with the first."""
	assert _check("W 20 5\nR 20 5\nW 20 9\nR 20 9\n") == ([], 2)


def test_a_condition_naming_nothing_known_is_said_once() -> None:
	source = SCHEMA.replace("!= ((old >> LOG2CHUNK) & 1));\n}",
	                        "!= ((olde >> LOG2CHUNK) & 1));\n}")
	assert source != SCHEMA
	problems, completed = _check(GOOD, source)
	assert completed == 0
	assert problems == ["`burn`: `write boot where ((addr >> LOG2CHUNK & 1)"
	                    " != (olde >> LOG2CHUNK & 1))` names `olde`, which"
	                    " is no field of `boot`, binding or constant"]


def test_a_step_reads_back_as_written() -> None:
	schema = parse_text(SCHEMA)
	steps = {step_to_source(step) for one in schema.sequences()
	         for step in ast.sequence_steps(one.steps)}
	assert "read boot [addr -> old]" in steps
	assert "write token [value -> sent]" in steps
	assert any(step.startswith("write flash_addr where (") for step in steps)


def test_a_lock_takes_no_condition() -> None:
	source = SCHEMA.replace(
		"sequence echo {",
		"register sem @ 0x30 {\n\twidth = 32; access_width = 32;\n"
		"\tu32 v [rw, on_read = set];\n}\n"
		"sequence held {\n\tlock sem where (v == 0) max 3;\n\tunlock sem;\n}\n"
		"sequence echo {")
	with pytest.raises(SituError, match="takes no field values"):
		wellformed.check(parse_text(source))
