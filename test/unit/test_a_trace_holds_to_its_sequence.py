"""A recorded trace of register accesses, held to a `sequence` (26.1265).

The gateway openmlx4 drives (its inbox 20261205T1938Z): take the
semaphore, write the address, write the command with BUSY set, poll BUSY
clear within a bound, read the data, release. Each test is a trace a
driver could produce, and the answer `situc verify --trace` must give.
"""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

import pytest

from every_schema import ROOT
from situc.diagnostics import SituError
from situc.layout import solve
from situc.parser import parse_text
from situc.resolve import resolve
from situc import sequence, wellformed

SCHEMA = """target mmio;
endian big;
bit_order lsb_first;

register semap @ 0x10 {
	width = 32; access_width = 32;
	u32 lock [rw, on_read = set];
}
register gw_addr @ 0x20 {
	width = 32; access_width = 32;
	u32 address [rw];
}
register gw_cmd @ 0x24 {
	width = 32; access_width = 32;
	bit      read_op [rw];
	reserved u29     [preserve];
	bit      busy    [rw];
	bit      last    [rw];
}
register gw_data @ 0x28 {
	width = 32; access_width = 32;
	u32 data [ro];
}
register status @ 0x40 {
	width = 32; access_width = 32;
	u32 bits [ro];
}

sequence gateway_read {
	lock   semap max 5;
	write  gw_addr;
	write  gw_cmd [busy = 1, read_op = 1];
	poll   gw_cmd [busy = 0] max 3;
	read   gw_data;
	unlock semap;
}
"""

#: One good read: two tries for the lock, BUSY seen set once.
GOOD = """\
R 10 1
R 10 0
W 20 f0400
W 24 40000001
R 24 40000001
R 24 1
R 28 deadbeef
W 10 0
"""


def _check(trace: str) -> tuple[list[str], int]:
	schema   = parse_text(SCHEMA)
	resolved = resolve(schema, solve(schema))
	return sequence.check(schema, resolved, sequence.parse_trace(trace))


def test_a_driver_that_follows_the_sequence_passes() -> None:
	assert _check(GOOD) == ([], 1)
	# Twice, and a register no sequence names, between, passes untouched.
	assert _check(GOOD + "R 40 7\n" + GOOD) == ([], 2)


def test_busy_written_without_the_lock_is_reported() -> None:
	problems, _ = _check("W 24 40000001\n")
	assert problems == ["line 1: write of `gw_cmd` (0x40000001) outside "
	                    "any sequence"]


def test_data_read_before_busy_clears_is_reported() -> None:
	trace = GOOD.replace("R 24 1\n", "")
	problems, completed = _check(trace)
	assert completed == 0
	assert problems[0].startswith("line 6: read of `gw_data`")
	assert "expected poll gw_cmd [busy = 0] max 3" in problems[0]


def test_a_poll_past_its_bound_is_reported() -> None:
	trace = GOOD.replace("R 24 40000001\n", "R 24 40000001\n" * 3)
	problems, _ = _check(trace)
	assert "poll gw_cmd [busy = 0] max 3 ran past its bound" in problems[0]


def test_a_command_without_busy_is_reported() -> None:
	problems, _ = _check(GOOD.replace("W 24 40000001", "W 24 1"))
	assert "expected write gw_cmd [busy = 1, read_op = 1]" in problems[0]


def test_a_forgotten_release_is_reported() -> None:
	problems, _ = _check(GOOD.replace("W 10 0\n", ""))
	assert problems == ["the trace ends inside `gateway_read`, before "
	                    "unlock semap"]


@pytest.mark.parametrize("wrong, said, why", [
	("write  gw_cmd [busy = 1, read_op = 1];", "write  gw_cmd [bussy = 1];",
	 "has no field `bussy`"),
	("poll   gw_cmd [busy = 0] max 3;", "poll   gw_cmd [busy = 0];",
	 "how many reads it allows"),
	("read   gw_data;", "read   nothing;", "`nothing` is not a register"),
	# A value the one-bit field cannot hold: the poll never ends.
	("poll   gw_cmd [busy = 0] max 3;", "poll   gw_cmd [busy = 2] max 3;",
	 "cannot hold 2"),
	# `data` is read-only: a write does not reach it.
	("write  gw_addr;", "write  gw_data [data = 1];", "a write does not reach"),
	# `status` has no test-and-set field: reading 0 takes nothing.
	("lock   semap max 5;", "lock   status max 5;", "is not a semaphore"),
])
def test_a_step_the_hardware_cannot_take_is_refused(wrong: str, said: str,
		why: str) -> None:
	with pytest.raises(SituError, match=re.escape(why)):
		wellformed.check(parse_text(SCHEMA.replace(wrong, said)))


def test_the_command_line(tmp_path: Path) -> None:
	(tmp_path / "gw.situ").write_text(SCHEMA, encoding="ascii")
	(tmp_path / "good.trace").write_text(GOOD, encoding="ascii")
	(tmp_path / "bad.trace").write_text("W 24 40000001\n", encoding="ascii")
	run = [sys.executable, "-m", "situc.cli", "verify", str(tmp_path / "gw.situ"),
	       "--trace"]
	good = subprocess.run([*run, str(tmp_path / "good.trace")], cwd=ROOT,
	                      capture_output=True, text=True, timeout=120)
	assert good.returncode == 0, good.stdout + good.stderr
	assert "1 sequence(s) completed, 0 problem(s)" in good.stderr
	bad = subprocess.run([*run, str(tmp_path / "bad.trace")], cwd=ROOT,
	                     capture_output=True, text=True, timeout=120)
	assert bad.returncode == 1
	assert "outside any sequence" in bad.stdout


def test_every_command_that_reads_a_schema_takes_a_sequence() -> None:
	"""`dump-ast` and the source writer raised on the declaration, and
	`doc` left it out, when it landed: a declaration must reach every
	command, not only the one it was built for."""
	from situc.doc import render
	from situc.dump import dump
	from situc.unparse import unparse

	schema   = parse_text(SCHEMA)
	resolved = resolve(schema, solve(schema))
	again    = unparse(schema)
	assert unparse(parse_text(again)) == again
	assert "\tpoll gw_cmd [busy = 0] max 3;" in again
	assert "poll gw_cmd [busy = 0] max 3" in dump(schema)
	document = render(schema, resolved, "gw")
	assert ("  4. poll gw_cmd @ 0x24 -- read until busy = 0, at most 3 reads"
	        in document)
	assert "  1. lock semap @ 0x10 -- read until it reads 0" in document


def test_a_sequence_in_a_namespace_names_its_own_registers() -> None:
	header, _, rest = SCHEMA.partition("\n\nregister")
	inner    = "register" + rest
	schema   = parse_text(header + "\n\nnamespace card {\n" + inner + "}\n")
	resolved = resolve(schema, solve(schema))
	assert sequence.check(schema, resolved,
	                      sequence.parse_trace(GOOD)) == ([], 1)


# -- transactions, repeated under one lock (26.1272) ------------------------

#: openmlx4's gateway as its traces drive it (inbox 20261206T1541Z): data
#: and address written in either order or not at all, the command, BUSY
#: polled clear, up to four data reads -- as many of them as the lock holds.
GATEWAY = SCHEMA.split("sequence gateway_read")[0] + """
register gw_data1 @ 0x2c {
	width = 32; access_width = 32;
	u32 data [rw];
}

sequence gateway_tx {
	any { write gw_data1; write gw_addr; }
	write gw_cmd [busy = 1];
	poll  gw_cmd [busy = 0] max 3;
	any { read gw_data; read gw_data1; }
}

sequence flash {
	lock semap max 5;
	repeat { gateway_tx; }
	unlock semap;
}
"""

#: Three transactions under one lock: a JEDEC read with no address, a read
#: with one, and a program writing its data BEFORE its address.
LOCKED = """\
R 10 0
W 24 40000001
R 24 1
R 28 c22018
W 20 1000
W 24 40000001
R 24 40000001
R 24 1
R 28 1
R 2c 2
W 2c ff
W 20 2000
W 24 40000000
R 24 0
W 10 0
"""


def _gateway(trace: str) -> tuple[list[str], int]:
	schema   = parse_text(GATEWAY)
	resolved = resolve(schema, solve(schema))
	return sequence.check(schema, resolved, sequence.parse_trace(trace))


def test_transactions_repeat_under_one_lock() -> None:
	assert _gateway(LOCKED) == ([], 1)
	assert _gateway(LOCKED + LOCKED) == ([], 2)
	# The lock held across nothing is a sequence too.
	assert _gateway("R 10 0\nW 10 0\n") == ([], 1)


def test_a_missing_unlock_names_both_ways_on() -> None:
	"""The next lock arrives where a transaction or the unlock could have:
	both are named, and the accesses after it are counted under the one
	problem rather than reported one by one."""
	trace = LOCKED.replace("W 10 0\n", "") + LOCKED
	problems, completed = _gateway(trace)
	assert completed == 0
	assert problems == [
		"line 15: read of `semap` (0x0): `flash` expected write gw_cmd "
		"[busy = 1] or unlock semap (and the 14 governed access(es) after "
		"it, until a sequence could start again)"]


def test_data_read_before_its_command_completes_is_reported() -> None:
	problems, _ = _gateway(LOCKED.replace("R 24 1\nR 28 c22018\n",
	                                      "R 28 c22018\n"))
	assert problems[0].startswith("line 3: read of `gw_data` (0xc22018): "
	                              "`flash` expected poll gw_cmd")


def test_either_takes_one_branch() -> None:
	schema = parse_text(GATEWAY.replace(
		"repeat { gateway_tx; }",
		"either { gateway_tx; } or { write gw_addr; }"))
	resolved = resolve(schema, solve(schema))

	def check(text: str) -> tuple[list[str], int]:
		return sequence.check(schema, resolved, sequence.parse_trace(text))

	assert check("R 10 0\nW 20 5\nW 10 0\n") == ([], 1)
	# The address taken twice: neither branch writes it again.
	problems, _ = check("R 10 0\nW 20 5\nW 20 5\nW 10 0\n")
	assert problems[0].startswith("line 3: write of `gw_addr` (0x5): `flash` "
	                              "expected write gw_cmd [busy = 1] or unlock "
	                              "semap")


@pytest.mark.parametrize("wrong, said, why", [
	("repeat { gateway_tx; }", "repeat { gateway_tx; flash; }",
	 "sequence `flash` names itself"),
	("repeat { gateway_tx; }", "repeat { nothing; }",
	 "`nothing` is not a sequence"),
	("any { write gw_data1; write gw_addr; }",
	 "any { write gw_data1; lock semap; }", "`lock` inside `any`"),
])
def test_a_group_is_refused_where_it_cannot_mean_anything(
		wrong: str, said: str, why: str) -> None:
	with pytest.raises(SituError, match=re.escape(why)):
		wellformed.check(parse_text(GATEWAY.replace(wrong, said)))


def test_groups_reach_every_command() -> None:
	from situc.doc import render
	from situc.dump import dump
	from situc.unparse import unparse

	schema   = parse_text(GATEWAY)
	resolved = resolve(schema, solve(schema))
	again    = unparse(schema)
	assert unparse(parse_text(again)) == again
	assert "\trepeat {\n\t\tgateway_tx;\n\t}" in again
	assert "any {" in dump(schema)
	document = render(schema, resolved, "gw")
	assert "  1. any of these, each at most once, in any order:" in document
	assert "  2. zero or more times:" in document
	assert "the accesses of `gateway_tx`" in document


def test_a_sequence_named_in_a_namespace_is_that_namespace_s() -> None:
	header, _, rest = GATEWAY.partition("\n\nregister")
	schema = parse_text(header + "\n\nnamespace card {\nregister" + rest + "}\n")
	resolved = resolve(schema, solve(schema))
	assert sequence.check(schema, resolved,
	                      sequence.parse_trace(LOCKED)) == ([], 1)


# -- a read held to a value, and a slice of a field (26.1273) ---------------

#: RDSR as openmlx4's burn polls it: a transaction per status read, its
#: data0 bit 24 (the flash's WIP) 1 until the erase finishes.
STATUS = GATEWAY.replace("""sequence flash {""", """sequence status_busy {
	write gw_cmd [busy = 1];
	poll  gw_cmd [busy = 0] max 3;
	read  gw_data [data[24] = 1];
}

sequence status_done {
	write gw_cmd [busy = 1];
	poll  gw_cmd [busy = 0] max 3;
	read  gw_data [data[31:24] = 0];
}

sequence wait {
	lock semap max 5;
	repeat { status_busy; }
	status_done;
	unlock semap;
}

sequence flash {""").replace("""sequence flash {
	lock semap max 5;
	repeat { gateway_tx; }
	unlock semap;
}""", "")

WAITED = """\
R 10 0
W 24 40000000
R 24 0
R 28 1000000
W 24 40000000
R 24 0
R 28 1000000
W 24 40000000
R 24 0
R 28 0
W 10 0
"""


def _status(trace: str) -> tuple[list[str], int]:
	schema   = parse_text(STATUS)
	resolved = resolve(schema, solve(schema))
	return sequence.check(schema, resolved, sequence.parse_trace(trace))


def test_a_read_held_to_a_slice_ends_a_repetition() -> None:
	assert _status(WAITED) == ([], 1)
	# Released while the flash still says busy.
	problems, _ = _status(WAITED.replace("R 28 0\n", "R 28 1000000\n"))
	assert problems[0].startswith("line 11: write of `semap` (0x0): `wait` "
	                              "expected write gw_cmd [busy = 1]")
	# A status byte with another bit set is neither busy nor done.
	problems, _ = _status(WAITED.replace("R 28 0\n", "R 28 2000000\n"))
	assert problems[0].startswith("line 10: read of `gw_data`")


@pytest.mark.parametrize("wrong, said, why", [
	("[data[24] = 1]", "[data[32] = 1]", "no slice [32:32]"),
	("[data[31:24] = 0]", "[data[24:31] = 0]", "no slice [24:31]"),
	("[data[24] = 1]", "[data[24] = 2]", "is 1 bit(s) and cannot hold 2"),
])
def test_a_slice_is_one_the_field_has(wrong: str, said: str, why: str) -> None:
	with pytest.raises(SituError, match=re.escape(why)):
		wellformed.check(parse_text(STATUS.replace(wrong, said)))


def test_a_slice_round_trips() -> None:
	from situc.unparse import unparse

	again = unparse(parse_text(STATUS))
	assert "read gw_data [data[24] = 1];" in again
	assert "read gw_data [data[31:24] = 0];" in again
	assert unparse(parse_text(again)) == again


# -- the trace against the registers' access modes (26.1274) ----------------


def test_a_trace_is_held_to_access_modes_without_a_sequence(
		tmp_path: Path) -> None:
	"""openmlx4's driver writes two HCR registers its schema calls `ro`,
	142 times in one `config query`. The trace says so with no sequence
	declared, once per register and direction, at the first line."""
	plain = SCHEMA.split("sequence gateway_read")[0] + """
register doorbell @ 0x50 {
	width = 32; access_width = 32;
	u32 ring [wo];
}
"""
	schema   = parse_text(plain)
	resolved = resolve(schema, solve(schema))
	trace    = sequence.parse_trace(
		"W 40 1\nR 40 0\nW 40 2\nR 50 0\nW 50 1\nR 999 0\n")
	problems, elsewhere = sequence.modes(schema, resolved, trace)
	assert problems == [
		"line 1: write of `status`, though none of its fields takes a "
		"write (1 more like it)",
		"line 4: read of `doorbell`, though none of its fields returns a "
		"read"]
	assert elsewhere == 1
	(tmp_path / "p.situ").write_text(plain, encoding="ascii")
	(tmp_path / "t.trace").write_text("W 40 1\n", encoding="ascii")
	ran = subprocess.run(
		[sys.executable, "-m", "situc.cli", "verify",
		 str(tmp_path / "p.situ"), "--trace", str(tmp_path / "t.trace")],
		cwd=ROOT, capture_output=True, text=True, timeout=120)
	assert ran.returncode == 1, ran.stderr
	assert "none of its fields takes a write" in ran.stdout


def test_a_trace_holds_a_word_to_its_reserved_bits() -> None:
	"""A word on the bus whose reserved bits are not at their policy
	(26.1281): a write setting a must-be-zero bit, a read clearing a
	must-be-one bit. Each register and direction once, with a count; a
	`[preserve]` run holds anything."""
	plain = """target mmio;
endian little;
bit_order lsb_first;

register ctl @ 0x10 {
	width = 32; access_width = 32;
	bit en [rw];
	reserved u2  [must_be_one];
	reserved u29 [must_be_zero];
}

register keep @ 0x20 {
	width = 32; access_width = 32;
	bit en [rw];
	reserved u31 [preserve];
}
"""
	schema   = parse_text(plain)
	resolved = resolve(schema, solve(schema))
	trace    = sequence.parse_trace(
		"W 10 7\nR 10 6\nW 10 f\nW 10 17\nR 10 3\nW 20 ffffffff\n")
	problems, _ = sequence.modes(schema, resolved, trace)
	assert problems == [
		"line 3: write of `ctl` with its reserved bits 0xfffffffe not at "
		"0x6 (1 more like it)",
		"line 5: read of `ctl` with its reserved bits 0xfffffffe not at 0x6"]


def test_a_lock_says_how_long_it_waits() -> None:
	"""A `lock` reads until the semaphore reads 0, and one whose holder
	died never does: the hang an unbounded `poll` is refused for
	(26.1298)."""
	unbounded = GATEWAY.replace("lock semap max", "lock semap ; //", 1)
	assert unbounded != GATEWAY
	with pytest.raises(SituError, match="a `lock` says how many reads"):
		wellformed.check(parse_text(unbounded))
