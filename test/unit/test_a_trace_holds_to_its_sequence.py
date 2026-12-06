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
