"""A condition at a sequence's use constrains the accesses inside it
(26.1315).

openmlx4's failsafe burn (its inbox 20261208T0032Z) programs through a
`data_in` part that its reads share, so "every program lands in the new
slot" cannot be said where `data_in` is written without saying it of
the verify's reads too. It is said where `program` is USED:
`program [flash_addr [addr[16] -> new] where (...)]` adds the binding
and the condition to every write of `flash_addr` inside that program.

The schema is the burn in small: slot = address bit 16, the magic at the
slot's base programmed last, the image read back, the boot pointer moved
to the new slot, the old slot's magic cleared. A session that only reads
is `flash_ro`'s, and dies in `failsafe` at its first read command.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

from situc import sequence, wellformed
from situc.layout import solve
from situc.parser import parse_text
from situc.resolve import resolve
from situc.unparse import items_to_source

ROOT = Path(__file__).resolve().parents[2]

SCHEMA = """target mmio;
endian big;
bit_order lsb_first;

register sem @ 0x00 {
	width = 32; access_width = 32;
	u32 v [rw, on_read = set];
}
register flash_addr @ 0x10 {
	width = 32; access_width = 32;
	u32 addr [rw];
}
register flash_data @ 0x14 {
	width = 32; access_width = 32;
	u32 data [rw];
}
register flash_cmd @ 0x18 {
	width = 32; access_width = 32;
	u32 cmd [rw];
}
register boot @ 0x20 {
	width = 32; access_width = 32;
	u32 slot [rw];
}

sequence data_in { any { write flash_data; write flash_addr; } }
sequence program { data_in; write flash_cmd [cmd = 2]; }
sequence read_flash { data_in; write flash_cmd [cmd = 3]; read flash_data; }

sequence flash_ro {
	lock sem max 5;
	repeat { read_flash; }
	unlock sem;
}

sequence failsafe {
	lock sem max 5;
	repeat { program [flash_addr [addr[16] -> new] where (addr != new << 16)]; }
	program [flash_addr [addr[16] -> new] where (addr == new << 16)];
	read_flash [flash_addr [addr[16] -> new]];
	repeat { read_flash [flash_addr [addr[16] -> new]]; }
	write boot [slot -> new];
	program [flash_addr where ((addr >> 16 & 1) != new && (addr & 0xffff) == 0)];
	unlock sem;
}
"""

#: Two words and then the magic into slot 1, one read back, the boot
#: pointer to slot 1, slot 0's magic cleared.
GOOD = """R 0 0
W 14 11
W 10 10004
W 18 2
W 14 22
W 10 10008
W 18 2
W 14 aa
W 10 10000
W 18 2
W 10 10004
W 14 0
W 18 3
R 14 11
W 20 1
W 14 0
W 10 0
W 18 2
W 0 0
"""

#: A session that only reads.
QUERY = """R 0 0
W 10 0
W 14 0
W 18 3
R 14 aa
W 0 0
"""


def _check(trace: str) -> tuple[list[str], int]:
	schema = parse_text(SCHEMA)
	wellformed.check(schema)
	resolved = resolve(schema, solve(schema))
	return sequence.check(schema, resolved, sequence.parse_trace(trace))


def test_the_failsafe_order_passes() -> None:
	assert _check(GOOD) == ([], 1)


def test_a_session_that_only_reads_is_its_own() -> None:
	assert _check(QUERY) == ([], 1)
	assert _check(QUERY + GOOD + QUERY) == ([], 3)


def test_a_program_into_the_running_slot_is_reported() -> None:
	problems, _ = _check(GOOD.replace("W 10 10008", "W 10 8"))
	# At the write that leaves the slot, not at the command after it.
	assert problems and problems[0].startswith(
		"line 6: write of `flash_addr` (0x8)"), problems
	# Which condition failed, and against what: not "expected" the next
	# step, which reads as though the access were the wrong kind.
	assert ("`failsafe`: write flash_addr [addr[16] -> new] where (addr != "
	        "new << 16) does not hold of it (new = 0x1)") in problems[0], \
		problems


def test_the_magic_before_the_image_is_reported() -> None:
	"""The magic programmed first: the next program has nowhere to go."""
	bad = GOOD.replace("W 14 11\nW 10 10004\nW 18 2\n", "W 14 aa\nW 10 10000\nW 18 2\n", 1)
	problems, _ = _check(bad)
	assert problems, "a magic programmed before the image passed"


def test_the_boot_pointer_before_the_verify_is_reported() -> None:
	bad = GOOD.replace("W 10 10004\nW 14 0\nW 18 3\nR 14 11\nW 20 1\n",
	                   "W 20 1\n")
	problems, _ = _check(bad)
	assert problems and "boot" in problems[0], problems


def test_the_boot_pointer_on_the_old_slot_is_reported() -> None:
	problems, _ = _check(GOOD.replace("W 20 1", "W 20 0"))
	assert problems and problems[0].startswith("line 15: write of `boot`"), \
		problems


def test_a_use_reads_back_as_written() -> None:
	schema = parse_text(SCHEMA)
	burn = next(one for one in schema.sequences() if one.name == "failsafe")
	text = "\n".join(items_to_source(burn.steps, 1))
	assert ("program [flash_addr [addr[16] -> new] where (addr == new << 16)];"
	        in text), text


#: The same burn with the slot bit a `const` (26.1316): one rule for every
#: chunk size, the trace's card's set by `--define`.
NAMED = (SCHEMA.replace("bit_order lsb_first;\n",
                        "bit_order lsb_first;\n\nconst SLOT = 16;\n")
         .replace("addr[16]", "addr[SLOT]").replace("<< 16", "<< SLOT")
         .replace(">> 16", ">> SLOT"))


def test_a_slice_may_name_a_constant() -> None:
	assert "addr[SLOT] -> new" in NAMED and "addr[16]" not in NAMED
	schema = parse_text(NAMED)
	wellformed.check(schema)
	resolved = resolve(schema, solve(schema))
	assert sequence.check(schema, resolved,
	                      sequence.parse_trace(GOOD)) == ([], 1)


def test_another_chunk_size_is_a_define(tmp_path: Path) -> None:
	"""Slot bit 17: the good burn moved up one bit passes under
	`--define SLOT=17` and is refused under the schema's 16."""
	source = tmp_path / "burn.situ"
	source.write_text(NAMED, encoding="ascii")
	moved = "".join(
		f"W 10 {int(value, 16) << 1:x}\n"
		if line.startswith("W 10 ") and (value := line.split()[2]) else line
		for line in GOOD.splitlines(keepends=True))
	trace = tmp_path / "burn.tr"
	trace.write_text(moved, encoding="ascii")
	def verify(*extra: str) -> subprocess.CompletedProcess[str]:
		return subprocess.run(
			[sys.executable, "-m", "situc", "verify", *extra, str(source),
			 "--trace", str(trace)],
			capture_output=True, text=True, cwd=ROOT)
	assert verify("--define", "SLOT=17").returncode == 0
	assert verify().returncode != 0


def test_a_slice_naming_nothing_is_said() -> None:
	source = NAMED.replace("const SLOT = 16;\n", "")
	schema = parse_text(source)
	resolved = resolve(schema, solve(schema))
	assert sequence.check(schema, resolved, sequence.parse_trace(GOOD)) \
		== (["a slice names `SLOT`, which is no constant of the schema"], 0)
