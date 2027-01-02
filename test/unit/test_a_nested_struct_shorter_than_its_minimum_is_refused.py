"""A nested struct the frame leaves fewer bytes than its minimum is refused
(26.1466).

`struct s { u8 n; u8 a[n]; t r; }` with `t` ending at a NUL: when `n`
claims more bytes than the frame holds, `a` is clamped to the frame, `r`
starts at its end, and the extent of nothing is 0. All four backends handed
that back as a whole `t` of no bytes -- `r ok=1 extent=0` -- where the
walker refused it, and a `t` is at least its terminator. Found by
example/dnsname's NAPTR record, whose `replacement` name follows three
character-strings, on a random buffer.

Each accessor now refuses a sub-view shorter than the struct's minimum,
and so does the walker. A struct ARM had the same fault in C, C++ and
Python and not in Rust, whose arm accessor already asked the minimum -- a
split nobody saw, the differential not asking a struct arm at all -- so
the arm is asked of C and Python here directly.
"""

from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

import pytest

import fourway
from situc.codegen import instance
from situc.layout import solve
from situc.parser import parse_text
from situc.resolve import resolve

SCHEMA = """target buffer;
endian big;
struct t { u8 x[] until "\\0" max 8; }
struct s {
	u8 n;
	u8 a[n];
	t  r;
}
"""

#: packet -> what all four say of `r`.
ANSWERS = {
	"0541":     "r ok=0 extent=0",		# `a` claims five of one byte
	"024142":   "r ok=0 extent=0",		# `a` whole, nothing left for `r`
	"02414200": "r ok=1 extent=1",		# `r` is its terminator
}


def _r(output: str) -> str:
	section = output.split("-- s\n", 1)[1].split("\n-- ", 1)[0]
	return next(line for line in section.splitlines()
	            if line.startswith("r "))


@pytest.mark.parametrize("packet", sorted(ANSWERS))
def test_all_four_refuse_a_struct_with_no_room(packet: str,
		tmp_path: Path) -> None:
	schema = tmp_path / "unit.situ"
	schema.write_text(SCHEMA, encoding="ascii")
	command = fourway.build(tmp_path, schema)
	given = {lang: _r(fourway.answers(argv, bytes.fromhex(packet), tmp_path))
	         for lang, argv in command.items()}
	assert set(given.values()) == {ANSWERS[packet]}, (packet, given)


ARM = """target buffer;
endian big;
struct t { u8 x[] until "\\0" max 8; }
struct s {
	u8 n;
	u8 a[n];
	u8 k;
	variant v switch (k) {
		case 0:  t  r;
		default: u8 other;
	}
}
"""

ROOT    = Path(__file__).resolve().parents[2]
HOST_CC = shutil.which("gcc") or shutil.which("cc")

#: `n a a k`, and the arm's terminator only in the second.
CUT, WHOLE = bytes([2, 0x41, 0x42, 0]), bytes([2, 0x41, 0x42, 0, 0])


def _built(tmp_path: Path, target: str) -> Path:
	schema = tmp_path / "arm.situ"
	schema.write_text(ARM, encoding="ascii")
	out = tmp_path / target
	subprocess.run([sys.executable, "-m", "situc", "build", "--target", target,
	                "--out", str(out), str(schema)], cwd=ROOT, check=True,
	               capture_output=True)
	return out


@pytest.mark.skipif(HOST_CC is None, reason="no C compiler")
def test_c_refuses_an_arm_with_no_room(tmp_path: Path) -> None:
	out = _built(tmp_path, "c")
	(out / "probe.c").write_text("""
#include "arm.h"
#include <stdio.h>

static int ask(uint8_t *raw, uint32_t len)
{
	situ_msg_t  msg;
	situ_view_t view, arm;

	situ_msg_init(&msg, raw, len);
	if (situ_s_view(&msg, 0, len, &view) != SITU_OK) return -1;
	return (int)situ_s_v_r_view(view, &arm);
}

int main(void)
{
	uint8_t cut[]   = { 2, 0x41, 0x42, 0 };
	uint8_t whole[] = { 2, 0x41, 0x42, 0, 0 };

	printf("%d %d\\n", ask(cut, sizeof cut), ask(whole, sizeof whole));
	return 0;
}
""", encoding="ascii")
	assert HOST_CC is not None
	subprocess.run([HOST_CC, "-std=c11", "-Wall", "-Wextra", "-Werror",
	                f"-I{ROOT / 'runtime' / 'c'}", f"-I{out}", str(out / "probe.c"),
	                str(out / "arm.c"), str(ROOT / "runtime" / "c" / "situ.c"),
	                "-o", str(out / "probe")], check=True)
	ran = subprocess.run([str(out / "probe")], capture_output=True, text=True,
	                     check=True)
	assert ran.stdout.split() == ["1", "0"]	# BOUNDS, then OK


def test_python_refuses_an_arm_with_no_room(tmp_path: Path) -> None:
	out = _built(tmp_path, "python")
	sys.path.insert(0, str(out))
	sys.path.insert(0, str(ROOT / "runtime" / "python"))
	try:
		import arm					# type: ignore[import-not-found]
		from situ_runtime import BoundsError, Message	# type: ignore[import-not-found]
		cut = arm.s.at(Message(bytearray(CUT)), 0, len(CUT))
		with pytest.raises(BoundsError):
			cut.v_r
		whole = arm.s.at(Message(bytearray(WHOLE)), 0, len(WHOLE))
		assert whole.v_r._len == 1
	finally:
		sys.path.remove(str(out))
		sys.path.remove(str(ROOT / "runtime" / "python"))
		sys.modules.pop("arm", None)


WINDOWED = """target buffer;
endian big;
struct pair { u16 a; u8 rest[remaining]; }
struct s {
	u8 k;
	u8 length;
	variant body[length] switch (k) {
		case 0:  pair  p;
		default: u8    other[length];
	}
}
"""

#: The variant's window is the arm's: one byte is no `pair`, two are.
NARROW, WIDE = bytes([0, 1, 0x41]), bytes([0, 2, 0x41, 0x42])


@pytest.mark.skipif(HOST_CC is None, reason="no C compiler")
def test_c_refuses_a_window_narrower_than_its_arm(tmp_path: Path) -> None:
	"""mqtt's SUBSCRIBE in a one-byte body, found by a struct-arm probe:
	Rust asked the arm's minimum, the other three handed out the variant's
	window whatever it held."""
	schema = tmp_path / "windowed.situ"
	schema.write_text(WINDOWED, encoding="ascii")
	out = tmp_path / "c"
	subprocess.run([sys.executable, "-m", "situc", "build", "--target", "c",
	                "--out", str(out), str(schema)], cwd=ROOT, check=True,
	               capture_output=True)
	(out / "probe.c").write_text("""
#include "windowed.h"
#include <stdio.h>

static int ask(uint8_t *raw, uint32_t len)
{
	situ_msg_t  msg;
	situ_view_t view, arm;

	situ_msg_init(&msg, raw, len);
	if (situ_s_view(&msg, 0, len, &view) != SITU_OK) return -1;
	return (int)situ_s_body_p_view(view, &arm);
}

int main(void)
{
	uint8_t narrow[] = { 0, 1, 0x41 };
	uint8_t wide[]   = { 0, 2, 0x41, 0x42 };

	printf("%d %d\\n", ask(narrow, sizeof narrow), ask(wide, sizeof wide));
	return 0;
}
""", encoding="ascii")
	assert HOST_CC is not None
	subprocess.run([HOST_CC, "-std=c11", "-Wall", "-Wextra", "-Werror",
	                f"-I{ROOT / 'runtime' / 'c'}", f"-I{out}", str(out / "probe.c"),
	                str(out / "windowed.c"), str(ROOT / "runtime" / "c" / "situ.c"),
	                "-o", str(out / "probe")], check=True)
	ran = subprocess.run([str(out / "probe")], capture_output=True, text=True,
	                     check=True)
	assert ran.stdout.split() == ["1", "0"]	# BOUNDS, then OK


def test_python_refuses_a_window_narrower_than_its_arm(tmp_path: Path) -> None:
	schema = tmp_path / "windowed.situ"
	schema.write_text(WINDOWED, encoding="ascii")
	out = tmp_path / "python"
	subprocess.run([sys.executable, "-m", "situc", "build", "--target",
	                "python", "--out", str(out), str(schema)], cwd=ROOT,
	               check=True, capture_output=True)
	sys.path.insert(0, str(out))
	sys.path.insert(0, str(ROOT / "runtime" / "python"))
	try:
		import windowed					# type: ignore[import-not-found]
		from situ_runtime import BoundsError, Message
		narrow = windowed.s.at(Message(bytearray(NARROW)), 0, len(NARROW))
		with pytest.raises(BoundsError):
			narrow.body_p
		wide = windowed.s.at(Message(bytearray(WIDE)), 0, len(WIDE))
		assert wide.body_p._len == 2
	finally:
		sys.path.remove(str(out))
		sys.path.remove(str(ROOT / "runtime" / "python"))
		sys.modules.pop("windowed", None)


def test_no_check_asks_for_a_view_that_zeros_are_too_short_for() -> None:
	"""`gen-checks` reads a buffer of zeros, and a count stated as 1 or more
	is none of it there: the suites asked for the view all the same, and
	failed (26.2112)."""
	schema = parse_text("""target buffer;
endian big;
struct curve { u8 size [min = 1]; u8 oid[size]; }
struct plain { u8 size; u8 oid[size]; }
struct late { u8 t; curve on; }
""", "zeros.situ")
	resolved = resolve(schema, solve(schema))

	assert [name for name, one in resolved.structs.items()
	        if instance.zeros_overrun(resolved, one)] == ["curve", "late"]
