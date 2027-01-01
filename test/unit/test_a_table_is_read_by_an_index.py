"""`const kbps = { 0, 32, 40 };` and `kbps[index]` (26.2038).

A frame's length in MP3, AC-3, AMR and CAN FD is a code the standard's table
turns into a number, which no arithmetic says.
"""

from __future__ import annotations

import random
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

import fourway
from situc.capmap import render as capability_map
from situc.diagnostics import SituError
from situc.doc import render as document
from situc.layout import solve
from situc.parser import parse_text
from situc.resolve import resolve
from situc.unparse import unparse
from situc.wire import render as signature
from test_drawn_schemas_are_read_alike import _read_alike

ROOT = Path(__file__).resolve().parents[2]

SCHEMA = """const WIDE = 12;
const dlc = { 0, 1, 2, 3, 4, 5, 6, 7, 8, WIDE, 16, 20, 24, 32, 48, 64, };
const big = { 1, 70000, 300 };
struct fd { u4 flags; u4 code; u8 data[dlc[code]]; u8 after; }
struct two { u8 a; u8 b; u8 data[dlc[a + b] / 2 + 1]; u8 t; }
struct chosen { u8 a; variant v switch (dlc[a]) {
	case 12: u8 x; case 16 .. 20: u16 y; default: opaque; } }
struct value { u8 a; i8 b; let u16 held = dlc[a & 15] * 3 + big[b];
	u8 data[held & 7]; }
struct ruled { u8 a; i8 b; u32 n; u64 w; }
when dlc[ruled.a] + big[ruled.b] > ruled.n refuse small "small";
when big[ruled.w] == 1 refuse one "the first of them";
struct placed { u8 a; u8 b; u16 x at dlc[a]; u8 r[max(big[b], 3) - 1]; }
struct row { u8 k; }
struct element { u8 n; row of[n]; u8 d[dlc[of[1].k]]; }
struct handed { parameter u16 want [stream]; u8 h; u8 v[want]; }
struct hands { u8 a; handed(want = dlc[a] + 1) one; }
struct records { u8 n; u4 pad; u4 each; u16 recs[dlc[each] * n]; }
struct head { u8 x; u4 f; u4 code; }
struct nested { head h; let u8 long = dlc[h.code] + 1;
	u8 d[dlc[h.code]]; u8 m[max(dlc[h.f], 2)]; u8 t[long & 3]; }
struct within { u4 i; u4 j; u8 d[dlc[dlc[i]]];
	u8 e[max(remaining, dlc[j]) - dlc[j]]; }
struct picked { parameter u8 k [stream];
	variant v switch (dlc[k]) { case 12: u16 x; default: u8 y; } }
struct picks { u8 a; picked(k = a) one; u8 t; }
"""

#: A struct, a message's head and how long the message is, by the standard's
#: table and by hand; `big[-1]` and `big[3]` are 0.
LENGTHS = [
	("fd",      "00", 2),
	("fd",      "f8", 10),
	("fd",      "09", 14),
	("fd",      "3f", 66),
	("two",     "0405", 2 + 12 // 2 + 1 + 1),
	("two",     "fa0f", 2 + 0 + 1 + 1),		# 265, past the table
	("value",   "0100", 2 + (1 * 3 + 1) % 8),
	("value",   "0902", 2 + (12 * 3 + 300) % 8),
	("value",   "09ff", 2 + (12 * 3) % 8),
	("nested",  "0021", 2 + 1 + 2 + 2),
	("records", "0309", 2 + 2 * 12 * 3),
	("element", "020009", 3 + 12),
	("element", "0109", 2 + 0),
	("picks",   "09", 1 + 2 + 1),
	("picks",   "ff", 1 + 1 + 1),
]


def _program(text: str) -> str:
	return "target buffer;\nendian big;\nbit_order msb_first;\n" + text


@pytest.mark.skipif(shutil.which("cc") is None, reason="needs a C compiler")
def test_six_readers_look_the_same_number_up(tmp_path: Path) -> None:
	choose   = random.Random(3)
	messages = [bytes(choose.choice((0, 1, 2, 3, 4, 9, 10, 11, 12, 15, 16, 255))
	                  for _ in range(size))
	            for size in (1, 2, 3, 5, 9, 14, 20, 30, 40, 70)
	            for _ in range(8)]
	messages += [bytes.fromhex("0100") + (4).to_bytes(4, "big") + bytes(8),
	             bytes.fromhex("0101") + (70001).to_bytes(4, "big")
	             + bytes(7) + b"\x03", bytes.fromhex("01ff") + bytes(11) + b"\1"]
	assert _read_alike(SCHEMA, messages, tmp_path) > 800


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs gcc, g++ and rustc")
def test_the_number_is_the_tables(tmp_path: Path) -> None:
	schema = tmp_path / "unit.situ"
	schema.write_text(_program(SCHEMA), encoding="ascii")
	four = fourway.build(tmp_path, schema)
	for name, head, length in LENGTHS:
		start = bytes.fromhex(head)
		for size in (length - 1, length):
			if size < len(start):
				continue
			message = start + bytes(size - len(start))
			for language, command in four.items():
				said = fourway.answers(command, message, tmp_path)
				mine = said.split(f"-- {name}\n")[1].split("\n-- ")[0]
				assert ("validate 0" in mine.splitlines()) \
					== (size == length), (language, name, head, size, mine)


def _refused(text: str) -> str:
	with pytest.raises(SituError) as told:
		parsed = parse_text(_program(text))
		resolve(parsed, solve(parsed))
	return str(told.value)


@pytest.mark.parametrize("text, why", [
	("const t = { };", "a table has 1 to 512 numbers"),
	("const t = { 1, -3 };", "a table's numbers are 0 to 2147483647"),
	("const t = { 1, n };", "`n` is not a compile-time constant"),
	("const t = { 1 }; struct a { u8 i; u8 d[t]; }",
	 "`t` is a table, and not a number"),
	("const t = { 1 }; struct a { u8 i [max = t]; }",
	 "`t` is a table, and not a number"),
	("const t = { 1 }; struct a { u8 i; u8 d[t[i].x]; }",
	 "`t` is a table of numbers, which have no members"),
	("struct a { u8 i; u8 d[lookup(i, 3)]; }", "unknown function `lookup`"),
	("const t = { 1, 2 }; struct a { u8 i; u8 d[t[i] - 1]; }",
	 "may be negative"),
	("const t = { 1 }; struct a { u8 d[t[i]]; }", "`i`"),
])
def test_what_is_no_table_is_refused(text: str, why: str) -> None:
	assert why in _refused(text)


def test_a_table_of_constants_and_a_member_of_its_name() -> None:
	parsed = parse_text(_program(
		"struct first { u8 i; u8 d[later[i]]; }\n"
		"enum e : u8 { a = 4, b = 5 }\n"
		"const hz = { 44100, 48000, 32000 };\n"
		"const three = hz[1] / 16000;\n"
		"const later = { three, hz[9], three * 2, e.b };\n"
		"namespace mp { const kb = { 0, 32, 40 };"
		" struct q { u8 i; u8 d[kb[i]]; } }\n"
		"struct own { u8 hz; u8 d[hz]; u8 a[three]; }\n"
		"struct far { u8 i; u8 d[mp::kb[i]]; u8 f[later[i & 1]]; }\n"))
	said = capability_map(parsed, resolve(parsed, solve(parsed)), "unit")
	for struct in ("first size=1..7", "mp::q size=1..41", "own size=4..259",
	               "far size=1..44"):
		assert f"struct {struct} " in said, said


def test_a_table_is_said_by_name_and_signed_by_value() -> None:
	parsed = parse_text(_program(SCHEMA))
	text   = unparse(parsed)
	assert "data[dlc[code]]" in text and "const big = { 1, 70000, 300 };" in text
	assert unparse(parse_text(text)) == text
	solved = resolve(parsed, solve(parsed))
	shown  = document(parsed, solved, "unit", "text")
	assert "dlc[code]" in shown and "when big[ruled.w] == 1" in shown \
		and "lookup" not in shown
	# What a peer computes is the numbers, whatever the table is called.
	named = parse_text(_program(SCHEMA.replace("dlc", "lengths")))
	other = parse_text(_program(SCHEMA.replace("WIDE = 12", "WIDE = 13")))

	def signed(schema: object) -> str:
		return signature(schema, resolve(schema, solve(schema)), "unit")  # type: ignore[arg-type]

	assert signed(parsed) == signed(named) != signed(other)


def test_a_builder_holds_what_it_is_given_to_the_table(tmp_path: Path) -> None:
	schema = tmp_path / "unit.situ"
	schema.write_text(_program(SCHEMA), encoding="ascii")
	subprocess.run([sys.executable, str(ROOT / "bin/situc"), "build",
	                "--target", "python", "--layer", "edit", str(schema),
	                "--out", str(tmp_path)], check=True, capture_output=True)
	said = subprocess.run([sys.executable, "-c", (
		"import unit_build as b\n"
		"out = bytearray(80)\n"
		"print(b.build_fd(out, 0, 9, bytes(12), 7))\n"
		"try:\n\tb.build_fd(out, 0, 9, bytes(11), 7)\n"
		"except Exception as told:\n\tprint(type(told).__name__)\n")],
		cwd=tmp_path, capture_output=True, text=True,
		env={"PYTHONPATH": str(ROOT / "runtime/python")})
	assert said.stdout.split() == ["14", "ConstraintError"], said.stderr
