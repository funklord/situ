"""`case 1, 4 .. 7:` is one arm for every value it names (26.2029).

An arm had one value, so a kind that is one shape for a range of numbers was
written once for each, or as arithmetic that came to the same.

Each shape is asked of six readers, and which arm is read is worked out here
beside them.
"""

from __future__ import annotations

import random
import shutil
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path

import pytest

import fourway
from situc import ast, unparse, wire
from situc.diagnostics import SituError
from situc.layout import solve
from situc.parser import parse_text
from situc.resolve import resolve
from test_drawn_schemas_are_read_alike import HEAD, _read_alike
from test_walker_c import packed_text, python_verdict, shape_named_text

ROOT = Path(__file__).resolve().parents[2]

TYPES = """const LOW = 4;
enum kind : u8 { a = 1, b = 2, c = 3, d = 9, default = pass, }
varint_type plain  { encoding = leb128; max_bits = 32; }
varint_type folded { encoding = leb128; max_bits = 32; transform = zigzag; }
struct held { u8 k; u32 w; }
struct one {
	u8 t;
	variant v switch (t) { case 1, LOW .. 7: u8 a; case 8 .. 255: u16 b;
		default: error; }
}
"""
#: What stands before the variant, and the variant: of the message, the bytes
#: the arm that is read takes, or None where it is refused.
SHAPES: dict[str, tuple[str, Callable[[bytes], int | None]]] = {
	"a number": (
		"u8 k; variant v switch (k) { case 0 .. 0x7f: u8 x; "
		"case 0x80, 0x90 .. 0x9f: u16 y; default: error; }",
		lambda d: 2 if d[0] < 0x80 else
		3 if d[0] == 0x80 or 0x90 <= d[0] <= 0x9f else None),
	"every value": (
		"u8 k; variant v switch (k) { case 0 .. 0x7f: u8 x; "
		"case 0x80 .. 0xff: u16 y; }",
		lambda d: 2 if d[0] < 0x80 else 3),
	"a number with a sign": (
		"i8 k; variant v switch (k) { case -128 .. -1: u8 x; "
		"case 0 .. 9, 11: u16 y; default: error; }",
		lambda d: 2 if d[0] >= 128 else
		3 if d[0] < 10 or d[0] == 11 else None),
	"an enum": (
		"kind k; variant v switch (k) { case kind.a, kind.b: u8 x; "
		"case kind.c .. kind.d: u16 y; default: error; }",
		lambda d: 2 if d[0] in (1, 2) else 3 if 3 <= d[0] <= 9 else None),
	"what a `let` names": (
		"u8 g; let u8 two = g & 3; variant v switch (two) "
		"{ case 0, 3: u8 x; case 1 .. 2: u16 y; }",
		lambda d: 2 if d[0] & 3 in (0, 3) else 3),
	"arithmetic": (
		"u8 a; u8 b; variant v switch (a + b) { case 0 .. 9: u8 x; "
		"case 10, 12 .. 300: u16 y; default: error; }",
		lambda d: 3 if d[0] + d[1] < 10 else
		4 if d[0] + d[1] == 10 or 12 <= d[0] + d[1] <= 300 else None),
	"a number past 31 bits": (
		"u32 w; variant v switch (w) { case 0 .. 0x7fffffff: u8 x; "
		"case 0x80000000 .. 0xffffffff: u16 y; }",
		lambda d: 5 if d[0] < 128 else 6),
	"a member's member": (
		"held h; variant v switch (h.k) { case 0 .. 9: u8 x; "
		"default: u16 y; }",
		lambda d: 6 if d[0] < 10 else 7),
	"the other byte order": (
		"u16 k [endian = little]; variant v switch (k) "
		"{ case 0, 0xfff0 .. 0xffff: u8 x; default: error; }",
		lambda d: 3 if (d[0] | d[1] << 8) in (0, *range(0xfff0, 0x10000))
		else None),
	"digits": (
		"decimal u8 n[2]; variant v switch (n) { case 0 .. 9: u8 x; "
		"case 10, 12: u16 y; default: error; }",
		lambda d: None if not d[:2].isdigit() else
		3 if int(d[:2]) < 10 else 4 if int(d[:2]) in (10, 12) else None),
	"elements of a run": (
		"u8 n [max = 2]; one r[n];", lambda d: elements(d)),
}


def elements(data: bytes) -> int | None:
	at = 1
	if data[0] > 2:
		return None
	for _ in range(data[0]):
		if at >= len(data):
			return 1 << 20
		kind = data[at]
		if kind in (1, 4, 5, 6, 7):
			at += 2
		elif kind >= 8:
			at += 3
		else:
			return None
	return at


def messages() -> list[bytes]:
	drawn = random.Random(2029)
	firsts = (0, 1, 2, 3, 4, 7, 8, 9, 10, 11, 12, 0x7f, 0x80, 0x81, 0x8f,
	          0x90, 0x9f, 0xa0, 0xf0, 0xff)
	return [bytes([one, drawn.choice((0, 1, 2, 9, 0xff)),
	               *drawn.choices((0, 1, 4, 7, 8, 200), k=6)])
	        for one in firsts for _ in range(3)] \
		+ [b"%02d1234" % n for n in (0, 9, 10, 11, 12, 13)] \
		+ [b"\x80\0\0\0\1\2\3\4", b"\x7f\xff\xff\xff\1\2\3\4",
		   b"\xff\xff\xff\xff\1\2\3\4", b"\xf0\xff\1\2", b"\0", b"\x80\1"]


@pytest.mark.parametrize("name", SHAPES)
def test_six_readers_take_the_arm_the_value_names(name: str,
		tmp_path: Path) -> None:
	members, judge = SHAPES[name]
	schema = f"{TYPES}struct s {{\n\t{members}\n}}\n"
	sent = messages()
	_read_alike(schema, sent, tmp_path)
	image = packed_text(HEAD + schema)
	shape = shape_named_text(HEAD + schema, "s")
	seen = set()
	for one in sent:
		if len(one) < 2:
			continue
		takes = judge(one)
		seen.add(takes)
		assert (python_verdict(image, one, shape) == "0") \
			== (takes is not None and takes <= len(one)), one.hex(" ")
	assert len(seen) > 1, "one arm of every message"


@pytest.mark.parametrize("name", ["a number", "every value",
                                  "a number with a sign", "elements of a run"])
def test_the_checks_hold(name: str, tmp_path: Path) -> None:
	"""What a backend is asked of an arm it is asked by the field's own
	values, and nothing it says compares a number with what it always is."""
	(tmp_path / "t.situ").write_text(
		f"{HEAD}{TYPES}struct s {{\n\t{SHAPES[name][0]}\n}}\n",
		encoding="ascii")
	for command in (["build"], ["build", "--layer", "frame"], ["gen-checks"]):
		subprocess.run([sys.executable, "-m", "situc", *command,
		                str(tmp_path / "t.situ"), "--target", "c",
		                "--out", str(tmp_path)], cwd=ROOT, check=True,
		               capture_output=True, timeout=300)
	compiler = shutil.which("gcc") or shutil.which("cc")
	if compiler is None:
		pytest.skip("no C compiler")
	runtime = ROOT / "runtime" / "c"
	built = subprocess.run(
		[compiler, "-std=c11", "-Wall", "-Wextra", "-Wconversion", "-Werror",
		 f"-I{runtime}", *map(str, sorted(tmp_path.glob("t*.c"))),
		 str(runtime / "situ.c"), "-o", str(tmp_path / "checks")],
		capture_output=True, text=True, timeout=300)
	assert built.returncode == 0, built.stderr[-3000:]
	subprocess.run([str(tmp_path / "checks")], check=True, timeout=60,
	               capture_output=True)


def _refused(members: str, why: str) -> None:
	text = f"{HEAD}{TYPES}struct s {{\n\t{members}\n}}\n"
	with pytest.raises(SituError) as caught:
		solve(parse_text(text, "t.situ"))
	assert why in str(caught.value), str(caught.value)


@pytest.mark.parametrize("cases, why", [
	("case 1, 1: u8 x;", "two cases for one value"),
	("case 1 .. 9: u8 x; case 9: u16 y;", "two cases for one value"),
	("case 3: u8 x; case 1 .. 9: u16 y;", "two cases for one value"),
	("case 9 .. 1: u8 x;", "a case of no value"),
	("case 1, 300: u8 x;", "a case `k` never is"),
	("case 200 .. 256: u8 x;", "a case `k` never is"),
	("case 0 .. 255: u8 x;", "a case of every value"),
])
def test_a_case_that_cannot_be_is_refused(cases: str, why: str) -> None:
	_refused(f"u8 k; variant v switch (k) {{ {cases} default: error; }}", why)


def test_what_is_left_out_is_named() -> None:
	_refused("u8 k; variant v switch (k) { case 0 .. 9: u8 x; "
	         "case 11 .. 255: u16 y; }", "no `default` arm")
	_refused("kind k; variant v switch (k) { case kind.a .. kind.b: u8 x; "
	         "case kind.d: u16 y; }", "does not cover every value")
	_refused("u8 a; variant v switch (remaining) { case 0 .. 3: opaque; "
	         "default: error; }", "several lengths")


def test_bytes_take_one_run_a_case() -> None:
	text = (
		HEAD + 'enum code : u8[2] { ab = "ab", cd = "cd", default = pass, }\n'
		"struct s { code k; variant v switch (k) "
		"{ case code.ab, code.cd: u8 x; default: error; } }\n")
	with pytest.raises(SituError, match="which is bytes"):
		solve(parse_text(text, "t.situ"))


def test_the_schema_is_shown_as_it_is_written() -> None:
	text = (f"{HEAD}{TYPES}struct s {{\n\tu8 k;\n\tvariant v switch (k) {{\n"
	        "\t\tcase 0, 0x10 .. 0x1f: u8 x;\n\t\tdefault: error;\n\t}\n}\n")
	schema = parse_text(text, "t.situ")
	shown  = unparse.unparse(schema)
	assert "case 0, 0x10 .. 0x1f: u8 x;" in shown
	assert "switch (k)" in shown
	again = parse_text(shown, "t.situ")
	assert unparse.unparse(again) == shown


def test_the_wire_states_the_values_and_no_number_of_an_arm() -> None:
	"""The number an arm has between the readers is no promise: a case
	written before it moves it, and no byte."""
	def signature(cases: str) -> str:
		schema = parse_text(
			f"{HEAD}{TYPES}struct s {{\n\tu8 k;\n\tvariant v switch (k) "
			f"{{ {cases} default: error; }}\n}}\n", "t.situ")
		return wire.render(schema, resolve(schema, solve(schema)), "t.situ")

	one = signature("case 1 .. 3: u8 x; case 9: u16 y;")
	two = signature("case 9: u16 y; case 1 .. 3: u8 x;")
	assert "v switch: k\n" in one
	assert "v case 1..3: x u8 1" in one
	assert one == two
	assert not wire.compare(one, two).findings
	assert wire.compare(one, signature(
		"case 1 .. 4: u8 x; case 9: u16 y;")).findings


def test_one_value_a_case_is_read_as_it_was() -> None:
	"""No arm is numbered where none needs it: what a builder writes into
	the field a variant switches on is the case's own value."""
	schema = parse_text(f"{HEAD}struct s {{ u8 k; variant v switch (k) "
	                    "{ case 7: u8 x; default: error; } }\n", "t.situ")
	struct = next(one for one in schema.decls
	              if isinstance(one, ast.StructDecl))
	variant = next(one for one in struct.members
	               if isinstance(one, ast.Variant))
	assert variant.written is None
	assert isinstance(variant.discriminant, ast.NameRef)
	assert not variant.arms[0].stands


@pytest.mark.parametrize("cases", [
	"case 1, 73: u8 x; case 0, 4 .. 63: u16 y;",
	"case 1 .. 9: u8 x;",
	"case 0x10, 0x33: u8 x;",
	"case 0x10 .. 0x2F, 0x31: u8 x;",
])
def test_what_a_mask_never_leaves_is_not_asked(cases: str,
		tmp_path: Path) -> None:
	"""gcc says a comparison with it has one answer, and its warnings are
	errors here (26.2085)."""
	mask = "0x30" if "0x" in cases else "3"
	schema = tmp_path / "t.situ"
	schema.write_text(
		f"{HEAD}{TYPES}struct s {{\n\tu8 k; variant v switch (k & {mask})"
		f" {{ {cases} default: opaque; }}\n}}\n", encoding="ascii")
	commands = fourway.build(tmp_path, schema)
	said = {name: [fourway.answers(argv, bytes([first, 1, 2, 3]), tmp_path)
	               for first in range(64)] for name, argv in commands.items()}
	assert len(said) >= 4 and len(set(map(tuple, said.values()))) == 1
