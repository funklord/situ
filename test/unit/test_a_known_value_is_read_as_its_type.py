"""A `known` item's value, read as the type the schema gives it (26.1954).

`find` hands back an item, where its value begins and how long it is, and
until this a caller read the bytes by hand though the schema said `type =
f32`. Four drivers, one per language, print every item of a region as the
generated read has it, and all four are held to values worked out elsewhere:
the protobuf message is what `protoc --encode` wrote of the text beside it,
and the other region's bytes are written by hand.
"""

from __future__ import annotations

import shutil
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

import pytest

from situc import proto
from situc.codegen import c
from situc.diagnostics import SituError
from situc.layout import solve
from situc.parser import parse_text
from situc.resolve import resolve

ROOT = Path(__file__).resolve().parents[2]

PROTO = """syntax = "proto3";
enum color { RED = 0; BLUE = 2; }
message inner { int32 x = 1; }
message m {
	int32 a = 1; sint32 b = 2; float c = 3; double d = 4; fixed32 e = 5;
	sfixed64 f = 6; string g = 7; color h = 8; inner i = 9;
	repeated int32 j = 10; repeated float k = 11; repeated inner l = 12;
	map<string,int32> n = 13; repeated color o = 14; repeated string p = 15;
	bool q = 16; repeated sint64 r = 17;
}
"""

#: `protoc --encode=m`, of: a: -1 b: -2 c: 1.5 d: -0.25 e: 4000000000 f: -5
#: g: "hej" h: BLUE i { x: 7 } j: [1, 300, -1] k: [0.5, 2] l { x: 8 } l {}
#: n { key: "k" value: -3 } o: [BLUE, RED] p: "p" q: true r: [-1, 64]
ENCODED = (
	"08ffffffffffffffffff0110031d0000c03f21000000000000d0bf2d00286bee31fbffff"
	"ffffffffff3a0368656a40024a020807520d01ac02ffffffffffffffffff015a08000000"
	"3f000000406202080862006a0e0a016b10fdffffffffffffffff01720202007a01708001"
	"018a0103018001")

MINUS_ONE = str((1 << 64) - 1)


@dataclass(frozen=True)
class Reads:
	"""One name a driver prints: its tag, how it is read and what it is."""

	tag: int
	name: str
	many: bool
	#: "whole", "real", "enum" or a struct, printed as its length.
	kind: str
	ctype: str = ""


MESSAGE = [
	Reads(1, "a", False, "whole", "int32_t"),
	Reads(2, "b", False, "whole", "int64_t"),
	Reads(3, "c", False, "real", "float"),
	Reads(4, "d", False, "real", "double"),
	Reads(5, "e", False, "whole", "uint32_t"),
	Reads(6, "f", False, "whole", "int64_t"),
	Reads(8, "h", False, "enum", "color"),
	Reads(9, "i", False, "inner"),
	Reads(10, "j", True, "whole", "uint64_t"),
	Reads(11, "k", True, "real", "float"),
	Reads(12, "l", False, "inner"),
	Reads(13, "n", False, "n_entry"),
	Reads(14, "o", True, "whole", "uint64_t"),
	Reads(16, "q", False, "whole", "uint64_t"),
	Reads(17, "r", True, "whole", "int64_t"),
]

SAID = ["a -1", "b -2", "c 1.5", "d -0.25", "e 4000000000", "f -5", "h 2",
        "i #2", f"j 1 300 {MINUS_ONE}", "k 0.5 2.0", "l #2", "l #0",
        "n #14", "o 2 0", "q 1", "r -1 64"]

MADE = """target buffer;
endian big;
varint_type vlq { encoding = be128; max_bits = 28; minimal; }
enum shade : u16 { dark = 1, light = 700, default = pass, }
struct pair { u8 a; u16 b; }
struct text { u8 n; u8 b[n]; }
struct m {
	tlv fields (
		tag_type = u8, length_type = u8,
		known = {
			1 : { name = short,  type = i32, form = number },
			2 : { name = tone,   type = shade, form = number },
			3 : { name = wide,   type = u24, form = run },
			4 : { name = pairs,  type = pair },
			5 : { name = text,   type = text },
			6 : { name = deltas, type = vlq },
			7 : { name = reals,  type = f64, form = run },
			8 : { name = loose,  type = u32 },
			9 : { name = digits, type = bcd4, form = run },
			10 : { name = tones, type = shade, form = run },
		},
		duplicate_tags = allowed,
		unknown = skip
	);
}
"""

MADE_READS = [
	# A keyword in three of the four, which each spells as it spells a member.
	Reads(1, "short", False, "whole", "int32_t"),
	Reads(2, "tone", False, "enum", "shade"),
	Reads(3, "wide", True, "whole", "uint32_t"),
	Reads(4, "pairs", True, "pair"),
	Reads(5, "text", False, "text"),
	Reads(6, "deltas", True, "whole", "uint64_t"),
	Reads(7, "reals", True, "real", "double"),
	Reads(9, "digits", True, "whole", "uint16_t"),
	Reads(10, "tones", True, "enum", "shade"),
]

#: An item, and what its read says: `!` where the value is not of its type.
MADE_CASES = [
	("01 00", "short 0"),
	("01 01 ff", "short -1"),
	("01 02 0100", "short 256"),
	("01 03 800000", "short -8388608"),
	("01 04 7fffffff", "short 2147483647"),
	("01 05 0000000001", "short !"),
	("02 02 02bc", "tone 700"),
	("02 01 01", "tone 1"),
	("02 03 000001", "tone !"),
	("03 06 010203 ffffff", "wide 66051 16777215"),
	("03 00", "wide"),
	("03 04 010203 ff", "wide 66051 !"),
	("04 06 010002 030004", "pairs #3 #3"),
	("04 04 010002 03", "pairs #3 !"),
	("05 03 02 4142", "text #3"),
	("05 00", "text !"),
	("06 04 05 8100 7f", "deltas 5 128 127"),
	# 80 05 is 5 in two bytes, which `minimal` refuses; 81 is cut off.
	("06 03 05 8005", "deltas 5 !"),
	("06 02 05 81", "deltas 5 !"),
	("07 08 3ff8000000000000", "reals 1.5"),
	("09 04 1234 0099", "digits 1234 99"),
	("0a 04 0001 02bc", "tones 1 700"),
]


def _c_driver(reads: list[Reads], keyed: str) -> str:
	arms = []
	for one in reads:
		way  = "next" if one.many else "value"
		more = ", &cursor" if one.many else ""
		held = ("situ_view_t" if not one.ctype else
		        f"situ_{one.ctype}_t" if one.kind == "enum" else one.ctype)
		show = {"whole": '(one < 0 ? printf(" %lld", (long long)one)'
		                 ' : printf(" %llu", (unsigned long long)one))'
		        if one.ctype.startswith("int") else
		        'printf(" %llu", (unsigned long long)one)',
		        "real":  'printf(" %.17g", (double)one)',
		        "enum":  'printf(" %d", (int)one)'}.get(
			one.kind, 'printf(" #%u", (unsigned)one.limit)')
		arms.append(f"""		if (item.{keyed} == {one.tag}u) {{
			situ_cursor_t cursor = {{0u, 0u, 0u}};
			{held} one;
			situ_err_t e;
			(void)cursor;
			printf("{one.name}");
			while ((e = situ_m_fields_{way}_{one.name}(&item{more}, &one)) == SITU_OK) {{
				(void){show};
				{'' if one.many else 'break;'}
			}}
			printf("%s\\n", e == SITU_ERR_CONSTRAINT ? " !" : "");
		}}""")
	return """#include <stdio.h>
#include <string.h>
#include "unit.h"
int main(int argc, char **argv)
{
	static uint8_t data[4096];
	situ_view_t view;
	situ_m_fields_item_t item;
	situ_msg_t msg;
	uint32_t n = 0u;
	unsigned byte;
	situ_err_t err;
	(void)argc;
	for (const char *at = argv[1]; sscanf(at, "%2x", &byte) == 1; at += 2) {
		data[n++] = (uint8_t)byte;
	}
	situ_msg_init(&msg, data, n);
	if (situ_m_view(&msg, 0u, n, &view) != SITU_OK) { return 1; }
	for (err = situ_m_fields_first(view, &item); err == SITU_OK;
	     err = situ_m_fields_next(&item)) {
""" + "\n".join(arms) + "\n\t}\n\treturn 0;\n}\n"


def _cpp_driver(reads: list[Reads], keyed: str) -> str:
	arms = []
	for one in reads:
		way  = "next" if one.many else "value"
		more = ", cursor" if one.many else ""
		held = (f"situ::{one.kind}" if not one.ctype else
		        {"color": "std::int32_t", "shade": "std::uint16_t"}.get(
		            one.ctype, one.ctype))
		show = {"real": 'std::printf(" %.17g", static_cast<double>(one))',
		        "whole": 'std::cout << " " << +one', "enum": 'std::cout << " " << +one',
		        }.get(one.kind, 'std::cout << " #" << one.raw().limit')
		arms.append(f"""		if (item.{keyed} == {one.tag}u) {{
			situ::rt::cursor cursor{{}};
			{held} one{{}};
			situ::rt::err e;
			(void)cursor;
			std::cout << "{one.name}";
			while ((e = view.fields_{way}_{one.name}(item{more}, one)) == situ::rt::err::ok) {{
				{show};
				{'' if one.many else 'break;'}
			}}
			std::cout << (e == situ::rt::err::constraint ? " !" : "") << "\\n";
		}}""")
	return """#include <cstdio>
#include <iostream>
#include "unit.hpp"
int main(int, char **argv)
{
	static std::uint8_t data[4096];
	std::uint32_t n = 0;
	unsigned byte;
	std::ios::sync_with_stdio(true);
	for (const char *at = argv[1]; std::sscanf(at, "%2x", &byte) == 1; at += 2) {
		data[n++] = static_cast<std::uint8_t>(byte);
	}
	situ_msg_t msg;
	situ_view_t raw;
	situ_msg_init(&msg, data, n);
	if (situ_view_at(&msg, 0, n, &raw) != SITU_OK) { return 1; }
	const situ::m view(raw);
	situ::m::fields_item item{};
	for (auto err = view.fields_first(item); err == situ::rt::err::ok;
	     err = view.fields_next(item)) {
""" + "\n".join(arms) + "\n\t}\n\treturn 0;\n}\n"


def _rust_driver(reads: list[Reads], keyed: str) -> str:
	arms = []
	for one in reads:
		way  = "next" if one.many else "value"
		more = ", &mut cursor" if one.many else ""
		show = {"whole": "print!(\" {}\", one)", "real": "print!(\" {:?}\", one)",
		        "enum": "print!(\" {}\", one.map_or(-1, |held| held as i64))",
		        }.get(one.kind, "print!(\" #{}\", one.held())")
		arms.append(f"""		if item.{keyed} == {one.tag} {{
			#[allow(unused_mut, unused_variables)]
			let mut cursor = situ_rt::Cursor::default();
			print!("{one.name}");
			#[allow(clippy::never_loop)]
			loop {{
				match view.fields_{way}_{one.name}(&item{more}) {{
					Ok(one) => {{ {show}; }}
					Err(situ_rt::Error::Constraint) => {{ print!(" !"); break; }}
					Err(_) => break,
				}}
				{'' if one.many else 'break;'}
			}}
			println!();
		}}""")
	return """#[path = "situ_rt.rs"] mod situ_rt;
#[path = "unit.rs"] mod unit;
fn main() {
	let text = std::env::args().nth(1).unwrap();
	let data: Vec<u8> = (0..text.len() / 2)
		.map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap()).collect();
	let view = unit::M::new(&data).unwrap();
	let mut held = view.fields_first();
	while let Ok(item) = held {
""" + "\n".join(arms) + "\n\t\theld = view.fields_next(&item);\n\t}\n}\n"


def _python_driver(reads: list[Reads], keyed: str) -> str:
	arms = []
	for one in reads:
		way  = "next" if one.many else "value"
		more = ", cursor" if one.many else ""
		show = {"whole": "str(one)", "enum": "str(int(one))",
		        "real": "repr(one)"}.get(one.kind, "f'#{len(one.bytes)}'")
		arms.append(f"""	if item.{keyed} == {one.tag}:
		cursor, said = Cursor(), ["{one.name}"]
		try:
			while True:
				one = view.fields_{way}_{one.name}(item{more})
				said.append({show})
				{'' if one.many else 'break'}
		except ConstraintError:
			said.append("!")
		except BoundsError:
			pass
		print(" ".join(said))""")
	return """import sys
from situ_runtime import BoundsError, ConstraintError, Cursor, Message
import unit
data = bytearray.fromhex(sys.argv[1])
view = unit.m.at(Message(data), 0, len(data))
for item in view.fields():
""" + "\n".join(arms) + "\n"


def _build(schema_text: str, reads: list[Reads], keyed: str,
		where: Path, root: str = "m") -> dict[str, list[str]]:
	"""One command per language that is here, each printing the items of a
	packet that is a `root`."""
	def named(driver: str) -> str:
		return (driver.replace("situ_m_", f"situ_{root}_")
		        .replace("situ::m", f"situ::{root}")
		        .replace("unit::M", f"unit::{root.title()}")
		        .replace("unit.m.", f"unit.{root}."))

	source = where / "unit.situ"
	source.write_text(schema_text, encoding="ascii")
	for target in ("c", "cpp", "rust", "python"):
		subprocess.run([sys.executable, "-m", "situc", "build", str(source),
		                "--target", target, "--out", str(where)], check=True,
		               cwd=ROOT, capture_output=True, timeout=120)
	said: dict[str, list[str]] = {}
	flags = ["-O1", "-Wall", "-Wextra", "-Werror", f"-I{ROOT}/runtime/c",
	         f"-I{ROOT}/runtime/cpp", f"-I{where}"]
	if shutil.which("gcc"):
		(where / "drive.c").write_text(named(_c_driver(reads, keyed)), encoding="ascii")
		subprocess.run(["gcc", "-std=c99", *flags, "-o", str(where / "drive_c"),
		                str(where / "drive.c"), str(where / "unit.c"),
		                *map(str, sorted((ROOT / "runtime/c").glob("situ.c")))],
		               check=True)
		said["c"] = [str(where / "drive_c")]
	if shutil.which("g++") and shutil.which("gcc"):
		(where / "drive.cpp").write_text(named(_cpp_driver(reads, keyed)),
		                                 encoding="ascii")
		subprocess.run(["gcc", "-c", *flags, "-o", str(where / "rt.o"),
		                str(ROOT / "runtime/c/situ.c")], check=True)
		subprocess.run(["g++", "-std=c++17", *flags, "-o",
		                str(where / "drive_cpp"), str(where / "drive.cpp"),
		                str(where / "rt.o")], check=True)
		said["cpp"] = [str(where / "drive_cpp")]
	if shutil.which("rustc"):
		shutil.copy(ROOT / "runtime/rust/situ_rt.rs", where)
		# A view keeps its bytes to itself: how many it was given is asked
		# from inside.
		with (where / "unit.rs").open("a", encoding="utf-8") as unit:
			for name in {one.kind for one in reads if not one.ctype}:
				struct = "".join(part.title() for part in name.split("_"))
				unit.write(f"impl {struct}<'_> {{ pub fn held(&self) -> usize"
				           " { self.bytes.len() } }\n")
		(where / "drive.rs").write_text(named(_rust_driver(reads, keyed)),
		                                encoding="ascii")
		subprocess.run(["rustc", "--edition=2021", "-Dwarnings", "-Adead_code",
		                "-Aunused_attributes",
		                "-o", str(where / "drive_rs"), str(where / "drive.rs")],
		               check=True)
		said["rust"] = [str(where / "drive_rs")]
	(where / "drive.py").write_text(named(_python_driver(reads, keyed)),
	                                encoding="ascii")
	said["python"] = [sys.executable, str(where / "drive.py")]
	return said


def _runs(command: list[str], packet: str) -> list[str]:
	done = subprocess.run(
		[*command, packet.replace(" ", "")], capture_output=True, text=True,
		timeout=60, check=True,
		env={"PYTHONPATH": str(ROOT / "runtime/python"), "PATH": "/usr/bin:/bin"})
	return done.stdout.splitlines()


def test_a_protobuf_message_is_read_as_protoc_wrote_it(tmp_path: Path) -> None:
	schema = proto.translate(proto.read(PROTO), "unit.proto")
	for name, command in _build(schema, MESSAGE, "field", tmp_path).items():
		said = _runs(command, ENCODED)
		assert [line.replace("k 0.5 2.0", "k 0.5 2") for line in said] \
			== [line.replace("k 0.5 2.0", "k 0.5 2") for line in SAID], name
		# A repeated number one to an item, which a reader takes too, and a
		# number whose item is of another wire, which is not one.
		assert _runs(command, "50 05  5d 0000003f") == ["j 5", "k 0.5"], name
		assert _runs(command, "0d 01000000") == ["a !"], name
		assert _runs(command, "59 0000003f00000040") == ["k !"], name


def test_a_value_is_held_to_its_type(tmp_path: Path) -> None:
	for name, command in _build(MADE, MADE_READS, "tag", tmp_path).items():
		assert _runs(command, "".join(one for one, _ in MADE_CASES)) \
			== [said for _, said in MADE_CASES], name


def test_a_message_holds_itself_or_a_field_of_its_own_name(
		tmp_path: Path) -> None:
	"""A value is no part of its region's layout, so nothing calls this
	recursion, and C++ still named a class before it was defined; and a
	field of its message's name was a constructor there."""
	schema = proto.translate(proto.read(
		"syntax = \"proto3\"; message node { int32 v = 1; repeated node kids"
		" = 2; other o = 3; } message other { node back = 1; int32 other = 2; }"),
		"unit.proto")
	reads = [Reads(1, "v", False, "whole", "int32_t"),
	         Reads(2, "kids", False, "node"), Reads(3, "o", False, "other")]
	for name, command in _build(schema, reads, "field", tmp_path,
	                            "node").items():
		# v: 1, kids { v: 2 }, kids { kids {} }, o { back {} other: 3 }
		assert _runs(command, "0801 12020802 12021200 1a040a001003") \
			== ["v 1", "kids #2", "kids #2", "o #4"], name


def test_a_type_that_leaves_the_reading_open_has_no_read() -> None:
	"""A `u32` in a value of any length is a run of them in one format and
	one shortened number in another, so a schema has to say which."""
	schema = parse_text(MADE, path="unit.situ")
	text   = c.generate(schema, resolve(schema, solve(schema)), "unit").header
	assert "fields_next_wide" in text
	assert "loose(" in text
	assert "value_loose" not in text and "next_loose" not in text


@pytest.mark.parametrize("name", ["fields_value_a", "fields_next_a"])
def test_a_known_name_does_not_land_on_a_read(name: str) -> None:
	text = ("target buffer;\nendian big;\nstruct m { tlv fields (tag_type = u8,"
	        " length_type = u8, known = { 1 : { name = a, type = u16,"
	        f" form = run }}, 2 : {{ name = {name} }} }}, unknown = skip); }}\n")
	with pytest.raises(SituError, match="a name generated for `fields`"):
		schema = parse_text(text, path="unit.situ")
		resolve(schema, solve(schema))
