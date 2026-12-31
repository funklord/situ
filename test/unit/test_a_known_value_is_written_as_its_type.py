"""A `known` item written from its value, the other way round of the typed
read (26.1959).

Four programs, one per language, each write the same values and print the
items: held to what `protoc --encode` writes of the same message, and for a
region protobuf has no word for to bytes worked out by hand.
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
enum color { RED = 0; BLUE = 2; MINUS = -1; }
message m {
	int32 a = 1; sint32 b = 2; float c = 3; double d = 4; fixed32 e = 5;
	sfixed64 f = 6; color h = 8; repeated int32 j = 10; repeated float k = 11;
	bool q = 16; repeated sint64 r = 17; uint64 s = 18; repeated fixed64 t = 19;
}
"""

MADE = """target buffer;
endian big;
varint_type vlq { encoding = be128; max_bits = 28; minimal; }
varint_type small { encoding = leb128; max_bits = 14; }
varint_type sleb { encoding = sleb128; max_bits = 64; }
varint_type quic_int { encoding = quic; max_bits = 62; }
varint_type rune { encoding = utf8; max_bits = 21; }
enum shade : u16 { dark = 1, light = 700, default = pass, }
struct pair { u8 a; u16 b; }
struct m {
	tlv fields (
		tag_type = u8, length_type = u8,
		known = {
			1 : { name = short,  type = u32, form = number },
			2 : { name = tone,   type = shade, form = number },
			4 : { name = pairs,  type = pair },
			6 : { name = deltas, type = vlq },
			7 : { name = reals,  type = f64, form = run },
			9 : { name = signed, type = i32, form = number },
			10 : { name = tones, type = shade, form = run },
			11 : { name = few,   type = small },
			12 : { name = words, type = i16, form = run },
			13 : { name = signs, type = sleb },
			14 : { name = quads, type = quic_int },
			15 : { name = runes, type = rune },
		},
		duplicate_tags = allowed,
		unknown = skip
	);
}
"""


@dataclass(frozen=True)
class Writes:
	"""One call: the `known` name, its values in each language's own words,
	and the item it makes, `bounds` or `constraint`."""

	name: str
	#: The C type; `enum:NAME` for an enum.
	ctype: str
	values: tuple[int | float | str, ...]
	many: bool
	item: str
	#: The buffer it goes in, where the language takes one.
	cap: int = 256


#: What C++ hands an enum in: its number, as a member's setter takes it.
ENUM_NUMBER = {"color": "std::int32_t", "shade": "std::uint16_t"}

#: The bytes are `protoc --encode=m`'s, a field at a time.
MESSAGE = [
	Writes("a", "int32_t", (-1,), False, "08ffffffffffffffffff01"),
	Writes("a", "int32_t", (300,), False, "08ac02"),
	Writes("b", "int64_t", (-2,), False, "1003"),
	Writes("c", "float", (1.5,), False, "1d0000c03f"),
	Writes("d", "double", (-0.25,), False, "21000000000000d0bf"),
	Writes("e", "uint32_t", (4000000000,), False, "2d00286bee"),
	Writes("f", "int64_t", (-5,), False, "31fbffffffffffffff"),
	Writes("h", "enum:color", ("BLUE",), False, "4002"),
	Writes("h", "enum:color", ("MINUS",), False, "40ffffffffffffffffff01"),
	Writes("k", "float", (0.5, 2.0), True, "5a080000003f00000040"),
	Writes("k", "float", (), True, "5a00"),
	Writes("r", "int64_t", (-1, 64), True, "8a0103018001"),
	Writes("s", "uint64_t", ((1 << 64) - 1,), False,
	       "9001ffffffffffffffffff01"),
	Writes("t", "uint64_t", (1,), True, "9a01080100000000000000"),
	# One byte short of each, and of the tag alone.
	Writes("a", "int32_t", (300,), False, "bounds", 2),
	Writes("k", "float", (0.5, 2.0), True, "bounds", 9),
	Writes("r", "int64_t", (-1, 64), True, "bounds", 5),
	Writes("r", "int64_t", (-1, 64), True, "bounds", 1),
	Writes("t", "uint64_t", (1,), True, "bounds", 0),
]

MADE_WRITES = [
	Writes("short", "uint32_t", (0,), False, "0100"),
	Writes("short", "uint32_t", (255,), False, "0101ff"),
	Writes("short", "uint32_t", (256,), False, "01020100"),
	Writes("short", "uint32_t", (0xffffffff,), False, "0104ffffffff"),
	Writes("tone", "enum:shade", ("light",), False, "020202bc"),
	Writes("tone", "enum:shade", ("dark",), False, "020101"),
	Writes("deltas", "uint64_t", (5, 128, 127), True, "06040581007f"),
	Writes("deltas", "uint64_t", ((1 << 28) - 1,), True, "0604ffffff7f"),
	Writes("deltas", "uint64_t", (5, 1 << 28), True, "constraint"),
	Writes("reals", "double", (1.5,), True, "07083ff8000000000000"),
	Writes("tones", "enum:shade", ("dark", "light"), True, "0a04000102bc"),
	Writes("few", "uint64_t", (1, (1 << 14) - 1), True, "0b0301ff7f"),
	Writes("few", "uint64_t", (1 << 14,), True, "constraint"),
	Writes("words", "int16_t", (-2, 258), True, "0c04fffe0102"),
	Writes("signs", "int64_t", (-2, 64, -(1 << 62)), True,
	       "0d0c7ec000808080808080808040"),
	Writes("quads", "uint64_t", (37, 15293, 1 << 40), True,
	       "0e0b257bbdc000010000000000"),
	Writes("quads", "uint64_t", (1 << 62,), True, "constraint"),
	Writes("runes", "uint64_t", (0x41, 0xe9, 0x20ac), True, "0f0641c3a9e282ac"),
	Writes("runes", "uint64_t", (1 << 21,), True, "constraint"),
	# 128 of two bytes is one more than a length of eight bits says.
	Writes("words", "int16_t", (0,) * 128, True, "constraint", 600),
]


def _c_value(one: Writes, value: int | float | str) -> str:
	if isinstance(value, str):
		return f"SITU_{one.ctype[5:].upper()}_{value.upper()}"
	if one.ctype.startswith("uint"):
		return f"{value}ull"
	return f"{value}f" if one.ctype == "float" else str(value)


def _c_driver(writes: list[Writes], cpp: bool) -> str:
	ok    = "situ::rt::err::ok" if cpp else "SITU_OK"
	short = "situ::rt::err::bounds" if cpp else "SITU_ERR_BOUNDS"
	calls = []
	for one in writes:
		kind = (one.ctype if not one.ctype.startswith("enum:") else
		        ENUM_NUMBER[one.ctype[5:]] if cpp else f"situ_{one.ctype[5:]}_t")
		def said(value: int | float | str, one: Writes = one) -> str:
			if cpp and isinstance(value, str):
				return (f"static_cast<{ENUM_NUMBER[one.ctype[5:]]}>("
				        f"situ::{one.ctype[5:]}::{value})")
			return _c_value(one, value)
		held = ", ".join(said(value) for value in one.values) or "{}" * cpp or "0"
		call = (f"situ::m::fields_put_{one.name}" if cpp
		        else f"situ_m_fields_put_{one.name}")
		out  = "n" if cpp else "&n"
		args = f"values, {len(one.values)}u" if one.many else "values[0]"
		calls.append(f"""	{{
		static const {kind} values[] = {{ {held} }};
		err = {call}(out, {one.cap}u, {args}, {out});
		show(err, n);
	}}""")
	err = "situ::rt::err" if cpp else "situ_err_t"
	return f"""#include <stdio.h>
#include "unit.{'hpp' if cpp else 'h'}"
static uint8_t out[1024];
static void show({err} err, uint32_t n)
{{
	if (err != {ok}) {{
		printf("%s%s\\n", err == {short} ? "bounds" : "constraint",
		       n == 0u ? "" : " and a length");
		return;
	}}
	for (uint32_t i = 0u; i < n; i++) {{ printf("%02x", out[i]); }}
	printf("\\n");
}}
int main(void)
{{
	uint32_t n = 77u;
	{err} err;
""" + "\n".join(calls) + "\n\treturn 0;\n}\n"


def _rust_driver(writes: list[Writes]) -> str:
	calls = []
	for one in writes:
		def said(value: int | float | str, one: Writes = one) -> str:
			if isinstance(value, str):
				return f"unit::{one.ctype[5:].title()}::{value.title()}"
			return repr(value)
		held = ", ".join(said(value) for value in one.values)
		args = f"&[{held}]" if one.many else held
		calls.append(f"\tlet done = unit::M::fields_put_{one.name}("
		             f"&mut out[..{one.cap}], {args});\n\tshow(done, &out);")
	return """#[path = "situ_rt.rs"] mod situ_rt;
#[path = "unit.rs"] mod unit;
fn show(done: situ_rt::Result<usize>, out: &[u8]) {
	match done {
		Ok(n) => println!("{}", out[..n].iter()
			.map(|b| format!("{b:02x}")).collect::<String>()),
		Err(situ_rt::Error::Bounds) => println!("bounds"),
		Err(_) => println!("constraint"),
	}
}
fn main() {
	let mut out = [0u8; 1024];
""" + "\n".join(calls) + "\n}\n"


def _python_driver(writes: list[Writes]) -> str:
	calls = []
	for one in writes:
		def said(value: int | float | str, one: Writes = one) -> str:
			return (f"unit.{one.ctype[5:]}.{value}" if isinstance(value, str)
			        else repr(value))
		held = ", ".join(said(value) for value in one.values)
		calls.append(f"show(unit.m.fields_put_{one.name}, "
		             + (f"[{held}])" if one.many else f"{held})"))
	return """from situ_runtime import ConstraintError
import unit
def show(put, held):
	try:
		print(put(held).hex())
	except ConstraintError:
		print("constraint")
""" + "\n".join(calls) + "\n"


def _said(schema_text: str, writes: list[Writes],
		where: Path) -> dict[str, list[str]]:
	source = where / "unit.situ"
	source.write_text(schema_text, encoding="ascii")
	for target in ("c", "cpp", "rust", "python"):
		subprocess.run([sys.executable, "-m", "situc", "build", str(source),
		                "--target", target, "--out", str(where)], check=True,
		               cwd=ROOT, capture_output=True, timeout=120)
	run: dict[str, list[str]] = {}
	flags = ["-O1", "-Wall", "-Wextra", "-Werror", "-Wconversion",
	         "-fsanitize=address,undefined", "-fno-sanitize-recover",
	         f"-I{ROOT}/runtime/c", f"-I{ROOT}/runtime/cpp", f"-I{where}"]
	if shutil.which("gcc"):
		(where / "drive.c").write_text(_c_driver(writes, False),
		                               encoding="ascii")
		subprocess.run(["gcc", "-std=c99", *flags, "-o", str(where / "drive_c"),
		                str(where / "drive.c"), str(where / "unit.c"),
		                str(ROOT / "runtime/c/situ.c")], check=True)
		run["c"] = [str(where / "drive_c")]
	if shutil.which("g++") and shutil.which("gcc"):
		(where / "drive.cpp").write_text(_c_driver(writes, True),
		                                 encoding="ascii")
		subprocess.run(["gcc", "-c", *flags, "-o", str(where / "rt.o"),
		                str(ROOT / "runtime/c/situ.c")], check=True)
		subprocess.run(["g++", "-std=c++17", *flags, "-o",
		                str(where / "drive_cpp"), str(where / "drive.cpp"),
		                str(where / "rt.o")], check=True)
		run["cpp"] = [str(where / "drive_cpp")]
	if shutil.which("rustc"):
		shutil.copy(ROOT / "runtime/rust/situ_rt.rs", where)
		(where / "drive.rs").write_text(_rust_driver(writes), encoding="ascii")
		subprocess.run(["rustc", "--edition=2021", "-Dwarnings", "-Adead_code",
		                "-Aunused_attributes", "-Aunused_parens",
		                "-o", str(where / "drive_rs"), str(where / "drive.rs")],
		               check=True)
		run["rust"] = [str(where / "drive_rs")]
	(where / "drive.py").write_text(_python_driver(writes), encoding="ascii")
	run["python"] = [sys.executable, str(where / "drive.py")]
	return {name: subprocess.run(
		command, capture_output=True, text=True, timeout=60, check=True,
		env={"PYTHONPATH": str(ROOT / "runtime/python"),
		     "PATH": "/usr/bin:/bin"}).stdout.splitlines()
		for name, command in run.items()}


@pytest.mark.parametrize("which", ["protobuf", "made"])
def test_every_language_writes_the_same_item(which: str,
		tmp_path: Path) -> None:
	text, writes = ((MADE, MADE_WRITES) if which == "made" else
	                (proto.translate(proto.read(PROTO), "unit.proto"), MESSAGE))
	for name, said in _said(text, writes, tmp_path).items():
		wanted = [(one.name, one.item) for one in writes]
		got    = list(zip((one.name for one in writes), said, strict=True))
		if name == "python":
			# It hands the item back, and so has no buffer to be short.
			keep   = [one.item != "bounds" for one in writes]
			wanted = [one for one, kept in zip(wanted, keep) if kept]
			got    = [one for one, kept in zip(got, keep) if kept]
		assert got == wanted, name


@pytest.mark.skipif(shutil.which("protoc") is None, reason="needs protoc")
def test_the_items_are_protocs(tmp_path: Path) -> None:
	(tmp_path / "unit.proto").write_text(PROTO, encoding="ascii")
	for one in MESSAGE:
		if one.item == "bounds" or not one.values:
			continue
		text = " ".join(f"{one.name}: {value}" for value in one.values)
		done = subprocess.run(
			["protoc", f"-I{tmp_path}", "--encode=m", "unit.proto"],
			input=text.encode(), capture_output=True, check=True)
		assert done.stdout.hex() == one.item, text


def test_what_has_no_one_spelling_is_left_to_the_bytes() -> None:
	schema = parse_text(MADE, path="unit.situ")
	text   = c.generate(schema, resolve(schema, solve(schema)), "unit").header
	assert "fields_put_short(" in text
	# A struct is bytes already; a signed number's shortest form is the
	# format's to say.
	for name in ("pairs", "signed"):
		assert f"fields_write_{name}(" in text
		assert f"fields_put_{name}(" not in text


def test_a_known_name_does_not_land_on_a_put() -> None:
	text = ("target buffer;\nendian big;\nstruct m { tlv fields (tag_type = u8,"
	        " length_type = u8, known = { 1 : { name = a, type = u16,"
	        " form = run }, 2 : { name = fields_put_a } }, unknown = skip); }\n")
	with pytest.raises(SituError, match="a name generated for `fields`"):
		schema = parse_text(text, path="unit.situ")
		resolve(schema, solve(schema))
