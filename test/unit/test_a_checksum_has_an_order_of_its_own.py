"""`checksum u8 crc[4] ... [endian = little]` in a packet that goes high byte
first (26.2061): SCTP's CRC-32C, PPP's FCS, InfiniBand's ICRC.

And a sum of three bytes, which is no integer of C's, C++'s or Rust's: each
read it by a function that does not exist.
"""

from __future__ import annotations

import binascii
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from situc.cli import analyse, main
from situc.diagnostics import SituError
from situc.dissector import generate
from situc.parser import parse, parse_text
from situc.layout import solve
from situc.resolve import resolve
from situc.wire import compare, render
from test_a_checksum_covers_the_message_before_it import _checksum_code
from test_dissector import LUA, read_back
from test_walker_c import image_for, shape_named
from walker import report
from walker.image import load

ROOT    = Path(__file__).resolve().parents[2]
RUNTIME = ROOT / "runtime"

HEAD = """target buffer;
endian big;
bit_order msb_first;
codec crc32 {
	kernel = polynomial(width = 32, poly = 0x04C11DB7, init = 0xFFFFFFFF,
	                    xorout = 0xFFFFFFFF, reflect);
}
impl crc32 derived;
codec crc24 { kernel = polynomial(width = 24, poly = 0x864CFB, init = 0xB704CE); }
impl crc24 derived;
"""

BODY = "struct %s { authenticated w { u16 n; u8 z[3]; }" \
	" checksum u8 c[%d] covers(w) is %s%s; }\n"

#: The structs, each with the bytes its sum takes and their order.
STRUCTS: dict[str, tuple[int, str]] = {
	"four_little": (4, "little"), "four_big": (4, "big"),
	"three_little": (3, "little"), "three_big": (3, "big"),
}

SCHEMA = HEAD + "".join(BODY % (
	name, width, "crc32" if width == 4 else "crc24",
	" [endian = little]" if order == "little" else "")
	for name, (width, order) in STRUCTS.items())

SUMMED = b"\x12\x34abc"


def crc24(data: bytes) -> int:
	"""RFC 4880 section 6.1."""
	crc = 0xB704CE
	for byte in data:
		crc ^= byte << 16
		for _ in range(8):
			crc <<= 1
			if crc & 0x1000000:
				crc ^= 0x1864CFB
	return crc


def wanted(name: str) -> int:
	return binascii.crc32(SUMMED) if STRUCTS[name][0] == 4 else crc24(SUMMED)


def messages(name: str) -> tuple[bytes, bytes]:
	"""The right one, and the one whose sum goes the other way round."""
	width, order = STRUCTS[name]
	said = wanted(name).to_bytes(width, "big")
	good = said if order == "big" else said[::-1]
	return SUMMED + good, SUMMED + good[::-1]


#: What a program in any of the four says: the sum, and the verdicts.
ANSWERS = [f"{name} {wanted(name)} ok {wanted(name)} bad" for name in STRUCTS]


def built(tmp_path: Path, target: str) -> Path:
	schema = tmp_path / "sums.situ"
	schema.write_text(SCHEMA, encoding="ascii")
	out = tmp_path / target
	assert main(["build", str(schema), "--target", target,
	             "--out", str(out)]) == 0
	return out


def rows(mark: str = "") -> str:
	return ",\n".join("{" + ", ".join(str(one) for one in data) + "}"
	                  for name in STRUCTS for data in messages(name))


def test_the_sums_are_published_ones() -> None:
	assert crc24(b"123456789") == 0x21CF02
	assert binascii.crc32(b"123456789") == 0xCBF43926


@pytest.mark.skipif(shutil.which("gcc") is None, reason="no C compiler")
def test_c_reads_it(tmp_path: Path) -> None:
	out = built(tmp_path, "c")
	assert main(["gen-derived", str(tmp_path / "sums.situ"), "--target", "c",
	             "--out", str(out)]) == 0
	(out / "main.c").write_text("""#include <stdio.h>
#include "sums.h"
static uint8_t held[][9] = {
%s
};
int main(void)
{
	unsigned at = 0u, turn;
%s	return 0;
}
""" % (rows(), "".join(f"""	printf("{name}");
	for (turn = 0u; turn < 2u; turn++, at++) {{
		situ_msg_t msg;
		situ_view_t view;
		uint32_t sum = 0u;
		situ_err_t said;
		situ_msg_init(&msg, held[at], {5 + width}u);
		if (situ_{name}_view(&msg, 0u, &view) != SITU_OK
				|| situ_{name}_c_compute(view, &sum) != SITU_OK) {{
			return 1;
		}}
		said = situ_{name}_c_check(view);
		printf(" %lu %s", (unsigned long)sum, said == SITU_OK ? "ok"
		       : said == {_checksum_code()} ? "bad" : "other");
	}}
	printf("\\n");
""" for name, (width, _) in STRUCTS.items())), encoding="ascii")
	made = subprocess.run(
		["gcc", "-std=c99", "-Os", "-Wall", "-Wextra", "-Werror",
		 f"-I{RUNTIME / 'c'}", f"-I{out}", str(out / "main.c"),
		 str(out / "sums.c"), str(out / "sums_derived.c"),
		 str(RUNTIME / "c" / "situ.c"), "-o", str(out / "r")],
		capture_output=True, text=True)
	assert made.returncode == 0, made.stderr
	ran = subprocess.run([str(out / "r")], capture_output=True, text=True)
	assert ran.stdout.splitlines() == ANSWERS


@pytest.mark.skipif(shutil.which("g++") is None, reason="no C++ compiler")
def test_cpp_reads_it(tmp_path: Path) -> None:
	side = built(tmp_path, "c")
	out  = built(tmp_path, "cpp")
	assert main(["gen-derived", str(tmp_path / "sums.situ"), "--target", "c",
	             "--out", str(side)]) == 0
	made = subprocess.run(
		["gcc", "-std=c99", "-Os", f"-I{RUNTIME / 'c'}", f"-I{side}", "-c",
		 str(side / "sums_derived.c"), "-o", str(side / "sums_derived.o")],
		capture_output=True, text=True)
	assert made.returncode == 0, made.stderr
	(out / "main.cpp").write_text("""#include <cstdio>
#include "sums.hpp"
static std::uint8_t held[][9] = {
%s
};
int main()
{
	unsigned at = 0;
%s	return 0;
}
""" % (rows(), "".join(f"""	std::printf("{name}");
	for (unsigned turn = 0; turn < 2; turn++, at++) {{
		situ_msg_t msg;
		situ_view_t raw;
		std::uint32_t sum = 0;
		situ_msg_init(&msg, held[at], {5 + width});
		if (situ_view_at(&msg, 0, {5 + width}, &raw) != SITU_OK) return 1;
		const ::situ::{name} view(raw);
		if (view.c_compute(sum) != ::situ::rt::err::ok) return 1;
		const auto said = view.c_check();
		std::printf(" %lu %s", static_cast<unsigned long>(sum),
		            said == ::situ::rt::err::ok ? "ok"
		            : static_cast<int>(said) == {_checksum_code()} ? "bad" : "other");
	}}
	std::printf("\\n");
""" for name, (width, _) in STRUCTS.items())), encoding="ascii")
	made = subprocess.run(
		["g++", "-std=c++17", "-Os", "-Wall", "-Wextra", "-Werror",
		 f"-I{RUNTIME / 'c'}", f"-I{RUNTIME / 'cpp'}", f"-I{out}",
		 str(out / "main.cpp"), str(RUNTIME / "c" / "situ.c"),
		 str(side / "sums_derived.o"), "-o", str(out / "r")],
		capture_output=True, text=True)
	assert made.returncode == 0, made.stderr
	ran = subprocess.run([str(out / "r")], capture_output=True, text=True)
	assert ran.stdout.splitlines() == ANSWERS


@pytest.mark.skipif(shutil.which("rustc") is None, reason="no Rust compiler")
def test_rust_reads_it(tmp_path: Path) -> None:
	out = built(tmp_path, "rust")
	shutil.copy(RUNTIME / "rust" / "situ_rt.rs", out / "situ_rt.rs")
	(out / "main.rs").write_text("""mod situ_rt;
#[allow(dead_code)]
mod sums;
fn said(r: Result<(), situ_rt::Error>) -> &'static str {
	match r {
		Ok(()) => "ok",
		Err(situ_rt::Error::Checksum) => "bad",
		Err(_) => "other",
	}
}
fn main() {
%s}
""" % "".join(f"""	print!("{name}");
	for buf in [{', '.join(f'vec!{list(data)}' for data in messages(name))}] {{
		let view = sums::{name.title().replace('_', '')}::new(&buf).unwrap();
		print!(" {{}} {{}}", view.c_compute().unwrap(), said(view.c_check()));
	}}
	println!();
""" for name in STRUCTS), encoding="ascii")
	made = subprocess.run(
		["rustc", "--edition", "2021", "-O", "-o", str(out / "r"),
		 str(out / "main.rs")], capture_output=True, text=True)
	assert made.returncode == 0, made.stderr
	ran = subprocess.run([str(out / "r")], capture_output=True, text=True)
	assert ran.stdout.splitlines() == ANSWERS


def test_python_reads_it(tmp_path: Path) -> None:
	out = built(tmp_path, "python")
	shutil.copy(RUNTIME / "python" / "situ_runtime.py", out)
	(out / "main.py").write_text(f"""import situ_runtime as rt
import sums
for name, pair in {[(name, messages(name)) for name in STRUCTS]!r}:
	line = [name]
	for data in pair:
		view = getattr(sums, name).at(rt.Message(bytearray(data)))
		try:
			view.c_check()
			said = "ok"
		except rt.ChecksumError:
			said = "bad"
		line += [str(view.c_compute()), said]
	print(" ".join(line))
""", encoding="ascii")
	ran = subprocess.run([sys.executable, str(out / "main.py")],
	                     capture_output=True, text=True, cwd=out)
	assert ran.stdout.splitlines() == ANSWERS, ran.stderr


def test_an_image_carries_it(tmp_path: Path) -> None:
	"""A walker gives the sum and no verdict, so what is stored is its
	caller's to compare, in the order the image states."""
	path = tmp_path / "sums.situ"
	path.write_text(SCHEMA, encoding="ascii")
	image = load(image_for(path))
	for name, (_, order) in STRUCTS.items():
		shape = shape_named(path, name)
		held  = [image.tags[at].endian
		         for at in image.members(image.structs[shape])
		         if image.placements[at].is_tag]
		assert held == [2 if order == "little" else 1]
		told = "\n".join(report.listing_of(image, messages(name)[0], shape))
		assert f".sum {wanted(name)}" in told, told


@pytest.mark.skipif(LUA is None, reason="no Lua interpreter")
@pytest.mark.parametrize("name", STRUCTS)
def test_the_dissector_says_so(name: str, tmp_path: Path) -> None:
	path = tmp_path / "sums.situ"
	path.write_text(SCHEMA, encoding="ascii")
	source, resolved, _ = analyse(path)
	lua = tmp_path / "sums.lua"
	lua.write_text(generate(parse(source), resolved, "sums"), encoding="ascii")
	said = []
	for data in messages(name):
		_, lines = read_back(lua, name, data)
		said += [text for field, _, _, text in lines
		         if field.endswith(".status")]
	digits = STRUCTS[name][0] * 2
	assert said == ["Good", f"Bad, should be 0x{wanted(name):0{digits}x}"]


def test_the_wire_says_so() -> None:
	"""Two peers that differ in this alone take none of each other's sums."""
	def signed(text: str) -> str:
		schema = parse_text(HEAD + text, path="s.situ")
		return render(schema, resolve(schema, solve(schema)), "s.situ")
	plain = signed(BODY % ("s", 4, "crc32", ""))
	own   = signed(BODY % ("s", 4, "crc32", " [endian = little]"))
	assert "codec=crc32 sum-order=little" in own
	assert "sum-order" not in plain
	assert compare(plain, own).breaking and compare(own, plain).breaking
	assert not compare(own, own).findings


@pytest.mark.parametrize(("body", "said"), [
	("checksum u8 c[4] covers(w) [endian = little];", "means nothing here"),
	("tag u8 c[16] covers(w) [endian = little];", "means nothing here"),
])
def test_bytes_nobody_computes_have_none(body: str, said: str) -> None:
	with pytest.raises(SituError, match=said):
		parse_text(HEAD + "struct s { authenticated w { u16 n; } " + body
		           + " }\n", path="s.situ")
