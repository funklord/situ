"""What C's builder writes, the other three write (26.1530).

A checksum narrower than a byte, a run of varints, a varint counting one, and
reserved bytes the caller states were C's alone: USB's token, QUIC's and
WASM's runs and radiotap's present word had a builder in one language.
`test_the_four_builders_agree` holds the four to each other; this holds them to
bytes known from outside, and to there being no such gap left in the corpus.
"""
from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from typing import Any

import pytest

import fourway
import test_the_four_builders_agree as four
from every_schema import ROOT, load_schema
from situc.cli import main
from situc.codegen import plain_build
from situc.layout import solve
from situc.resolve import resolve


def _builders(schema: str | Path, tmp_path: Path) -> Any:
	stem = schema if isinstance(schema, str) else schema.stem
	path = (ROOT / "example" / stem / f"{stem}.situ"
	        if isinstance(schema, str) else schema)
	assert main(["build", str(path),
	             "--target", "python", "--layer", "edit", "--out",
	             str(tmp_path)]) == 0
	for where in (ROOT / "runtime" / "python", tmp_path):
		sys.path.insert(0, str(where))
	try:
		spec = importlib.util.spec_from_file_location(
			f"{stem}_build", tmp_path / f"{stem}_build.py")
		assert spec is not None and spec.loader is not None
		module = importlib.util.module_from_spec(spec)
		spec.loader.exec_module(module)
		return module
	finally:
		sys.path.remove(str(tmp_path))


def test_a_usb_token_s_five_bits_are_computed(tmp_path: Path) -> None:
	"""SETUP to address 0 is 2D 00 10 on any bus analyser, and IN to address
	1, endpoint 1 is 69 81 58: the CRC5 lies in the last byte's high bits."""
	usb = _builders("usb", tmp_path)
	for pid, address, endpoint, wire in ((0x2D, 0, 0, "2d0010"),
	                                     (0x69, 1, 1, "698158")):
		out = bytearray(8)
		assert out[:usb.build_token(out, pid, address, endpoint)].hex() == wire


def test_an_opaque_member_is_written_as_its_bytes(tmp_path: Path) -> None:
	"""By no language until 26.2108: one a field counts, one of a stated
	length, and one to the end."""
	schema = tmp_path / "held.situ"
	schema.write_text("target buffer;\nendian big;\nstruct s { u8 n; "
	                  "opaque a[n]; opaque b[2]; opaque c[remaining]; }\n",
	                  encoding="ascii")
	held = _builders(schema, tmp_path)
	out  = bytearray(16)
	size = held.build_s(out, b"xyz", b"\1\2", b"end")
	assert out[:size] == b"\3xyz\1\2end"


def test_a_run_of_varints_is_as_wide_as_its_values(tmp_path: Path) -> None:
	"""RFC 9000's own examples (A.1), and LEB128's 624485 from the WASM
	specification's neighbourhood, behind the count the run gives."""
	quic = _builders("quic", tmp_path)
	out  = bytearray(64)
	size = quic.build_http3_settings(out, [37, 15293, 494878333])
	assert out[:size].hex() == "25" "7bbd" "9d7f3e7d"
	wasm = _builders("wasm", tmp_path)
	size = wasm.build_function_section(out, [0, 1, 300, 624485])
	assert out[:size].hex() == "04" "00" "01" "ac02" "e58e26"


def test_an_arm_holds_a_run_of_wider_elements(tmp_path: Path) -> None:
	"""TIFF's two shorts where a value of four bytes would be, in the order
	the file's first bytes chose: BitsPerSample of 8 and 16, as an Intel and
	a Motorola writer put it (TIFF 6.0, section 2)."""
	tiff = _builders("tiff", tmp_path)
	out  = bytearray(16)
	for order, wire in ((0x4949, "020103000200000008001000"),
	                    (0x4D4D, "010200030000000200080010")):
		# 0, the TIFF header's start, which a builder does not read.
		size = tiff.build_ifd_entry_shorts(out, 0, order, 0x0102, 2, [8, 16])
		assert out[:size].hex() == wire


ARMS = """target buffer;
endian big;
struct word { u8 n; u8 v[n]; }
struct s { peek u8 kind; variant b switch (kind) {
	case 'a': u8 text[] until ";";
	case 2:   word w;
	default:  u8 rest[remaining]; } }
struct rows { u8 size; u8 kind; variant b[size] switch (kind) {
	case 1:   word many[remaining];
	default:  u8 raw[remaining]; } }
struct wides { u8 kind; variant b switch (kind) {
	case 1:   u16 pair[2];
	case 2:   i32 one[1];
	default:  error; } u8 tail; }
"""


def test_an_arm_is_built_as_itself_and_whole(tmp_path: Path) -> None:
	"""Openmlx4's `fields[remaining]` in a sized body had its count written
	where the size in bytes goes, so C's builder of it never succeeded; and an
	arm chosen by a byte peeked at, where it was no struct, was not held to
	that byte, so bytes of another arm came out as that one (26.1531)."""
	schema = tmp_path / "arms.situ"
	schema.write_text(ARMS, encoding="ascii")
	build = _builders(schema, tmp_path)
	runtime = sys.modules["situ_runtime"]
	for name, given, wire in (
			("s_text", (b"abc",), "6162633b"),
			("s_text", (b"xbc",), None), ("s_text", (b"\2\0",), None),
			("s_rest", (b"zz",), "7a7a"), ("s_rest", (b"abc",), None),
			("s_w", (b"\2hi",), "026869"),
			("rows_many", (b"\1a\2bc",), "05010161026263"),
			("rows_many", (b"",), "0001"), ("rows_many", (b"\5a",), None),
			("wides_pair", ([1, 2], 7), "010001000207"),
			("wides_one", ([-2], 7), "02fffffffe07")):
		out = bytearray(32)
		try:
			size = getattr(build, f"build_{name}")(out, *given)
			assert out[:size].hex() == wire, (name, given)
		except runtime.SituError:
			assert wire is None, (name, given)


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs all four toolchains")
def test_the_four_build_those_arms_alike(tmp_path: Path) -> None:
	schema = tmp_path / "arms.situ"
	schema.write_text(ARMS, encoding="ascii")
	four.test_four_builders_write_one_message(schema, tmp_path)


@pytest.mark.parametrize("language", ["C++", "Rust", "Python"])
def test_no_part_is_c_s_alone(language: str) -> None:
	found = []
	for schema in sorted((ROOT / "example").glob("*/*.situ")):
		parsed   = load_schema(schema)
		resolved = resolve(parsed, solve(parsed))
		shape    = plain_build.shape(parsed, resolved)
		alone    = [name for name, why
		            in plain_build.declined(resolved, shape, "C")
		            if "does not write yet" in why]
		found += [(schema.stem, name, why) for name, why in
		          plain_build.declined(resolved, shape, language)
		          if "does not write yet" in why and name not in alone]
	assert found == []
