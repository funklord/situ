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

from every_schema import ROOT, load_schema
from situc.cli import main
from situc.codegen import plain_build
from situc.layout import solve
from situc.resolve import resolve


def _builders(stem: str, tmp_path: Path) -> Any:
	assert main(["build", str(ROOT / "example" / stem / f"{stem}.situ"),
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


@pytest.mark.parametrize("language", ["C++", "Rust", "Python"])
def test_no_part_is_c_s_alone(language: str) -> None:
	found = []
	for schema in sorted((ROOT / "example").glob("*/*.situ")):
		parsed   = load_schema(schema)
		resolved = resolve(parsed, solve(parsed))
		found += [(schema.stem, name, why) for name, why in
		          plain_build.declined(resolved, plain_build.shape(
		              parsed, resolved), language)
		          if "does not write yet" in why]
	assert found == []
