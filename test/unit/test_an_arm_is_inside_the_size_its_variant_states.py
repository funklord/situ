"""An arm takes no more than the size its variant states (26.1573).

`variant body[size] switch (kind) { case 5: u32 wide; }` with a `size` of one
handed out `wide` from that byte and the three behind the variant, in every
reader, and `validate` had nothing to say: a struct arm was held to the window
(26.1466), a number or a run only to the frame. Found by PicoLisp, whose arm is
read in a message cut at the window and so had nothing there to read.

A counted run of records of one size was walked to the window's end and no
further, so one of two was taken (26.1916).
"""
from __future__ import annotations

from pathlib import Path

import pytest

import fourway
from every_schema import load_schema
from situc.layout import solve
from situc.resolve import resolve
from test_a_generated_inflate import _module, _situc
from test_walker_c import COMPILER, VERDICT, _build_driver, c_verdict, image_for, python_verdict

SCHEMA = """target buffer;
endian big;
enum tint : u16 { red = 1, blue = 2, default = pass, }
struct pair { u8 x; u8 y; }
struct file {
	u8 kind;
	u8 size;
	variant body[size] switch (kind) {
		case 1:  u32  wide;
		case 2:  u8   six[6];
		case 3:  u16  two[2];
		case 4:  tint named;
		case 5:  u8   few[kind];
		case 6:  u8   rest[remaining];
		case 7:  pair pair;
		case 8:  f32  real;
		case 9:  reserved u16 [must_be_zero];
		case 10: u16  pairs[remaining];
		case 11: pair both[2];
		case 14: pair some[kind & 3];
		default: error;
	}
	u8 tail[remaining];
}
"""

#: kind -> how many bytes that arm takes, None where it takes what there is.
TAKES = {1: 4, 2: 6, 3: 4, 4: 2, 5: 5, 6: None, 7: 2, 8: 4, 9: 2, 11: 4, 14: 4}


def _cases() -> "list[tuple[bytes, str]]":
	found = []
	for kind, takes in TAKES.items():
		for size in range(8):
			for behind in (0, 8):
				data = bytes([kind, size]) + bytes(size) + bytes(behind)
				found.append((data, "0" if takes is None or size >= takes
				              else "1"))
	return [*found, (bytes([10, 3, 0, 0, 0, 0]), "1"),
	        (bytes([10, 2, 0, 0, 0, 0]), "0"), (bytes([1, 4, 0, 0, 0]), "1")]


@pytest.mark.skipif(not fourway.COMPLETE or COMPILER is None,
                    reason="needs all four toolchains")
def test_six_readers_hold_an_arm_to_its_window(tmp_path: Path) -> None:
	path = tmp_path / "unit.situ"
	path.write_text(SCHEMA, encoding="ascii")
	parsed  = load_schema(path)
	shape   = list(resolve(parsed, solve(parsed)).structs).index("file")
	blob    = image_for(path)
	drive   = _build_driver(tmp_path, blob, VERDICT)
	command = fourway.build(tmp_path, path)
	for data, want in _cases():
		assert python_verdict(blob, data, shape) == want, data.hex()
		assert c_verdict(tmp_path, blob, data, shape, drive) == want, \
			data.hex()
		for one, argv in command.items():
			said = fourway.answers(argv, data, tmp_path) \
				.split("-- file\n")[1].split("\n-- ")[0].splitlines()
			assert f"validate {want}" in said, (one, data.hex())


def test_an_accessor_hands_out_nothing_past_it(tmp_path: Path) -> None:
	"""A caller who did not validate first is refused too."""
	path = tmp_path / "unit.situ"
	path.write_text(SCHEMA, encoding="ascii")
	_situc(tmp_path, "build", "--target", "python", str(path))
	module = _module(tmp_path / "unit.py")
	for kind, name in ((1, "wide"), (2, "six"), (4, "named"), (8, "real")):
		for size in range(8):
			data = bytearray(bytes([kind, size]) + bytes(16))
			view = module.file.at(module.Message(data), 0, len(data))
			if size >= (TAKES[kind] or 0):
				getattr(view, f"body_{name}")
			else:
				with pytest.raises(module.BoundsError):
					getattr(view, f"body_{name}")
