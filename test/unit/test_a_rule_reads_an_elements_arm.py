"""A rule's body reads a member of each element's own arm (26.1548).

`p.body.frame.x` where `body` is a variant of the element and `frame` the arm
its kind chooses. A comparison reading an arm that is not there is false, so
`p.kind != frame || ...` asks only the elements it is about.
"""
from __future__ import annotations

import zlib
from pathlib import Path
from typing import Any

import pytest

import fourway
from every_schema import ROOT, load_schema
from situc.layout import solve
from situc.resolve import resolve
from test_walker_c import COMPILER, c_verdict, image_for, python_verdict

HEAD = """target buffer;
endian big;
struct frame { u8 x; u8 width; }
struct big { u64 most; i8 least; }
struct chunk {
	u8 kind;
	u8 size;
	variant body[size] switch (kind) {
		case 1:  frame frame;
		case 2:  u8    wide;
		case 3:  big   big;
		default: u8    rest[remaining];
	}
}
struct file { u8 width; chunk chunks[remaining]; }
when """

#: name -> (the rule, (a message, what `file` says)...). Bytes: the width, then
#: chunks of a kind, a size and a body.
RULES: dict[str, tuple[Any, ...]] = {
	"all": ("""!all(c in file.chunks: c.kind != 1
	|| c.body.frame.x + c.body.frame.width <= file.width)""",
		("0a", "0"), ("0a 0102 0307 02 01 ff", "0"),
		("0a 0102 0308", "2"), ("0a 0201 ff 0102 0308", "2"),
		("0a 0102 0307 0102 ffff", "2"), ("ff 0102 ff01", "2")),
	# Without the kind asked: an absent arm is not inside anything.
	"unguarded": ("any(c in file.chunks: c.body.frame.x > 9)",
		("0a 0201 ff", "0"), ("0a 0102 0900", "0"), ("0a 0102 0a00", "2"),
		("0a 0900 0102 0a00", "2")),
	"denied": ("count(c in file.chunks: !(c.body.frame.x > 9)) == 2",
		("0a 0201 ff", "0"), ("0a 0201 ff 0102 0900", "2"),
		("0a 0102 0a00 0201 ff", "0")),
	"two_arms": ("""any(c in file.chunks: c.body.frame.x == 7
	|| c.body.big.least < 0)""",
		("0a 0102 0700", "2"), ("0a 0309 0000000000000000 00", "0"),
		("0a 0309 0000000000000000 80", "2")),
	"a_u64": ("any(c in file.chunks: c.body.big.most > 9223372036854775807)",
		("0a 0309 7fffffffffffffff 00", "0"),
		("0a 0309 8000000000000000 00", "2"), ("0a 0102 ffff", "0")),
	# And through the first element's, taken before the walk (26.1549).
	"a_u64_first": ("""any(c in file.chunks:
	file.chunks[0].body.big.most > 9223372036854775807)""",
		("0a 0309 7fffffffffffffff 00", "0"),
		("0a 0309 8000000000000000 00", "2"), ("0a 0102 ffff", "0")),
}


def _schema(tmp_path: Path, name: str) -> Path:
	path = tmp_path / "unit.situ"
	path.write_text(f'{HEAD}{RULES[name][0]}\n\trefuse rule "no";\n',
	                encoding="ascii")
	return path


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs all four toolchains")
@pytest.mark.parametrize("name", sorted(RULES))
def test_four_backends_ask_it(name: str, tmp_path: Path) -> None:
	command = fourway.build(tmp_path, _schema(tmp_path, name))
	for text, want in RULES[name][1:]:
		for one, argv in command.items():
			said = fourway.answers(argv, bytes.fromhex(text), tmp_path) \
				.split("-- file\n")[1].split("\n-- ")[0].splitlines()
			assert f"validate {want}" in said, (one, text)


@pytest.mark.skipif(COMPILER is None, reason="no C compiler")
@pytest.mark.parametrize("name", sorted(RULES))
def test_both_walkers_ask_it(name: str, tmp_path: Path) -> None:
	path = _schema(tmp_path, name)
	parsed = load_schema(path)
	shape = list(resolve(parsed, solve(parsed)).structs).index("file")
	blob = image_for(path)
	for text, want in RULES[name][1:]:
		data = bytes.fromhex(text)
		assert python_verdict(blob, data, shape) == want, text
		assert c_verdict(tmp_path, blob, data, shape) == want, text


def _chunk(kind: bytes, data: bytes) -> bytes:
	return (len(data).to_bytes(4, "big") + kind + data
	        + zlib.crc32(kind + data).to_bytes(4, "big"))


def _animation(x: int, y: int, width: int, height: int) -> bytes:
	def four(*values: int) -> bytes:
		return b"".join(one.to_bytes(4, "big") for one in values)
	return (b"\x89PNG\r\n\x1a\n"
	        + _chunk(b"IHDR", four(4, 3) + bytes([8, 0, 0, 0, 0]))
	        + _chunk(b"acTL", four(1, 0))
	        + _chunk(b"fcTL", four(0, width, height, x, y) + bytes(6))
	        + _chunk(b"IDAT", zlib.compress(bytes(15))) + _chunk(b"IEND", b""))


def test_an_animations_frame_lies_inside_the_image() -> None:
	path   = ROOT / "example" / "png" / "png.situ"
	parsed = load_schema(path)
	shape  = list(resolve(parsed, solve(parsed)).structs).index("png_file")
	blob   = image_for(path)
	for place, want in (((0, 0, 4, 3), "0"), ((1, 1, 3, 2), "0"),
	                    ((1, 0, 4, 3), "2"), ((0, 1, 4, 3), "2"),
	                    ((0, 0, 5, 3), "2"), ((0x7FFFFFFF, 0, 4, 3), "2")):
		assert python_verdict(blob, _animation(*place), shape) == want, place
