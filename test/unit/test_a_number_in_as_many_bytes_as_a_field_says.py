"""`number u32 offset[size];`: one integer in `size` bytes (26.1983).

CFF states its offsets in `offSize` bytes, DER an INTEGER in its length's, and
a CoAP option its number in as few as hold it. A width of the schema's own is
`u24`; one the message states had no spelling, and the reader added the bytes
up. Every verdict and value here is worked by hand, and eight readers are
asked for them.
"""
from __future__ import annotations

import random
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "test" / "unit"))

import pytest							# noqa: E402

import fourway							# noqa: E402
from situc.cli import analyse					# noqa: E402
from situc.diagnostics import SituError			# noqa: E402
from situc.unparse import unparse				# noqa: E402
from situc.parser import parse_text				# noqa: E402
from test_dissector import LUA, compare			# noqa: E402
from test_drawn_schemas_are_read_alike import _read_alike	# noqa: E402
from test_the_four_builders_agree import (			# noqa: E402
	test_four_builders_write_one_message as build_alike)
from test_the_picolisp_reader_agrees_with_python import (	# noqa: E402
	PIL, _verdicts_as_python)

HEAD = "target buffer;\nendian big;\n"

#: What each type and set of attributes reads of some bytes: a value, or None
#: where `validate` refuses them.
READS: dict[tuple[str, str], dict[str, int | None]] = {
	("u16", ""): {"": 0, "07": 7, "0102": 258, "000102": 258, "ffff": 65535,
	              "010000": None, "0000000000000000000001": 1,
	              "0100000000000000000000": None},
	("u16", "endian = little"): {"0201": 258, "02010000": 258, "000001": None},
	("u32", "minimal"): {"": 0, "00": None, "07": 7, "0007": None,
	                     "ffffffff": 2 ** 32 - 1},
	("u64", ""): {"ff" * 8: 2 ** 64 - 1, "00" + "ff" * 8: 2 ** 64 - 1,
	              "01" + "00" * 8: None},
	("i16", ""): {"": 0, "ff": -1, "80": -128, "7fff": 32767, "8000": -32768,
	              "ff8000": -32768, "ff7fff": None, "008000": None,
	              "ff" * 20: -1},
	("i32", "minimal, endian = little"): {
		"": None, "00": 0, "7f": 127, "8000": 128, "7f00": None, "ffff": None,
		"80": -128, "7fff": -129, "80ff": None},
	("i64", ""): {"80" + "00" * 7: -2 ** 63, "ff80" + "00" * 7: -2 ** 63,
	              "ff7f" + "ff" * 7: None, "7f" + "ff" * 7: 2 ** 63 - 1},
	("i24", "min = -2, max = 300"): {"fe": -2, "fd": None, "012c": 300,
	                                 "012d": None},
}

SHAPES = """struct s { u8 n; number TY v[n] ATTR; u8 d[v & 3]; u8 l; }
struct h { u8 k; s in; u8 e[in.v & 1]; variant w switch (k) {
	case 1: u8 a; case 2: number TY m[k] ATTR; default: u8 z; } u8 q; }
struct j { u8 k; variant w switch (k) { case 1: s a; default: u8 z; } u8 q; }
struct r { u8 k; number TY o[k]; s many[2]; u8 m at o; }
struct t { u8 k; u8 p[k]; u8 c; number TY f[c] [min = 1, max = 100];
	u8 x[f & 7]; let u32 half = (f & 0xFF) >> 1; u8 y[half & 1];
	number TY tail[remaining]; }
when s.v > 300 && s.n < 9 refuse wide "a value over 300";
when t.f == t.k refuse same "a value that is another's";
"""


def _shapes(kind: str, attrs: str) -> str:
	return SHAPES.replace("TY", kind).replace(
		"ATTR", f"[{attrs}]" if attrs else "")


def _messages(count: int, seed: int = 3) -> list[bytes]:
	"""Records of a length and its bytes, which are near a sign or a zero."""
	choose = random.Random(seed)
	out    = []
	for _ in range(count):
		message = bytearray()
		for _ in range(choose.randrange(1, 6)):
			size = choose.choice([0, 1, 1, 2, 2, 3, 4, 8, 9])
			message.append(size)
			message += bytes(choose.choice([0, 0, 1, 2, 3, 0x7F, 0x80, 0xFF,
			                                choose.randrange(256)])
			                 for _ in range(size + choose.randrange(4)))
		out.append(bytes(message))
	return out


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs all four toolchains")
@pytest.mark.parametrize("kind,attrs", READS)
def test_its_value_is_its_bytes(kind: str, attrs: str, tmp_path: Path) -> None:
	schema = tmp_path / "unit.situ"
	schema.write_text(HEAD + f"struct s {{ u8 n; number {kind} v[n]"
	                  + (f" [{attrs}]" if attrs else "") + "; u8 end; }\n",
	                  encoding="ascii")
	command = fourway.build(tmp_path, schema)
	for digits, value in READS[kind, attrs].items():
		held = bytes.fromhex(digits)
		for name, argv in command.items():
			said = fourway.answers(argv, bytes([len(held)]) + held + b"\x55",
			                       tmp_path)
			assert "end 85" in said, (name, digits, said)
			assert ("validate 0" in said) is (value is not None), \
				(name, digits, said)
			if value is not None:
				# The harness prints a fallible read's 64 bits.
				assert f"v ok=1 value={value % 2 ** 64}\n" in said, \
					(name, digits, said)


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs all four toolchains")
@pytest.mark.parametrize("kind,attrs", (
	("u32", ""), ("i16", "minimal"), ("i64", "endian = little"),
	("u64", "minimal, endian = little")))
def test_six_readers_take_what_follows_it_alike(kind: str, attrs: str,
		tmp_path: Path) -> None:
	assert _read_alike(_shapes(kind, attrs), _messages(60), tmp_path) > 200


#: What is left of the frame, behind digits that may run past it: no bytes, so
#: 0, and no digits, which is no number.
LEFT = """struct s { u8 n; number u64 d[n]; number u64 rest[remaining]; }
struct t { u8 n; decimal u32 d[n]; decimal u32 rest[remaining]; }
struct u { u8 n; decimal u32 d[n]; number i16 e[remaining]; }
"""


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs all four toolchains")
def test_no_bytes_past_the_frame_are_no_number_or_0(tmp_path: Path) -> None:
	"""A member behind digits that run past stands at the frame's end."""
	# The first few are asked line by line, so those that run past.
	assert _read_alike(LEFT, [bytes([n, *b"123"[:size]]) for n in (5, 2, 1, 0)
	                          for size in range(4)], tmp_path) > 30


@pytest.mark.skipif(LUA is None, reason="no lua")
@pytest.mark.parametrize("kind", ("u32", "i64"))
def test_the_dissector_shows_its_value(kind: str, tmp_path: Path) -> None:
	schema = tmp_path / "unit.situ"
	schema.write_text(HEAD + _shapes(kind, "endian = little"), encoding="ascii")
	said = compare(schema)
	assert said.compared > 60 and not said.differ, said


#: Digits the message counts, sizing what follows: read at the fewest there
#: may be, which was none, so the dissector put the rest over their run.
COUNTED = """struct s { u8 n [max = 4]; decimal u32 v[n]; u8 d[v & 3]; u8 l; }
struct h { s in; u8 e[in.v & 1]; u8 q; }
struct k { u8 n; u8 p[n]; u8 c; decimal u16 v[c]; u8 d[v & 3]; u8 l; }
"""


@pytest.mark.skipif(LUA is None, reason="no lua")
def test_the_dissector_counts_by_digits_the_message_counts(
		tmp_path: Path) -> None:
	schema = tmp_path / "unit.situ"
	schema.write_text(HEAD + COUNTED, encoding="ascii")
	said = compare(schema)
	assert said.compared > 20 and not said.differ, said
	from situc.dissector import generate
	source, resolved, _ = analyse(schema)
	lua = generate(parse_text(HEAD + COUNTED), resolved, "unit")
	assert ", 0, 10)" not in lua and "not shown" not in lua


@pytest.mark.skipif(PIL is None, reason="no PicoLisp")
@pytest.mark.parametrize("kind,attrs", (
	("u16", "endian = little"), ("i32", "minimal")))
def test_picolisp_reads_it(kind: str, attrs: str, tmp_path: Path) -> None:
	schema = tmp_path / "unit.situ"
	schema.write_text(HEAD + _shapes(kind, attrs), encoding="ascii")
	# And a `t` that is all there: few of the drawn are.
	_verdicts_as_python(schema, tmp_path, dict.fromkeys(
		("s", "j", "t"), [*_messages(120), bytes([0, 1, 5, 0, 0, 0, 0, 0])]))


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs all four toolchains")
def test_four_builders_take_its_bytes(tmp_path: Path) -> None:
	"""And hold a width no field states outright to what the reader says: by
	its digits, where C++, Rust and Python asked its value for a length."""
	schema = tmp_path / "unit.situ"
	schema.write_text(HEAD + "struct s { u8 k; number i16 v[2 - (k & 1)];\n"
	                  "\tu8 l; number u64 w[l]; u8 last; }\n",
	                  encoding="ascii")
	build_alike(schema, tmp_path)


@pytest.mark.parametrize("member,said", (
	("number u32 v;", "no count of bytes"),
	("number u32 v[3];", "u24"),
	("number f32 v[n];", "integer"),
	("number u32 v[n] [padded];", "padded"),
	("number u32 v[n] [hex_case = upper];", "hex_case"),
	("number u32 v[] until \"x\";", "until"),
	("number u32 v[n] at 1;", "placed by `at`"),
))
def test_what_it_refuses(member: str, said: str, tmp_path: Path) -> None:
	schema = tmp_path / "unit.situ"
	schema.write_text(HEAD + f"struct s {{ u8 n; {member} }}\n",
	                  encoding="ascii")
	with pytest.raises(SituError) as refused:
		analyse(schema)
	shown = str(refused.value.diagnostic)
	assert said in shown, shown


def test_the_word_is_still_a_name(tmp_path: Path) -> None:
	text = HEAD + ("struct number { u8 a; }\n"
	               "struct s { number number; u8 n; number u32 v[n]; }\n")
	schema = tmp_path / "unit.situ"
	schema.write_text(text, encoding="ascii")
	analyse(schema)
	shown = unparse(parse_text(text))
	assert "number u32" in shown and unparse(parse_text(shown)) == shown
