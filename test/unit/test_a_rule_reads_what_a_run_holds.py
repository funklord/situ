"""A rule reads a member of the struct a run of bytes `[holds]` (26.2009).

`when s.h.a > s.limit` and `any(r in s.each: r.h.a > s.limit)`, where `h` is
`u8 h[n] [holds = t]`: Kafka's record says how long it is and a batch how far
its records go, and no rule could compare the two. A comparison is false where
the bytes are too few for the struct, as one is that reads an arm not there.

And a varint inside an arm, or inside what a run holds, is a number a rule may
read. What each message must be judged is worked out here.
"""

from __future__ import annotations

import random
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

import fourway	# noqa: E402
from every_schema import load_schema	# noqa: E402
from situc import dissector	# noqa: E402
from situc.layout import solve	# noqa: E402
from situc.parser import parse_text	# noqa: E402
from situc.resolve import resolve	# noqa: E402
from test_drawn_schemas_are_read_alike import HEAD as FILE	# noqa: E402
from test_drawn_schemas_are_read_alike import _read_alike	# noqa: E402
from test_the_picolisp_reader_agrees_with_python import (	# noqa: E402
	PIL, _verdicts_as_python)
from test_walker_c import (COMPILER, VERDICT, _build_driver,	# noqa: E402
	c_verdict, image_for, python_verdict)

HEAD = """varint_type v { encoding = leb128; max_bits = 32; transform = zigzag; }
varint_type w { encoding = leb128; max_bits = 64; }
struct t { u8 a; v f; u8 n; u8 d[n]; u16 e; }
"""

OWN = HEAD + """struct s { u8 n; u8 h[n] [holds = t]; u8 z; }
when s.h.a == 3 refuse three "";
when s.h.f == -1 || s.h.f == s.z refuse signed "";
when s.h.e > s.z && !(s.h.a > 9) refuse above "";
"""

RUN = HEAD + """struct r { u8 n; u8 h[n] [holds = t]; }
struct s { u8 last; u8 c; r each[c]; }
when any(one in s.each: one.h.f > s.last) refuse past "";
when count(one in s.each: one.h.e == 1) > 1 refuse twice "";
when sum(one in s.each: one.h.a) > 20 refuse much "";
"""

ARM = HEAD + """struct u { w g; u8 x; }
struct s { u8 k; variant b switch (k) { case 0: t h; case 1: u i; default: error; } u8 z; }
when s.b.h.f == 3 refuse three "";
when s.b.i.g > 300 refuse large "";
"""


def _zigzag(value: int) -> bytes:
	raw, out = (value << 1) ^ (value >> 31), b""
	while True:
		raw, low = raw >> 7, raw & 0x7F
		out += bytes([low | (0x80 if raw else 0)])
		if not raw:
			return out


def _held(a: int, f: int, d: bytes, e: int) -> bytes:
	return bytes([a]) + _zigzag(f) + bytes([len(d)]) + d + e.to_bytes(2, "big")


def _framed(held: bytes) -> bytes:
	return bytes([len(held)]) + held


def _messages(seed: int, *known: bytes) -> list[bytes]:
	"""The known ones, each cut and broken, and random short ones."""
	draw  = random.Random(seed)
	found = list(known)
	for one in known:
		for _ in range(6):
			bad = bytearray(one)
			bad[draw.randrange(len(bad))] = draw.choice((0, 1, 2, 3, 5, 0x80, 0xFF))
			found.append(bytes(bad[:draw.randint(1, len(bad))]
			                   if draw.random() < 0.4 else bad))
	found += [bytes(draw.choice((0, 1, 2, 3, 4, 6, 200)) for _ in range(
		draw.randint(0, 14))) for _ in range(40)]
	return found


#: Each message and whether a rule refuses it, worked out by hand.
CASES: dict[str, tuple[str, list[tuple[bytes, bool]]]] = {
	"own": (OWN, [
		(_framed(_held(3, 0, b"", 0)) + b"\x05", True),
		(_framed(_held(4, 0, b"", 0)) + b"\x05", False),
		(_framed(_held(1, -1, b"ab", 0)) + b"\x05", True),
		(_framed(_held(1, 200, b"ab", 0)) + b"\xC8", True),	# f is z
		(_framed(_held(1, 200, b"ab", 0)) + b"\xC9", False),
		(_framed(_held(1, 0, b"ab", 9)) + b"\x08", True),	# e past z
		(_framed(_held(10, 0, b"ab", 9)) + b"\x08", False),	# a past 9
		(_framed(_held(1, 0, b"ab", 9)) + b"\x09", False)]),
	"run": (RUN, [
		(b"\x07\x02" + _framed(_held(1, 8, b"", 0))
		 + _framed(_held(1, 1, b"q", 0)), True),			# 8 past 7
		(b"\x08\x02" + _framed(_held(1, 8, b"", 1))
		 + _framed(_held(1, 1, b"q", 1)), True),			# e is 1 twice
		(b"\x08\x02" + _framed(_held(1, 8, b"", 1))
		 + _framed(_held(9, -1, b"q", 2)), False),
		(b"\x08\x02" + _framed(_held(11, 8, b"", 1))
		 + _framed(_held(10, 0, b"", 2)), True),			# 21 in all
		(b"\x08\x00", False)]),
	"arm": (ARM, [
		(b"\x00" + _held(0, 3, b"abc", 4) + b"\x01", True),
		(b"\x00" + _held(0, 4, b"abc", 4) + b"\x01", False),
		(b"\x01\xAC\x02\x07\x01", False),		# 300
		(b"\x01\xAD\x02\x07\x01", True)]),
}


def _schema(tmp_path: Path, name: str) -> Path:
	schema = tmp_path / "held.situ"
	schema.write_text(FILE + CASES[name][0], encoding="ascii")
	return schema


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs all four toolchains")
@pytest.mark.parametrize("name", CASES)
def test_every_reader_judges_it_alike(tmp_path: Path, name: str) -> None:
	text, known = CASES[name]
	assert _read_alike(text, _messages(2008, *(one for one, _ in known)),
	                   tmp_path) > 50


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs all four toolchains")
@pytest.mark.parametrize("name", CASES)
def test_four_backends_say_what_it_is(tmp_path: Path, name: str) -> None:
	command = fourway.build(tmp_path, _schema(tmp_path, name))
	assert len(command) == 4
	for message, refused in CASES[name][1]:
		for one, argv in command.items():
			said = fourway.answers(argv, message, tmp_path) \
				.split("-- s\n")[1].split("\n-- ")[0].splitlines()
			assert f"validate {2 if refused else 0}" in said, \
				(one, message.hex(), said)


@pytest.mark.skipif(COMPILER is None, reason="no C compiler")
@pytest.mark.parametrize("name", CASES)
def test_both_walkers_say_what_it_is(tmp_path: Path, name: str) -> None:
	schema = _schema(tmp_path, name)
	parsed = load_schema(schema)
	shape  = list(resolve(parsed, solve(parsed)).structs).index("s")
	blob   = image_for(schema)
	drive  = _build_driver(tmp_path, blob, VERDICT)
	for message, refused in CASES[name][1]:
		want = "2" if refused else "0"
		assert python_verdict(blob, message, shape) == want, message.hex()
		assert c_verdict(tmp_path, blob, message, shape,
		                 drive) == want, message.hex()


@pytest.mark.skipif(PIL is None, reason="no PicoLisp")
@pytest.mark.parametrize("name", CASES)
def test_picolisp_says_what_python_does(tmp_path: Path, name: str) -> None:
	_verdicts_as_python(_schema(tmp_path, name), tmp_path,
	                    {"s": _messages(8, *(one for one, _ in CASES[name][1]))})


def test_the_dissector_asks_it() -> None:
	parsed = parse_text(FILE + OWN)
	lua    = dissector.generate(parsed, resolve(parsed, solve(parsed)), "unit")
	assert "if ((three_situ_own0_found and 1 or 0) ~= 0) and" \
		" (three_situ_own0 == 3) then" in lua
