"""What a `let` names is read of each element, and of the struct (26.2027).

`any(i in s.r: i.total > s.lim)`, where `total` is a `let` of the element, was
refused, and so was a run that ends where a sum of one does. Both spelled the
arithmetic out instead, which a value made of an arm's numbers cannot have.
A varint of the struct the run is in was refused too, and one kept from the
element before.

Each shape is asked of six readers, what it says worked out here beside them,
and of tshark.
"""

from __future__ import annotations

import random
import shutil
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path

import pytest

from situc.diagnostics import SituError
from situc.layout import solve
from situc.parser import parse_text
from situc.resolve import resolve
from test_drawn_schemas_are_read_alike import HEAD, _read_alike
from test_walker_c import packed_text, python_verdict, shape_named_text

ROOT = Path(__file__).resolve().parents[2]

PAIR = """struct e {
	u8 a;
	u8 b;
	let u8  total = a + b;
	let i16 apart = a - b;
	let u64 wide  = a << 60 | b;
}
"""
#: A number of which only the bytes a flag says are there.
FLAGGED = """struct nothing { }
struct e {
	u8 flags;
	variant low switch (flags & 1)       { case 1: u8 a; default: nothing no_a; }
	variant top switch (flags >> 1 & 1)  { case 1: u8 b; default: nothing no_b; }
	let u32 size = low.a | top.b << 8;
}
"""
SEVENS = "varint_type v { encoding = leb128; max_bits = 64; }\n"

Judge = Callable[[bytes], bool]


def pairs(data: bytes, at: int, count: int) -> list[tuple[int, int]] | None:
	"""Whole elements of two bytes, or None where the frame ends first."""
	if len(data) < at + 2 * count:
		return None
	return [(data[at + 2 * n], data[at + 2 * n + 1]) for n in range(count)]


def counted(holds: Callable[[int, list[tuple[int, int]]], bool]) -> Judge:
	"""`u8 lim; u8 n; e r[n];`, taken where `holds` is false."""
	def judge(data: bytes) -> bool:
		if len(data) < 2:
			return False
		held = pairs(data, 2, data[1])
		return held is not None and not holds(data[0], held)
	return judge


def ended(adds: Callable[[int, int], int], exact: bool) -> Judge:
	"""`u8 lim; e r[] until sum(...) lim; u8 z;`."""
	def judge(data: bytes) -> bool:
		at, total = 1, 0
		while data and total < data[0]:
			if len(data) < at + 2:
				return False
			total += max(adds(data[at], data[at + 1]), 0)
			at    += 2
		return len(data) > at and not (exact and total != data[0])
	return judge


def whiled(holds: Callable[[int, int], bool]) -> Judge:
	"""`u8 lim; e r[] while (...); u8 z;`: the last is the one it fails for."""
	def judge(data: bytes) -> bool:
		at = 1
		while len(data) >= at + 2:
			more = holds(data[at], data[at + 1])
			at  += 2
			if not more:
				return len(data) > at
		return False
	return judge


def flagged(data: bytes) -> bool:
	at, total = 1, 0
	while data and total < data[0]:
		size = 0
		if at >= len(data):
			return False
		flags = data[at]
		at   += 1
		for bit in range(2):
			if flags >> bit & 1:
				if at >= len(data):
					return False
				size |= data[at] << 8 * bit
				at   += 1
		total += size
	return len(data) > at and total == data[0]


def before(data: bytes) -> bool:
	"""`u8 n; e r[n];` of a varint and a byte, each more than the last."""
	if not data:
		return False
	at, last = 1, -1
	for _ in range(data[0]):
		value = shift = 0
		while True:
			if at >= len(data) or shift > 63:
				return False
			byte   = data[at]
			at    += 1
			value |= (byte & 0x7F) << shift
			shift += 7
			if byte < 0x80:
				break
		if at >= len(data) or value >> 64 or value <= last:
			return False
		at  += 1
		last = value
	return True


COUNTED = "struct s { u8 lim; u8 n; e r[n]; }\nwhen "

#: The schema, what a message has to be to be taken, and whether tshark can
#: say so: past what a Lua number holds the dissector leaves a rule out.
SHAPES: dict[str, tuple[str, Judge, bool]] = {
	"any": (PAIR + COUNTED + 'any(i in s.r: i.total > s.lim) refuse x "x";',
		counted(lambda lim, held: any(
			(a + b) % 256 > lim for a, b in held)), True),
	"all signed": (PAIR + COUNTED + 'all(i in s.r: i.apart < 0) refuse x "x";',
		counted(lambda lim, held: all(a < b for a, b in held)), True),
	"count": (PAIR + COUNTED
		+ 'count(i in s.r: i.total > 9) > s.lim refuse x "x";',
		counted(lambda lim, held: sum(
			(a + b) % 256 > 9 for a, b in held) > lim), True),
	"sum": (PAIR + COUNTED
		+ 'sum(i in s.r: i.total * 2 + i.a) > s.lim * 2 refuse x "x";',
		counted(lambda lim, held: sum(
			(a + b) % 256 * 2 + a for a, b in held) > lim * 2), True),
	"64 bits": (PAIR + COUNTED
		+ 'any(i in s.r: i.wide > 0x4000000000000001) refuse x "x";',
		counted(lambda lim, held: any(
			(a << 60 | b) % 2**64 > 0x4000000000000001
			for a, b in held)), False),
	"64 bits of the struct": (
		"struct s { u8 a; u8 b; let u64 t = a << 58 | b; u8 z[remaining]; }\n"
		'when s.t > 0x3000000000000001 refuse x "x";',
		lambda data: len(data) >= 2
			and (data[0] << 58 | data[1]) <= 0x3000000000000001, False),
	"of the struct": (PAIR + "struct s { u8 lim; u8 n; let u8 most = lim * 2;"
		' e r[n]; }\nwhen any(i in s.r: i.total > s.most) refuse x "x";',
		counted(lambda lim, held: any(
			(a + b) % 256 > lim * 2 % 256 for a, b in held)), True),
	"until a sum is": (PAIR
		+ "struct s { u8 lim; e r[] until sum(total) == lim; u8 z; }",
		ended(lambda a, b: (a + b) % 256, True), True),
	"until a sum passes": (PAIR
		+ "struct s { u8 lim; e r[] until sum(apart) >= lim; u8 z; }",
		ended(lambda a, b: a - b, False), True),
	"while": (PAIR + "struct s { u8 lim; e r[] while (apart > 0); u8 z; }",
		whiled(lambda a, b: a > b), True),
	"of an arm": (FLAGGED
		+ "struct s { u8 lim; e r[] until sum(size) == lim; u8 z; }",
		flagged, True),
	"a varint kept": (SEVENS + "struct e { v a; u8 b; }\n"
		'struct s { u8 n; e r[n]; }\nwhen any(p, i in s.r: i.a <= p.a)'
		' refuse x "x";', before, False),
}


def messages(name: str) -> list[bytes]:
	draw  = random.Random(name)
	found = []
	for _ in range(90):
		most = draw.choice((3, 12, 256))
		found.append(bytes([draw.choice((draw.randrange(12), 3, 40)),
		                    draw.randrange(5)])
		             + bytes(draw.randrange(most) if draw.random() < .8
		                     else draw.choice((0x81, 0xFF, 0x80))
		                     for _ in range(draw.randrange(14))))
	return found


@pytest.mark.parametrize("name", SHAPES)
def test_six_readers_say_what_the_numbers_do(name: str,
		tmp_path: Path) -> None:
	text, judge, _ = SHAPES[name]
	asked = messages(name)
	image = packed_text(HEAD + text)
	shape = shape_named_text(HEAD + text, "s")
	said  = [judge(one) for one in asked]
	assert 3 <= sum(said) <= len(said) - 3, "both are asked for"
	for one, taken in zip(asked, said, strict=True):
		assert (python_verdict(image, one, shape) == "0") == taken, one.hex()
	assert _read_alike(text, asked, tmp_path) > 0


@pytest.mark.skipif(shutil.which("tshark") is None
                    or shutil.which("text2pcap") is None,
                    reason="needs tshark and text2pcap")
@pytest.mark.parametrize("name", [
	name for name, (text, _, shown) in SHAPES.items()
	if shown and "refuse x" in text])
def test_tshark_says_it_too(name: str, tmp_path: Path) -> None:
	text, judge, _ = SHAPES[name]
	source = tmp_path / "unit.situ"
	source.write_text(HEAD + text, encoding="ascii")
	subprocess.run([sys.executable, "-m", "situc", "gen-dissector",
	                "--out", str(tmp_path), str(source)],
	               check=True, capture_output=True, cwd=ROOT)
	script = tmp_path / "run.lua"
	script.write_text((tmp_path / "unit.lua").read_text("ascii")
	                  + 'DissectorTable.get("wtap_encap")'
	                  ":add(wtap.USER0, s)\n", encoding="ascii")
	# Whole ones: of one cut short a dissector says that and no more.
	asked = [one[:2 + 2 * one[1]] for one in messages(name)
	         if len(one) >= 2 + 2 * one[1]]
	dump  = tmp_path / "in.hex"
	dump.write_text("".join(f"0000 {one.hex(' ')}\n\n" for one in asked),
	                encoding="ascii")
	capture = tmp_path / "in.pcap"
	subprocess.run(["text2pcap", "-q", "-l", "147", str(dump), str(capture)],
	               check=True, capture_output=True)
	shown = subprocess.run(["tshark", "-r", str(capture), "-X",
	                        f"lua_script:{script}", "-T", "fields",
	                        "-e", "frame.number", "-Y", "situ.s.x"],
	                       capture_output=True, text=True, timeout=120)
	assert "Error" not in shown.stderr, shown.stderr
	refused = {int(line) for line in shown.stdout.split()}
	assert refused == {at for at, one in enumerate(asked, 1)
	                   if not judge(one)}


def test_a_sum_is_of_what_the_value_comes_to() -> None:
	"""A `u64` of five bytes' worth adds up over a message, and one of seven
	does not: 2^30 elements of that pass 63 bits."""
	def held(up: int) -> None:
		schema = parse_text(HEAD + "struct e { u8 a; u8 b; u8 c; u8 d;"
		                    f" let u64 size = a << {up} | b; }}\n"
		                    "struct s { u32 n; e r[] until sum(size) == n; }")
		resolve(schema, solve(schema))
	held(24)
	with pytest.raises(SituError, match="may pass 63 bits"):
		held(48)
