"""`T x[] until sum(E) == N;`: a run of as many elements as add up to a
number (26.1979).

A class file's constant pool is counted in slots, of which a long takes two;
a TGA's packets in pixels. Every reader answers with one walk that stops where
the sum reaches N, and one element more than the frame holds where it never
does. Six readers, PicoLisp and the dissector are held to each other here, and
all of them to verdicts worked out by hand.
"""
from __future__ import annotations

import random
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from situc import wire
from situc.cli import analyse
from situc.diagnostics import SituError
from situc.dissector import generate
from situc.layout import solve
from situc.parser import parse_text
from situc.resolve import resolve
from situc.unparse import unparse

sys.path.insert(0, str(Path(__file__).parent))
from test_drawn_schemas_are_read_alike import HEAD, _read_alike	# noqa: E402
from test_the_picolisp_reader_agrees_with_python import (	# noqa: E402
	PIL, _python, _verdicts_as_python)

ROOT   = Path(__file__).resolve().parents[2]
PACKET = "struct packet { u8 n; u8 body[n]; }\n"

#: The pool of a class file, less its kinds: tag 5 is two slots.
POOL = ("struct entry { u8 tag; variant body switch (tag) { case 5: u64 wide;"
        " case 1: u16 narrow; default: u8 tiny; } }\n"
        "struct pool { u8 count; entry all[] until sum(1 + (tag == 5)) =="
        " count - 1; u8 late; }\n")

SHAPES = {
	"slots": POOL,
	# At least so many, as pixels are: the last packet may go past.
	"at_least": "struct run { u8 n; u8 pixel; }\n"
	            "struct image { u8 w; u8 h; run all[] until sum(n + 1) >= w * h;"
	            " u8 late; }\n",
	# Two runs of one element to one number, and a sum of nothing but ones.
	"two": PACKET + "struct s { u8 k; packet a[] until sum(n) == k;"
	       " packet b[] until sum(1) == 2; u8 late; }\n",
	# The element's field is in a struct it holds, or is digits, or a bit
	# field, or a label of an enum.
	"nested": "struct head { u8 a; u8 n; }\n"
	          "struct item { head h; u8 body[h.n]; }\n"
	          "struct s { u8 k; item all[] until sum(h.n + 1) == k; }\n",
	"digits": "struct item { decimal u16 n[2]; }\n"
	          "struct s { u8 k; item all[] until sum(n) == k; u8 late; }\n",
	"labels": "enum kind : u8 { one = 0, two = 1 }\n"
	          "struct item { kind t; u8 body[1 + t]; }\n"
	          "struct s { u8 k; item all[] until sum(1 + (t == kind.two)) == k;"
	          " u8 late; }\n",
	# The number is itself a sum, a named value, or handed down.
	"sum_of_sums": PACKET + "struct s { u8 k; u8 sizes[k]; packet all[] until"
	               " sum(n) == sum(sizes); u8 late; }\n",
	"named": PACKET + "struct s { u8 k; let u16 twice = k * 2; packet all[]"
	         " until sum(n) == twice; u8 late; }\n",
	"handed": PACKET + "struct held { parameter u8 want [stream]; packet all[]"
	          " until sum(n) == want; }\n"
	          "struct s { u8 w; held(want = w) h; u8 late; }\n",
	# An element of no bytes ends the walk, as it ends every other.
	"empty": "struct none { }\nstruct s { u8 k; none all[] until sum(1) == k; }\n",
	# Each operator that C++ and Rust spell otherwise than situ does.
	"bits": PACKET + "struct s { u8 k; packet all[] until sum((n & 3) + (n >> 1)"
	        " + (~n & 1) + n % 3) >= k; u8 late; }\n",
	"joined": PACKET + "struct s { u8 k; packet all[] until sum((n >= 1 && n < 3)"
	          " * (n & 3) + !(n == 2) + (n == 0 || n == 5)) >= k; u8 late; }\n",
	# What adds less than nothing adds nothing.
	"below": PACKET + "struct s { u8 k; packet all[] until sum(n - 1) >= k;"
	         " u8 late; }\n",
}


def _messages(count: int) -> list[bytes]:
	draw = random.Random(1979)
	return [bytes(draw.choice([0, 1, 1, 2, 2, 3, 3, 4, 5, draw.randrange(12),
	                           draw.randrange(256)])
	              for _ in range(draw.randrange(1, 40))) for _ in range(count)]


@pytest.mark.parametrize("name", SHAPES)
def test_six_readers_agree(name: str, tmp_path: Path) -> None:
	assert _read_alike(SHAPES[name], _messages(60), tmp_path) >= 60


#: Each `pool` and whether it is one, by hand.
POOLS = [
	(bytes([1, 9]), True),				# no entry
	(bytes([1]), False),				# no `late`
	(bytes([2, 7, 0, 9]), True),			# one of one slot
	(bytes([3, 7, 0, 9]), False),			# another is owed: 9 has no body
	(bytes([3, 7, 0, 7, 0, 9]), True),
	(bytes([3, 5, *bytes(8), 9]), True),		# one of two
	(bytes([2, 5, *bytes(8), 9]), False),		# goes past
	(bytes([4, 5, *bytes(8), 1, 0, 0, 9]), True),
	(bytes([4, 1, 0, 0, 5, *bytes(8), 9]), True),
	(bytes([3, 1, 0, 0, 5, *bytes(8), 9]), False),	# past, at the second
	(bytes([0, 9]), False),				# none is fewer than none
]


@pytest.mark.skipif(PIL is None, reason="no PicoLisp")
def test_picolisp_agrees_with_python(tmp_path: Path) -> None:
	schema = tmp_path / "pool.situ"
	schema.write_text(HEAD + POOL, encoding="ascii")
	_verdicts_as_python(schema, tmp_path, {"pool": [one for one, _ in POOLS]})


def test_a_pool_is_what_its_slots_say(tmp_path: Path) -> None:
	schema = tmp_path / "pool.situ"
	schema.write_text(HEAD + POOL, encoding="ascii")
	module: Any = _python(schema, tmp_path / "generated")
	for data, holds in POOLS:
		try:
			module.pool.at(module.Message(bytearray(data)), 0,
			               len(data)).validate()
			said = True
		except module.SituError:
			said = False
		assert said == holds, data.hex()


@pytest.mark.skipif(shutil.which("lua") is None and shutil.which("lua5.4") is None,
                    reason="no lua")
def test_the_dissector_shows_what_stands_behind_it(tmp_path: Path) -> None:
	from test_dissector import _read_all

	schema = tmp_path / "pool.situ"
	schema.write_text(HEAD + POOL, encoding="ascii")
	source, resolved, _ = analyse(schema)
	lua = tmp_path / "pool.lua"
	lua.write_text(generate(parse_text(HEAD + POOL), resolved, "pool"),
	               encoding="ascii")
	for data, holds in POOLS:
		_, rows, experts = _read_all(lua, "pool", data)
		assert bool(experts) != holds, (data.hex(), experts)
		if holds:
			assert [row[1:] for row in rows if row[0] == "pool.late"] \
				== [(len(data) - 1, 1, "9")], (data.hex(), rows)


REFUSED = {
	"struct s { u8 k; u8 all[] until sum(1) == k; }": "is not a struct",
	PACKET + "struct s { u8 k; packet all[] until sum(m) == k; }":
		"`packet` has no field `m`",
	PACKET + "struct s { u8 k; packet all[] until sum(min(n, 3)) == k; }":
		"`sum` adds a call of `min`",
	PACKET + "struct s { u8 k; packet all[] until sum(remaining) == k; }":
		"`remaining` is not a number an element adds",
	PACKET + "struct s { u8 k; packet all[] until sum(n) == remaining; }":
		"`remaining` is not a number a sum ends at",
	PACKET + "struct s { u8 k; packet all[] until sum(n) > k; }":
		"is compared with the number it ends at",
	PACKET + "struct s { u8 k; packet all[] until sum(n) == k [size = 9]; }":
		"says twice where its run ends",
	PACKET + "struct s { packet all[] until sum(n) == k; u8 k; }":
		"`k` is not in scope here",
	PACKET + "struct s { u8 k; variant v switch (k) { default: packet all[]"
	" until sum(n) == k; } }": "ends at a sum inside a region or an arm",
	PACKET + "struct s { u8 k; packet all[situ_tally_all(k)]; }":
		"unknown function `situ_tally_all`",
	"struct item { i8 n; }\nstruct s { u8 k; item all[] until sum(n) == k; }":
		"`sum` adds what may be negative",
	"struct s { u8 n; s all[] until sum(n) == n; }": "contains itself",
}


@pytest.mark.parametrize("text", REFUSED)
def test_what_is_refused_says_why(text: str) -> None:
	with pytest.raises(SituError) as refused:
		schema = parse_text(HEAD + text + "\n")
		resolve(schema, solve(schema))
	assert REFUSED[text] in str(refused.value)


def _wire(text: str) -> str:
	schema = parse_text(HEAD + text)
	return wire.render(schema, resolve(schema, solve(schema)), "unit.situ")


def test_the_schema_is_written_back() -> None:
	for name, text in SHAPES.items():
		schema = parse_text(HEAD + text)
		again  = unparse(schema)
		assert "situ_tally" not in again, name
		assert unparse(parse_text(again)) == again, name
	assert "until sum(1 + (tag == 5)) == count - 1" in unparse(
		parse_text(HEAD + POOL))


def test_what_each_adds_is_a_fact_of_the_wire() -> None:
	"""Another number to add, another to end at or `>=` for `==` moves every
	byte behind the run, so each is breaking."""
	before = _wire(POOL)
	assert "situ_tally" not in before
	for old, new in (("1 + (tag == 5)", "1 + (tag == 1)"),
	                 ("count - 1;", "count;"), (") == count", ") >= count")):
		assert old in POOL
		assert wire.compare(before, _wire(POOL.replace(old, new))).breaking, new
	assert not wire.compare(before, _wire(POOL)).breaking


def test_framing_costs_what_the_run_does(tmp_path: Path) -> None:
	"""Four times the entries is four times the work and not sixteen: the
	sum is kept as the run is framed, and not walked again for each."""
	schema = tmp_path / "pool.situ"
	schema.write_text(HEAD + POOL.replace("u8 count", "u16 count"),
	                  encoding="ascii")
	module: Any = _python(schema, tmp_path / "generated")

	def calls(entries: int) -> int:
		data = (entries + 1).to_bytes(2, "big") + bytes([7, 0]) * entries + b"\x09"
		seen = 0

		def count(frame: object, event: str, arg: object) -> None:
			nonlocal seen
			seen += event == "call"

		sys.setprofile(count)
		try:
			assert module.pool.required(data) == len(data)
			module.pool.at(module.Message(bytearray(data)), 0,
			               len(data)).validate()
		finally:
			sys.setprofile(None)
		return seen

	small, large = calls(50), calls(200)
	assert large < 5 * small, (small, large)


@pytest.mark.parametrize("target", ["c", "cpp", "rust", "python"])
def test_a_member_behind_it_is_checked_in_the_one_pass(target: str,
		tmp_path: Path) -> None:
	"""A class file has twelve members behind its pool, and its check measured
	the pool for each while the one-pass check declined it (26.1980)."""
	schema = tmp_path / "unit.situ"
	schema.write_text(HEAD + POOL.replace(
		"u8 late;", "u8 late; u8 size; u8 name[size]; u8 last [max = 9];"),
		encoding="ascii")
	subprocess.run([sys.executable, str(ROOT / "bin" / "situc"), "build",
	                "--target", target, str(schema), "--out", str(tmp_path)],
	               check=True, capture_output=True, timeout=300)
	text = "".join(one.read_text() for one in tmp_path.glob("unit.*")
	               if one.suffix != ".situ")
	assert {"c": "situ_pool_all_check_fast(", "cpp": "all_check_fast(",
	        "rust": "all_check_fast(", "python": "so_far < total"}[target] \
		in text
