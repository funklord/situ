"""`required` keeps a run's `max`, and leaves a `before` its delimiter (26.2053).

`u8 r[] until ";" | end max 6; u8 t;` is at most seven bytes behind what comes
before it, whatever they are. The framing went on waiting for a terminator the
run could no longer have, so a receiver of eight whole bytes was told to read
two more: a stall, in every backend. And `before ";"` was answered one byte
more than the message has, the delimiter being the next member's and counted
by it.

What is right is asked of the walker, which reads the extent out of the packed
image and shares no code with the four framings.
"""
from __future__ import annotations

import random
import sys
from pathlib import Path
from types import ModuleType

import pytest

import fourway
from situc.cli import analyse
from situc.codegen.python import generate
from situc.parser import parse
from test_walker_c import image_for, python_verdict

from walker.image import load
from walker.walk import acquire, struct_extent

HEADER = """target buffer;
endian big;
struct row { u8 k; u8 j; }
struct text { u8 n; u8 b[n]; }
"""

ENDS = ('until ";"', 'before ";"', 'until ";" | ","', 'until ";;"',
        'until ";" | end', 'before ";" | end', 'until ";;" | end')


def _shapes() -> list[str]:
	"""Each run, end, cap and tail the four frame: a run of records ends at
	one terminator and takes it, or is not framed."""
	found = []
	for held in ("u8 r[]", "row r[]", "text r[]", "decimal u32 r"):
		records = held.startswith(("row", "text"))
		for end in ENDS:
			if records and ("before" in end or '" | "' in end):
				continue
			found += [f"{held} {end}{most};{tail}"
			          for most in ("", " max 4", " max 6")
			          for tail in ("", " u8 t;")]
	return found


SHAPES = _shapes()


def messages(seed: int, count: int) -> list[bytes]:
	drawn = random.Random(seed)
	return [bytes(drawn.choice((59, 59, 44, 0, 1, 2, 49, 50, 3))
	              for _ in range(drawn.randrange(2, 13)))
	        for _ in range(count)]


def framing(tmp_path: Path, shape: str) -> tuple[ModuleType, bytes]:
	source = tmp_path / "u.situ"
	source.write_text(f"{HEADER}struct s {{ u8 x; {shape} }}\n",
	                  encoding="ascii")
	held, resolved, _outcomes = analyse(source)
	module = ModuleType("u")
	# The runtime is beside the module for a user, and here for this one.
	sys.path.insert(0, str(fourway.RUNTIME / "python"))
	try:
		exec(compile(generate(parse(held), resolved, "u").module, "u.py", "exec"),
		     module.__dict__)
	finally:
		sys.path.remove(str(fourway.RUNTIME / "python"))
	return module, image_for(source)


def needs(module: ModuleType, data: bytes) -> tuple[str, int]:
	try:
		return "whole", module.s.required(data)
	except module.TruncatedError as short:
		return "need", short.needed


def test_every_prefix_is_told_what_it_lacks(tmp_path: Path) -> None:
	asked = 0
	for at, shape in enumerate(SHAPES):
		module, image = framing(tmp_path, shape)
		held = load(image)
		# What is behind may still be this member's, and only the next byte
		# says: `before` has to see its delimiter, and a run that may end
		# with the message has to see that it does not.
		looks = "before" in shape or "end" in shape
		for data in messages(at, 60):
			if python_verdict(image, data, 2) != "0":
				continue
			extent = struct_extent(acquire(held, data, 2))
			if any(struct_extent(acquire(held, data + more, 2)) != extent
			       for more in (b"\1" * 9, b"\2" * 9, b"1" * 9, b"\1" * 300)):
				continue	# the message's own end decided
			for have in range(len(data) + 1):
				asked += 1
				said, n = needs(module, data[:have])
				where = (shape, data.hex(), have, said, n, extent)
				if said == "whole":
					assert n == extent <= have, where
				elif have >= extent:
					assert looks and n > have, where
				else:
					assert have < n <= extent, where
	assert asked > 20000


@pytest.mark.parametrize("shape,data,said", [
	# Six bytes and no terminator are the whole run.
	('u8 r[] until ";" | end max 6; u8 t;', "01" * 8, ("whole", 8)),
	('u8 r[] until ";" | end max 6; u8 t;', "01" * 7, ("need", 8)),
	('u8 r[] until ";" max 4; u8 t;', "01" * 6, ("whole", 6)),
	('decimal u32 r until ";" max 4; u8 t;', "0131313131" "07", ("whole", 6)),
	# Three rows are six, and no fourth is waited for.
	('row r[] until ";" | end max 6; u8 t;', "01" * 8, ("whole", 8)),
	('row r[] until ";" | end max 6; u8 t;', "01" * 7, ("need", 8)),
	# A text of nine does not fit in what is left of six, and is not the run's.
	('text r[] until ";" | end max 6; u8 t;', "01" "0107" "09" "05",
	 ("whole", 4)),
	# The delimiter is the one byte `t` has.
	('u8 r[] before ";"; u8 t;', "01" "0202", ("need", 4)),
	('u8 r[] before ";"; u8 t;', "01" "0202" "3b", ("whole", 4)),
	# Without `max` the next byte is always wanted.
	('u8 r[] until ";"; u8 t;', "01" * 8, ("need", 10)),
])
def test_what_is_lacking(tmp_path: Path, shape: str, data: str,
		said: tuple[str, int]) -> None:
	module, _image = framing(tmp_path, shape)
	assert needs(module, bytes.fromhex(data)) == said


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs gcc, g++ and rustc")
def test_the_four_frame_alike(tmp_path: Path) -> None:
	shapes = [shape for shape in SHAPES if " max 6" in shape or "before" in shape]
	source = tmp_path / "a.situ"
	source.write_text(HEADER + "".join(
		f"struct s{at} {{ u8 x; {shape} }}\n"
		for at, shape in enumerate(shapes)), encoding="ascii")
	command = fourway.build(tmp_path, source)
	assert len(command) == 4
	for data in [*messages(7, 12), b"\1" * 7, b"\1" * 8]:
		for have in range(1, len(data) + 1):
			said = {name: fourway.answers(argv, data[:have], tmp_path)
			        for name, argv in command.items()}
			assert "required" in said["c"]
			assert len(set(said.values())) == 1, (data[:have].hex(), said)
