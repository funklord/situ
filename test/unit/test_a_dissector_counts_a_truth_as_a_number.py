"""A comparison inside arithmetic is 1 or 0 to the dissector (26.1697).

ext4's `first_data_block != (log_block_size == 0)` came out as Lua's `x ~=
(y == 0)`, which compares a number with a boolean and always holds, so
tshark called both of `ext4.vectors`' file systems malformed where every
reader accepts them. Each rule here is asked over every value of its two
fields, and what the dissector says is held to the walker's `messages`.

And the other way about, a number is a truth where it is not 0 (26.1909): in
Lua 0 is true, so `s.a && s.b == 1` held whatever `a` was, and a run `while
(more)` never ended.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from situc import pack as packer
from situc.cli import analyse
from situc.dissector import generate
from situc.parser import parse
from test_dissector import LUA, read_back_experts
from walker import report
from walker.image import load
from walker.walk import acquire

ROOT = Path(__file__).resolve().parents[2]

SCHEMA = """target buffer;
endian big;
bit_order msb_first;
struct s { u8 a; u8 b; }
when s.a != (s.b == 0) refuse echo "a is 1 where b is 0, else 0";
when (s.a < s.b) + (s.b < 2) == 2 refuse both "two truths added";
when s.a * !s.b > 1 refuse scaled "a, where b is 0, above 1";
when -(s.a == 3) == -1 refuse negated "a negated truth";
when max(s.a > 1, s.b) == 1 refuse most "the larger of a truth and b";
"""


NUMBERS = """target buffer;
endian big;
bit_order msb_first;
struct one { u8 v; }
struct link { u8 more; }
struct s { u8 a; u8 b; one ones[2]; link links[] while (more); u8 z; }
when s.a && s.b == 1 refuse joined "a not 0, and b 1";
when !(s.a * s.b) refuse product "one of the two is 0";
when s.a - s.b || s.b > 2 refuse either "they differ, or b is above 2";
when any(o in s.ones: o.v == 1) && s.b == 2 refuse some "a tally joined";
when any(o in s.ones: o.v && o.v < 3) refuse inside "in a run's rule";
when s.z == 9 refuse behind "what follows the run `while (more)`";
"""


def _wanted(a: int, b: int, ones: tuple[int, int], links: bytes) -> set[str]:
	"""Which of `NUMBERS`' rules hold, by hand; `links` ends behind `z`."""
	return {name for name, holds in {
		"joined":  a != 0 and b == 1,
		"product": a * b == 0,
		"either":  a != b or b > 2,
		"some":    1 in ones and b == 2,
		"inside":  1 in ones or 2 in ones,
		"behind":  links[links.index(0) + 1] == 9}.items() if holds}


@pytest.mark.skipif(LUA is None, reason="no Lua interpreter")
def test_a_number_is_true_where_it_is_not_zero(tmp_path: Path) -> None:
	schema = tmp_path / "numbers.situ"
	schema.write_text(NUMBERS, encoding="ascii")
	source, resolved, _ = analyse(schema)
	lua = tmp_path / "numbers.lua"
	lua.write_text(generate(parse(source), resolved, "numbers"),
	               encoding="ascii")
	seen: set[str] = set()
	for a, b, ones, links in (
			(0, 1, (0, 0), b"\0\x09"), (3, 1, (0, 3), b"\x01\0\x09"),
			(2, 2, (1, 0), b"\0\x05"), (2, 2, (0, 5), b"\x07\x09\0\x05"),
			(1, 1, (2, 0), b"\0\x05"), (0, 2, (3, 0), b"\x01\x01\0\x09"),
			(3, 3, (0, 0), b"\0\x05")):
		wanted = _wanted(a, b, ones, links)
		said   = {abbrev.removeprefix("s.") for abbrev, _, _ in
		          read_back_experts(lua, "s", bytes([a, b, *ones]) + links)}
		assert said == wanted, f"{a} {b} {ones} {links.hex()}"
		seen |= wanted
	assert len(seen) == 6


def _differ(schema: Path, where: Path) -> tuple[int, list[str]]:
	source, resolved, _ = analyse(schema)
	parsed = parse(source)
	lua    = where / f"{schema.stem}.lua"
	lua.write_text(generate(parsed, resolved, schema.stem), encoding="ascii")
	image  = load(packer.pack(parsed, resolved, metadata=True)[0])
	index  = next(at for at in range(len(image.structs))
	              if image.struct_name(at) == "s")
	held   = 0
	wrong: list[str] = []
	for a in range(4):
		for b in range(4):
			data   = bytes([a, b])
			walked = {name for _, name, _ in
			          report.messages(image, acquire(image, data, index), index)}
			said   = {abbrev.removeprefix("s.") for abbrev, _, _ in
			          read_back_experts(lua, "s", data)}
			held  += len(walked)
			if said != walked:
				wrong.append(f"a={a} b={b}: the dissector says {sorted(said)}"
				             f" and the walker {sorted(walked)}")
	return held, wrong


@pytest.mark.skipif(LUA is None, reason="no Lua interpreter")
def test_a_truth_in_arithmetic_is_one_or_zero(tmp_path: Path) -> None:
	schema = tmp_path / "truths.situ"
	schema.write_text(SCHEMA, encoding="ascii")
	held, wrong = _differ(schema, tmp_path)
	assert not wrong, "\n".join(wrong)
	assert held >= 10		# each rule holds somewhere, and not everywhere


@pytest.mark.skipif(LUA is None, reason="no Lua interpreter")
def test_ext4s_file_systems_are_well_formed(tmp_path: Path) -> None:
	"""Both vectors, a 1 KiB and a 4 KiB file system: no reader refuses
	either, and the dissector said `first_block` of both."""
	path = ROOT / "example" / "ext4" / "ext4.situ"
	source, resolved, _ = analyse(path)
	lua = tmp_path / "ext4.lua"
	lua.write_text(generate(parse(source), resolved, "ext4"), encoding="ascii")
	seen = 0
	for line in (ROOT / "example" / "ext4" / "ext4.vectors").read_text(
			encoding="ascii").splitlines():
		words = line.split()
		if len(words) < 3 or words[0] != "ext4":
			continue
		said = read_back_experts(lua, "ext4", bytes.fromhex("".join(words[2:])))
		assert not said, f"{words[1]}: {said}"
		seen += 1
	assert seen == 2
