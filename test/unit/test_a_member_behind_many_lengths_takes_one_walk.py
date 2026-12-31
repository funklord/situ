"""A member behind k lengths is found by one walk, not by k (26.1977).

Where a length's own field stands was one pass since 26.918. A member that
no length reads still summed every length ahead of it, and each term read
its field by that pass: fifteen walks for the last string of fifteen, and
all fifteen terms spelled out in the offset of each. fuzznet's `music_row`
is such a struct, and reading its strings took 3.3 times the instructions.

The sum starts from the field noted nearest now. So the drawn structs here
are chains of lengths and of everything that can stand between them, and
what six readers answer about each is the same.
"""
from __future__ import annotations

import random
import re
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "test" / "unit"))
sys.path.insert(0, str(ROOT / "test" / "compat"))

import surface							# noqa: E402
import test_drawn_schemas_are_read_alike as drawn		# noqa: E402
from situc.cli import main					# noqa: E402

TYPES = ("struct pair { u8 x; u8 y; }\n"
         "struct vary { u8 k [max = 3]; u8 b[k]; }\n")
SEEDS = range(4)


def chain(rng: random.Random) -> str:
	"""Members in a row, most of them a length and what it measures."""
	members: list[str] = []
	lengths: list[str] = []
	for at in range(rng.randint(4, 9)):
		wide = rng.choice(["u8", "u8", "u16"])
		name = f"n{at}"
		size = rng.choice([name, name, f"{name} * 2", f"{name} & 3", f"{name} + 1",
		                   f"{name} + {rng.choice([*lengths, name])}"])
		kind = rng.choice([
			"u8 d#[@];", "u8 d#[@];", "u16 d#[@];", "pair d#[@];", "vary d#[@];",
			"variant d# switch ($) { case 1: u16 a#; case 2: vary b#; default: u8 c#; }",
			"vary d#;"])
		length = f"{wide} {name} [max = 5];"
		if rng.random() < 0.85:
			lengths.append(name)
			members.append(length)
			members.append(kind.replace("@", size).replace("$", name)
			               .replace("#", str(at)))
		if rng.random() < 0.35:
			members.append(rng.choice([
				"u16 f#;", 'u8 t#[] until ";" max 5;', "uvar v#;", "pair p#;",
				'decimal u8 w# until ";";', "u8 g#[3];"]).replace("#", str(at)))
	return TYPES + "struct s0 {\n\t" + "\n\t".join(members) + "\n\tu8 last;\n}\n"


def message(rng: random.Random) -> bytes:
	return bytes(rng.choice([0, 1, 1, 2, 2, 3, 4, 0x3B, 0x31, 200])
	             for _ in range(rng.choice([0, 3, 9, 20, 40, 60, 60])))


@pytest.mark.parametrize("seed", SEEDS)
def test_six_readers_find_each_member_alike(seed: int, tmp_path: Path) -> None:
	rng = random.Random(seed)
	drawn._read_alike(drawn.KINDS + chain(rng),
	                  [message(rng) for _ in range(12)], tmp_path)


def _strings(count: int) -> str:
	return "endian big;\nstruct s0 {\n" + "".join(
		f"\tu8 n{at};\n\tu8 d{at}[n{at}];\n" for at in range(count)) \
		+ "\tu32 last;\n}\n"


def _built(where: Path, count: int, target: str) -> str:
	schema = where / f"row{count}.situ"
	schema.write_text(_strings(count), encoding="ascii")
	assert main(["build", str(schema), "--target", target,
	             "--out", str(where)]) == 0
	return (where / f"row{count}.{surface.SUFFIXES[target]}").read_text()


@pytest.mark.parametrize("target, walk", [
	("c", "_walked"), ("cpp", "walked_"), ("rust", "_walked"),
	("python", "_walked")])
def test_an_offset_is_one_walk_and_what_is_left(target: str, walk: str,
		tmp_path: Path) -> None:
	"""It grew by a term for each length ahead of it, in each language."""
	text  = _built(tmp_path, 12, target)
	found = re.search(r"d11_offset\([^\n]*\n(.*?)(?:return (?:at|offset)\b"
	                  r"|\n\t\tat\n)", text, re.S)
	assert found is not None
	body = found.group(1)
	assert body.count(walk) == 1, body
	assert not re.search(r"\bn[0-9]\b|n[0-9]_get", body), body


@pytest.mark.parametrize("target, head, walk", [
	("cpp", r" last\(\) const", "walked_("),
	("rust", r"pub fn last\(", "_walked("),
	("python", r"def last\(self\) -> int", "_walked(")])
def test_a_number_behind_them_is_read_by_one_walk(target: str, head: str,
		walk: str, tmp_path: Path) -> None:
	"""A getter there wrote its own sum, one walk to a term (26.1978)."""
	text  = _built(tmp_path, 12, target)
	found = re.search(head + r"(.*?\n)(?:\t\}|\n)", text, re.S)
	assert found is not None
	body = found.group(1)
	assert body.count(walk) == 1, body
	assert not re.search(r"\bn(?:[0-9]|10)\b", body), body


def test_a_decoded_run_is_found_once_not_for_each_byte(tmp_path: Path) -> None:
	"""`backing[at + i] = d_ptr(view)[i]`, and each `_ptr` a walk: 476
	instructions to a byte in a struct of 32 strings (26.1978)."""
	schema = tmp_path / "row.situ"
	schema.write_text(_strings(6), encoding="ascii")
	assert main(["build", str(schema), "--target", "c", "--layer", "edit",
	             "--out", str(tmp_path)]) == 0
	text  = (tmp_path / "row_edit.h").read_text()
	loops = re.findall(r"\tfor \([^\n]*\n(.*?)\n\t\}", text, re.S)
	assert len(loops) == 6
	assert not any("(view" in loop for loop in loops), loops
