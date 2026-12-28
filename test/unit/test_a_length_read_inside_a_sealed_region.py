"""26.1833, 26.1834: what stands behind a member whose length is read from
inside its own sealed region.

An offset is worked out over the struct's plain fields, so a length or a
choice among the region's own is not to be had there. Where a backend tried,
it read the wrong byte, crashed the compiler or named a function nobody
wrote. And what stood behind a variant or a `reserved` in a region was summed
without it, by all four languages alike.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import fourway								# noqa: E402
import test_walker_c as wc						# noqa: E402

from situc.cli import analyse						# noqa: E402
from situc.pack import pack						# noqa: E402
from situc.parser import parse						# noqa: E402
from walker import report						# noqa: E402
from walker.image import load						# noqa: E402

HEAD = """target buffer;
endian big;
codec gcm { tag_bytes = 2; nonce_bytes = 2; granularity = byte;
	length_preserving; seekable; authenticated; invertible; deterministic; }
impl gcm extern "app_open";
struct pt { u8 a; u8 c; }
"""

STRUCT = ("struct r { u8 n; u8 nonce[2]; tag u8 t[2] covers(w);"
          " sealed w(gcm, nonce = nonce)%s { %s u16 z; } }\n")

WAIVED = " [allow_unverified_read]"

VARIANT = "variant v switch (%s) { case 1: u16 e; case 2: u8 f[3]; default: u8 g; }"

#: What stands before `z`. The region starts at 5.
INSIDE = {
	"a nested count":	"pt p; u8 v[p.a];",
	"a nested sum":		"pt p; u16 v[p.a + 1];",
	"a nested choice":	"pt p; " + VARIANT % "p.a",
	"its own choice":	"u8 a; " + VARIANT % "a",
	"a plain choice":	VARIANT % "n",
	"a secret":		"u8 a; u8 v[a]; u8 key[2] [secret];",
	"a reserved":		"u8 v[n]; reserved u16;",
	"a stated size":	"variant v[n] switch (n) { case 1: u16 e;"
				" default: u8 f[remaining]; }",
}

MESSAGES = (
	bytes.fromhex("02 0107 0709 02 02 0000 0405 060708"),
	bytes.fromhex("01 0808 0808 01 0102 0304 0506 0708"),
	bytes.fromhex("00 0001 0101 00 0506 0708 0901 02"),
	bytes.fromhex("01 0808 0808 01 0100"),
)


def _said(text: str) -> list[str]:
	return text.split("-- r\n")[1].split("\n-- ")[0].splitlines()


@pytest.mark.skipif(not fourway.COMPLETE, reason="a backend is missing")
@pytest.mark.parametrize("waived", ["", WAIVED], ids=["gated", "waived"])
@pytest.mark.parametrize("inside", INSIDE.values(), ids=INSIDE.keys())
def test_the_readers_agree_behind_it(tmp_path: Path, inside: str,
		waived: str) -> None:
	schema = tmp_path / "unit.situ"
	schema.write_text(HEAD + STRUCT % (waived, inside))
	source, resolved, _ = analyse(schema)
	blob, _ = pack(parse(source), resolved, metadata=True)
	image = load(blob)
	index = next(at for at in range(len(image.structs))
	             if image.struct_name(at) == "r")
	there = tmp_path / "c"
	there.mkdir()
	drive = wc._build_driver(there, blob, wc.OFFSETS)
	commands = fourway.build(tmp_path, schema)
	for message in MESSAGES:
		said = {name: _said(fourway.answers(argv, message, tmp_path))
		        for name, argv in commands.items()}
		for name, lines in said.items():
			assert lines == said["c"], (name, message.hex())
		# A line of the walkers' that a language prints too is that line.
		heads = {line.split(" ")[0]: line for line in said["c"]}
		for line in _said(report.listing(image, message)):
			held = heads.get(line.split(" ")[0], line)
			assert held == line, message.hex()
		# The two walkers place every member alike, those no language does
		# included.
		assert wc._run_driver(drive, there, message, index, True) \
			== _offsets(image, message, index), message.hex()


def _offsets(image: object, message: bytes, index: int) -> list[str]:
	from walker import walk
	view  = walk.View(image, message, index, 0, len(message))	# type: ignore[arg-type]
	shape = image.structs[index]					# type: ignore[attr-defined]
	found = []
	for held in range(shape.first_placement,
	                  shape.first_placement + shape.placement_count):
		try:
			found.append(str(walk.offset_bits(view, held) // 8))
		except walk.Refused:
			found.append("refused")
	return found


@pytest.mark.parametrize("inside", ["a plain choice", "a reserved"])
def test_it_is_placed_behind_every_member_of_the_region(tmp_path: Path,
		inside: str) -> None:
	"""By hand: `n` is 2, so the arm is three bytes and the run two."""
	schema = tmp_path / "unit.situ"
	schema.write_text(HEAD + STRUCT % (WAIVED, INSIDE[inside]))
	message = bytes.fromhex("02 0107 0709 a1a2 0000 b1b2 c1")
	want    = {"a plain choice": 0x00b1, "a reserved": 0xb1b2}[inside]
	for name, argv in fourway.build(tmp_path, schema).items():
		assert f"w_z {want}" in _said(
			fourway.answers(argv, message, tmp_path)), name


def test_a_reserved_in_a_region_is_held_to_its_policy(tmp_path: Path) -> None:
	"""Python opened a region the other three refused."""
	schema = tmp_path / "unit.situ"
	schema.write_text(HEAD + STRUCT % ("", INSIDE["a reserved"]))
	for name, argv in fourway.build(tmp_path, schema).items():
		for filler, opened in (("0000", 1), ("0001", 0)):
			message = bytes.fromhex(f"02 0107 0709 a1a2 {filler} b1b2")
			assert f"w refused=1 opened={opened}" in _said(
				fourway.answers(argv, message, tmp_path)), (name, filler)


def test_the_header_says_why_and_where_to_read_it(tmp_path: Path) -> None:
	from situc.codegen.c.emit import generate
	schema = tmp_path / "unit.situ"
	schema.write_text(HEAD + STRUCT % ("", INSIDE["its own choice"]))
	source, resolved, _ = analyse(schema)
	text = " ".join(generate(parse(source), resolved, "unit").header.split())
	said = re.search(r"No accessor for `z`.*?\*/", text)
	assert said is not None and "read from inside the region" in said.group()
	assert "situ_r_w_z_get" not in text
	assert "situ_r_w_inside_z_get" in text
