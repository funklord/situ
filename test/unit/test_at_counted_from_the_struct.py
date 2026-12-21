"""`at E from s`: a member placed E bytes from where its own struct begins,
not from the message (26.1600).

IPv4's byte 1 read a second time as RFC 791's precedence, under a rule that
the 2474 reading does not have. Behind a 14-byte link header the rule has to
see IPv4's byte, 0xB8, precedence 5, and refuse; counted from the message it
saw the link header's 0x20, precedence 1, and passed. So the verdict is the
evidence, in all four languages and both walkers.
"""

from __future__ import annotations

import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "test" / "unit"))

import pytest						# noqa: E402

import fourway						# noqa: E402
from situc.diagnostics import SituError			# noqa: E402
from situc.layout import solve				# noqa: E402
from situc.parser import parse_text			# noqa: E402
from situc.resolve import resolve			# noqa: E402
from test_walker_c import (VERDICT, _build_driver, c_verdict,	# noqa: E402
                           image_for, python_verdict)

SCHEMA = """target buffer;
endian big;
bit_order msb_first;
struct tos  { u3 precedence [max = 4]; u5 rest; }
struct ip   { u8 vihl; u6 dscp; u2 ecn; tos old at 1 from ip; u16 total; }
struct link { u8 dst[6]; u8 src[6]; u16 kind; ip body; }
"""

LINK = bytes([0x20] * 14)

#: struct, message, verdict: 0 well formed, 2 a rule refuses.
CASES = [
	("ip",   bytes([0x45, 0xB8, 0, 20]), "2"),
	("ip",   bytes([0x45, 0x20, 0, 20]), "0"),
	("link", LINK + bytes([0x45, 0xB8, 0, 20]), "2"),
	("link", bytes([0xB8] * 14) + bytes([0x45, 0x20, 0, 20]), "0"),
]


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs gcc, g++ and rustc")
def test_six_readers_count_from_the_struct(tmp_path: Path) -> None:
	schema = tmp_path / "carried.situ"
	schema.write_text(SCHEMA)
	parsed = parse_text(SCHEMA)
	shapes = list(resolve(parsed, solve(parsed)).structs)
	image  = image_for(schema)
	walker = _build_driver(tmp_path, image, VERDICT)
	four   = fourway.build(tmp_path, schema)
	for struct, message, verdict in CASES:
		at   = shapes.index(struct)
		said = {"walk.py": python_verdict(image, message, at),
		        "situ_walk.c": c_verdict(tmp_path, image, message, at, walker)}
		for language, command in four.items():
			part = fourway.answers(command, message, tmp_path) \
				.split(f"-- {struct}\n")[1].split("\n-- ")[0]
			said[language] = next(line.split()[1] for line in part.splitlines()
			                      if line.startswith("validate "))
		assert said == dict.fromkeys(said, verdict), (struct, message.hex())


def test_only_its_own_struct_for_now() -> None:
	"""One it is carried in would have to be handed its start by each struct
	between; refused by name rather than read from the message."""
	text = SCHEMA.replace("at 1 from ip", "at 1 from link")
	with pytest.raises(SituError, match = "counts from a struct `old` is not"):
		parsed = parse_text(text)
		resolve(parsed, solve(parsed))


def test_the_place_is_said_as_it_is_written(tmp_path: Path) -> None:
	from situc.cli import main
	schema = tmp_path / "carried.situ"
	schema.write_text(SCHEMA)
	assert main(["dump-ast", "--format", "source", str(schema)]) == 0
	assert main(["wire", str(schema)]) == 0
