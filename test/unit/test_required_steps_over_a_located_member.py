"""C's `required` finds a delimiter behind a member placed by `at` (26.1589).

A located member is where the message puts it, and no part of the bytes a
struct sums. Counted among them, one of a fixed size left C looking for the
delimiter from the running total, and one the message measures shifted each
position behind it by a member. The other languages ask the accessor.

The totals here are counted by hand from the schema.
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

SCHEMA = """target buffer;
endian big;
struct part { u8 n; u8 body[n]; }
struct fixed_after   { u8 text[] until ","; u16 where; u8 far[1] at where; }
struct fixed_before  { u8 far[1] at 1; u8 one; u8 text[] until ";"; u16 last; }
struct measured_before { part far at 1; u8 one; u8 text[] until ";"; }
"""

#: struct, message, how many bytes a whole one is.
CASES = [
	("fixed_after", b",\0\0,,,", 3),
	("fixed_after", b"ab,\0\0,", 5),
	("fixed_before", b";a;\0\0;;;", 5),
	("fixed_before", b"xabc;\0\0;", 7),
	("measured_before", b"\0;;;;", 2),
	("measured_before", b";a;;;", 3),
]


def test_required_finds_the_delimiter(tmp_path: Path) -> None:
	if not all(map(shutil.which, ("cc", "c++", "rustc"))):
		pytest.skip("needs a C, a C++ and a Rust compiler")
	schema = tmp_path / "located.situ"
	schema.write_text(SCHEMA)
	commands = fourway.build(tmp_path, schema)
	for struct, message, whole in CASES:
		for language, command in commands.items():
			said = fourway.answers(command, message, tmp_path)
			part = said.split(f"-- {struct}\n")[1].split("\n-- ")[0]
			line = next(one for one in part.splitlines()
			            if one.startswith("required() "))
			asked = line.split()[1:]
			# A `*` marks a whole one: each prefix from there on says so.
			assert asked[whole:] == [f"*{whole}"] * (len(message) + 1 - whole), \
				(language, struct, message, line)
			assert not any(one.startswith("*") for one in asked[:whole])
