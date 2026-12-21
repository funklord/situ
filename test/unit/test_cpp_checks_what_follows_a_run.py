"""C++'s one walk keeps the check of the member behind a run (26.1597).

It drops the block that checks a run it has walked, and left the end of that
block's comment behind. The block after it has none of its own, was taken for
the run's by the comment above it, and dropped too: `validate` said OK of a
nested struct the other three refuse. The verdicts are counted from the
schema: `body` ends at the comma, and one without it was cut short.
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
from situc.codegen.cpp import generate			# noqa: E402
from situc.layout import solve				# noqa: E402
from situc.parser import parse_text			# noqa: E402
from situc.resolve import resolve			# noqa: E402

SCHEMA = """target buffer;
endian big;
struct item  { u8 kind; u8 body[] until ","; }
struct inner { item r[] until ";" | end; u8 rest[remaining]; }
struct outer { u8 n; item r[] until ";"; inner t; }
"""

CASES = [
	(b"\0" b";" b"\1ab,;", "0"),
	(b"\0" b"\1a,;" b"\1b,", "0"),
	(b"\0" b";" b"\1ab", "2"),
	(b"\0" b"\1a,;" b"\1b", "2"),
	(b"\0" b"\1a", "2"),
]


def test_four_languages_check_the_member_behind_the_run(
		tmp_path: Path) -> None:
	if not all(map(shutil.which, ("cc", "c++", "rustc"))):
		pytest.skip("needs a C, a C++ and a Rust compiler")
	schema = tmp_path / "behind.situ"
	schema.write_text(SCHEMA)
	for language, command in fourway.build(tmp_path, schema).items():
		for message, verdict in CASES:
			part = fourway.answers(command, message, tmp_path) \
				.split("-- outer\n")[1].split("\n-- ")[0]
			assert f"validate {verdict}" in part.splitlines(), \
				(language, message, part[:200])


def test_the_walk_names_the_member_behind_the_run() -> None:
	"""In the walk itself, and not by falling back to the slow check."""
	parsed = parse_text(SCHEMA)
	text   = "\n".join(generate(parsed, resolve(parsed, solve(parsed)),
	                            "unit").files().values())
	walk   = text.split("outer::check_fast_rest(", 1)[1].split("\n}\n", 1)[0]
	assert "check_t" in walk and "_held.validate()" in walk
	assert "/** outer.r:" not in walk and "/* outer.r:" not in walk
