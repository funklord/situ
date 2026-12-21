"""What six readers say of a run placed by `at` anywhere, and of a sized
variant the frame does not hold (26.1591).

Found by asking both walkers and the four languages about schemas drawn at
random. The verdicts here are what the schema says, counted by hand: a run
placed by `at` is outside this frame by construction, so where it lands is
its accessor's question and not `validate`'s; and a variant that states its
size is short where the frame ends before it, whichever arm it names.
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
from situc.diagnostics import Source			# noqa: E402
from situc.layout import solve				# noqa: E402
from situc.parser import parse				# noqa: E402
from situc.resolve import resolve			# noqa: E402
from test_walker_c import (VERDICT, _build_driver, c_verdict,	# noqa: E402
                           image_for, python_verdict)

SCHEMA = """target buffer;
endian big;
struct placed  { u64 where; u8 last [max = 9]; u8 far[2] at where; }
struct before  { i32 where; u8 last [max = 9]; u8 far[2] at where; }
struct sized   { u8 kind; variant body[kind] switch (kind) {
	case 1: u8 one; case 2: u8 two; default: error; } }
"""

OK, BOUNDS, CONSTRAINT, VERSION = "0", "1", "2", "3"

CASES = [
	("placed", b"\0" * 7 + b"\x03" + b"\x01", OK),
	("placed", b"\xff" * 8 + b"\x01", OK),
	("placed", b"\x2c" * 8 + b"\x0a", CONSTRAINT),
	("before", b"\xff\xff\xff\xfe" + b"\x01", OK),
	("before", b"\xff\xff\xff\xfe" + b"\x0a", CONSTRAINT),
	("sized", b"\x01\x07", OK),
	("sized", b"\x02\x07", BOUNDS),
	("sized", b"\x03\x07", BOUNDS),
	("sized", b"\x03\x07\x07\x07", VERSION),
	("sized", b"\x00\x07", VERSION),
]


def test_six_readers_say_what_the_schema_does(tmp_path: Path) -> None:
	if not all(map(shutil.which, ("cc", "c++", "rustc"))):
		pytest.skip("needs a C, a C++ and a Rust compiler")
	schema = tmp_path / "placed.situ"
	schema.write_text(SCHEMA)
	parsed = parse(Source(str(schema), SCHEMA))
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


def test_the_driver_prints_a_wide_element_as_it_is(tmp_path: Path) -> None:
	"""A `u64 x[1]` past 2^63 printed negative in three languages and as it
	is in Python: the comparison's own fault, and a difference none has."""
	if not all(map(shutil.which, ("cc", "c++", "rustc"))):
		pytest.skip("needs a C, a C++ and a Rust compiler")
	schema = tmp_path / "wide.situ"
	schema.write_text("target buffer;\nendian big;\n"
	                  "struct wide { u64 up[1]; i64 down[1]; }\n")
	for language, command in fourway.build(tmp_path, schema).items():
		said = fourway.answers(command, b"\xff" * 16, tmp_path).splitlines()
		assert f"up[0] {2 ** 64 - 1}" in said, (language, said)
		assert "down[0] -1" in said, (language, said)
