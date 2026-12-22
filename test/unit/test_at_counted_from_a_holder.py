"""`at E from a`, `a` a struct the member is carried in (26.1601).

An entry's offset counts from the header two structs up, through a run, as
TIFF's values do. The header is itself carried behind three bytes. The value
there is 5 and the rule allows nine; counted from the message the reader
would find the header's first byte, 0xAA, and refuse. So the verdict says
which byte each reader took.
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
struct val   { u8 v [max = 9]; }
struct entry { u8 off; val far at off from head; }
struct dir   { u8 n; entry e[n]; }
struct head  { u8 magic; dir d; }
struct link  { u8 pad[3]; head h; }
"""

#: struct, message, verdict.
CASES = [
	("link", bytes([0x50, 0x50, 0x50, 0xAA, 1, 3, 5]), "0"),
	("link", bytes([0x50, 0x50, 0x50, 0xAA, 1, 3, 0x0A]), "2"),
	("link", bytes([0x50, 0x50, 0x50, 0xAA, 2, 4, 5, 6, 7]), "0"),
	("head", bytes([0xAA, 1, 0, 5]), "2"),	# at 0 is the header's 0xAA
	("head", bytes([0xAA, 1, 3, 5]), "0"),
]


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs gcc, g++ and rustc")
def test_six_readers_count_from_the_holder(tmp_path: Path) -> None:
	schema = tmp_path / "held.situ"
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
		assert said == dict.fromkeys(said, verdict), (struct, message.hex(),
		                                              said)


def test_a_struct_that_does_not_hold_it_is_refused() -> None:
	text = SCHEMA.replace("from head", "from val")
	with pytest.raises(SituError, match = "does not hold"):
		parsed = parse_text(text)
		resolve(parsed, solve(parsed))


def test_the_source_says_from_as_written() -> None:
	"""The unparser printed the schema the holders had been threaded
	through: the start parameters, the arguments handing them on, and
	`at head_start + off` in place of `at off from head`, so a round trip
	lost `from` (26.1608)."""
	from situc.unparse import unparse
	first = parse_text(SCHEMA)
	text  = unparse(first)
	assert "at off from head" in text and "head_start" not in text, text
	assert unparse(parse_text(text)) == text


@pytest.mark.skipif(shutil.which("pil") is None, reason="needs PicoLisp")
def test_picolisp_counts_from_the_holder(tmp_path: Path) -> None:
	"""PicoLisp declined the structs between (26.1601's left half): a place
	reading their `head_start` and a run of structs taking it. Now it
	hands the start down as the others do, and says what they say."""
	import subprocess
	schema = tmp_path / "held.situ"
	schema.write_text(SCHEMA)
	subprocess.run([sys.executable, str(ROOT / "bin" / "situc"), "build",
	                "--target", "picolisp", str(schema), "--out",
	                str(tmp_path / "pl")], check=True, capture_output=True)
	for struct, message, verdict in CASES:
		driver = tmp_path / "drive.l"
		driver.write_text(
			f'(load "{tmp_path / "pl" / "held.l"}")\n'
			f"(setq M '({' '.join(map(str, message))}))\n"
			f'(prinl (if (situ_{struct}_validate M 0) "0" "2"))\n(bye)\n')
		said = subprocess.run(["pil", str(driver)], capture_output=True,
		                      text=True, timeout=30).stdout.split()[-1]
		assert said == verdict, (struct, message.hex(), said)

