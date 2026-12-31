"""A variant stating its size holds what follows it after its arm, in both
walkers (26.1738).

The four hold the fixed members after a variant to the frame arm by arm,
ahead of the arm's own checks, only where they cannot measure the variant
(26.779) -- and a variant stating its size they always can (26.1683). Both
walkers asked only whether some arm held a run of records with no closed
form, so beside such an arm a struct arm whose `while` run the arm's end
cut, with `after` past the frame, was BOUNDS in both walkers and CONSTRAINT
in the four.
"""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

import fourway						# noqa: E402
from situc import pack as packer			# noqa: E402
from situc.cli import analyse				# noqa: E402
from situc.parser import parse				# noqa: E402
from test_walker_c import (COMPILER, VERDICT, WHY, _build_driver,	# noqa: E402
                           _run_driver, c_why)
from walker import report				# noqa: E402
from walker.image import load				# noqa: E402
from walker.walk import acquire				# noqa: E402

SCHEMA = """target buffer;
endian big;

struct word {
	u8  len;
	u8  data[len];
}

struct ruled {
	word  words[] while (len != 0) max 4;
}

struct book {
	u8  k;
	u8  size;
	variant body[size] switch (k) {
		case 2: ruled  r;
		case 4: word   w[] while (len != 0);
		default: u8 data[remaining];
	}
	u8 after;
}

struct unsized {
	u8  k;
	variant body switch (k) {
		case 2: ruled  r;
		case 4: word   w[] while (len != 0);
		default: u8 raw;
	}
	u8 after;
}
"""

#: (struct, message, validate, what refused).
CASES = [
	# The arm's `while` run ends at the arm's end, and `after` is past the
	# frame: the run first.
	("book", "020302aabb", "2", ("words", "terminated")),
	("book", "020302aa00", "2", ("words", "terminated")),
	("book", "020401aa02bb", "2", ("words", "terminated")),
	# With `after` there, the same.
	("book", "020302aabb07", "2", ("words", "terminated")),
	# The run ended, and `after` past the frame.
	("book", "020301aa00", "1", ("after", "bounds")),
	("book", "020301aa0007", "0", report.CLEAN),
	# No size stated, and the arms' runs walked for one (26.1877, 26.1914):
	# the arm first here too.
	("unsized", "0201aa", "2", ("words", "terminated")),
	# A refusal in an arm's run names the variant.
	("unsized", "0401aa", "2", ("body", "bounds")),
	("unsized", "0401aa00", "1", ("after", "bounds")),
	("unsized", "0201aa0007", "0", report.CLEAN),
]


def _image(path: Path) -> bytes:
	source, resolved, _ = analyse(path)
	return packer.pack(parse(source), resolved, metadata=True)[0]


def _validate(text: str, struct: str) -> str:
	section = text.split(f"-- {struct}\n")[1].split("\n-- ")[0]
	return next(line.split()[1] for line in section.splitlines()
	            if line.startswith("validate "))


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs all four toolchains")
def test_the_four_and_the_walker_ask_the_arm_first(tmp_path: Path) -> None:
	path = tmp_path / "unit.situ"
	path.write_text(SCHEMA, encoding="ascii")
	command = fourway.build(tmp_path, path)
	image = load(_image(path))
	for struct, message, want, why in CASES:
		data = bytes.fromhex(message)
		shape = image.struct_names.index(struct)
		assert _validate(report.listing(image, data), struct) == want, \
			("walker", struct, message)
		assert report.failed_check(image, acquire(image, data, shape),
		                           shape) == why, ("walker", struct, message)
		for name, argv in command.items():
			said = fourway.answers(argv, data, tmp_path)
			assert _validate(said, struct) == want, (name, struct, message)


@pytest.mark.skipif(COMPILER is None, reason="needs a C compiler")
def test_the_c_walker_asks_the_arm_first(tmp_path: Path) -> None:
	path = tmp_path / "unit.situ"
	path.write_text(SCHEMA, encoding="ascii")
	blob = _image(path)
	names = load(blob).struct_names
	(tmp_path / "verdict").mkdir()
	(tmp_path / "why").mkdir()
	verdict = _build_driver(tmp_path / "verdict", blob, VERDICT)
	why = _build_driver(tmp_path / "why", blob, WHY)
	for struct, message, want, named in CASES:
		data = bytes.fromhex(message)
		shape = names.index(struct)
		assert _run_driver(verdict, tmp_path / "verdict", data, shape,
		                   True) == [want], (struct, message)
		assert c_why(tmp_path / "why", blob, data, shape, why) == named, \
			(struct, message)
