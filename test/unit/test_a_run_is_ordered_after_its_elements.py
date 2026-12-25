"""`[ascending]` is asked after a run's elements, in the C walker too
(26.1687).

`validate` answers its first failure, so the order of its checks is part
of the answer (26.1681). The four readers and the Python walker ask a
run's keys in order after each element's own `validate` and after an enum
run's membership (26.789, 26.1013, 26.985); the C walker asked them first.
So a run out of order whose later element names no arm was CONSTRAINT in
the C walker and VERSION in the other five, and the two walkers named
`ascending` and `enum_each` for one enum run that broke both.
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

enum kind : u8 {
	a = 1,
	b = 2,
	c = 5,
	default = error,
}

struct pair {
	u8 key;
	u8 k;
	variant v switch (k) {
		case 1: u8 one;
		case 2: u8 two;
		default: error;
	}
}

struct pairs {
	u8 count;
	pair items[count] [ascending = key];
}

struct kinds {
	u8 count;
	kind ks[count] [ascending];
}
"""

#: (struct, message, validate, what refused).
CASES = [
	# Out of order, and the second element names no arm: its VERSION is
	# asked first.
	("pairs", "02050100030900", "3", ("items", "bounds")),
	("pairs", "02030100050900", "3", ("items", "bounds")),
	("pairs", "02050100030100", "2", ("items", "ascending")),
	("pairs", "02030100050100", "0", report.CLEAN),
	# Out of order, and a value `kind` does not name: membership first.
	("kinds", "03050109", "2", ("ks", "enum_each")),
	("kinds", "03010509", "2", ("ks", "enum_each")),
	("kinds", "020501", "2", ("ks", "ascending")),
	("kinds", "020105", "0", report.CLEAN),
]


def _image(path: Path) -> bytes:
	source, resolved, _ = analyse(path)
	return packer.pack(parse(source), resolved, metadata=True)[0]


def _validate(text: str, struct: str) -> str:
	section = text.split(f"-- {struct}\n")[1].split("\n-- ")[0]
	return next(line.split()[1] for line in section.splitlines()
	            if line.startswith("validate "))


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs all four toolchains")
def test_the_four_and_the_walker_ask_the_elements_first(
		tmp_path: Path) -> None:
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
def test_the_c_walker_asks_the_elements_first(tmp_path: Path) -> None:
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
