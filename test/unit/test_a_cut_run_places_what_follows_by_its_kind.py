"""A run the frame cuts places what follows by its kind (26.1738).

A run of fixed-size records is `count` times the record wide, known
without walking, so what follows it is placed past every record the count
declares, wherever the frame ends. A run of self-sized records is only as
wide as a walk finds, so what follows is placed where the walk stopped
(26.1679: `_span` is how far the walk reached, which places what follows).
The sweep of 26.1683 found the two placing a cut run's successor
differently; all six readers agree in each shape, and this holds them so.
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
from test_walker_c import (COMPILER, VERDICT, _build_driver,	# noqa: E402
                           _run_driver)
from walker import report				# noqa: E402
from walker.image import load				# noqa: E402

SCHEMA = """target buffer;
endian big;

struct pair {
	u8  a;
	u8  b;
}

struct word {
	u8  len;
	u8  data[len];
}

struct fixed_run {
	u8    n;
	pair  items[n];
	u8    after;
}

struct self_run {
	u8    n;
	word  items[n];
	u8    after;
}
"""

#: (struct, message, `after` as the four print it, as the walker lists it,
#: validate). None where the walker places nothing there.
CASES = [
	# Two pairs declared, the second cut: `after` is at byte 5, past it.
	("fixed_run", "0201020304", "0", None, "1"),
	("fixed_run", "02010203", "0", None, "1"),
	("fixed_run", "020102", "0", None, "1"),
	# Two words, the second cut: `after` is where the walk stopped.
	("self_run", "0201aa02bb", "2", "2", "1"),
	("self_run", "0201aa03bbcc", "3", "3", "1"),
	# Whole.
	("fixed_run", "020102030407", "7", "7", "0"),
	("self_run", "0201aa02bbcc07", "7", "7", "0"),
]


def _line(text: str, struct: str, name: str) -> str | None:
	section = text.split(f"-- {struct}\n")[1].split("\n-- ")[0]
	return next((line.split()[1] for line in section.splitlines()
	             if line.startswith(f"{name} ")), None)


def _image(path: Path) -> bytes:
	source, resolved, _ = analyse(path)
	return packer.pack(parse(source), resolved, metadata=True)[0]


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs all four toolchains")
def test_the_four_and_the_walker_place_it_alike(tmp_path: Path) -> None:
	path = tmp_path / "unit.situ"
	path.write_text(SCHEMA, encoding="ascii")
	command = fourway.build(tmp_path, path)
	image = load(_image(path))
	for struct, message, four, walked, verdict in CASES:
		data = bytes.fromhex(message)
		listed = report.listing(image, data)
		assert _line(listed, struct, "after") == walked, (struct, message)
		assert _line(listed, struct, "validate") == verdict, (struct, message)
		for name, argv in command.items():
			said = fourway.answers(argv, data, tmp_path)
			assert _line(said, struct, "after") == four, \
				(name, struct, message)
			assert _line(said, struct, "validate") == verdict, \
				(name, struct, message)


@pytest.mark.skipif(COMPILER is None, reason="needs a C compiler")
def test_the_c_walker_judges_it_alike(tmp_path: Path) -> None:
	path = tmp_path / "unit.situ"
	path.write_text(SCHEMA, encoding="ascii")
	blob = _image(path)
	names = load(blob).struct_names
	drive = _build_driver(tmp_path, blob, VERDICT)
	for struct, message, _, _, verdict in CASES:
		assert _run_driver(drive, tmp_path, bytes.fromhex(message),
		                   names.index(struct), True) == [verdict], \
			(struct, message)
