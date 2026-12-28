"""A walker that is not told what a struct is handed says so (26.1874).

`j` reads through `in` a struct `in` itself hands an argument, which no
walker works out from here. The C walker said `cannot-say`; the Python
walker refused a message the four languages accept, and where the image
carried no program for the argument its listing raised.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from test_walker_c import COMPILER, WHY, c_verdict, image_for, python_verdict
from walker import report
from walker.image import load
from walker.walk import Unhanded, acquire, child_args

SCHEMA = """\
target buffer;
endian big;
struct a { parameter u8 k [stream]; u8 m; u8 q[k]; }
struct g { u8 n; a(k = n) one; }
struct j { g in; u8 x[in.one.m]; u8 z; }
"""

MESSAGE = bytes.fromhex("0102aabbccdd")


def _image(tmp_path: Path) -> bytes:
	schema = tmp_path / "unit.situ"
	schema.write_text(SCHEMA, encoding="ascii")
	return image_for(schema)


def test_the_python_walker_says_nothing_of_the_message(tmp_path: Path) -> None:
	raw = _image(tmp_path)
	assert python_verdict(raw, MESSAGE, 2) == "cannot-say"
	assert not [line for line in report.listing_of(load(raw), MESSAGE, 2)
	            if line.startswith("validate")]


@pytest.mark.skipif(COMPILER is None, reason=WHY)
def test_and_the_c_walker_does_not_either(tmp_path: Path) -> None:
	assert c_verdict(tmp_path, _image(tmp_path), MESSAGE, 2) == "cannot-say"


def test_an_argument_without_a_program_is_named_as_missing(
		tmp_path: Path) -> None:
	image = load(_image(tmp_path))
	assert not image.unhanded
	member = next(iter(image.arguments))
	image.arguments.clear()
	image.unhanded = frozenset({member})
	with pytest.raises(Unhanded):
		child_args(acquire(image, MESSAGE, 1), member)
	assert report.listing_of(image, MESSAGE, 1)[:1] != []
