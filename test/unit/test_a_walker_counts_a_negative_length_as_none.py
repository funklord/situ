"""A run whose length goes negative holds no element in the C walker too
(26.1684).

14.2b reads a negative length as zero, and every reader holds a run's
count there: the four print `value len=0` for BLE's `value[length - 1]`
with a `length` of 0, the Python walker's listing says the same, and the C
walker's width is 0. Its `situ_walk_count` alone answered BOUNDS, so a
device asking the run how many elements it holds was refused where every
other reader says none.
"""
from __future__ import annotations

from pathlib import Path

import pytest

from test_walker_c import (COMPILER, ELEMENTS, WIDTHS, _build_driver,
                           _inline_image, _run_driver, python_elements,
                           python_widths, shape_named_text)

SCHEMA = """target buffer;
endian big;

struct ad {
	u8 length [min = 1];
	u8 type;
	u8 value[length - 1];
}

struct scaled {
	u8 n [min = 5];
	u16 body[(n - 5) * 2];
	u8 tail;
}
"""

#: (struct, message, elements, widths): a length of 0 against 1 and
#: more, so a walker answering zero for everything cannot pass.
CASES = [
	("ad", "0001", ["refused", "refused", "0:"], ["1", "1", "0"]),
	("ad", "000141", ["refused", "refused", "0:"], ["1", "1", "0"]),
	("ad", "010141", ["refused", "refused", "0:"], ["1", "1", "0"]),
	("ad", "020141", ["refused", "refused", "1:65"], ["1", "1", "1"]),
	("scaled", "02ff", ["refused", "0:", "refused"], ["1", "0", "1"]),
	("scaled", "060001000200ff", ["refused", "2:1,2", "refused"],
	 ["1", "4", "1"]),
]


@pytest.mark.skipif(COMPILER is None, reason="needs a C compiler")
def test_both_walkers_count_a_negative_length_as_none(tmp_path: Path) -> None:
	blob = _inline_image(SCHEMA)
	(tmp_path / "elements").mkdir()
	(tmp_path / "widths").mkdir()
	elements = _build_driver(tmp_path / "elements", blob, ELEMENTS)
	widths = _build_driver(tmp_path / "widths", blob, WIDTHS)
	for struct, message, counts, sizes in CASES:
		shape = shape_named_text(SCHEMA, struct)
		data = bytes.fromhex(message)
		assert python_elements(blob, data, shape) == counts, message
		assert _run_driver(elements, tmp_path / "elements", data, shape,
		                   False) == counts, message
		assert python_widths(blob, data, shape) == sizes, message
		assert _run_driver(widths, tmp_path / "widths", data, shape,
		                   False) == sizes, message
