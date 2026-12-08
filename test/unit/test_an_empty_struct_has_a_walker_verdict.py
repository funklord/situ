"""Both walkers answer `validate` for a struct with no members (26.1356).

The C walker's driver asks a whole-struct question -- the verdict, and
which check refused -- from inside the loop over the struct's members, so
a struct with none printed nothing at all where the Python walk says `0`.
An import of Kaitai's JPEG keeps nothing of its root, `struct jpeg { }`,
and the real-file differential met it as an empty answer rather than a
disagreement. The loop runs once at least for those two asks.
"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "test" / "unit"))

import pytest							# noqa: E402

from test_walker_c import (COMPILER, c_verdict, c_why,		# noqa: E402
                           packed_text, python_verdict, shape_named_text)
from walker import report					# noqa: E402

SCHEMA = """target buffer;
endian little;
struct empty { }
struct other { u8 a; }
"""


@pytest.mark.skipif(COMPILER is None, reason="no C compiler")
def test_the_verdict_and_the_check_are_answered(tmp_path: Path) -> None:
	blob  = packed_text(SCHEMA)
	shape = shape_named_text(SCHEMA, "empty")
	for message in (b"", b"\x01\x02"):
		assert c_verdict(tmp_path, blob, message, shape) \
			== python_verdict(blob, message, shape) == "0", message
		assert c_why(tmp_path, blob, message, shape) == report.CLEAN, message
