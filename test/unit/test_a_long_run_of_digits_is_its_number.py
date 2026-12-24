"""A text number with many leading zeros is the number its digits say
(26.1649).

Python's `parse_uint` handed the whole run to `int`, which refuses a string
of more than 4300 digits, so `0` * 4301 + `5` was no number where C's
`situ_parse_uint`, digit by digit, and PicoLisp's `situ_uint` read 5. Found
by the worker that taught PicoLisp text numbers (26.1647).
"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "runtime" / "python"))



def test_leading_zeros_past_python_s_digit_limit() -> None:
	import situ_runtime					# type: ignore[import-not-found]
	assert situ_runtime.parse_uint(b"0" * 4301 + b"5", 10, 255) == 5
	assert situ_runtime.parse_uint(b"0" * 9000, 8, 7) == 0


def test_what_it_refused_it_still_refuses() -> None:
	import situ_runtime
	for raw, radix, limit in ((b"", 10, 9), (b" 1", 10, 9), (b"0x1", 16, 9),
	                          (b"1" * 65, 2, 2**64 - 1), (b"256", 10, 255),
	                          (b"1" + b"0" * 5000, 10, 2**64 - 1)):
		assert situ_runtime.parse_uint(raw, radix, limit) is None, raw[:10]
	assert situ_runtime.parse_uint(b"1" * 64, 2, 2**64 - 1) == 2**64 - 1
