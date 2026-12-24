"""A run of varints the schema counts is whole, the last not cut short
(26.1679).

`lv pair[2]` declares no length of its own, so no reader held it to the
frame: a struct's minimum counts each varint one byte, and `07 01 81`,
whose second element is cut short, validated in C, C++, Rust and Python
while the walker refused it and `required` said four bytes. Each reader
holds the frame against the run's `_span_min` now, as it does for a run the
message counts (26.735).
"""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

import fourway						# noqa: E402
from situc.diagnostics import Source			# noqa: E402
from situc.layout import solve				# noqa: E402
from situc.pack import pack				# noqa: E402
from situc.parser import parse				# noqa: E402
from situc.resolve import resolve			# noqa: E402
from test_walker_c import (COMPILER, VERDICT, _build_driver,	# noqa: E402
                           c_verdict, python_verdict)

SCHEMA = """target buffer;
endian big;
varint_type lv {
	encoding = leb128;
	max_bits  = 32;
	max_bytes = 5;
}
struct counted {
	u8  lead;
	lv  pair[2];
}
"""

#: (message, verdict): whole, the second cut short, the second longer
#: than five bytes, and each element two bytes.
CASES = [("070102", "0"), ("070181", "1"), ("0701ffffffffff7f", "1"),
         ("0781018202", "0"), ("07810182", "1")]


def _verdict(said: str) -> str:
	return said.split("-- counted\n")[1].split("validate ")[1].split("\n")[0]


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs all four toolchains")
def test_the_four_refuse_a_cut_element(tmp_path: Path) -> None:
	path = tmp_path / "unit.situ"
	path.write_text(SCHEMA, encoding="ascii")
	command = fourway.build(tmp_path, path)
	for message, verdict in CASES:
		for name, argv in command.items():
			said = fourway.answers(argv, bytes.fromhex(message), tmp_path)
			assert _verdict(said) == verdict, (name, message)


def _blob() -> bytes:
	schema = parse(Source("unit.situ", SCHEMA))
	return pack(schema, resolve(schema, solve(schema)))[0]


@pytest.mark.parametrize("message,verdict", CASES)
def test_the_python_walker_says_so(message: str, verdict: str) -> None:
	assert python_verdict(_blob(), bytes.fromhex(message)) == verdict


@pytest.mark.skipif(COMPILER is None, reason="needs a C compiler")
def test_the_c_walker_says_so(tmp_path: Path) -> None:
	blob  = _blob()
	drive = _build_driver(tmp_path, blob, VERDICT)
	for message, verdict in CASES:
		assert c_verdict(tmp_path, blob, bytes.fromhex(message),
		                 drive=drive) == verdict, message
