"""IPv4's total length is no shorter than the header it counts (26.1544)."""
from __future__ import annotations

from pathlib import Path

import pytest

import fourway
from every_schema import load_schema
from situc.layout import solve
from situc.resolve import resolve
from test_walker_c import COMPILER, c_verdict, image_for, python_verdict

IPV4 = Path(__file__).resolve().parents[2] / "example" / "ipv4" / "ipv4.situ"


def _header(ihl: int, total: int) -> bytes:
	return (bytes([0x40 | ihl, 0]) + total.to_bytes(2, "big") + bytes(4)
	        + bytes([64, 17]) + bytes(10) + bytes((ihl - 5) * 4))


#: (the header's words, the total length) -> whether it is one
CASES = {(5, 20): True, (5, 19): False, (5, 0): False, (5, 65535): True,
         (6, 24): True, (6, 23): False, (6, 20): False, (15, 60): True,
         (15, 59): False}


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs all four toolchains")
def test_four_backends_refuse_less(tmp_path: Path) -> None:
	command = fourway.build(tmp_path, IPV4)
	for (ihl, total), fine in CASES.items():
		for one, argv in command.items():
			said = fourway.answers(argv, _header(ihl, total), tmp_path)
			said = said.split("-- ipv4_header\n")[1].split("\n-- ")[0]
			assert ("validate 0" in said) is fine, (one, ihl, total, said)


@pytest.mark.skipif(COMPILER is None, reason="no C compiler")
def test_both_walkers_refuse_less(tmp_path: Path) -> None:
	parsed = load_schema(IPV4)
	shape  = list(resolve(parsed, solve(parsed)).structs).index("ipv4_header")
	blob   = image_for(IPV4)
	for (ihl, total), fine in CASES.items():
		data = _header(ihl, total)
		assert (python_verdict(blob, data, shape) == "0") is fine, (ihl, total)
		assert (c_verdict(tmp_path, blob, data, shape) == "0") is fine
