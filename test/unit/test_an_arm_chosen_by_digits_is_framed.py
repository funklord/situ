"""`required` over an arm chosen by a number in digits (26.1826).

C waited for as many bytes as the number's type is wide before it read one,
and framed by the arm of zero until then: a message cut in the arm was whole.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

import fourway						# noqa: E402


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs all four toolchains")
@pytest.mark.parametrize("number, message", [
	("decimal u32 k[1];", b"5ab"), ("decimal u32 k[3];", b"005ab"),
	('hex u32 k until "\r\n" max 10;', b"5\r\nab"),
	('decimal u32 k until ";";', b"5;ab"), ("u32 k;", b"\0\0\0\5ab"),
])
def test_no_message_cut_in_the_arm_is_whole(tmp_path: Path, number: str,
		message: bytes) -> None:
	schema = tmp_path / "unit.situ"
	schema.write_text("target buffer;\nendian big;\n"
	                  "struct two { u8 a; u8 b; }\nstruct none { }\n"
	                  "struct r { "
	                  + number.replace("\r\n", "\\r\\n")
	                  + " variant v switch (k) { case 0: none n; "
	                  "default: two t; } }\n", encoding="ascii")
	for name, argv in fourway.build(tmp_path, schema).items():
		said = fourway.answers(argv, message, tmp_path).split("-- r\n")[1]
		asked = next(line for line in said.splitlines()
		             if line.startswith("required()")).split()[1:]
		assert [one.startswith("*") for one in asked[:len(message) + 1]] \
			== [False] * len(message) + [True], (name, asked)
