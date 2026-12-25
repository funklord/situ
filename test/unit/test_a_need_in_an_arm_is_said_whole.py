"""`required` says an arm's length and an arithmetic size whole (26.1685).

26.651 reads a length unbounded where `required` asks, so that a message
stating three gigabytes is asked for three and not for the 2^31 - 1 a
caller can supply and then be handed a body cut short; 26.1355 and 26.1536
said a sized variant's own size whole where 64 bits hold it. Two lengths
still went through the bound: an arm's, `variant p switch (k) { case 4: u8
b[n]; }`, and a run sized by arithmetic, `u8 b[align_up(n, 4)]`. All four
readers answered 2^31 and a few bytes for openmlx4's FS2 sections, whose
EMT arm is `bytes[align_up(hdr.size, 4)]`, and Python alone answered the
size stated where the discriminant was a nested header's.
"""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

import fourway						# noqa: E402

SCHEMA = """target buffer;
endian big;

struct plain {
	u32 n;
	u8  b[n];
	u8  t;
}

struct aligned {
	u32 n;
	u8  b[align_up(n, 4)];
	u8  t;
}

struct arm {
	u32 k;
	u32 n;
	variant p switch (k) {
		case 4: u8 b[n];
		case 5: u8 c[align_up(n, 4)];
		default: u8 d[n * 4];
	}
	u8 t;
}

struct head {
	u32 k;
	u32 n [max = 0x400000];
}

struct nested_arm {
	head h;
	variant p switch (h.k) {
		case 4: u8 b[align_up(h.n, 4)];
		default: u8 d[h.n * 4];
	}
	u8 t;
}
"""

STATED = 0x8CDFD000

#: (struct, message, the need `required` answers once it has all of it).
CASES = [
	# A lone field was said whole already, and is the control.
	("plain", "8cdfd000dead9270", STATED + 5),
	("aligned", "8cdfd000dead9270", STATED + 5),
	("aligned", "00000005aabbccddeeff", 4 + 8 + 1),
	("arm", "000000048cdfd000dead9270", 8 + STATED + 1),
	("arm", "000000058cdfd000dead9270", 8 + STATED + 1),
	# A product is over bounded numbers (26.1536), and past 32 bits
	# whichever way it is read: saturated.
	("arm", "000000018cdfd000dead9270", 0xFFFFFFFF),
	("arm", "0000000400000003aabbccdd", 8 + 3 + 1),
	("nested_arm", "000000048cdfd000dead9270", 8 + STATED + 1),
]


def _need(text: str, struct: str) -> int:
	section = text.split(f"-- {struct}\n")[1].split("\n-- ")[0]
	line = next(one for one in section.splitlines()
	            if one.startswith("required() "))
	return int(line.split()[-1].lstrip("*"))


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs all four toolchains")
def test_the_four_say_the_need_whole(tmp_path: Path) -> None:
	path = tmp_path / "unit.situ"
	path.write_text(SCHEMA, encoding="ascii")
	command = fourway.build(tmp_path, path)
	for struct, message, want in CASES:
		for name, argv in command.items():
			said = fourway.answers(argv, bytes.fromhex(message), tmp_path)
			assert _need(said, struct) == want, (name, struct, message)
