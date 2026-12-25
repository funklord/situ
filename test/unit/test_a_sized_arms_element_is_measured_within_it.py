"""An element of a run in a sized arm is measured within the arm, in Rust
too (26.1688).

`variant body[n]` is its arm's frame (26.1040), and C, C++ and Python
measure each element of the arm's run over the bytes to the variant's end.
Rust measured it over the rest of the message: a `sentence` claiming 130
words, two of them there, read on past the variant into the bytes after it
and was BOUNDS for the run, where the other five measure it whole within
the arm and refuse its count.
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
from walker import report				# noqa: E402
from walker.image import load				# noqa: E402

SCHEMA = """target buffer;
endian big;

struct word {
	u8 c[] until ";" max 8;
}

struct sentence {
	u8 count [max = 6];
	word words[count];
}

struct book {
	u8 k;
	u8 size;
	variant body[size] switch (k) {
		case 1: sentence sentences[remaining];
		default: u8 data[remaining];
	}
	u8 after;
}
"""

#: (message, validate): `01 06`, the arm's six bytes, and the byte after.
CASES = [
	# 130 words claimed, two there: the count's `[max]`, measured in the arm.
	("01068261623b633bff", "2"),
	("01068261623b633b3b3b3b3bff", "2"),
	# Two words, whole.
	("01060261623b633bff", "0"),
	# Three claimed and two there: the run's last word cut by the arm.
	("01060361623b633bff", "1"),
]


def _validate(text: str) -> str:
	section = text.split("-- book\n")[1].split("\n-- ")[0]
	return next(line.split()[1] for line in section.splitlines()
	            if line.startswith("validate "))


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs all four toolchains")
def test_each_reader_measures_the_element_in_the_arm(tmp_path: Path) -> None:
	path = tmp_path / "unit.situ"
	path.write_text(SCHEMA, encoding="ascii")
	command = fourway.build(tmp_path, path)
	source, resolved, _ = analyse(path)
	image = load(packer.pack(parse(source), resolved, metadata=True)[0])
	for message, want in CASES:
		data = bytes.fromhex(message)
		assert _validate(report.listing(image, data)) == want, \
			("walker", message)
		for name, argv in command.items():
			assert _validate(fourway.answers(argv, data, tmp_path)) == want, \
				(name, message)
