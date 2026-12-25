"""A run of records in a sized variant's arm is asked as a run anywhere is
(26.1683).

`variant body[n]` frames its arm (26.1040), and the four readers held only
the elements to that frame. So the run's own questions -- does every record
fit, does the run end by its terminator or its `while` -- came after its
elements or not at all: DTLS's handshake fragments, one refused by its own
rule and the next cut by the record's length, were CONSTRAINT in the four
and BOUNDS in both walkers, and `until ";"` with no `;` in the arm passed
in C, was BOUNDS in C++, Rust and Python, and CONSTRAINT in the walkers --
as it is for the same run at the top level, in a nested struct or in an
arm the variant does not size. The walkers were right throughout.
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

struct frag {
	u8 t;
	u8 len;
	u8 b[len];
}

when frag.t == 0 refuse zero_type "a fragment's type is not zero";

struct by_rest {
	u8 k;
	u8 n;
	variant body[n] switch (k) {
		case 1: frag pieces[remaining];
		default: u8 data[remaining];
	}
	u8 after;
}

struct by_terminator {
	u8 k;
	u8 n;
	variant body[n] switch (k) {
		case 1: frag pieces[] until ";";
		default: u8 data[remaining];
	}
	u8 after;
}

struct by_terminator_or_end {
	u8 k;
	u8 n;
	variant body[n] switch (k) {
		case 1: frag pieces[] until ";" | end;
		default: u8 data[remaining];
	}
	u8 after;
}

struct by_rule {
	u8 k;
	u8 n;
	variant body[n] switch (k) {
		case 1: frag pieces[] while (t != 9);
		default: u8 data[remaining];
	}
	u8 after;
}

struct by_rule_or_end {
	u8 k;
	u8 n;
	variant body[n] switch (k) {
		case 1: frag pieces[] while (t != 9) | end;
		default: u8 data[remaining];
	}
	u8 after;
}

struct in_the_default {
	u8 k;
	u8 n;
	variant body[n] switch (k) {
		case 2: u8 data[remaining];
		default: frag pieces[] until ";";
	}
	u8 after;
}
"""

#: (struct, message, validate). Each message is `k n`, the arm's `n` bytes,
#: and the byte after the variant.
CASES = [
	# A record past the arm before the rule of the one in front of it: the
	# frame first, as for the run anywhere (26.789) -- DTLS's shape.
	("by_rest", "01080101aa00000109bbff", "1"),
	# A stray byte no record accounts for, before that rule too.
	("by_rest", "01060101aa000001ff", "1"),
	# The run whole, and an element's own rule.
	("by_rest", "01050101aa0000ff", "2"),
	("by_rest", "01030101aaff", "0"),
	# No terminator in the arm: the run does not end ...
	("by_terminator", "01030101aaff", "2"),
	# ... nor where a record is cut by the arm's end ...
	("by_terminator", "01050101aa0109ff", "2"),
	("by_terminator", "01040101aa3bff", "0"),
	# ... unless `| end` lets the arm's end end it, and then a cut record
	# ends it there (26.680), as at the top level.
	("by_terminator_or_end", "01050101aa0109ff", "0"),
	("by_terminator_or_end", "01030101aaff", "0"),
	# A `while` the arm's end stopped, not its rule.
	("by_rule", "01030101aaff", "2"),
	("by_rule", "01040101aa3bff", "2"),
	("by_rule_or_end", "01030101aaff", "0"),
	# The arm `default:` selects is held alike.
	("in_the_default", "01050101aa0109ff", "2"),
	("in_the_default", "01040101aa3bff", "0"),
]


def _image(path: Path) -> bytes:
	source, resolved, _ = analyse(path)
	return packer.pack(parse(source), resolved, metadata=True)[0]


def _validate(text: str, struct: str) -> str:
	section = text.split(f"-- {struct}\n")[1].split("\n-- ")[0]
	return next(line.split()[1] for line in section.splitlines()
	            if line.startswith("validate "))


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs all four toolchains")
def test_the_four_and_the_walker_ask_the_run_first(tmp_path: Path) -> None:
	path = tmp_path / "unit.situ"
	path.write_text(SCHEMA, encoding="ascii")
	command = fourway.build(tmp_path, path)
	image = load(_image(path))
	for struct, message, want in CASES:
		data = bytes.fromhex(message)
		assert _validate(report.listing(image, data), struct) == want, \
			("walker", struct, message)
		for name, argv in command.items():
			said = fourway.answers(argv, data, tmp_path)
			assert _validate(said, struct) == want, (name, struct, message)


@pytest.mark.skipif(COMPILER is None, reason="needs a C compiler")
def test_the_c_walker_asks_the_run_first(tmp_path: Path) -> None:
	path = tmp_path / "unit.situ"
	path.write_text(SCHEMA, encoding="ascii")
	blob = _image(path)
	names = load(blob).struct_names
	drive = _build_driver(tmp_path, blob, VERDICT)
	for struct, message, want in CASES:
		assert _run_driver(drive, tmp_path, bytes.fromhex(message),
		                   names.index(struct), True) == [want], \
			(struct, message)
