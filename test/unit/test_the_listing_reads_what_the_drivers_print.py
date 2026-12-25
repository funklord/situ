"""The Python walker's listing reads three lines as the drivers print them
(26.1741).

An arm under a byte-run enum was read through `_value_of`, which refuses
a run, so it was listed as not selected or not at all; the scalars of a
sealed region waived with `[allow_unverified_read]` were listed by
nothing; and a reserved member was `<reserved0>` where the drivers print
`reserved0`.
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
from walker.walk import acquire				# noqa: E402

SCHEMA = """target buffer;
endian big;

codec sealing_aead {
	length_preserving;
	seekable;
	authenticated;
	invertible;
	deterministic;
}

impl sealing_aead extern "my_sealing_aead";

enum kind_t : u8[2] {
	aa = "AA",
	bb = "BB",
	default = pass,
}

struct bytekind {
	u8      length;
	kind_t  kind;
	variant body[length] switch (kind) {
		case kind_t.aa: u8 one;
		default: u8 data[length];
	}
}

struct unverified {
	u8  hop;
	sealed body(sealing_aead) [allow_unverified_read] {
		u16  seq;
	}
	tag u8  mac[16] covers(body);
}

struct held {
	reserved u8 [must_be_zero];
	u8  x;
}
"""

#: (struct, message, the members whose lines are compared).
CASES = [
	("bytekind", "0241417b", ("body_one", "body_data")),
	("bytekind", "0258587b7c", ("body_one", "body_data")),
	("unverified", bytes(range(1, 28)).hex(), ("body_seq",)),
]


def _lines(text: str, struct: str) -> dict[str, str]:
	section = text.split(f"-- {struct}\n")[1].split("\n-- ")[0]
	return {line.split()[0]: line for line in section.splitlines() if line}


def _image(path: Path) -> object:
	source, resolved, _ = analyse(path)
	return load(packer.pack(parse(source), resolved, metadata=True)[0])


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs all four toolchains")
def test_the_listing_reads_each_line_as_the_four(tmp_path: Path) -> None:
	path = tmp_path / "unit.situ"
	path.write_text(SCHEMA, encoding="ascii")
	command = fourway.build(tmp_path, path)
	image = _image(path)
	for struct, message, names in CASES:
		data = bytes.fromhex(message)
		walked = _lines(report.listing(image, data), struct)	# type: ignore[arg-type]
		for name, argv in command.items():
			said = _lines(fourway.answers(argv, data, tmp_path), struct)
			for one in names:
				assert walked.get(one) == said[one], \
					(name, struct, message, one)


def test_a_reserved_member_is_named_as_the_drivers_name_it(
		tmp_path: Path) -> None:
	path = tmp_path / "unit.situ"
	path.write_text(SCHEMA, encoding="ascii")
	image = _image(path)
	shape = image.struct_names.index("held")	# type: ignore[attr-defined]
	data = bytes.fromhex("0105")
	assert report.failed_check(image, acquire(image, data, shape),	# type: ignore[arg-type]
	                           shape) == ("reserved0", "must_be_zero")
