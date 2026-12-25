"""A refusal anywhere in a variant's arm names the variant, in both walkers
(26.1740).

26.790 put an arm's refusals in the variant's group "as every other
refusal about an arm does", the three generated readers that name a member
name the variant, and the Python walker records the variant and no check
for a bare refusal of the arm (26.1237) and for its run's elements
(26.1686). The C walker named the ARM, with the arm's own check: DHCP's
overload option past its `[max]` was `value_overload` there and `value`
here, a delimited arm with no terminator `body_pairs` and `body`, and a
struct arm measured short of its least `body_t` in both and `body` in
neither. Beside it, a counted run past 2^29 elements named no check in C
and `fits_frame` in Python, which is what both name below that count.
"""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from situc import pack as packer			# noqa: E402
from situc.cli import analyse				# noqa: E402
from situc.parser import parse				# noqa: E402
from test_walker_c import (COMPILER, WHY, _build_driver,	# noqa: E402
                           c_why)
from walker import report				# noqa: E402
from walker.image import load				# noqa: E402
from walker.walk import acquire				# noqa: E402

SCHEMA = """target buffer;
endian big;

enum colour : u8 {
	red = 1,
	blue = 2,
	default = error,
}

struct word {
	u8  len;
	u8  data[len];
}

struct kv {
	u8  k;
	u8  v;
}

struct tailed {
	u8  len;
	u8  data[len];
	u8  end;
}

struct choice {
	u8  kind;
	variant body switch (kind) {
		case 1: colour  hue;
		case 2: u8      small [max = 9];
		case 3: kv      pairs[] until ";";
		case 4: word    words[] while (len != 0);
		case 5: tailed  t;
		default: u8 raw;
	}
}

struct many {
	u32  count;
	kv   items[count];
}
"""

BODY = ("body", "bounds")

#: (struct, message, what refused).
CASES = [
	# An enum arm holding no member of it.
	("choice", "0107", BODY),
	# A scalar arm past its `[max]`.
	("choice", "020a", BODY),
	# A delimited arm with no terminator, and a `while` arm the frame ends.
	("choice", "0301020304", BODY),
	("choice", "040102", BODY),
	# A struct arm short of its least.
	("choice", "0500", BODY),
	("choice", "0503", BODY),
	# Whole.
	("choice", "0102", report.CLEAN),
	("choice", "0209", report.CLEAN),
	("choice", "03010203043b", report.CLEAN),
	# A counted run past the frame, below 2^29 elements and above it.
	("many", "0000000301020304", ("items", "fits_frame")),
	("many", "2000000001020304", ("items", "fits_frame")),
	("many", "4000000001020304", ("items", "fits_frame")),
	("many", "ffffffff01020304", ("items", "fits_frame")),
]

#: (schema, struct, message, what refused) from the corpus: json's arm cut
#: where its `elements` measures one byte, and DHCP's option overload past
#: its `[max]`, which the sweep found.
CORPUS = [
	(ROOT / "example" / "json" / "json.situ", "array", "5b5b5d", BODY),
	(ROOT / "example" / "dhcp" / "dhcp.situ", "dhcp_option",
	 "340f3639383130367f38017f7f32373931323134003901372034ff3332",
	 ("value", "bounds")),
]


def _image(path: Path) -> bytes:
	source, resolved, _ = analyse(path)
	return packer.pack(parse(source), resolved, metadata=True)[0]


def test_the_python_walker_names_the_variant(tmp_path: Path) -> None:
	path = tmp_path / "unit.situ"
	path.write_text(SCHEMA, encoding="ascii")
	image = load(_image(path))
	for struct, message, want in CASES:
		data = bytes.fromhex(message)
		shape = image.struct_names.index(struct)
		assert report.failed_check(image, acquire(image, data, shape),
		                           shape) == want, (struct, message)
	for schema, struct, message, want in CORPUS:
		image = load(_image(schema))
		shape = image.struct_names.index(struct)
		data = bytes.fromhex(message)
		assert report.failed_check(image, acquire(image, data, shape),
		                           shape) == want, (struct, message)


@pytest.mark.skipif(COMPILER is None, reason="needs a C compiler")
def test_the_c_walker_names_the_variant(tmp_path: Path) -> None:
	path = tmp_path / "unit.situ"
	path.write_text(SCHEMA, encoding="ascii")
	blob = _image(path)
	names = load(blob).struct_names
	(tmp_path / "unit").mkdir()
	why = _build_driver(tmp_path / "unit", blob, WHY)
	for struct, message, want in CASES:
		assert c_why(tmp_path / "unit", blob, bytes.fromhex(message),
		             names.index(struct), why) == want, (struct, message)
	for schema, struct, message, want in CORPUS:
		(tmp_path / struct).mkdir()
		blob = _image(schema)
		why = _build_driver(tmp_path / struct, blob, WHY)
		assert c_why(tmp_path / struct, blob, bytes.fromhex(message),
		             load(blob).struct_names.index(struct), why) == want, \
			(struct, message)
