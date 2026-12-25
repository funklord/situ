"""A refusal inside the run an arm holds names the variant, in both walkers
(26.1686).

Which check refused is half of `validate`'s answer (0051). A run of
structs names the run when one of its elements refuses (26.789), and a
run in an arm names the variant (26.790), which is what the C walker
records. The Python walker left the element's own identity standing, so
the two walkers agreed that DTLS's handshake fragment of an unknown type
was malformed and named different members for it: `type` here, `body`
there.
"""
from __future__ import annotations

from pathlib import Path

import pytest

from situc.diagnostics import Source
from situc.layout import solve
from situc.pack import pack
from situc.parser import parse
from situc.resolve import resolve
from test_walker_c import COMPILER, WHY, _build_driver, c_why
from walker import report
from walker.image import load
from walker.walk import acquire

SCHEMA = """target buffer;
endian big;

enum kind : u8 {
	a = 1,
	b = 2,
	default = error,
}

struct frag {
	kind t;
	u8 len;
	u8 b[len];
}

struct plain_run {
	u8 n;
	frag pieces[n];
}

struct counted_arm {
	u8 k;
	u8 n;
	variant body switch (k) {
		case 1: frag pieces[n];
		default: u8 data[remaining];
	}
}

struct rest_arm {
	u8 k;
	variant body switch (k) {
		case 1: frag pieces[remaining];
		default: u8 data[remaining];
	}
}

struct sized_arm {
	u8 k;
	u8 n;
	variant body[n] switch (k) {
		case 1: frag pieces[remaining];
		default: u8 data[remaining];
	}
}

struct struct_arm {
	u8 k;
	variant body switch (k) {
		case 1: frag one;
		default: u8 data[remaining];
	}
}
"""

#: (struct, message, what refused). The second element's type is 9, which
#: `kind` does not name.
CASES = [
	# A run outside an arm names the run, and a struct arm the member
	# inside it: the two neighbours, which already agreed.
	("plain_run", "02010100090100", ("pieces", "bounds")),
	("struct_arm", "010900", ("t", "enum_known")),
	("counted_arm", "01020100090100", ("body", "bounds")),
	("rest_arm", "010100090100", ("body", "bounds")),
	("sized_arm", "01050100090100", ("body", "bounds")),
	# The first element refusing, and none.
	("rest_arm", "01090100", ("body", "bounds")),
	("rest_arm", "0101000201aa", report.CLEAN),
]


def _named_image() -> bytes:
	"""The image with its names, which both walkers' answers are spelled in."""
	schema = parse(Source("inline.situ", SCHEMA))
	return pack(schema, resolve(schema, solve(schema)), metadata=True)[0]


@pytest.mark.skipif(COMPILER is None, reason="needs a C compiler")
def test_both_walkers_name_the_variant(tmp_path: Path) -> None:
	blob = _named_image()
	drive = _build_driver(tmp_path, blob, WHY)
	image = load(blob)
	for struct, message, want in CASES:
		shape = image.struct_names.index(struct)
		data = bytes.fromhex(message)
		said = report.failed_check(image, acquire(image, data, shape), shape)
		assert said == want, ("python", struct, message)
		assert c_why(tmp_path, blob, data, shape, drive) == want, \
			("c", struct, message)
