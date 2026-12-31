"""26.1840: digits in a sealed region, and a variant sized by a field there.

A gate reads scalars and byte runs. It was given a text number as one: C's
open called an accessor nobody wrote, and the C++ and Rust gates read the
ASCII of `12;` as a big-endian integer. `inside()` reads those members, as it
does what a gate cannot scan.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import fourway								# noqa: E402
from test_a_length_read_inside_a_sealed_region import (	# noqa: E402
	HEAD, WAIVED, _said)

from situc.cli import analyse						# noqa: E402
from situc.pack import pack						# noqa: E402
from situc.parser import parse						# noqa: E402
from walker import report						# noqa: E402
from walker.image import load						# noqa: E402

STRUCT = ("struct pair { u8 x; u8 y; }\n"
          "struct r { u8 n; u8 nonce[2]; tag u8 t[2] covers(w);"
          " sealed w(gcm, nonce = nonce)%s { %s } }\n")

#: What the region holds, a body for it, and the same made wrong. The region
#: starts at 5.
INSIDE = {
	"three digits":		("decimal u32 d[3]; u8 z;", b"012\x07", b"0x2\x07"),
	"counted digits":	("u8 a; decimal u32 d[a]; u8 z;",
				 b"\x02" b"12\x07", b"\x02" b"1;\x07"),
	"digits to a mark":	('decimal u32 d[] until ";"; u8 z;',
				 b"12;\x07", b"1x;\x07"),
	"digits it counts by":	("decimal u8 d[1]; u8 y[d]; u8 z;",
				 b"2\x01\x02\x07", b"x\x01\x02\x07"),
	"a size read there":	("u8 a; variant v[a] switch (a)"
				 " { case 1: u8 e; default: u8 f[remaining]; } u8 z;",
				 b"\x02\x01\x02\x07", b"\x09\x01\x02\x07"),
	# The `;` is in the variant, or behind it (26.1900).
	"a mark in an arm":	("u8 a; u8 g; variant v[g] switch (a)"
				 ' { case 1: u8 e; default: u8 f[] until ";"; } u8 z;',
				 b"\x02\x02A;\x07", b"\x02\x01A;\x07"),
	"digits in an arm":	("u8 a; u8 g; variant v[g] switch (a)"
				 ' { case 1: u8 e; default: decimal u8 f until ";"; }'
				 " u8 z;", b"\x02\x022;\x07", b"\x02\x012;\x07"),
	# C did not compile the encoding of one (26.1930).
	"text in an arm":	("u8 a; u8 g; variant v[g] switch (a)"
				 " { case 1: u8 e; default: u8 f[remaining]"
				 " [encoding = ascii]; } u8 z;",
				 b"\x02\x02AB\x07", b"\x02\x02A\xff\x07"),
	"wide text in an arm":	("u8 a; u8 g; variant v[g] switch (a)"
				 " { case 1: u8 e; default: u16 f[remaining]"
				 " [encoding = utf16le]; } u8 z;",
				 b"\x02\x02A\x00\x07", b"\x02\x02\x00\xdc\x07"),
	"records in an arm":	("u8 a; u8 g; variant v[g] switch (a)"
				 ' { case 1: u8 e; default: pair f[] until ";"; } u8 z;',
				 b"\x02\x03AB;\x07", b"\x02\x02AB;\x07"),
}


@pytest.mark.skipif(not fourway.COMPLETE, reason="a backend is missing")
@pytest.mark.parametrize("waived", ["", WAIVED], ids=["gated", "waived"])
@pytest.mark.parametrize("inside", INSIDE.values(), ids=INSIDE.keys())
def test_the_readers_agree_on_it(tmp_path: Path,
		inside: tuple[str, bytes, bytes], waived: str) -> None:
	held, right, wrong = inside
	schema = tmp_path / "unit.situ"
	schema.write_text(HEAD + STRUCT % (waived, held))
	source, resolved, _ = analyse(schema)
	image    = load(pack(parse(source), resolved, metadata=True)[0])
	commands = fourway.build(tmp_path, schema)
	for body, well in ((right, True), (wrong, False)):
		message = b"\x01\x01\x07\x07\x09" + body
		said = {name: _said(fourway.answers(argv, message, tmp_path))
		        for name, argv in commands.items()}
		for name, lines in said.items():
			assert lines == said["c"], (name, message.hex())
		# A gated region is refused when it is opened, a waived one by the
		# struct's own `validate`.
		# The walker says no verdict of a region its codec would open, and
		# what it does say of a well-formed message is what they say.
		heads = {line.split(" ")[0]: line for line in said["c"]}
		for line in _said(report.listing(image, message)) if well else []:
			assert heads.get(line.split(" ")[0], line) == line, message.hex()
		if waived:
			assert ("validate 0" in said["c"]) == well, message.hex()
		else:
			assert f"w refused=1 opened={int(well)}" in said["c"], \
				message.hex()


def test_no_gate_reads_digits_as_a_number(tmp_path: Path) -> None:
	from situc.codegen.cpp.emit import generate
	schema = tmp_path / "unit.situ"
	schema.write_text(HEAD + STRUCT % ("", INSIDE["digits to a mark"][0]))
	source, resolved, _ = analyse(schema)
	text = generate(parse(source), resolved, "unit").header
	gate = text.split("class w_gate")[1].split("\n\t};")[0]
	assert "situ_get_be32" not in gate and "inside(" in gate
