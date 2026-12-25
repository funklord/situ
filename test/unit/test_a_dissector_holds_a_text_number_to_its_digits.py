"""A dissector says why `validate` refuses a text number's bytes
(26.1732).

Every reader refuses a text number whose bytes do not parse in its radix
or pass its ceiling -- the walker's `digits` -- and one not in its one
`[minimal]` spelling, `digits_minimal`. A tshark sweep found 605 such
frames shown as well formed, most of them JSON numbers. Each is MALFORMED
now, `<member>_digits` or `<member>_digits_minimal`, asked as the walker
asks it -- `digits_of`, `spelled`, `parse_digits` or
`parse_scaled_digits`, in that order -- with the packer's rows: the
spelling `_spelled` writes and the ceiling of `digits_ceiling`. The value
is still shown as it stands.

Asked of tshark over a fixed width at a fixed offset and at one the walk
decides, `[padded]`, hexadecimal and octal digits, and delimited signed,
`[minimal]` and scaled numbers, each frame's experts held to the walker's
verdict and the check it names.
"""
from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from test_a_dissector_holds_a_value_to_its_check import shown_by_tshark, \
	walker_says
from walker import report

TSHARK    = shutil.which("tshark")
TEXT2PCAP = shutil.which("text2pcap")

SCHEMA = """target buffer;
endian big;
struct fixed {
	decimal u16  n[3];
	hex u16      h[3] [minimal];
	octal u32    m[4] [padded];
}
struct moved {
	u8           k;
	u8           skip[k];
	decimal u16  s[4];
	u8           last;
}
struct signed {
	decimal i16  s until ",";
}
struct spelled {
	decimal u16  code until " " max 4 [minimal];
	scaled i64   value until ";";
}
"""

#: (struct, frame, the member refused and its check, or None).
CASES: list[tuple[str, str, tuple[str, str] | None]] = [
	("fixed", "393939 666666 30373535", None),
	("fixed", "303030 616263 37000000", None),
	("fixed", "313233 616263 00000000", None),
	("fixed", "312a33 616263 30373535", ("n", "digits")),
	("fixed", "2d3132 616263 30373535", ("n", "digits")),
	("fixed", "313233 306263 30373535", ("h", "digits_minimal")),
	("fixed", "313233 414243 30373535", ("h", "digits_minimal")),
	("fixed", "313233 616267 30373535", ("h", "digits")),
	("fixed", "313233 616263 30373835", ("m", "digits")),
	("fixed", "313233 616263 00370000", ("m", "digits")),
	("moved", "00 31323334 07", None),
	("moved", "02 eeee 30303030 07", None),
	("moved", "00 2d313233 07", ("s", "digits")),
	("moved", "01 ee 31202020 07", ("s", "digits")),
	("moved", "00 31322b33 07", ("s", "digits")),
	("signed", "2d313233 2c", None),
	("signed", "3332373637 2c", None),
	("signed", "2d3332373638 2c", None),
	("signed", "2d30 2c", ("s", "digits")),
	("signed", "2d 2c", ("s", "digits")),
	("signed", "3332373638 2c", ("s", "digits")),
	("signed", "2d3332373639 2c", ("s", "digits")),
	("spelled", "323030 20 31322e35 3b", None),
	("spelled", "30 20 2d35 3b", None),
	("spelled", "323030 20 39323233333732303336383534373735383037 3b",
	 None),
	("spelled", "303230 20 31 3b", ("code", "digits_minimal")),
	("spelled", "20 31 3b", ("code", "digits_minimal")),
	("spelled", "327830 20 31 3b", ("code", "digits")),
	("spelled", "323030 20 3165 3b", ("value", "digits")),
	("spelled", "323030 20 31322e 3b", ("value", "digits")),
	("spelled", "323030 20 3b", ("value", "digits")),
	("spelled", "323030 20 39323233333732303336383534373735383038 3b",
	 ("value", "digits")),
]


@pytest.mark.skipif(TSHARK is None or TEXT2PCAP is None,
                    reason="needs tshark and text2pcap")
def test_a_refused_text_number_is_malformed_to_tshark(tmp_path: Path) -> None:
	said, image = shown_by_tshark(tmp_path, SCHEMA, CASES)
	wrong = []
	for (struct, frame, wanted), experts in zip(CASES, said):
		want = set() if wanted is None \
			else {f"situ.{struct}.{wanted[0]}_{wanted[1]}"}
		if experts != want:
			wrong.append(f"{struct} {frame}: tshark says {sorted(experts)},"
			             f" wanted {sorted(want)}")
		walked = walker_says(image, struct, bytes.fromhex(frame))
		if walked != (report.CLEAN if wanted is None else wanted):
			wrong.append(f"{struct} {frame}: the walker says {walked}")
	assert not wrong, "\n".join(wrong)
	# Both checks are met, at a fixed offset, a walked one and a delimited
	# member.
	assert {(one[0], one[2][1]) for one in CASES if one[2] is not None} \
		>= {("fixed", "digits"), ("fixed", "digits_minimal"),
		    ("moved", "digits"), ("signed", "digits"), ("spelled", "digits"),
		    ("spelled", "digits_minimal")}
