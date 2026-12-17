"""A member placed by an arm the struct's argument chooses (26.1535).

PUBLISH's property length in MQTT 5: a varint behind a packet identifier that
is there when the QoS in the fixed header says so. C's varint accessors, and a
text number's, took no argument and named one, so the header did not compile;
every kind of member is put there now, and the four agree on each.
"""
from __future__ import annotations

from pathlib import Path

import pytest

import fourway

HEAD = """target buffer;
endian big;
bit_order msb_first;
varint_type vint { encoding = leb128; max_bits = 28; max_bytes = 4; minimal; }
struct nothing {}
struct two { u8 n; u8 d[n]; }
"""
#: The member, its bytes with three more after it, and what breaks it.
MEMBERS = {
	"scalar":    ("u16 m [max = 9]; u8 tail[remaining];", "0007616263", "00ff616263"),
	"varint":    ("vint m [max = 400]; u8 tail[m];", "03616263", "8300616263"),
	"varints":   ("u8 c; vint m[c]; u8 tail[remaining];", "02018302616263",
	              "0380"),
	"digits":    ('decimal u16 m until ","; u8 tail[m];', "332c616263",
	              "782c616263"),
	"fixed":     ("decimal u16 m[2]; u8 tail[m];", "3033616263", "3078616263"),
	"delimited": ('u8 m[] until "\\n"; u8 tail[remaining];', "78790a616263",
	              "7879616263"),
	"nested":    ("two m; u8 tail[m.n];", "03646566616263", "09646566616263"),
	"run":       ("u8 c; two m[c]; u8 tail[remaining];", "0201780100616263",
	              "0901"),
	"counted":   ("vint c; u16 m[c]; u8 tail[remaining];", "0200010002616263",
	              "09000100"),
}


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs all four toolchains")
@pytest.mark.parametrize("name", sorted(MEMBERS))
def test_four_backends_place_it_alike(name: str, tmp_path: Path) -> None:
	member, good, bad = MEMBERS[name]
	schema = tmp_path / "unit.situ"
	schema.write_text(HEAD + f"""struct inner {{
	parameter u2 q [stream];
	variant ident switch (q) {{
		case 0:  nothing none;
		default: u16     id;
	}}
	{member}
}}
struct outer {{ u2 q; u6 rest; inner(q = q) body; }}
""", encoding="ascii")
	command = fourway.build(tmp_path, schema)
	for lead in ("00", "400001"):
		for body, fine in ((good, True), (bad, False)):
			said = {one: fourway.answers(argv, bytes.fromhex(lead + body),
			                             tmp_path).split("-- outer\n")[1]
			        for one, argv in command.items()}
			given = {one: next(line for line in text.splitlines()
			                   if line.startswith("validate "))
			         for one, text in said.items()}
			assert {line == "validate 0" for line in given.values()} \
				== {fine}, (lead, body, given)
