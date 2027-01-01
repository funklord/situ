"""`size(member)` in a `when`: of what it is over, or refused (26.2050).

`size(s.v.arm.m)`, and `size(s.h.d)` of a varying member a nested struct
holds, left every backend raising `UnknownName` out of `situc build`, and a
`tlv` region three of the four. One of a fixed size is that number wherever it
stands, which the image did not carry.
"""

from __future__ import annotations

from pathlib import Path

import pytest

import fourway
from situc.cli import analyse
from situc.diagnostics import SituError
from test_drawn_schemas_are_read_alike import HEAD, _read_alike
from test_walker_c import image_for, python_verdict

TEXT = """struct inner { u8 off; u16 len; }
struct text { u8 n; u8 d[n]; inner fixed; }
struct held { u8 a; text t; variant v switch (a) { case 1: inner b;
	case 2: text c; default: u8 e[a & 3]; } }
struct list { held m[2]; }
struct options { u8 a; tlv t (tag_type = u8, length_type = u8); }
"""


@pytest.mark.parametrize(("rule", "why"), [
	("size(held.t.d) == 1", "measures a member of `text`"),
	("any(e in list.m: size(e.t.d) == 1)", "measures a member of `text`"),
	("size(held.v.b.len) == 1", "measures a member of an arm"),
	("size(held.v.c.n) == 1", "measures a member of an arm"),
	("any(e in list.m: size(e.v.c.n) == 1)", "measures a member of an arm"),
	("size(options.t) == 1", "measures a `tlv` region"),
])
def test_a_size_out_of_reach_is_refused(rule: str, why: str,
		tmp_path: Path) -> None:
	schema = tmp_path / "unit.situ"
	schema.write_text(HEAD + TEXT + f'when {rule} refuse r0 "0";\n',
	                  encoding="ascii")
	with pytest.raises(SituError, match=f"`r0` {why}"):
		analyse(schema)


RULES = TEXT.replace("struct options", """struct whole { held h; }
struct options""") + """when size(held.t) == 6 refuse r0 "a text of two";
when size(held.t.fixed.len) != 2 refuse r1 "two bytes";
when size(whole.h.t.fixed) != 3 refuse r2 "three";
when any(e in list.m: size(e.t.fixed) == 3 && e.a == 9) refuse r3 "nine";
when size(held.v) == 1 refuse r4 "an arm of one byte";
when size(text.d) == 4 refuse r5 "of a text wherever one stands";
"""


def test_the_image_has_the_size_of_what_is_fixed(tmp_path: Path) -> None:
	schema = tmp_path / "unit.situ"
	schema.write_text(HEAD + RULES, encoding="ascii")
	image = image_for(schema)
	# `held` is the third struct declared and `list` the fourth.
	for struct, message, verdict in (
			(2, "00" "0161" "010203", "0"),
			(2, "00" "026161" "010203", "2"),
			(2, "05" "0161" "010203" "aa", "2"),
			(2, "00" "0461616161" "010203", "2"),
			(3, "00" "00010203" "00" "00010203", "0"),
			(3, "00" "00010203" "09" "00010203" "aa", "2")):
		assert python_verdict(image, bytes.fromhex(message),
		                      struct) == verdict, (struct, message)


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs gcc, g++ and rustc")
def test_the_readers_measure_alike(tmp_path: Path) -> None:
	messages = [bytes([a, n]) + bytes(n) + b"\x01\x02\x03" + bytes(more)
	            for a in (0, 1, 2, 5, 9) for n in range(5) for more in (0, 1, 6)]
	assert _read_alike(RULES, messages, tmp_path) > 200
