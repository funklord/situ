"""What stands behind a variant is placed though an arm is a run of records.

    struct r { u8 k; u8 d[k]; }
    struct t { u8 v; u8 n;
               variant b switch (v) { case 1: r x[n]; default: u8 z; }
               u8 m; u8 tail[m]; }

No backend said how long such an arm is, so `m` and `tail` had no accessor in
any of the four, and `validate` took a message whose `tail` runs past its end,
which both walkers refuse (26.1877).
"""
from __future__ import annotations

import random
from pathlib import Path

import pytest

import fourway
from situc.cli import analyse
from situc.traverse import offset_unresolvable, own_members
from test_drawn_schemas_are_read_alike import HEAD, _read_alike

RECORDS = """struct r { u8 k; u8 d[k]; }
struct two { u8 a [max = 9]; u8 b; }
struct it { parameter u8 n [stream]; u8 z[n]; }
struct tree [depth = 4] { u8 l; tree kids[l]; }
struct none { }
codec crc8_smbus { kernel = polynomial(width = 8, poly = 0x07); }
impl crc8_smbus derived;
"""

#: `t` with an arm of its own in front of the members in question.
ARM  = "struct t { u8 v; u8 n; variant b switch (v) { case 1: %s } %s }\n"
TAIL = "u8 m; u8 tail[m];"

SHAPES = {
	"counted":           ARM % ("r x[n]; default: u8 z;", TAIL),
	"counted_by_schema": ARM % ("r x[2]; case 2: none no; default: u16 z;",
	                            TAIL),
	"no_other_arm":      ARM % ("r x[n]; default: error;", TAIL),
	"two_such_arms":     ARM % ("r x[n]; case 2: tree y[n]; default: u8 z;",
	                            TAIL),
	"argued":            ARM % ("it(n = n) x[2]; default: u8 z;", TAIL),
	"argued_from_outside":
		"struct t { parameter u8 p [stream]; u8 v; u8 n; variant b switch (v)"
		" { case 1: it(n = p) x[n]; default: u8 z; } u8 m; u8 tail[m]; }\n"
		"struct h { u8 p; t(p = p) one; u8 e; }\n",
	"terminated":        ARM % ('r x[] until "\\xff"; default: u8 z;', TAIL),
	"terminated_fixed":  ARM % ('two x[] until ";"; default: u8 z;', TAIL),
	"ruled":             ARM % ("r x[] while (k != 0); default: u8 z;", TAIL),
	"ruled_capped":      ARM % ("two x[] while (b != 0) max 2; default: u8 z;",
	                            TAIL),
	"of_a_tree":         ARM % ("tree x[n]; default: u8 z;", TAIL),
	"the_rest_behind":   ARM % ("r x[n]; default: u8 z;", "u8 t[remaining];"),
	"the_rest_as_records": ARM % ("r x[n]; default: u8 z;",
	                              "u8 m; r rest[remaining];"),
	"a_stated_size":
		"struct t { u8 v; u8 n; variant b[n] switch (v) { case 1:"
		" r x[remaining]; case 2: r y[2]; default: opaque; }"
		" u8 m; u8 tail[m]; }\n",
	"fixed_behind":      ARM % ("r x[n]; default: u8 z;",
	                            "u16 a; u8 c [must_eq = 1];"),
	"a_text_behind":     ARM % ("r x[n]; default: u8 z;",
	                            'u8 s[] until ";"; u8 e;'),
	"records_behind":    ARM % ("r x[n]; default: u8 z;",
	                            "u8 c; r more[c]; two last;"),
	"a_struct_behind":   ARM % ("r x[n]; default: u8 z;", "r one; u16 e;"),
	"a_pad_behind":      ARM % ("r x[n]; default: u8 z;",
	                            "pad_to(4); u8 m; u8 tail[m];"),
	"a_second_variant":  ARM % ("r x[n]; default: u8 z;",
		"u8 w; variant c switch (w) { case 1: r y[2]; default: u16 q; }"
		" u8 m; u8 tail[m];"),
	"the_same_choice":   ARM % ("r x[n]; default: u8 z;",
		"variant c switch (v) { case 1: r y[n]; default: none q; } u8 e;"),
	"three_in_a_row":    ARM % ("r x[n]; default: u8 z;",
		"variant c switch (n) { case 1: r y[2]; default: none q; }"
		" u8 o; variant d switch (o) { case 0: r g[2]; case 1: none a;"
		" default: r f[o]; } u8 e;"),
	"at_no_constant":
		"struct t { u8 a; u8 p[a]; u8 v; u8 n; variant b switch (v) {"
		" case 1: r x[n]; default: u8 z; } u8 m; u8 tail[m]; }\n",
	"a_chain_of_lengths":
		"struct t { u8 a; u8 p[a]; u8 v; u8 q[v]; u8 n; variant b switch (v)"
		" { case 1: r x[n]; default: u8 z; } u8 m; u8 s[m]; u8 o;"
		" u8 tail[o]; }\n",
	"a_version_behind":
		"struct t [version = ver] { u8 ver; u8 v; u8 n; variant b switch (v)"
		" { case 1: r x[n]; default: u8 z; } u8 m [since = 2];"
		" u16 late [since = 3]; }\nstruct h { t one; u8 e; }\n",
	"a_tag_over_it":
		"struct t { u8 v; u8 n; variant b switch (v) { case 1: r x[n];"
		" default: u8 z; } u8 m; u8 tail[m];"
		" checksum u8 c[1] covers(before) is crc8_smbus; }\n",
	"in_a_run":          ARM % ("r x[n]; default: u8 z;", TAIL)
		+ "struct h { u8 c; t all[c]; u8 e; }\n",
	"in_a_struct":       ARM % ("r x[n]; default: u8 z;", TAIL)
		+ "struct h { t one; u8 e; }\n",
	"in_an_arm":         ARM % ("r x[n]; default: u8 z;", TAIL)
		+ "struct h { u8 c; variant g switch (c) { case 1: t x[2];"
		  " default: t y; } u8 m; u8 tail[m]; }\n",
	# Walks that only the check in one pass calls, which nothing wrote.
	"asked_in_one_pass":
		"struct t { r p; u8 v; u8 n; variant b switch (v) { case 1: tree x[n];"
		" default: none z; } u16 a; r one;"
		" checksum u8 c[1] covers(before) is crc8_smbus; }\n",
	"asked_in_one_pass_of_a_run":
		"struct t { r p; u8 v; u8 n; variant b switch (v) { case 1: tree x[2];"
		' case 2: two y[] until ";" | end; default: it(n = n) z[2]; }'
		" let u8 low = n & 3; r one; decimal u16 d until \",\"; }\n"
		'struct h { t run[] until ";"; u8 e; }\n',
	"behind_a_recursion":
		"struct t [depth = 24] { u8 c; t kids[c]; u8 v; u8 n; variant b"
		" switch (v) { case 1: r x[n]; default: u8 z; } u8 m; u8 tail[m]; }\n",
	"ahead_of_a_recursion":
		"struct t [depth = 24] { u8 v; u8 n; variant b switch (v) { case 1:"
		" r x[n]; default: u8 z; } u8 c; t kids[c]; u8 m; u8 tail[m]; }\n",
}


def _messages(name: str, how_many: int) -> list[bytes]:
	"""Drawn from few bytes, so that a good part of one parses: opened by the
	arm in question more often than not, and cut wherever."""
	choose = random.Random(name)
	found  = []
	for _ in range(how_many):
		message = bytes(choose.choice(b"\x00\x00\x01\x01\x01\x02\x02\x03\x3b\xff")
		                for _ in range(choose.randrange(1, 20)))
		opening = choose.choice((b"", b"\x01\x02", b"\x01\x01", b"\x02\x01",
		                         b"\x02\x01\x02"))
		found.append((opening + message)[:choose.randrange(1, 22)])
	return found


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs gcc, g++ and rustc")
@pytest.mark.parametrize("name", SHAPES)
def test_six_readers_place_it_alike(name: str, tmp_path: Path) -> None:
	assert _read_alike(RECORDS + SHAPES[name], _messages(name, 40), tmp_path)


@pytest.mark.parametrize("name", SHAPES)
def test_every_member_is_placed(name: str, tmp_path: Path) -> None:
	schema = tmp_path / "unit.situ"
	schema.write_text(HEAD + RECORDS + SHAPES[name], encoding="ascii")
	structs = analyse(schema)[1].structs
	assert not [held.path for struct in structs.values()
	            for held in own_members(struct)
	            if offset_unresolvable(structs, struct, held)]
