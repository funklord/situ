"""`switch (remaining)` in a struct that is another's member (26.2040).

The member is read in a frame of its own length, and a tail no arm takes gave
it none of that tail: it saw 0 left, and chose its arm by that, so a file
ending in half a trailer was accepted where the same struct read alone
refused it.
"""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest

import fourway
from test_drawn_schemas_are_read_alike import HEAD, _read_alike

SCHEMA = HEAD + """struct no { }
struct a { u8 n; u8 d[n]; variant l switch (remaining) {
	case 0: no none; case 3: u8 t[3]; default: error; } }
struct a_fixed { u8 x; a held; }
struct a_moved { u8 k; u8 x[k]; a held; }
struct g { u8 m; variant l switch (remaining) {
	case 2: error; case 3: u8 t[3]; default: u8 r[remaining]; } }
struct g_fixed { u8 x; g held; }
struct g_moved { u8 k; u8 x[k]; g held; }
struct o { u8 m; variant l switch (remaining) {
	case 2: opaque; case 3: u8 t[3]; default: error; } }
struct o_fixed { u8 x; o held; }
struct o_moved { u8 k; u8 x[k]; o held; }
struct keyed { u8 k; variant l switch (k) {
	case 2: opaque; case 3: u8 t[3]; default: error; } }
"""

#: What stands before the tail, and the tails of 0 to 5 bytes accepted.
ACCEPTED = {
	"a": ("0100", "0 3"), "g": ("01", "0 1 3 4 5"), "o": ("01", "2 3"),
}


@pytest.mark.skipif(shutil.which("cc") is None, reason="needs a C compiler")
def test_six_readers_read_it_alike(tmp_path: Path) -> None:
	messages = [bytes([1, 2, 0, 0, *[0] * size]) for size in range(9)] \
		+ [bytes([1, 0, 0, 0, *[0] * size]) for size in range(7)] \
		+ [bytes([key, *[0] * size]) for key in (0, 2, 3) for size in range(7)]
	assert _read_alike(SCHEMA, messages, tmp_path) > 300


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs gcc, g++ and rustc")
def test_a_member_refuses_the_tails_it_refuses_alone(tmp_path: Path) -> None:
	schema = tmp_path / "unit.situ"
	schema.write_text(SCHEMA, encoding="ascii")
	for language, command in fourway.build(tmp_path, schema).items():
		for name, (before, sizes) in ACCEPTED.items():
			for where, ahead in ((name, ""), (f"{name}_fixed", "07"),
			                     (f"{name}_moved", "0107")):
				found = []
				for size in range(6):
					said = fourway.answers(
						command, bytes.fromhex(ahead + before) + bytes(size),
						tmp_path)
					mine = said.split(f"-- {where}\n")[1].split("\n-- ")[0]
					if "validate 0" in mine.splitlines():
						found.append(str(size))
				assert " ".join(found) == sizes, (language, where)
