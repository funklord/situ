"""A struct ending in its frame still has to hold what precedes the tail.

`u8 d[remaining]` makes a struct as long as the view it is handed, and the
backends said so whatever the view held (26.1374). So a parent handed back
`rest` over one byte as a whole one, its `u16` read past the message, and a
count running over the frame was accepted where the same struct without the
tail was refused. And such a struct placed by `at` had no accessor that
built: three backends measured it by the `required` it does not have.
"""
from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "test" / "unit"))

import pytest							# noqa: E402

import fourway							# noqa: E402
from situc import pack as packer				# noqa: E402
from situc.codegen.c import generate as generate_c		# noqa: E402
from situc.layout import solve					# noqa: E402
from situc.parser import parse_text				# noqa: E402
from situc.resolve import resolve				# noqa: E402
from walker import report					# noqa: E402
from walker.image import load					# noqa: E402

SCHEMA = """target buffer;
endian little;
struct rest { u8 t; u16 u; u8 d[remaining]; }
struct wrap { u8 q; rest r; }
struct pick { u8 k; variant v switch (k) { case 1: rest r; default: wrap o; } }
struct late { u8 n; u8 d[n]; u8 t; u8 e[remaining]; }
struct some { parameter u8 k [stream]; u8 h; u8 d[remaining]; }
struct after { u8 n; u8 pre[n]; rest in_rest; }
struct after_wrap { u8 n; u8 pre[n]; wrap in_wrap; }
struct after_pick { u8 n; u8 pre[n]; pick in_pick; }
struct counted { u8 a; late in_late; }
struct placed {
	u8 at_;
	rest at_rest at at_;
	wrap at_wrap at at_;
	pick at_pick at at_;
	late at_late at at_;
	some(k = at_) at_some at at_;
}
"""

#: (message, line, what each reader has to say), worked out by hand: `rest`
#: is three bytes at least, `wrap` four, and `late` two and its count.
SAID = [
	("0107000102",     "in_rest",  "ok=1 extent=3"),
	("01070001",       "in_rest",  "ok=0 extent=0"),
	("03010101",       "in_rest",  "ok=0 extent=0"),
	("010700010203",   "in_wrap",  "ok=1 extent=4"),
	("0107000102",     "in_wrap",  "ok=0 extent=0"),
	("010701020304",   "in_pick",  "ok=1 extent=4"),
	("010700020304",   "in_pick",  "ok=0 extent=0"),
	("0102aabbcc",     "in_late",  "ok=1 extent=4"),
	("0102aabb",       "in_late",  "ok=0 extent=0"),
	("01000203",       "at_rest",  "ok=1 extent=3"),
	("010002",         "at_rest",  "ok=0 extent=0"),
	("01000203",       "at_wrap",  "ok=0 extent=0"),
	("0100020304",     "at_pick",  "ok=0 extent=0"),
	("010002030405",   "at_pick",  "ok=1 extent=5"),
	("0102aabbcc",     "at_late",  "ok=1 extent=4"),
	("0102aabb",       "at_late",  "ok=0 extent=0"),
	("0102",           "at_some",  "ok=1 extent=1"),
	("0202",           "at_some",  "ok=0 extent=0"),
	("ff02aabb",       "at_rest",  "ok=0 extent=0"),
]


def _line(said: str, member: str) -> str:
	found = [line for line in said.splitlines()
	         if line.startswith(member + " ")]
	assert len(found) == 1, (member, said)
	return found[0][len(member) + 1:]


@pytest.mark.skipif(not fourway.COMPLETE, reason="a backend is missing")
def test_every_reader_refuses_a_view_that_does_not_hold_it(
		tmp_path: Path) -> None:
	schema = tmp_path / "tail.situ"
	schema.write_text(SCHEMA, encoding="ascii")
	command = fourway.build(tmp_path, schema)
	assert len(command) == 4
	parsed = parse_text(SCHEMA)
	image  = load(packer.pack(parsed, resolve(parsed, solve(parsed)),
	                          metadata=True)[0])
	for text, member, want in SAID:
		raw = bytes.fromhex(text)
		for name, argv in command.items():
			assert _line(fourway.answers(argv, raw, tmp_path),
			             member) == want, (name, text, member)
		assert _line(report.listing(image, raw), member) == want, \
			("walker", text, member)


DRIVER = """#include "unit.h"
#include <stdlib.h>
#include <string.h>
int main(void)
{
	static const uint8_t sent[] = { 3, 1, 1, 1, 1 };
	uint8_t   *held = malloc(sizeof sent);
	situ_msg_t msg;
	situ_view_t whole, rest;
	int got = 2;

	memcpy(held, sent, sizeof sent);
	situ_msg_init(&msg, held, sizeof sent);
	if (situ_after_view(&msg, 0u, sizeof sent, &whole) == SITU_OK) {
		got = situ_after_in_rest_view(whole, &rest) == SITU_OK
		        ? 3 + (int)situ_rest_u_get(rest) : 0;
	}
	free(held);
	return got;
}
"""


@pytest.mark.skipif(shutil.which("cc") is None, reason="no C compiler")
def test_a_getter_stays_inside_the_message(tmp_path: Path) -> None:
	"""Under AddressSanitizer, over a message exactly as long as it says."""
	parsed = parse_text(SCHEMA)
	for name, text in generate_c(parsed, resolve(parsed, solve(parsed)),
	                             "unit").files().items():
		(tmp_path / name).write_text(text, encoding="ascii")
	(tmp_path / "main.c").write_text(DRIVER, encoding="ascii")
	runtime = ROOT / "runtime" / "c"
	built = subprocess.run(
		["cc", "-std=c11", "-g", "-fsanitize=address,undefined",
		 "-fno-sanitize-recover=all", f"-I{runtime}", f"-I{tmp_path}",
		 str(tmp_path / "main.c"), str(tmp_path / "unit.c"),
		 str(runtime / "situ.c"), "-o", str(tmp_path / "run")],
		capture_output=True, text=True)
	if "cannot find" in built.stderr and "asan" in built.stderr:
		pytest.skip("no AddressSanitizer runtime")
	assert built.returncode == 0, built.stderr
	ran = subprocess.run([str(tmp_path / "run")], capture_output=True,
	                     text=True, timeout=60)
	assert ran.returncode == 0, ran.stderr[:600]
