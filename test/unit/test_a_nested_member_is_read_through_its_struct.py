"""What a parent reads of a nested struct, wherever that struct put it (26.1393).

`header { u8 n; u8 name[n]; u16 size; } message { header h; u8 body[h.size]; }`
is an ordinary shape and no schema here had it. `h.size` has no place the
parent could write down, and each reader went wrong its own way: C named an
offset function nothing defines, Rust's text number called itself without end,
C++ read past the last member, and where `h` also sat behind variable bytes the
image could not say it and both walkers placed everything after the body wrong.

Every message here is laid out by hand with the value two in `t`, so the run
behind it is `AB` and the byte after that 0x77. Six readers agreeing is not the
test: four of them had agreed on the wrong setter and the wrong offset.
"""
from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "test" / "unit"))

import fourway							# noqa: E402
from situc import pack as packer				# noqa: E402
from situc.layout import solve					# noqa: E402
from situc.parser import parse_text				# noqa: E402
from situc.resolve import resolve				# noqa: E402
from test_walker_c import VERDICT, _build_driver, c_verdict	# noqa: E402
from walker import report					# noqa: E402
from walker.image import load					# noqa: E402

HEAD = """target buffer;
endian little;
varint_type number { encoding = leb128; max_bits = 32; }
enum kind : u8 { one = 1, two = 2, }
struct pair { u8 a; u8 b; }
"""

#: How `t` is declared, and the bytes that make it two.
DRIVERS = {
	"u16":    ("u16 t;", "0200"),
	"digits": ("decimal u8 t[2];", "3032"),
	"until":  ('decimal u16 t until "\\0" max 4;', "3200"),
	"varint": ("number t;", "02"),
	"bcd":    ("bcd2 t;", "02"),
	"enum":   ("kind t;", "02"),
}

#: The structs, over an `inner` holding `t` behind bytes it sizes itself, and
#: what stands in front of `inner` in each message.
PARENTS = """
struct first  { inner held; u8 x[held.t]; u8 last; }
struct moved  { u8 c; u8 pre[c]; inner held; u8 x[held.t]; u8 last; }
struct deep   { u8 c; u8 pre[c]; mid m; u8 x[m.held.t]; u8 last; }
struct chosen { u8 c; u8 pre[c]; inner held;
                variant v switch (held.t) { case 2: pair two; default: u8 k; }
                u8 last; }
"""
AHEAD = {"first": "", "moved": "0178", "deep": "0178" "0155", "chosen": "0178"}


def _schema(declared: str) -> str:
	return (HEAD + "struct inner { u8 n; u8 d[n]; " + declared + " }\n"
	        "struct mid { u8 q; u8 r[q]; inner held; }\n" + PARENTS)


def _of(text: str, struct: str) -> dict[str, str]:
	"""One struct's lines of a listing, by the member each is about."""
	inside = text.split("-- write")[0].split(f"-- {struct}\n", 1)[1]
	return {line.split(" ", 1)[0]: line
	        for line in inside.split("\n-- ")[0].splitlines() if " " in line}


@pytest.mark.skipif(not fourway.COMPLETE, reason="a backend is missing")
@pytest.mark.parametrize("driver", list(DRIVERS))
def test_six_readers_find_what_it_sizes(driver: str, tmp_path: Path) -> None:
	declared, two = DRIVERS[driver]
	text   = _schema(declared)
	schema = tmp_path / "unit.situ"
	schema.write_text(text, encoding="ascii")
	command  = fourway.build(tmp_path, schema)
	parsed   = parse_text(text)
	resolved = resolve(parsed, solve(parsed))
	blob     = packer.pack(parsed, resolved, metadata=True)[0]
	walker   = _build_driver(tmp_path, blob, VERDICT)
	for at, struct in enumerate(resolved.structs):
		if struct not in AHEAD:
			continue
		message = bytes.fromhex(AHEAD[struct] + "0179" + two + "4142" "77")
		said = {name: fourway.answers(line, message, tmp_path)
		        for name, line in command.items()}
		said["walker"] = report.listing(load(blob), message)
		for reader, answer in said.items():
			lines = _of(answer, struct)
			assert lines["last"] == "last 119", (struct, reader, lines)
			assert lines["validate"] == "validate 0", (struct, reader)
			if struct != "chosen":
				assert lines["x"] == "x len=2 first=65", (struct, reader)
		assert c_verdict(tmp_path, blob, message, at, drive=walker) == "0", struct


def _sanitized(tmp_path: Path, text: str, main: str) -> str:
	(tmp_path / "unit.situ").write_text(text, encoding="ascii")
	subprocess.run([sys.executable, str(ROOT / "bin" / "situc"), "build",
	                "--out", str(tmp_path), str(tmp_path / "unit.situ")],
	               check=True, capture_output=True)
	(tmp_path / "main.c").write_text(main, encoding="ascii")
	runtime = ROOT / "runtime" / "c"
	built = subprocess.run(
		["cc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-g",
		 "-fsanitize=address,undefined", "-fno-sanitize-recover=all",
		 f"-I{runtime}", f"-I{tmp_path}", str(tmp_path / "main.c"),
		 str(tmp_path / "unit.c"), str(runtime / "situ.c"),
		 "-o", str(tmp_path / "run")], capture_output=True, text=True)
	assert built.returncode == 0, built.stderr
	done = subprocess.run([str(tmp_path / "run")], capture_output=True,
	                      text=True, timeout=60)
	assert done.returncode == 0, done.stdout + done.stderr[:800]
	return done.stdout


@pytest.mark.skipif(shutil.which("cc") is None, reason="no C compiler")
@pytest.mark.parametrize("driver", ["varint", "digits"])
def test_a_frame_cut_short_is_not_read_past(driver: str,
		tmp_path: Path) -> None:
	"""`pre` takes the frame and leaves `held` nothing, and its `n` was read
	there anyway, one byte past the buffer (26.1395)."""
	assert _sanitized(tmp_path, _schema(DRIVERS[driver][0]), """#include "unit.h"
#include <stdio.h>
#include <stdlib.h>

int main(void)
{
	const uint32_t size = SITU_MOVED_SIZE_MIN;
	uint8_t *bytes = malloc(size);
	situ_msg_t msg;
	situ_view_t view;

	if (bytes == NULL) {
		return 1;
	}
	for (uint32_t i = 0; i < size; i++) {
		bytes[i] = (uint8_t)size;
	}
	situ_msg_init(&msg, bytes, size);
	if (situ_moved_view(&msg, 0, size, &view) != SITU_OK) {
		return 2;
	}
	printf("%u %d\\n", situ_moved_x_len(view),
	       situ_moved_validate(view) != SITU_OK);
	free(bytes);
	return 0;
}
""") == "0 1\n"


@pytest.mark.skipif(shutil.which("cc") is None, reason="no C compiler")
@pytest.mark.parametrize("ahead", ["", "u8 d[n]; "])
def test_the_parents_setter_writes_the_member(ahead: str,
		tmp_path: Path) -> None:
	"""C's setter for a length bumps the generation, so the parent offers it;
	behind variable bytes it stored at the parent's start, over `c`."""
	text = (HEAD + "struct inner { u8 n; " + ahead + "u16 t; }\n"
	        "struct moved { u8 c; u8 pre[c]; inner held; u8 x[held.t];"
	        " u8 last; }\n")
	held = "0179" if ahead else "01"
	frame = bytes.fromhex("0178" + held + "0200" "4142" "77")
	want  = bytes.fromhex("0178" + held + "0100" "4142" "77")
	spelt = ", ".join(f"0x{one:02x}" for one in frame)
	assert _sanitized(tmp_path, text, """#include "unit.h"
#include <stdio.h>

int main(void)
{
	uint8_t bytes[] = { %s };
	situ_msg_t msg;
	situ_view_t view;

	situ_msg_init(&msg, bytes, sizeof bytes);
	if (situ_moved_view(&msg, 0, sizeof bytes, &view) != SITU_OK) {
		return 1;
	}
	situ_moved_held_t_set(&msg, view, 1);
	for (uint32_t i = 0; i < sizeof bytes; i++) {
		printf("%%02x", bytes[i]);
	}
	return 0;
}
""" % spelt) == want.hex()


@pytest.mark.skipif(not fourway.COMPLETE, reason="a backend is missing")
def test_a_member_is_placed_by_one(tmp_path: Path) -> None:
	"""`x at held.t`, whose frame check asked for bytes behind the header."""
	text = (HEAD + "struct inner { u8 n; u8 d[n]; u16 t; }\n"
	        "struct placed { inner held; u8 x[2] at held.t; }\n")
	schema = tmp_path / "unit.situ"
	schema.write_text(text, encoding="ascii")
	command = fourway.build(tmp_path, schema)
	parsed  = parse_text(text)
	blob    = packer.pack(parsed, resolve(parsed, solve(parsed)),
	                      metadata=True)[0]
	for message, want in (
		# n, d, then t = 1: the two bytes at offset one.
		("01790100", "x ok=1 len=2 first=121"),
		# The frame ends inside t.
		("027979", "x ok=0 len=0 first=-1"),
	):
		raw  = bytes.fromhex(message)
		said = [fourway.answers(line, raw, tmp_path)
		        for line in command.values()]
		said.append(report.listing(load(blob), raw))
		for answer in said:
			if "-- placed\n" in answer:
				assert _of(answer, "placed").get("x", want) == want
