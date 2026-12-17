"""The bytes under the fields (26.1527).

`--bytes` puts the message in hex under the table, and the window shows the
same lines and marks the chosen field in them. No `[secret]` field's bytes
are ever there: 26.586 settled that no frontend prints one and that there is
no option to.
"""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

from editor import dump
from editor.document import open_document
from every_schema import ROOT
from situc.layout import solve
from situc.pack import pack
from situc.parser import parse_text
from situc.resolve import resolve
from walker.walk import Refused

SECRETS = """target buffer;
endian big;
struct inner { u8 id; u8 key[4] [secret]; u8 n; }
struct vary  { u8 n; u8 pass[n] [secret]; }
struct outer {
	u8 a; inner one; inner run[2]; vary last; u8 pin [secret]; u8 z;
}
struct open  { u8 a; u8 rest[remaining]; }
"""

#: Each secret byte is 0xE0 or above, and nothing else is.
HELD = bytes([1, 2, 0xE0, 0xE1, 0xE2, 0xE3, 3, 4, 0xE4, 0xE5, 0xE6, 0xE7, 5,
              6, 0xE8, 0xE9, 0xEA, 0xEB, 7, 3, 0xEC, 0xED, 0xEE, 0xEF, 9])


def _image(text: str) -> bytes:
	schema = parse_text(text)
	return pack(schema, resolve(schema, solve(schema)), metadata=True)[0]


def _hex(line: str) -> list[str]:
	return line[dump.HEX:dump.TEXT].split()


def test_no_secret_is_shown_however_the_message_is_cut() -> None:
	"""Cut short, a run whose elements the frame does not hold has none to
	hide, and the key of the second was shown: what is shown is what a
	public field accounts for, and nothing else."""
	image = _image(SECRETS)
	whole = open_document(image, bytearray(HELD), "outer")
	shown = [one for line in dump.lines(whole) for one in _hex(line)]
	assert shown == ["--" if byte >= 0xE0 else f"{byte:02x}" for byte in HELD]
	opened = 0
	for at in range(len(HELD)):
		for struct in ("outer", "inner", "vary"):
			for stop in range(at + 1, len(HELD) + 1):
				try:
					document = open_document(image, bytearray(HELD), struct, at,
					                         stop - at)
				except Refused:
					continue
				if not _is_one(struct, at):
					continue		# read as a struct that is not there
				opened += 1
				for line in dump.lines(document):
					assert not any(one[0] == "e" for one in _hex(line)), \
						(struct, at, stop, line)
	assert opened > 40, opened


def _is_one(struct: str, at: int) -> bool:
	"""Where `HELD` has a `struct`: elsewhere a secret byte is
	under a field that says it is public, and situ has only the schema's
	word for what is secret."""
	return at in {"outer": (0,), "inner": (1, 7, 13), "vary": (19,)}[struct]


def test_the_lines_are_the_bytes_and_say_where_they_stop() -> None:
	image = _image(SECRETS)
	held  = bytes(range(256)) * 300
	document = open_document(image, bytearray(held), "open", 5)
	lines = dump.lines(document)
	assert lines[-1] == f"... {len(held) - 5 - dump.MOST} more byte(s)"
	assert lines[0].startswith("00000005  05 06 ")
	assert bytes.fromhex("".join(one for line in lines[:-1]
	                             for one in _hex(line))) \
		== held[5:5 + dump.MOST]
	assert lines[3][dump.TEXT:] == "56789:;<=>?@ABCD"


def test_the_command_line_prints_them_where_asked(tmp_path: Path) -> None:
	(tmp_path / "m.bin").write_bytes(HELD)
	(tmp_path / "s.situ").write_text(SECRETS, encoding="ascii")

	def run(*args: str) -> str:
		done = subprocess.run(
			[sys.executable, str(ROOT / "bin" / "situ-edit"), "--struct",
			 "outer", *args, str(tmp_path / "s.situ"), str(tmp_path / "m.bin")],
			capture_output=True, text=True, timeout=120)
		assert done.returncode == 0, done.stderr
		return done.stdout

	assert "00000000  " not in run()
	assert "00000000  01 02 -- -- -- -- 03 04" in run("--bytes")
	assert json.loads(run("--format", "json"))["dump"] is None
	said = json.loads(run("--format", "json", "--bytes"))["dump"]
	assert said["lines"][1][said["hex"]:].startswith("-- -- 07 03 --")
	assert said["lines"][1][said["text"]:] == "--..----."
