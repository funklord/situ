"""A table whose offsets count from the message reaches the message (26.1917).

`indexed(.., base = message)` around a struct built in no language but Python:
C and C++ called `_at` without the message it takes, Rust called an `_at` it had
not written, and both walkers counted from the struct's own start.
"""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

import fourway
from every_schema import load_schema
from situc.layout import solve
from situc.resolve import resolve
from test_walker_c import COMPILER, VERDICT, _build_driver, c_verdict, image_for, python_verdict

ROOT = Path(__file__).resolve().parents[2]

SCHEMA = """target buffer;
endian big;
struct pair { u8 q [max = 9]; u8 w; }
struct text { u8 n [max = 3]; u8 d[n]; }
struct sized { parameter u8 k [stream]; u8 d[k]; u8 l [max = 9]; }
struct pairs { u8 k; indexed(offset_type = u8, count = k, base = message) { pair m[]; } u8 z; }
struct texts { u8 k; indexed(offset_type = u8, count = k, base = message) { text m[]; } }
struct given { u8 k; u8 j; indexed(offset_type = u8, count = k, base = message) { sized(k = j) m[]; } }
struct in_pairs { u16 h; pairs t; }
struct in_texts { u16 h; texts t; u8 y; }
struct in_run { u8 n; texts t[n]; u8 rest[remaining]; }
struct in_arm { u8 c; variant b switch (c) { case 1: given t; default: u8 x; } u8 rest[remaining]; }
"""

#: struct -> a message it takes, then ones it does not and why. The offsets
#: name bytes in front of the struct, behind it and inside it.
SAID = {
	"in_pairs": [("0506" "02" "0004" "07", "0"), ("0506" "01" "04" "07", "1"),
	             ("0a06" "01" "00" "07", "2"), ("0506" "01" "ff" "07", "1")],
	"in_texts": [("0101" "02" "0600" "07" "02aabb", "0"),
	             ("0101" "01" "05" "07" "04aabbccdd", "2"),
	             ("0101" "01" "05" "02" "aa", "1")],
	"in_run":   [("02" "0105" "0100" "01ee", "0"),
	             ("02" "0105" "0106" "01ee", "1")],
	"in_arm":   [("01" "02" "02" "0500" "aabb09", "0"),
	             ("01" "01" "02" "04" "aabb0a", "2"),
	             ("01" "01" "02" "05" "aabb09", "1")],
}


def _drawn(message: bytes) -> "list[bytes]":
	"""Every cut of it, and every byte of it told something else."""
	return [*(message[:end] for end in range(len(message))),
	        *(message[:at] + bytes([value]) + message[at + 1:]
	          for at in range(len(message)) for value in (0, 1, 3, 7, 255))]


@pytest.mark.skipif(not fourway.COMPLETE or COMPILER is None,
                    reason="needs all four toolchains")
def test_six_readers_follow_a_table_from_the_message(tmp_path: Path) -> None:
	path = tmp_path / "unit.situ"
	path.write_text(SCHEMA, encoding="ascii")
	parsed  = load_schema(path)
	names   = list(resolve(parsed, solve(parsed)).structs)
	blob    = image_for(path)
	drive   = _build_driver(tmp_path, blob, VERDICT)
	command = fourway.build(tmp_path, path)
	accepted = 0
	for name, cases in SAID.items():
		shape = names.index(name)
		asked = [(bytes.fromhex(text), want) for text, want in cases]
		for data, want in [*asked, *((one, "") for one in _drawn(asked[0][0]))]:
			said = {"walker":   python_verdict(blob, data, shape),
			        "c walker": c_verdict(tmp_path, blob, data, shape, drive)}
			for one, argv in command.items():
				lines = fourway.answers(argv, data, tmp_path) \
					.split(f"-- {name}\n")[1].split("\n-- ")[0].splitlines()
				# A frame shorter than the struct is not taken at all.
				said[one] = next((line.split()[1] for line in lines
				                  if line.startswith("validate")), "1")
			assert len(set(said.values())) == 1, (name, data.hex(), said)
			assert want in ("", said["walker"]), (name, data.hex(), said)
			accepted += said["walker"] == "0"
	assert accepted > 20


HELD = ("target buffer;\nendian big;\nstruct e {{ u8 q; }}\n"
        "struct t {{ u8 k; indexed(offset_type = u8, count = k{base})"
        " {{ e m[]; }} {heap} }}\nstruct s {{ {holds} }}\n")


@pytest.mark.parametrize("base, heap, holds, said", [
	("", "", "u8 h; t one;", "`s.one` holds that struct"),
	(", base = k", "", "u8 n; t all[n];", "`s.all` holds that struct"),
	("", "", "u8 c; variant v switch (c) { case 1: t a; default: u8 x; }",
	 "`s.v` holds that struct"),
	("", "", "u8 c; variant v[c] switch (c) { case 9: t a; default: opaque; }",
	 ""),
	(", base = message", "", "u8 h; t one;", ""),
	("", "u8 heap[remaining];", "u8 h; t one;", ""),
	("", "", "u8 h;", ""),
])
def test_a_table_with_nothing_behind_it_is_said(tmp_path: Path, base: str,
		heap: str, holds: str, said: str) -> None:
	schema = tmp_path / "unit.situ"
	schema.write_text(HELD.format(base=base, heap=heap, holds=holds),
	                  encoding="ascii")
	done = subprocess.run([sys.executable, str(ROOT / "bin/situc"), "map",
	                       str(schema)], capture_output=True, text=True)
	assert done.returncode == 0, done.stderr
	assert ("ends its struct" in done.stderr) == bool(said), done.stderr
	assert said in done.stderr
