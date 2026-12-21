"""An element of no bytes ends the run it is in, and a member placed by `at`
is no part of the frame it is declared in (26.1592).

`required` walked a delimited run by each element's own size, and one of size
zero left it where it was: four bytes hung the framing of all four languages.
A counted run went round once per declared element, as many as a `u32` says.
An element takes no bytes where all it has is placed by `at`, or where the
message hands it a length of zero.

And three questions counted a located member as its struct's own bytes:
whether it can be empty, whether it can be measured, and whether it takes the
rest of the frame, which refused a schema that has bytes for every member.
"""

from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "test" / "unit"))

import pytest						# noqa: E402

import fourway						# noqa: E402

SCHEMA = """target buffer;
endian big;
struct far     { u8 x at 0; }
struct sized   { parameter u8 n [stream]; u8 body[n]; }
struct ended   { u8 n; far r[] until ";"; u8 z; }
struct handed  { u8 n; sized(n = n) r[] until ";"; u8 z; }
struct counted { u32 n; far r[n]; u8 z; }
struct rest    { u8 off; u8 tail[remaining] at off; }
struct after   { rest one; u8 z; }
"""

#: struct, message, `required`'s answer (whole or not), `validate`'s verdict:
#: counted from the schema.
CASES = [
	("ended", b"\x01;\x07", True, "0"),
	("ended", b"\x01\x01\x01\x07", True, "2"),
	("handed", b"\x00abc", True, "2"),
	("handed", b"\x02abcd;\x07", True, "0"),
	("handed", b"\x02abc", False, "2"),
	("counted", b"\xff\xff\xff\xff\x07", True, None),
	("after", b"\x02\x07\xaa\xbb", True, "0"),
]


def test_an_element_of_no_bytes_ends_its_run(tmp_path: Path) -> None:
	if not all(map(shutil.which, ("cc", "c++", "rustc"))):
		pytest.skip("needs a C, a C++ and a Rust compiler")
	schema = tmp_path / "empty.situ"
	schema.write_text(SCHEMA)
	for language, command in fourway.build(tmp_path, schema).items():
		for struct, message, whole, verdict in CASES:
			# In a process of its own: a walk that never ends is what this
			# is about, and it would take the suite with it.
			ask = (f"import sys, pathlib; sys.path[:0] = {sys.path[:2]!r}\n"
			       f"import fourway; print(fourway.answers({command!r}, "
			       f"{message!r}, pathlib.Path({str(tmp_path)!r})))")
			said = subprocess.run([sys.executable, "-c", ask], timeout=20,
			                      capture_output=True, text=True, check=True)
			part = said.stdout.split(f"-- {struct}\n")[1].split("\n-- ")[0]
			rows = {line.split()[0]: line.split()[1:]
			        for line in part.splitlines() if line.strip()}
			where = (language, struct, message.hex(), part[:300])
			assert rows["required()"][-1].startswith("*") is whole, where
			if verdict is not None:
				assert rows["validate"][0] == verdict, where
