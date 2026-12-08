"""A pinned run holding a brace builds in Python (26.1328).

Python's refusal for a pinned run quotes the literal inside an f-string,
and a `{` or `}` in it opened a replacement field: `preamble u8[1] =
"{"`, PHP's serialized mapping, made `situc build --target python` raise
"a raise that never completes". Found running every command over the
schemas imported from Kaitai Struct's gallery.
"""

from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

SCHEMA = """target buffer;
endian little;
struct s {
	u8 n;
	preamble u8[2] = "{}";
}
"""


def test_the_refusal_quotes_the_braces(tmp_path: Path) -> None:
	(tmp_path / "unit.situ").write_text(SCHEMA, encoding="ascii")
	built = subprocess.run(
		[sys.executable, "-m", "situc", "build", str(tmp_path / "unit.situ"),
		 "--target", "python", "--out", str(tmp_path)],
		capture_output=True, text=True, cwd=ROOT)
	assert built.returncode == 0, built.stderr[-1500:]
	shutil.copy(ROOT / "runtime" / "python" / "situ_runtime.py", tmp_path)
	probe = ("import unit\n"
	         "for data in (b'\\x01{}', b'\\x01{x'):\n"
	         "    try:\n"
	         "        unit.s.at(unit.Message(bytearray(data))).validate()\n"
	         "        print('ok')\n"
	         "    except unit.ConstraintError as why:\n"
	         "        print(why)\n")
	done = subprocess.run([sys.executable, "-c", probe], capture_output=True,
	                      text=True, cwd=tmp_path)
	assert done.returncode == 0, done.stderr[-1500:]
	assert done.stdout.splitlines() == [
		"ok", "s.<reserved0> is b'{x', must_eq '{}'"], done.stdout


CONTROL = """target buffer;
endian little;
struct s {
	preamble u8[2] = "\\x04\\\\";
	u8 a;
}
"""


def test_the_refusal_spells_a_byte_as_written(tmp_path: Path) -> None:
	"""`\\x04` is four characters in the message, not the byte: the
	literal was read back as an escape, so the expectation printed as a
	control character between two quotes (26.1363)."""
	(tmp_path / "unit.situ").write_text(CONTROL, encoding="ascii")
	built = subprocess.run(
		[sys.executable, "-m", "situc", "build", str(tmp_path / "unit.situ"),
		 "--target", "python", "--out", str(tmp_path)],
		capture_output=True, text=True, cwd=ROOT)
	assert built.returncode == 0, built.stderr[-1500:]
	shutil.copy(ROOT / "runtime" / "python" / "situ_runtime.py", tmp_path)
	probe = ("import unit\n"
	         "try:\n"
	         "    unit.s.at(unit.Message(bytearray(b'\\x02\\x00\\x01'))).validate()\n"
	         "except unit.ConstraintError as why:\n"
	         "    print(why)\n")
	done = subprocess.run([sys.executable, "-c", probe], capture_output=True,
	                      text=True, cwd=tmp_path)
	assert done.returncode == 0, done.stderr[-1500:]
	assert done.stdout == "s.<reserved0> is b'\\x02\\x00', must_eq '\\x04\\\\'\n", \
		repr(done.stdout)
