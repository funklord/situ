"""What a `switch` reads, where the number is signed or in digits (26.1404).

`i64 t; switch (t) { case -1: ... }`: C and C++ wrote the label `-1u`, which is
4294967295, and the arm was never there. An `i16` converts to the same and
was right, under a warning that `-Wextra -Werror` refuses.

And over digits. Digits that are none read as zero in every backend, as they
do in a length, while both walkers refused them and had no extent for the
struct: HTTP's chunk with a broken size line. The C walker then refused a
whole message too, its check for the delimiter having written the verdict
before it looked.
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

TEXT = """target buffer;
endian little;
struct none { }
struct pair { u8 a; u8 b; }
struct wide   { i64 t; variant v switch (t) { case -1: u8 one; default: pair b; } u8 z; }
struct narrow { i16 t; variant v switch (t) { case -1: u8 one; default: pair b; } u8 z; }
struct digits { decimal i16 t until ":" max 5;
                variant v switch (t) { case -1: u8 one; case 0: none n; default: pair b; } u8 z; }
"""

#: A message, and the struct's whole answer about it.
ASKED = [
	("wide",   b"\xff" * 8 + b"\x05w", "v_one ok=1 value=5", "0", 119),
	("wide",   b"\xff" * 4 + b"\0\0\0\0" + b"\x05\x06w",
	 "v_one ok=0 value=0", "0", 119),
	("narrow", b"\xff\xff\x05w", "v_one ok=1 value=5", "0", 119),
	("digits", b"-1:\x05w", "v_one ok=1 value=5", "0", 119),
	("digits", b"7:\x05\x06w", "v_one ok=0 value=0", "0", 119),
	# No number: zero to the switch, so nothing is there, and refused.
	("digits", b"x:w", "v_one ok=0 value=0", "2", 119),
]


@pytest.mark.skipif(not fourway.COMPLETE, reason="a backend is missing")
def test_six_readers_choose_one_arm(tmp_path: Path) -> None:
	schema = tmp_path / "unit.situ"
	schema.write_text(TEXT, encoding="ascii")
	command  = fourway.build(tmp_path, schema)
	parsed   = parse_text(TEXT)
	resolved = resolve(parsed, solve(parsed))
	blob     = packer.pack(parsed, resolved, metadata=True)[0]
	image    = load(blob)
	walker   = _build_driver(tmp_path, blob, VERDICT)
	for struct, message, arm, verdict, last in ASKED:
		said = {name: fourway.answers(line, message, tmp_path)
		        for name, line in command.items()}
		said["walker"] = report.listing(image, message)
		for reader, text in said.items():
			lines = text.split("-- write")[0].split(f"-- {struct}\n")[1] \
				.split("\n-- ")[0].splitlines()
			assert arm in lines, (struct, message, reader, lines)
			assert f"z {last}" in lines, (struct, message, reader, lines)
			assert f"validate {verdict}" in lines, (struct, message, reader)
		assert c_verdict(tmp_path, blob, message,
		                 list(resolved.structs).index(struct),
		                 drive=walker) == verdict, (struct, message)


@pytest.mark.parametrize("target, command", [
	("c", ["cc", "-std=c11"]), ("cpp", ["c++", "-std=c++17"])])
def test_a_signed_label_compiles_without_a_warning(target: str,
		command: list[str], tmp_path: Path) -> None:
	if shutil.which(command[0]) is None:
		pytest.skip(f"no {command[0]}")
	(tmp_path / "unit.situ").write_text(TEXT, encoding="ascii")
	subprocess.run([sys.executable, str(ROOT / "bin" / "situc"), "build",
	                "--target", target, "--layer", "frame", "--out",
	                str(tmp_path), str(tmp_path / "unit.situ")],
	               check=True, capture_output=True)
	source = tmp_path / f"main.{target}"
	header = "unit_frame.h" if target == "c" else "unit_frame.hpp"
	source.write_text(f'#include "{header}"\n'
	                  "int main(void) { return 0; }\n", encoding="ascii")
	built = subprocess.run(
		[*command, "-Wall", "-Wextra", "-Werror", "-fsyntax-only",
		 f"-I{ROOT / 'runtime' / 'c'}", f"-I{ROOT / 'runtime' / 'cpp'}",
		 f"-I{tmp_path}", str(source)], capture_output=True, text=True)
	assert built.returncode == 0, built.stderr[:800]
