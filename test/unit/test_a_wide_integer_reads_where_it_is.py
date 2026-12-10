"""Integers of three, five, six and seven bytes, and packed decimal, behind a
member the data sizes and in a run (26.1378, 26.1379).

The corpus has them at fixed places only. Elsewhere C and C++ spelled the
missing offset `None` and did not compile, C read each element of a run as
far past its place as the run is into the struct, C++ never extended a sign
and took no notice of a marker, and packed decimal stopped the compiler.
"""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "test" / "unit"))

import pytest							# noqa: E402

import fourway							# noqa: E402
from situc import pack as packer				# noqa: E402
from situc.layout import solve					# noqa: E402
from situc.parser import parse_text				# noqa: E402
from situc.resolve import resolve				# noqa: E402
from test_walker_c import COMPILER, c_verdict			# noqa: E402
from walker import report					# noqa: E402
from walker.image import load					# noqa: E402

SCHEMA = """target buffer;
endian little;
endian_marker order : u16 { little = 0x0101, big = 0x0202, }
struct fixed { i24 a; i40 b; }
struct behind { u8 n; u8 d[n]; u24 a; i24 b; i48 c; i56 e; }
struct marked [endian = from(order)] {
	endian_marker order;
	u24 a;
	u8  n;
	u8  d[n];
	i24 b;
}
struct runs { u8 n; u24 a[n]; i24 b[2]; }
struct digits { u8 n; u8 d[n]; bcd2 a; bcd4 b; }
struct counted { u8 n; bcd2 a[n]; bcd4 b[n]; }
struct pairs { u8 n; bcd2 a[2]; bcd4 b[2]; }
"""

SAID = [
	("fixed",  "feffff" "ffffffffff", ["a -2", "b -1"]),
	("behind", "01aa" "563412" "feffff" "ffffffffffff" "00000000000080",
	 ["a 1193046", "b -2", "c -1", "e -36028797018963968"]),
	("marked", "0101" "563412" "01aa" "feffff", ["a 1193046", "b -2"]),
	("marked", "0202" "123456" "01aa" "fffffe", ["a 1193046", "b -2"]),
	("runs",   "02" "010000" "020000" "feffff" "030000",
	 ["a count=2 [0]=1", "b[0] -2"]),
	("digits", "01aa" "42" "3412", ["a 42", "b 1234", "validate 0"]),
	("digits", "01aa" "4a" "3412", ["validate 2"]),
	("counted", "02" "1234" "78569904", ["b count=2 [0]=5678", "validate 0"]),
	# The second of each, and not only the first.
	("counted", "02" "123a" "78569904", ["validate 2"]),
	("counted", "02" "1234" "785699a4", ["validate 2"]),
	("counted", "00", ["validate 0"]),
	("pairs",  "00" "1234" "78569904", ["b[0] 5678", "validate 0"]),
	("pairs",  "00" "123a" "78569904", ["validate 2"]),
	("pairs",  "00" "1234" "785699a4", ["validate 2"]),
]


def _section(said: str, struct: str) -> list[str]:
	inside, found = False, []
	for line in said.split("-- write ")[0].splitlines():
		if line.startswith("-- "):
			inside = line[3:] == struct
		elif inside:
			found.append(line)
	return found


@pytest.mark.skipif(not fourway.COMPLETE, reason="a backend is missing")
def test_each_reader_by_hand(tmp_path: Path) -> None:
	schema = tmp_path / "wide.situ"
	schema.write_text(SCHEMA, encoding="ascii")
	command = fourway.build(tmp_path, schema)
	assert len(command) == 4
	parsed   = parse_text(SCHEMA)
	resolved = resolve(parsed, solve(parsed))
	image    = load(packer.pack(parsed, resolved, metadata=True)[0])

	# The C driver once more, held to its buffer: an empty run at the
	# message's end had its first element checked.
	runtime = fourway.RUNTIME / "c"
	built   = subprocess.run(
		["cc", "-g", "-fsanitize=address,undefined",
		 "-fno-sanitize-recover=all", f"-I{runtime}", f"-I{tmp_path}",
		 *(str(tmp_path / one) for one in
		   ("c_driver.c", "unit.c", "unit_derived.c")),
		 str(runtime / "situ.c"), "-o", str(tmp_path / "guarded")],
		capture_output=True, text=True)
	if built.returncode == 0:
		command["guarded c"] = [str(tmp_path / "guarded")]

	for struct, text, wanted in SAID:
		raw  = bytes.fromhex(text)
		said = {name: fourway.answers(argv, raw, tmp_path)
		        for name, argv in command.items()}
		said["walker"] = report.listing(image, raw)
		for name, lines in said.items():
			held = _section(lines, struct)
			assert [one for one in wanted if one not in held] == [], \
				(name, struct, text, held)


@pytest.mark.skipif(COMPILER is None, reason="no C compiler")
@pytest.mark.parametrize("struct, text, verdict", [
	(struct, text, want[-1].split()[1]) for struct, text, want in SAID
	if want[-1].startswith("validate")])
def test_the_c_walker_holds_every_digit(tmp_path: Path, struct: str,
		text: str, verdict: str) -> None:
	parsed   = parse_text(SCHEMA)
	resolved = resolve(parsed, solve(parsed))
	blob     = packer.pack(parsed, resolved)[0]
	shape    = list(resolved.structs).index(struct)
	assert c_verdict(tmp_path, blob, bytes.fromhex(text), shape) == verdict
