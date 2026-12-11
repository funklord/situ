"""What a builder writes besides the caller's values, worked by hand.

Every builder of 90 drawn schemas was handed the same values in four
languages (26.1424). A run with `[size = N]` was not filled to its N bytes, so
what follows it was written inside them; a varint or a bit field counting
structs was written the run's length in bytes; and Python raised past
`SituError` for a number its field cannot hold, or for want of an offset.
"""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

import fourway
from situc.cli import main

ROOT    = Path(__file__).resolve().parents[2]
RUNTIME = ROOT / "runtime"

SCHEMA = """target buffer;
endian big;
bit_order msb_first;
whitespace ' ' | '\t';
varint_type vint { encoding = leb128; max_bits = 32; }
struct pair { u8 p; u8 q; }
struct vary { u8 n; u8 d[n]; }
struct bytes_ { u8 n; u8 d[n] [size = 6]; u8 z; }
struct words { u8 n; u16 d[n] [size = 6]; u8 z; }
struct pairs { u8 n; pair d[n] [size = 6]; }
struct fixed { vint n; pair r[n]; }
struct moved { vint n; vary r[n]; }
struct packed { u4 h; u4 n; vary r[n]; }
struct padded { u8 n; reserved u8[align_up(n, 4) - n]; u8 m; u8 d[m]; }
struct plain { u16 a; i24 b; }
struct own { u8 own; }
struct opened { u8 open skip; u8 d[remaining]; }
"""

#: Builder, its arguments as Python and as C, and the message or None.
CASES: tuple[tuple[str, tuple[object, ...], str, str | None], ...] = (
	("bytes_", (b"AB", 7), 'B("AB"), 2u, 7u', "02" "414200000000" "07"),
	("bytes_", (b"", 7), 'B(""), 0u, 7u', "00" "000000000000" "07"),
	("bytes_", (b"ABCDEF", 7), 'B("ABCDEF"), 6u, 7u', "06" "414243444546" "07"),
	("bytes_", (b"ABCDEFG", 7), 'B("ABCDEFG"), 7u, 7u', None),
	("words", ([258], 7), "W, 1u, 7u", "01" "010200000000" "07"),
	("pairs", (b"\1\2",), 'B("\\1\\2"), 2u', "01" "010200000000"),
	("fixed", (b"\1\2\3\4",), 'B("\\1\\2\\3\\4"), 4u', "02" "01020304"),
	("fixed", (b"\1\2\3",), 'B("\\1\\2\\3"), 3u', None),
	("moved", (b"\1\2\0",), 'B("\\1\\2\\0"), 3u', "02" "010200"),
	("packed", (1, b"\1\2\0"), '1u, B("\\1\\2\\0"), 3u', "12" "010200"),
	("padded", (1, b"A"), '1u, B("A"), 1u', "01" "000000" "01" "41"),
	("own", (9,), "9u", "09"),
	# A tab where the reader skips tabs: it would read `A` as `open` and
	# `B` as the run, a message `validate` accepts (26.1430). A `(` is
	# written as given.
	("opened", (9, b"AB"), '9u, B("AB"), 2u', None),
	("opened", (40, b"AB"), '40u, B("AB"), 2u', "284142"),
)


@pytest.fixture(scope="module")
def built(tmp_path_factory: pytest.TempPathFactory) -> Path:
	where = tmp_path_factory.mktemp("builders")
	(where / "unit.situ").write_text(SCHEMA, encoding="ascii")
	for target in ("c", "cpp", "rust", "python"):
		assert main(["build", str(where / "unit.situ"), "--target", target,
		             "--layer", "edit", "--out", str(where)]) == 0
	return where


def test_python_writes_them(built: Path) -> None:
	lines = ["import sys; sys.path[:0] = sys.argv[1:]", "import unit_build as b",
	         "from situ_runtime import SituError", "def run(f, *a):",
	         "\to = bytearray(40)", "\ttry: return o[:f(o, *a)].hex()",
	         "\texcept SituError: return None"]
	lines += [f"print(run(b.build_{name}, *{args!r}))"
	          for name, args, _, _ in CASES]
	# And what no field can hold is refused as the docstring says.
	lines += [f"print(run(b.build_plain, {a}, {b}))" for a, b in (
		(70000, 0), (-1, 0), (0, 1 << 23), (65535, -(1 << 23)))]
	done = subprocess.run([sys.executable, "-I", "-c", "\n".join(lines),
	                       str(built), str(RUNTIME / "python")],
	                      capture_output=True, text=True, timeout=120)
	assert done.stdout.split() == [
		str(want) for *_, want in CASES] + ["None"] * 3 + ["ffff800000"], \
		done.stderr


@pytest.mark.skipif(fourway.HOST_CC is None or fourway.HOST_CXX is None,
                    reason="needs a C and a C++ compiler")
@pytest.mark.parametrize("language", ("c", "cpp"))
def test_c_and_cpp_write_them(built: Path, language: str) -> None:
	plus  = language == "cpp"
	calls = "".join(
		"\t{ uint32_t w = 0u; const int e = (int)"
		# C++ has a constructor of a struct's own name, so `own` is `own_`.
		+ (f"situ_build::{'own_' if name == 'own' else name}" if plus
		   else f"situ_{name}_build")
		+ f"(o, sizeof o, {args}, {'w' if plus else '&w'}); say(e, o, w); }}\n"
		for name, _, args, _ in CASES)
	(built / f"main.{language}").write_text(
		f'#include "unit_build.{"hpp" if plus else "h"}"\n'
		"#include <stdio.h>\n#define B(s) ((const uint8_t *)(s))\n"
		"static const uint16_t W[] = {258u};\n"
		"static void say(int e, const uint8_t *o, uint32_t n)\n{\n"
		'\tif (e != 0) { puts("None"); return; }\n'
		'\tfor (uint32_t i = 0u; i < n; i++) printf("%02x", o[i]);\n'
		'\tputs("");\n}\nint main(void)\n{\n\tuint8_t o[40];\n'
		f"{calls}\treturn 0;\n}}\n", encoding="ascii")
	command = ([str(fourway.HOST_CXX), "-std=c++17", f"-I{RUNTIME / 'cpp'}"]
	           if plus else [str(fourway.HOST_CC), "-std=c11", "unit.c"])
	made = subprocess.run(
		[*command, "-Wall", "-Wextra", "-Werror", f"-I{RUNTIME / 'c'}",
		 f"main.{language}", str(RUNTIME / "c" / "situ.c"), "-o",
		 f"run_{language}"], cwd=built, capture_output=True, text=True)
	assert made.returncode == 0, made.stderr[-3000:]
	said = subprocess.run([str(built / f"run_{language}")],
	                      capture_output=True, text=True, timeout=60)
	assert said.stdout.split() == [str(want) for *_, want in CASES]
