"""A comparison is 0 or 1 in a size, in Rust too (26.1367).

situ accepts `u8 d[(a > 3) * b]`, and C, C++, Python and a Rust `let` read
the comparison as the number it is. Rust renders a size from the
expression's text, where `a > 3` stayed a `bool`, and `bool * i64` did not
compile -- found when `import-ksy` spelled Kaitai's `?:` as arithmetic
(26.1366). A comparison at the top of a group in a size is cast to the
size's integer type now.
"""
from __future__ import annotations

import shutil
import struct
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "test" / "unit"))

import pytest							# noqa: E402

import fourway							# noqa: E402
from test_dissector import LUA, compare				# noqa: E402
from test_the_picolisp_reader_agrees_with_python import (	# noqa: E402
	PIL, _verdicts_as_python)

SCHEMA = """target buffer;
endian little;
struct none { }
struct s {
	u8 a;
	u8 b;
	u8 d[(a > 3) * b];
	u8 c;
	u8 e[c > 1];
	variant v[(a == 2) * c] switch (a) { default: none n; }
	u8 shifted[(a << 1) >> 2];
	u8 last;
}
"""

MESSAGES = (bytes([5, 2, 9, 9, 2, 7, 1, 1, 1, 1]), bytes([2, 3, 1, 4, 4, 0, 1]),
            bytes([1, 9, 0, 5]), bytes([4, 1, 8, 2, 6]),
            bytes([2, 0, 1, 2, 3, 4, 5, 6]), bytes([0, 0, 1, 2, 3, 4, 5, 6]))


#: Joined comparisons, one compared again, and one among `max`'s arguments;
#: then gzip, whose offsets hold an `if x == 1 { .. }` among a call's
#: arguments once they are Rust -- casting the rendered text broke it.
JOINED = """target buffer;
endian little;
struct s {
	u8 a;
	u8 b;
	u8 d[((a > 3) && (b < 9)) * 2];
	u8 e[((a > 3) == 1) + max(a > 3, 0)];
	u8 last;
}
"""
#: `!x`, the comparison `x == 0`: Rust's own `!` turns a number's bits over,
#: so `!(a == 2)` was -1 or -2 and the run no bytes (26.1981).
NOTS = """target buffer;
endian little;
struct s {
	u8 a;
	u8 b;
	u8 d[!(a == 2)];
	u8 e[!b * 2 + !(a > 3 || b) + !!a];
	variant v switch (!b) { case 1: u8 one; default: u16 two; }
	u8 last;
}
"""
#: An optional member's usual spelling, wherever a number is wanted. The
#: dissector compared a number with a boolean at the first packet, or was no
#: Lua at all, and PicoLisp declined each struct (26.1981).
OPTIONAL = """target buffer;
endian little;
bit_order msb_first;
struct above { u8 c; u8 e[c > 1]; u8 last; }
struct both { u8 c; u16 e[c > 1 && c < 5]; u8 last; }
struct either { u8 c; u8 e[(c == 1) || c > 5]; u8 last; }
struct one { u8 c; }
struct held { u8 c; one e[c == 1]; one f[!c]; u8 last; }
struct placed { u8 c; u8 e at c == 1; u8 last; }
struct window { u8 c; variant v[c == 1] switch (c) { default: opaque; } u8 last; }
struct nibbles { u8 c; u4 e[(c == 1) + (c == 1)]; u8 last; }
struct handed { parameter u8 w [stream]; u8 x[w]; }
struct hands { u8 c; handed(w = !c) e; handed(w = (c > 1)) f; u8 last; }
"""
#: And under a name, which takes `&&`, `||`, `!`, `min` and `max` too and may
#: stand where they may not themselves, an `at` and a `switch` (26.1982).
NAMED = """target buffer;
endian little;
struct s {
	u8 a;
	u8 b;
	let u16 most = max(a, 2);
	let u8  some = min(b, 3) + !a;
	let u8  has  = a > 1 && b || a == 5;
	u8 e[has];
	u8 v at most;
	u8 f[(a - 3) & 1];
	variant w switch (most) { case 3: u8 x; default: u16 y; }
	variant z switch (some) { case 3: u8 zx; default: u16 zy; }
	u8 last;
}
"""
#: A signed field masked: its bits, not those of the bound a length is held
#: to -- which said 7 of every `i64` past 2^31 -- nor, in PicoLisp, of its
#: magnitude (26.1982).
MASKED = """target buffer;
endian little;
struct s {
	i64 f;
	i8 g;
	u64 h;
	u8 a[f & 7];
	u8 b[(g & 5) + 1];
	u8 c[(f ^ h) & 3];
	u8 d[(g & -8) & 24];
}
"""
#: A table looked up by what a comparison comes to, in what chooses an arm
#: (26.2132).
LOOKED_UP = """target buffer;
endian big;
const few = { 1, 0, 3, 2, 5, 1, 4, 300 };
struct row { u8 n [max = 3]; u8 len [max = 3]; }
struct s {
	u8 a;
	u8 b;
	variant v switch (few[(a & 1) + (b == a) + 1] & 3) {
		case 0: row x;
		default: row y;
	}
	u8 m[v.x.len + v.y.n];
}
"""
GZIP = (ROOT / "example" / "gzip" / "gzip.situ").read_text(encoding="utf-8")


@pytest.mark.parametrize("schema", (SCHEMA, JOINED, NOTS, OPTIONAL, NAMED, LOOKED_UP,
                                    GZIP),
                         ids=("sizes", "joined", "nots", "optional", "named",
                              "looked-up", "gzip"))
@pytest.mark.skipif(shutil.which("rustc") is None, reason="no rustc")
def test_it_compiles_under_deny_warnings(
		tmp_path: Path, schema: str) -> None:
	(tmp_path / "unit.situ").write_text(schema, encoding="utf-8")
	built = subprocess.run(
		[sys.executable, "-m", "situc", "build", str(tmp_path / "unit.situ"),
		 "--target", "rust", "--out", str(tmp_path)],
		capture_output=True, text=True, cwd=ROOT)
	assert built.returncode == 0, built.stderr[-1500:]
	(tmp_path / "situ_rt.rs").write_text(
		(ROOT / "runtime" / "rust" / "situ_rt.rs").read_text(encoding="ascii")
		.replace("#![no_std]\n", ""), encoding="ascii")
	(tmp_path / "main.rs").write_text(
		"mod situ_rt;\n#[allow(dead_code)]\nmod unit;\nfn main() {}\n",
		encoding="ascii")
	done = subprocess.run(
		[str(shutil.which("rustc")), "--edition", "2021", "-D", "warnings",
		 "main.rs", "-o", "main"], capture_output=True, text=True, cwd=tmp_path)
	assert done.returncode == 0, done.stderr[-2000:]


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs all four toolchains")
def test_four_backends_agree(tmp_path: Path) -> None:
	for text in (SCHEMA, JOINED, NOTS, OPTIONAL, NAMED, LOOKED_UP):
		_agree(tmp_path, text)


def _agree(tmp_path: Path, text: str) -> None:
	schema = tmp_path / "sizes.situ"
	schema.write_text(text, encoding="ascii")
	command = fourway.build(tmp_path, schema)
	for raw in MESSAGES:
		said = {name: fourway.answers(argv, raw, tmp_path)
		        for name, argv in command.items()}
		assert len(set(said.values())) == 1, (raw, said)


@pytest.mark.skipif(LUA is None, reason="no lua")
@pytest.mark.parametrize("text", (SCHEMA, JOINED, NOTS, OPTIONAL, NAMED,
                                  LOOKED_UP),
                         ids=("sizes", "joined", "nots", "optional", "named",
                              "looked-up"))
def test_the_dissector_shows_what_the_walker_reads(
		tmp_path: Path, text: str) -> None:
	schema = tmp_path / "sizes.situ"
	schema.write_text(text, encoding="ascii")
	said = compare(schema)
	assert said.compared >= 14 and not said.differ, said


@pytest.mark.skipif(not fourway.COMPLETE or PIL is None,
                    reason="needs all four toolchains and PicoLisp")
def test_a_masked_signed_field_is_its_own_bits(tmp_path: Path) -> None:
	schema = tmp_path / "masked.situ"
	schema.write_text(MASKED, encoding="ascii")
	command = fourway.build(tmp_path, schema)
	frames  = []
	for f, g, h in ((-5, -3, 1), (0x7F03FF0303800002, 5, 2 ** 64 - 1),
	                (-2 ** 63, -128, 7), (2 ** 40 + 6, 127, 2 ** 63)):
		frames.append(struct.pack("<qbQ", f, g, h) + bytes(range(1, 50)))
		sizes = {"a": f & 7, "b": (g & 5) + 1, "c": (f ^ h) & 3,
		         "d": g & -8 & 24}
		for name, argv in command.items():
			said = fourway.answers(argv, frames[-1], tmp_path)
			assert {member: int(said.split(f"\n{member} len=")[1].split()[0])
			        for member in sizes} == sizes, (name, f, g, h)
	_verdicts_as_python(schema, tmp_path, {"s": [*frames, frames[0][:16]]})


@pytest.mark.skipif(PIL is None, reason="no PicoLisp")
def test_picolisp_reads_an_optional_member(tmp_path: Path) -> None:
	schema = tmp_path / "optional.situ"
	schema.write_text(OPTIONAL, encoding="ascii")
	frames = [bytes([first, *range(1, size)])
	          for first in (0, 1, 2, 5, 6, 200) for size in range(1, 6)]
	_verdicts_as_python(schema, tmp_path, dict.fromkeys(
		("above", "both", "either", "held", "window", "hands"), frames))
