"""A shift's left operand is 64 bits wide in C and C++ (26.1490).

The range check admits a shift amount below 64 on the ground that every
operand is widened to 64 bits first; a FIELD is, through
`situ_leaf_u64`, and a literal was not -- C and C++ type a shift by its
promoted left operand, so `1 << e` was an `int`, undefined past 31. Rust
infers 64 bits from context and Python has no width, so `u8 d[(1 << e) -
1]` at `e = 33` was a message C and C++ accepted and the other two
refused, and at 32 they read different lengths. And in a `when`, `3 << d`
compared with a `uint32_t` field did not compile under `-Wextra -Werror`.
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

SCHEMA = """target buffer;
endian big;
struct s { u8 e [max = 40]; u8 d[(1 << e) - 1]; }
struct w { u8 d [max = 16]; u32 n; }
when w.n > 3 << w.d refuse big "too big";
struct v { u8 a; u8 d [max = 40]; u32 n; }
when v.n > v.a << v.d refuse wide "too wide";
"""

#: (struct, bytes): every backend must say the same of each.
CASES = [
	("s", bytes([3]) + bytes(7)),
	("s", bytes([32]) + bytes(3)),
	("s", bytes([33]) + bytes(1)),
	("s", bytes([40]) + bytes(3)),
	("w", bytes([16, 0, 3, 0, 0])),
	("w", bytes([16, 0, 3, 0, 1])),
	# A field shifted left in a `when`, read through its getter: at 33
	# an `int` shift is undefined, and on x86 is 1 << 1.
	("v", bytes([1, 33, 0, 0, 0, 5])),
	("v", bytes([1, 2, 0, 0, 0, 5])),
]


def _said(said: str, struct: str) -> tuple[str, ...]:
	lines = said.splitlines()
	at = lines.index(f"-- {struct}")
	rest = lines[at + 1:]
	rest = rest[:next((i for i, line in enumerate(rest)
	                   if line.startswith("-- ")), len(rest))]
	return tuple(line for line in rest
	             if line.startswith(("validate ", "d ")))


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs all four toolchains")
def test_four_backends_shift_a_literal_alike(tmp_path: Path) -> None:
	schema = tmp_path / "shift.situ"
	schema.write_text(SCHEMA, encoding="ascii")
	command = fourway.build(tmp_path, schema)
	for struct, raw in CASES:
		said = {name: _said(fourway.answers(argv, raw, tmp_path), struct)
		        for name, argv in command.items()}
		assert len(set(said.values())) == 1, (struct, raw.hex(), said)
	# And the rule's own answer: 3 << 16 is 196608, and one past it is
	# refused.
	last = _said(fourway.answers(command["c"], CASES[-1][1], tmp_path), "w")
	assert "validate 2" in last


@pytest.mark.skipif(shutil.which("gcc") is None or shutil.which("g++") is None,
                    reason="needs gcc and g++")
def test_c_and_cpp_compile_the_shifts_strictly(tmp_path: Path) -> None:
	schema = tmp_path / "shift.situ"
	schema.write_text(SCHEMA, encoding="ascii")
	for target in ("c", "cpp"):
		subprocess.run([sys.executable, "-m", "situc", "build", "--target",
		                target, "--out", str(tmp_path), str(schema)],
		               check=True, capture_output=True, cwd=ROOT)
	strict = ["-Wall", "-Wextra", "-Werror", "-Wconversion",
	          "-Wsign-conversion", f"-I{ROOT / 'runtime' / 'c'}",
	          f"-I{tmp_path}"]
	done = subprocess.run(["gcc", "-std=c11", "-pedantic-errors", *strict,
	                       "-c", str(tmp_path / "shift.c"), "-o", "/dev/null"],
	                      capture_output=True, text=True)
	assert done.returncode == 0, done.stderr
	done = subprocess.run(["g++", "-std=c++17", *strict,
	                       f"-I{ROOT / 'runtime' / 'cpp'}", "-fsyntax-only",
	                       "-x", "c++", str(tmp_path / "shift.hpp")],
	                      capture_output=True, text=True)
	assert done.returncode == 0, done.stderr
