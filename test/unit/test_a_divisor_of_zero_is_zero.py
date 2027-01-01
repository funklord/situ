"""A size divided by a field is 0 where the field is, before `validate`
(26.1581).

The solver admits a field as a divisor only where a constraint rules zero
out, and a constraint holds only of a validated message: ext4's group count,
blocks over `blocks_per_group [min = 8]`, divided by zero in an accessor
asked first -- SIGFPE in C and C++, a panic in Rust, `ZeroDivisionError` out
of Python, an error in PicoLisp. The walkers' programs answer 0, and so do
the readers now; `validate` still refuses the message.
"""
from __future__ import annotations

import importlib.util
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

import fourway
from situc.diagnostics import SituError, Source
from situc.layout import solve
from situc.parser import parse
from test_drawn_schemas_are_read_alike import _read_alike
from test_the_picolisp_reader_agrees_with_python import _reads_as_python

ROOT = Path(__file__).resolve().parents[2]

SCHEMA = """target buffer;
endian big;
struct s {
	u8 d [min = 1];
	u8 n;
	u8 body[n / d];
	u8 rest[n % d];
	u8 tail[remaining];
}
"""

#: The divisor zero, then two, each with bytes behind.
MESSAGES = [bytes.fromhex("0007aabbccdd"), bytes.fromhex("0207aabbccddeeff")]


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs all four toolchains")
def test_four_readers_answer_zero(tmp_path: Path) -> None:
	path = tmp_path / "unit.situ"
	path.write_text(SCHEMA, encoding="ascii")
	command = fourway.build(tmp_path, path)
	for data in MESSAGES:
		said = {one: fourway.answers(argv, data, tmp_path)
		        for one, argv in command.items()}
		# Each answers, none dies, and all four alike.
		assert len(set(said.values())) == 1, (data.hex(), said)
	zero = next(iter(command.values()))
	text = fourway.answers(zero, MESSAGES[0], tmp_path)
	assert "validate 0" not in text.split("-- s\n")[1].split("\n-- ")[0]


#: The same division beside a comparison, which a size reads as 0 or 1:
#: FAT's table is twelve bits an entry or sixteen by a count of clusters,
#: a division compared with 4085. Rust marked the comparison in the source
#: before the division was guarded, the guard could not parse the marks,
#: and the division went out bare: a panic on a FAT32 boot sector read as
#: a volume (26.1704).
COMPARED = SCHEMA.replace("u8 body[n / d];", "u8 body[(n > 0) * (n / d)];")


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs all four toolchains")
def test_a_division_beside_a_comparison_answers_zero(tmp_path: Path) -> None:
	path = tmp_path / "unit.situ"
	path.write_text(COMPARED, encoding="ascii")
	command = fourway.build(tmp_path, path)
	for data in MESSAGES:
		said = {one: fourway.answers(argv, data, tmp_path)
		        for one, argv in command.items()}
		assert len(set(said.values())) == 1, (data.hex(), said)


def test_python_answers_zero_before_validate(tmp_path: Path) -> None:
	path = tmp_path / "unit.situ"
	path.write_text(SCHEMA, encoding="ascii")
	subprocess.run([sys.executable, str(ROOT / "bin" / "situc"), "build",
	                str(path), "--target", "python", "--out", str(tmp_path)],
	               check=True, capture_output=True, timeout=300)
	sys.path.insert(0, str(ROOT / "runtime" / "python"))
	spec = importlib.util.spec_from_file_location("divisor_generated",
	                                              tmp_path / "unit.py")
	assert spec is not None and spec.loader is not None
	module = importlib.util.module_from_spec(spec)
	spec.loader.exec_module(module)
	data = MESSAGES[0]
	view = module.s.at(module.Message(bytearray(data)), 0, len(data))
	assert (len(view.body), len(view.rest), len(view.tail)) == (0, 0, 4)
	with pytest.raises(module.ConstraintError):
		view.validate()


@pytest.mark.skipif(shutil.which("pil") is None, reason="no PicoLisp")
def test_picolisp_answers_as_python_does(tmp_path: Path) -> None:
	path = tmp_path / "unit.situ"
	path.write_text(SCHEMA, encoding="ascii")
	path.with_suffix(".vectors").write_text(
		"".join(f"s case{at} {data.hex(' ')}\n"
		        for at, data in enumerate(MESSAGES)), encoding="ascii")
	made = _reads_as_python(path, tmp_path)
	assert "(=0 D)" in made


@pytest.mark.parametrize("element, taken", [
	("struct item { }", False),
	("struct item { u8 a at 2; }", False),
	("struct item { u8 a; }", True),
])
def test_what_takes_no_bytes_does_not_fill_a_frame(element: str,
		taken: bool) -> None:
	"""`item r[remaining]` is the frame over the element's size, and of none
	every reader divided by zero: SIGFPE on any message (26.1588). A count
	the message states is a number, whatever the element takes."""
	def asked(size: str) -> None:
		solve(parse(Source("unit.situ", f"target buffer;\nendian big;\n{element}"
		                   f"\nstruct f {{ u8 n; item r[{size}]; }}\n")))
	asked("n")
	if taken:
		asked("remaining")
		return
	with pytest.raises(SituError, match = "takes no bytes, so no number"):
		asked("remaining")


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs gcc, g++ and rustc")
def test_a_literal_is_divided(tmp_path: Path) -> None:
	"""Rust's had no type to divide in and did not compile (26.2041)."""
	messages = [bytes([by]) + bytes(size)
	            for by in (0, 1, 2, 3, 5, 12, 200) for size in (0, 9, 30, 60)]
	assert _read_alike(
		"struct q { u8 by; u8 d[12 / (by + 1)]; u8 e[13 % (by + 1)];"
		" let u8 f = 12 / (by + 1); u8 g[f]; u8 h[12 / max(by, 1)]; }\n"
		"struct r { u8 by; u8 d[(2 * 6) / (by + 1)]; u16 v;"
		" let u32 w = 100 % (v + 1); u8 g[w & 3]; let i32 z = 7 / (by - 3); }\n"
		"struct t { u8 by; variant o switch (9 % (by + 1))"
		" { case 1: u8 a; default: u16 b; } u8 c[1] at 8 / (by + 1); }\n",
		messages, tmp_path) > 50


#: Two comparisons in one size, which Python chains where nothing groups them:
#: `a / b > b < a` is `(a / b > b) and (b < a)` there.
CHAINED = """struct s {
	u8 a;
	u8 b;
	u8 c[((a / max(b, 2) > b) < a) + 1];
	u8 last;
}
"""


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs gcc, g++ and rustc")
def test_a_division_keeps_the_groups_around_it(tmp_path: Path) -> None:
	"""The size was written bare beside a division, so Python read one byte
	where the others read two (26.2049)."""
	assert _read_alike(CHAINED, [bytes([a, b, 5, 6, 7]) for a in range(5)
	                             for b in range(3)], tmp_path) == 15
