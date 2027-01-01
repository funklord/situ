"""A signed varint in a size, and a length by how far a number is from zero
(26.1997).

`uleb`s size things; a `sleb` rarely does, and no schema of the corpus held
one to a bound or sized by one. C, C++ and Rust read it as unsigned there,
C and C++ compared it as unsigned with its `[max]`, and C++ did not compile.
"""

from __future__ import annotations

import random
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

from situc.diagnostics import SituError	# noqa: E402
from situc.layout import solve	# noqa: E402
from situc.parser import parse_text	# noqa: E402
from test_a_vector_states_a_named_value import LANGUAGES, _suite	# noqa: E402
from test_drawn_schemas_are_read_alike import _read_alike	# noqa: E402

HEAD = "target buffer;\nendian little;\n"
SLEB = "varint_type sleb { encoding = sleb128; max_bits = 64; }\n"

#: A handler list as a dex file has it: as many as the size is from zero, and
#: one more, without a type, where it is not positive.
BODY = SLEB + """struct s {
	sleb n;
	let u8 all = n <= 0;
	u8 e[max(n, -n)];
	u8 c[all];
	u8 z;
}
struct held { sleb n [min = -2, max = 2]; u8 z; }
struct by   { sleb n [min = 0]; u8 e[n]; u8 z; }
"""

SAID = """s more 02 11 12 63
	n = 2
	e = 11 12
	z = 99

s less 7D 11 12 13 01 63
	n = -3
	e = 11 12 13
	c = 01
	z = 99

s none 00 01 63
	c = 01
	z = 99

held least 7E 63
	n = -2

held most 02 63
	n = 2

by two 02 11 12 63
	e = 11 12
	z = 99
"""


def _written(tmp_path: Path, said: str = SAID) -> Path:
	schema = tmp_path / "later.situ"
	schema.write_text(HEAD + BODY, encoding="ascii")
	schema.with_suffix(".vectors").write_text(said, encoding="ascii")
	return schema


def _verify(schema: Path) -> int:
	return subprocess.run(
		[sys.executable, "-m", "situc", "verify", str(schema),
		 str(schema.with_suffix(".vectors"))],
		capture_output=True, timeout=120).returncode


def test_verify_reads_them(tmp_path: Path) -> None:
	assert _verify(_written(tmp_path)) == 0


@pytest.mark.parametrize("message", [
	"held low 7D 63\n", "held high 03 63\n", "by below 7F 11 63\n"])
def test_one_outside_its_bounds_is_refused(
		tmp_path: Path, message: str) -> None:
	assert _verify(_written(tmp_path, message)) != 0


@pytest.mark.parametrize("target", LANGUAGES)
def test_every_language_reads_them(tmp_path: Path, target: str) -> None:
	_suite(_written(tmp_path), target, tmp_path / "out")


@pytest.mark.parametrize("body", [
	"struct s { sleb n; u8 e[max(n, -n)]; u8 z; }",
	"struct s { sleb n [min = 0]; u16 e[n]; u8 z; }",
	"struct s { u8 k; u8 p[k]; sleb n [min = -3]; u8 e[n + 3]; u8 z; }",
	"struct q { u8 n; u8 b[n]; sleb m [min = 0]; }\n"
	"struct s { q x; u8 e[x.m]; u8 z; }",
	"struct s { sleb n [max = -1]; u8 z; }",
	"struct s { sleb n [must_eq = -1]; u8 z; }",
	'struct s { decimal i32 n[] until "," [min = 0]; u8 e[n]; u8 z; }',
	"struct s { i16 n; u16 e[max(-n, n)]; u8 z; }",
	"struct s { u8 n; u8 e[max(n, 7 - n)]; u8 z; }",
])
def test_every_reader_judges_it_alike(tmp_path: Path, body: str) -> None:
	draw = random.Random(1997)
	said = [bytes(draw.choice((0, 1, 2, 3, 44, 49, 126, 127, 128, 253, 255,
	                           draw.randrange(256)))
	              for _ in range(draw.randrange(1, 20))) for _ in range(50)]
	assert _read_alike(SLEB + body, said, tmp_path) >= 30


@pytest.mark.parametrize("length", ["max(n, -n - 1)", "max(n, m)",
                                    "max(n, -3 - n)"])
def test_a_length_that_may_be_below_zero_is_still_refused(
		length: str) -> None:
	with pytest.raises(SituError, match="may be negative"):
		solve(parse_text(f"{HEAD}struct s {{ i8 n; i8 m; u8 e[{length}]; }}"))
