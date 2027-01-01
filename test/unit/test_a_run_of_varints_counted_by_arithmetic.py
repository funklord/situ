"""A run of varints as many as arithmetic says, `uleb catch_all[size <= 0]`
(26.1998).

C did not build a struct with three runs of structs that hold one. PicoLisp
walked one counted by a number or by a field and declined this one, and no
vector could state what an element of any holds.
"""

from __future__ import annotations

import random
import re
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

from test_a_vector_states_a_named_value import LANGUAGES, _suite	# noqa: E402
from test_drawn_schemas_are_read_alike import _read_alike	# noqa: E402
from test_the_picolisp_reader_agrees_with_python import (	# noqa: E402
	PIL, _reads_as_python)

HEAD = """target buffer;
endian little;
varint_type uleb { encoding = leb128; max_bits = 32; minimal; }
varint_type sleb { encoding = sleb128; max_bits = 64; }
varint_type zig  { encoding = leb128; max_bits = 32; transform = zigzag; }
varint_type quic { encoding = quic; max_bits = 62; }
"""

BODY = """struct s {
	u8   n;
	uleb one[n & 3];
	zig  two[n / 4 + 1];
	sleb three[max(n, 3) - 2];
	quic four[n != 1];
	u8   z;
}
"""

SAID = """s seven 07 81 01 02 FF 7F 05 08 7F 80 7F 01 02 03 44 00 63
	one[0]   = 129
	one[2]   = 16383
	two[0]   = -3
	two[1]   = 4
	three[0] = -1
	three[1] = -128
	three[4] = 3
	four[0]  = 1024
	z = 99
"""


@pytest.mark.skipif(PIL is None, reason="no pil")
def test_picolisp_reads_them_as_python(tmp_path: Path) -> None:
	schema = tmp_path / "unit.situ"
	schema.write_text(HEAD + BODY, encoding="ascii")
	draw = random.Random(1998)
	schema.with_suffix(".vectors").write_text("".join(
		f"s case{at} " + bytes([draw.randrange(12), *(
			draw.choice((0, 1, 2, 64, 127, 128, 129, 192, 255))
			for _ in range(draw.randrange(1, 40)))]).hex(" ") + "\n"
		for at in range(150)), encoding="ascii")
	made = _reads_as_python(schema, tmp_path)
	assert "(de situ_s_validate (Msg At)" in made
	assert not re.search("^# No (getter|validate)", made, re.M)


@pytest.mark.parametrize("target", LANGUAGES)
def test_a_vector_states_an_element(tmp_path: Path, target: str) -> None:
	schema = tmp_path / "later.situ"
	schema.write_text(HEAD + BODY, encoding="ascii")
	schema.with_suffix(".vectors").write_text(SAID, encoding="ascii")
	_suite(schema, target, tmp_path / "out")
	wrong = tmp_path / "wrong.situ"
	wrong.write_text(HEAD + BODY, encoding="ascii")
	wrong.with_suffix(".vectors").write_text(
		SAID.replace("three[1] = -128", "three[1] = -127"), encoding="ascii")
	with pytest.raises(AssertionError):
		_suite(wrong, target, tmp_path / "other")


def test_three_runs_of_structs_that_hold_one_build(tmp_path: Path) -> None:
	draw = random.Random(3)
	said = [bytes(draw.choice((0, 1, 1, 2, 3, 128))
	              for _ in range(draw.randrange(3, 30))) for _ in range(60)]
	assert _read_alike("""
varint_type uleb { encoding = leb128; max_bits = 32; }
struct t { uleb n; uleb c[n & 1]; }
struct s { uleb k; uleb j; uleb i; t e[k]; t f[j]; t g[i]; u8 z; }
""", said, tmp_path) >= 60
