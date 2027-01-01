"""A named value reads a varint of its struct, `let u32 c = a + 1;`
(26.1995).

It read a nested struct's varint (26.1948) and not its own, so a count held
in a LEB128's sign, which is how a dex file says whether a handler catches
everything, had to be worked out again wherever it was wanted.
"""

from __future__ import annotations

import random
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

from situc.diagnostics import SituError	# noqa: E402
from situc.parser import parse_text	# noqa: E402
from situc.wellformed import check_lets	# noqa: E402
from test_a_vector_states_a_named_value import LANGUAGES, _suite	# noqa: E402
from test_drawn_schemas_are_read_alike import _read_alike	# noqa: E402

VARINTS = ("varint_type uleb { encoding = leb128; max_bits = 32; }\n"
           "varint_type sleb { encoding = sleb128; max_bits = 64; }\n")

BODY = VARINTS + """struct s {
	uleb a;
	sleb b;
	let u32 c    = a + 1;
	let i64 d    = b * 2;
	let u8  neg  = b < 0;
	let u64 most = max(a, 3);
	u8 e[c & 7];
	let u8  last = c > 4;
}
"""

SAID = """s plain 05 7E 01 02 03 04 05 06
	c = 6
	d = -4
	neg = 1
	most = 5
	last = 1

s wide 85 80 01 7F 01 02 03 04 05 06
	c = 16390
	d = -2
	neg = 1
	most = 16389
	last = 1

s none 00 00 01
	c = 1
	d = 0
	neg = 0
	most = 3
	last = 0
"""


def _written(tmp_path: Path, said: str = SAID) -> Path:
	schema = tmp_path / "later.situ"
	schema.write_text("target buffer;\nendian little;\n" + BODY,
	                  encoding="ascii")
	schema.with_suffix(".vectors").write_text(said, encoding="ascii")
	return schema


def _verify(schema: Path) -> int:
	return subprocess.run(
		[sys.executable, "-m", "situc", "verify", str(schema),
		 str(schema.with_suffix(".vectors"))],
		capture_output=True, timeout=120).returncode


def test_verify_compares_what_it_is(tmp_path: Path) -> None:
	assert _verify(_written(tmp_path)) == 0
	assert _verify(_written(tmp_path, SAID.replace("d = -4", "d = -5"))) != 0


@pytest.mark.parametrize("target", LANGUAGES)
def test_every_language_hands_it_out(tmp_path: Path, target: str) -> None:
	_suite(_written(tmp_path), target, tmp_path / "out")


def test_every_reader_judges_a_length_by_it_alike(tmp_path: Path) -> None:
	draw = random.Random(1995)
	said = [bytes(draw.choice((0, 1, 5, 127, 128, 255, draw.randrange(256)))
	              for _ in range(draw.randrange(2, 14))) for _ in range(80)]
	assert _read_alike(BODY, said, tmp_path) >= 60


@pytest.mark.parametrize("body, why", [
	("struct s { let u32 c = a + 1; uleb a; }",
	 "not a field declared before it"),
	("struct s { uleb a[2]; let u32 c = a + 1; }",
	 "not one integer in the frame"),
])
def test_one_behind_it_and_a_run_are_refused(body: str, why: str) -> None:
	with pytest.raises(SituError, match=why):
		check_lets(parse_text("target buffer;\nendian little;\n"
		                      + VARINTS + body))
