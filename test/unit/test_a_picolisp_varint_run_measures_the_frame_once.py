"""PicoLisp's walk of a run of varints measures the frame once (26.1709).

A PicoLisp message is a list, so `(length Msg)` walks all of it. The walk
of a run of varints a constant counts, or the frame ends, asked it in its
loop's condition, once per element: `lv x[200]` validated in 5,053,648
instructions where `u16 c; lv x[c]` took 2,969,014, and growing the run
from 50 to 200 elements cost 6.2 times as much rather than 4.3. A run the
message counts was measured once only because the emitter hoists a
`length` its function asks twice. Counted here rather than timed: the
`length`s one `validate` asks do not grow with the run.
"""
from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path
from typing import Callable

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from situc.codegen.picolisp import generate			# noqa: E402
from situc.layout import solve					# noqa: E402
from situc.parser import parse_text				# noqa: E402
from situc.resolve import resolve				# noqa: E402

PIL = shutil.which("pil")

HEAD = """target buffer;
endian big;
varint_type lv {
	encoding = leb128;
	max_bits  = 32;
	max_bytes = 5;
}
"""

#: (schema for a run of n, the message of n elements): each element two
#: bytes, every message valid.
SHAPES: dict[str, tuple[Callable[[int], str], Callable[[int], bytes]]] = {
	"stated": (lambda n: HEAD + f"struct s {{ u8 lead; lv x[{n}]; }}\n",
	           lambda n: b"\x07" + b"\x81\x01" * n),
	"remaining": (lambda n: HEAD + "struct s { u8 lead; lv x[remaining]; }\n",
	              lambda n: b"\x07" + b"\x81\x01" * n),
	"counted": (lambda n: HEAD + "struct s { u16 c; lv x[c]; u8 tail; }\n",
	            lambda n: n.to_bytes(2, "big") + b"\x81\x01" * n + b"\x09"),
}


def _lengths(tmp_path: Path, shape: str, count: int) -> tuple[str, int]:
	"""The verdict of one `validate`, and how many `length`s it asked."""
	schema, message = SHAPES[shape]
	parsed = parse_text(schema(count))
	text   = generate(parsed, resolve(parsed, solve(parsed)), "unit").text
	assert "(de situ_s_validate (Msg At)" in text, shape
	where = tmp_path / f"{shape}_{count}"
	where.mkdir()
	(where / "unit.l").write_text(text, encoding="ascii")
	(where / "drive.l").write_text(
		f"(setq Msg (list {' '.join(map(str, message(count)))}))\n"
		"(setq *Lengths 0)\n"
		"(redef length @ (setq *Lengths (inc *Lengths)) (pass length))\n"
		"(setq V (situ_s_validate Msg))\n"
		'(prinl (if V 1 0) " " *Lengths)\n'
		"(bye)\n", encoding="ascii")
	ran = subprocess.run([PIL or "pil", str(where / "unit.l"),
	                      str(where / "drive.l")], capture_output=True,
	                     text=True, timeout=120)
	assert ran.returncode == 0, ran.stderr[-2000:]
	verdict, asked = ran.stdout.split()
	return verdict, int(asked)


@pytest.mark.skipif(PIL is None, reason="no PicoLisp")
@pytest.mark.parametrize("shape", sorted(SHAPES))
def test_the_frame_is_measured_once_however_long_the_run(
		tmp_path: Path, shape: str) -> None:
	short = _lengths(tmp_path, shape, 8)
	long_ = _lengths(tmp_path, shape, 32)
	assert short[0] == long_[0] == "1", (shape, short, long_)
	assert short[1] == long_[1], (shape, short, long_)
