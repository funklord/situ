"""PicoLisp's walk over a run costs what the run does (26.1725, 26.1726).

A PicoLisp message is a list, so reaching the byte at an offset walks
from its head, and a `[holds]` run or a sized variant's frame was a copy
of the message up to the frame's end. Every read in a walk over n
elements was so a walk of up to the whole message, and a run of 200
structs validated in 7.5 to 12.6 times what 50 did, where the other four
readers grow no faster than their runs (26.1710). Each function that
walks holds the message for its call now, with the tail last reached,
the length and a mark every 64 bytes, and a frame cuts the message itself
short for the call. Counted here rather than timed: the cells `nth`,
`length` and `head` walk in one `validate`, at n and 4n elements, which
the old file grew 15.5 to 16 times.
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

HEAD = "target buffer;\nendian big;\n"
SIZED = """struct g { u16 x; }
struct ext {
	u16 kind;
	u16 length;
	variant body[length] switch (kind) {
		case 10: g       one;
		default: u8      data[remaining];
	}
}
"""

#: (schema, the message of n elements): every message valid.
SHAPES: dict[str, tuple[str, Callable[[int], bytes]]] = {
	"fixed": ("struct e { u8 a; u16 b; }\n"
	          "struct s { u16 c; e x[c]; u8 tail; }\n",
	          lambda n: n.to_bytes(2, "big") + b"\x01\x00\x02" * n + b"\x09"),
	"measured": ("struct e { u8 len; u8 body[len]; }\n"
	             "struct s { u16 c; e x[c]; u8 tail; }\n",
	             lambda n: n.to_bytes(2, "big") + b"\x02\x05\x06" * n + b"\x09"),
	"remaining": ("struct e { u8 len; u8 body[len]; }\n"
	              "struct s { u8 lead; e x[remaining]; }\n",
	              lambda n: b"\x07" + b"\x02\x05\x06" * n),
	"sized": (SIZED + "struct s { ext all[remaining]; }\n",
	          lambda n: b"\x00\x0a\x00\x02\x00\x17\x00\x05\x00\x02\x01\x02"
	          * (n // 2)),
	"holds": ("struct g { u16 x; }\n"
	          "struct h { u8 n; u8 b[n] [holds = g]; }\n"
	          "struct s { u8 lead; h x[remaining]; }\n",
	          lambda n: b"\x07" + b"\x02\x00\x17" * n),
}

#: Each list walk a validate asks, counted by the cells it takes.
COUNTED = """(setq *Cells 0)
(redef nth @
	(let (L (next)  N (next))
		(inc '*Cells (max 0 N))
		(nth L N) ) )
(redef head @
	(let (N (next)  L (next))
		(and (num? N) (inc '*Cells (abs N)))
		(head N L) ) )
(redef length @
	(let R (pass length)
		(inc '*Cells R)
		R ) )
"""


def _cells(tmp_path: Path, shape: str, count: int) -> tuple[str, int]:
	"""The verdict of one `validate`, and the cells its walks took."""
	schema, message = SHAPES[shape]
	parsed = parse_text(HEAD + schema)
	text   = generate(parsed, resolve(parsed, solve(parsed)), "unit").text
	assert "(de situ_s_validate (Msg At)" in text, shape
	where = tmp_path / f"{shape}_{count}"
	where.mkdir()
	(where / "unit.l").write_text(text, encoding="ascii")
	(where / "drive.l").write_text(
		f"(setq Msg (list {' '.join(map(str, message(count)))}))\n"
		+ COUNTED +
		"(setq V (situ_s_validate Msg))\n"
		'(prinl (if V 1 0) " " *Cells)\n'
		"(bye)\n", encoding="ascii")
	ran = subprocess.run([PIL or "pil", str(where / "unit.l"),
	                      str(where / "drive.l")], capture_output=True,
	                     text=True, timeout=120)
	assert ran.returncode == 0, ran.stderr[-2000:]
	verdict, walked = ran.stdout.split()
	return verdict, int(walked)


@pytest.mark.skipif(PIL is None, reason="no PicoLisp")
@pytest.mark.parametrize("shape", sorted(SHAPES))
def test_a_walk_over_four_times_the_run_walks_four_times_the_cells(
		tmp_path: Path, shape: str) -> None:
	short = _cells(tmp_path, shape, 64)
	long_ = _cells(tmp_path, shape, 256)
	assert short[0] == long_[0] == "1", (shape, short, long_)
	assert long_[1] <= 4.5 * short[1], (shape, short, long_)
