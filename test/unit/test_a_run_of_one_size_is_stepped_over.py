"""A run whose elements an argument sizes is not walked one by one (26.1990).

CFF's offsets are as many bytes as a field says, a kerning table's pairs as
many words as its format has bits, a picture's lines as long as its width.
None of them has a size a reader could be written with, so each run was
walked an element at a time: to reach element `i`, and to find whatever
stands behind the run, on every read of it.
"""

from __future__ import annotations

import importlib
import random
import shutil
import sys
from collections.abc import Callable
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "test" / "unit"))

import fourway							# noqa: E402
from situc import traverse					# noqa: E402
from situc.cli import main					# noqa: E402
from situc.layout import solve					# noqa: E402
from situc.parser import parse_text				# noqa: E402
from situc.resolve import resolve				# noqa: E402
from test_drawn_schemas_are_read_alike import _read_alike	# noqa: E402
from test_the_picolisp_reader_agrees_with_python import (	# noqa: E402
	_reads_as_python)

HEAD = "target buffer;\nendian big;\n"

RUNS = """struct offset { parameter u8 size [stream]; number u32 value[size]; }
struct words { parameter u8 form [stream]; u16 held[popcount(form)]; }
struct pair {
	parameter u8 one [stream]; parameter u8 two [stream];
	words(form = one) first; words(form = two) second;
}
struct named { u8 n; u8 size; offset(size = size) all[n]; u8 last; }
struct kern { u8 n; u8 a; u8 b; pair(one = a, two = b) all[n * 2]; u8 last; }
struct left { u8 size; offset(size = size) all[3]; u8 rest[remaining]; }
"""

#: What no argument alone says the length of, by why.
WALKED = {
	"a byte says": "struct e { parameter u8 k [stream]; u8 n; u8 d[n + k]; }",
	"its index says": "struct e { parameter u8 k [stream]; u8 d[k]; }",
	"it ends at a mark": 'struct e { parameter u8 k [stream]; u8 d[] until ","; }',
	"an arm says": "struct e { parameter u8 k [stream]; u8 n;"
	               " variant v switch (n) { case 0: u8 a; default: u8 b[k]; } }",
	"a varint": "varint_type w { encoding = leb128; max_bits = 32; }\n"
	            "struct e { parameter u8 k [stream]; w a; u8 d[k]; }",
}


def _ones(text: str) -> set[str]:
	schema   = parse_text(HEAD + text)
	resolved = resolve(schema, solve(schema))
	return {entry.placement.path for struct in resolved.structs.values()
	        for entry in struct.entries
	        if traverse.one_size(resolved.structs, entry.placement)}


def test_which_runs_are() -> None:
	assert _ones(RUNS) == {"named.all", "kern.all", "left.all"}


@pytest.mark.parametrize("why", WALKED)
def test_which_are_not(why: str) -> None:
	handed = "ks[index]" if why == "its index says" else "k"
	assert _ones(f"{WALKED[why]}\nstruct s {{ u8 k; u8 n;"
	             f" u8 ks[n]; e(k = {handed}) all[n]; }}") == set()


def _messages() -> list[bytes]:
	rng   = random.Random(1990)
	found = [bytes([n, size, *([1, 2, 3, 4] * 12)[:held]])
	         for n in (0, 1, 3, 9) for size in (0, 1, 3, 5)
	         for held in (0, 1, n * size, n * size + 1, n * size + 5)]
	return found + [bytes(rng.randrange(6) for _ in range(rng.randrange(40)))
	                for _ in range(40)]


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs all four toolchains")
def test_six_readers_read_them_alike(tmp_path: Path) -> None:
	assert _read_alike(RUNS, _messages(), tmp_path) > 250


@pytest.mark.skipif(shutil.which("pil") is None, reason="needs PicoLisp")
def test_picolisp_reads_them_as_python_does(tmp_path: Path) -> None:
	schema = tmp_path / "strided.situ"
	schema.write_text(HEAD + RUNS, encoding="ascii")
	said = _reads_as_python(schema, tmp_path)
	assert "named_all:at" in said and "named_last" in said


def test_a_run_is_measured_once(tmp_path: Path,
		monkeypatch: pytest.MonkeyPatch) -> None:
	"""Python's reader, whose elements can be counted as they are measured:
	as many for the last of 200 as for the first, and for what follows."""
	schema = tmp_path / "strided.situ"
	schema.write_text(HEAD + RUNS, encoding="ascii")
	assert main(["build", str(schema), "--target", "python", "--out",
	             str(tmp_path)]) == 0
	monkeypatch.syspath_prepend(str(tmp_path))
	monkeypatch.syspath_prepend(str(ROOT / "runtime" / "python"))
	made  = importlib.import_module("strided")
	asked = [0]
	plain = made.offset._extent.fget

	def counted(self: object) -> int:
		asked[0] += 1
		return int(plain(self))

	monkeypatch.setattr(made.offset, "_extent", property(counted))
	data = bytes([200, 3, *(b"\x00\x01\x02" * 200), 9])
	view = made.named.at(made.Message(bytearray(data)), 0, len(data))
	asks: list[Callable[[], object]] = [
		lambda: view.all(0), lambda: view.all(199), lambda: view.last,
		lambda: view.all_fits()]
	for ask in asks:
		asked[0] = 0
		ask()
		assert asked[0] <= 2, asked[0]
	assert view.all(199).value == 0x102 and view.last == 9
	with pytest.raises(IndexError):
		view.all(200)
