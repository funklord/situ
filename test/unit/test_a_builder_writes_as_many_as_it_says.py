"""A builder refuses a run of another length than the message says (26.2056).

Where no field the builder computes holds a run's count -- `uv m[2]`, `uv
m[n & 3]`, a count that is an argument -- it wrote however many values it was
handed. Three in place of two read back as two, and what stood behind them as
the first byte of the third: 172 where 7 was written, and `validate` content.

In C, a run of the same struct as one with a count field was neither walked
nor counted, and two `while` runs were both held to the count of the last.
"""
from __future__ import annotations

import subprocess
from collections.abc import Callable
from pathlib import Path

import pytest

import fourway
from situc.codegen import plain_build
from situc.layout import solve
from situc.resolve import resolve
from situc.codegen.plain_build import Unit
from situc.versions import described
from every_schema import load_schema
from test_the_four_builders_agree import Given, _emit, _flat, _given, four_say


SCHEMA = """target buffer;
endian big;
varint_type uv { encoding = leb128; max_bits = 32; }
struct row { u8 k; u8 j; }
struct fix { uv m[2]; u8 z; }
struct masked { u8 n; uv m[n & 3]; u8 z; }
struct most { u8 n; uv m[max(n, 1)]; u8 z; }
struct given { parameter u8 n [stream]; uv m[n]; u8 z; }
struct doubled { parameter u8 n [stream]; uv m[n * 2]; u8 z; }
struct words { parameter u8 n [stream]; u16 m[n]; u8 z; }
struct reals { parameter u8 n [stream]; f32 m[n]; }
struct plain { u8 n; uv m[n]; u8 z; }
struct tail { u8 n; row m[n]; row t[2]; u8 z; }
"""

#: struct -> how many a message of `n` holds.
HOLDS: dict[str, Callable[[int], int]] = {
	"fix": lambda n: 2, "masked": lambda n: n & 3,
	"most": lambda n: max(n, 1), "given": lambda n: n,
	"doubled": lambda n: n * 2, "words": lambda n: n,
	"reals": lambda n: n,
}


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs gcc, g++ and rustc")
def test_the_four_hold_a_run_to_its_count(tmp_path: Path) -> None:
	schema = tmp_path / "counts.situ"
	schema.write_text(SCHEMA, encoding="ascii")
	parsed = load_schema(schema)
	parsed, resolved = described(parsed, resolve(parsed, solve(parsed)))
	units = {one.struct.name: one for one in plain_build.units(
		resolved, plain_build.shape(parsed, resolved))}
	assert set(HOLDS) | {"plain", "tail"} <= set(units)
	extra: list[tuple[Unit, Given]] = []
	want:  list[tuple[str, int, int, bool]] = []

	def ask(name: str, n: int, count: int, holds: bool,
			values: dict[str, int | bytes | list[int]]) -> None:
		extra.append((units[name], [
			(part, values[part.local]) for part, _ in
			_given(_flat(units[name]), {})]))
		want.append((name, n, count, holds))

	for name, held in HOLDS.items():
		for n in range(4) if name != "fix" else (0,):
			for count in range(5):
				ask(name, n, count, held(n) == count, {
					"n": n, "arg_n": n, "z": 7,
					"m": [300] * count})
	for count in range(4):
		ask("tail", 1, count, count == 2,
		    {"m": b"\1\2", "t": b"\3\4" * count, "z": 7})
	said = four_say(schema, tmp_path, [], extra).splitlines()
	assert len(said) == len(want)
	for line, (name, n, count, holds) in zip(said, want):
		assert (not line.endswith("refused")) == holds, (name, n, count, line)


WHILE = """target buffer;
endian big;
struct row { u8 k; u8 j; }
struct two { row a[] while (k != 0); row b[] while (k != 0); u8 z; }
struct three { row a[] while (k != 0); u8 n; row b[n]; row c[] while (k != 0); u8 z; }
"""

DRIVER = """#include <stdio.h>
#include "w_build.h"
int main(void)
{
	static const uint8_t rows[] = {1, 1, 1, 1, 0, 2, 1, 1, 1, 1};
	uint8_t  out[64];
	uint32_t wrote = 0;

	for (uint32_t a = 0; a <= 6; a += 2) {
		for (uint32_t b = 0; b <= 6; b += 2) {
			printf("%d", (int)situ_two_build(out, 64, rows + 6 - a, a,
			                                 rows + 6 - b, b, 7, &wrote));
			for (uint32_t c = 0; c <= 4; c += 2) {
				printf(" %d", (int)situ_three_build(out, 64, rows + 6 - a, a,
				       rows + 6, c, rows + 6 - b, b, 7, &wrote));
			}
			printf("\\n");
		}
	}
	return 0;
}
"""


@pytest.mark.skipif(fourway.HOST_CC is None, reason="no C compiler")
def test_each_while_run_has_its_own_count(tmp_path: Path) -> None:
	schema = tmp_path / "w.situ"
	schema.write_text(WHILE, encoding="ascii")
	_emit(schema, "c", tmp_path)
	(tmp_path / "main.c").write_text(DRIVER, encoding="ascii")
	runtime = fourway.RUNTIME / "c"
	built = subprocess.run(
		[str(fourway.HOST_CC), "-std=c11", "-Wall", "-Wextra", "-Werror",
		 f"-I{runtime}", "-I.", "main.c", "w.c", str(runtime / "situ.c"),
		 "-o", "probe"], cwd=tmp_path, capture_output=True, text=True)
	assert built.returncode == 0, built.stderr
	said = subprocess.run([str(tmp_path / "probe")], capture_output=True,
	                      text=True, check=True).stdout.splitlines()
	# A run that is none, `a == 0`, ends with no row that ends it.
	for at, line in enumerate(said):
		a, b = at // 4, at % 4
		whole = a > 0 and b > 0
		assert (set(line.split()) == {"0"}) == whole, (a, b, line)
