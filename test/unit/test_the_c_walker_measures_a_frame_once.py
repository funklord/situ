"""The C walker measures a frame's members once per validation (26.1233).

`situ_walk_validate` asks each member's offset, and an offset is the sum of
the sizes in front of it. The sum held its sizes only while it ran, so the
next member's offset measured them all again, nested structs included. A
JSON array of numbers measured a struct 35 times per element, and the C
walker validated 375 kB of it in 2.1 seconds. `validate_deep` now holds
its frame's sizes for the whole of the frame's validation: 22 per element,
1.5 seconds, and gzip and dnsname in 2.5 times fewer instructions, the
verdicts unchanged across the corpus.

Held by counting rather than timing: the walker compiled into the driver
with `-finstrument-functions`, every entry to `struct_extent` counted, over
arrays of two lengths. The count per element stays under 28 and the same at
both lengths. Holding the frame's sizes only for one offset's sum, as
before, gives 35.
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

from every_schema import ROOT
from situc.cli import read_source
from situc.layout import solve
from situc.pack import pack
from situc.parser import parse
from situc.resolve import resolve

COMPILER = shutil.which("cc") or shutil.which("gcc")
WALKER   = ROOT / "walker" / "c"

pytestmark = pytest.mark.skipif(COMPILER is None, reason="no C compiler")

#: Validates `[1000,1001,...]` of each length named, as JSON's `value`, and
#: prints the verdict and how many times `struct_extent` was entered. The
#: walker is included rather than linked, so that a static function has an
#: address to compare.
COUNTER = r"""
#include <stdio.h>
#include <stdlib.h>
static unsigned long measured;

#include "situ_walk.c"

static unsigned char img[1u << 16];
static char          message[1u << 16];

__attribute__((no_instrument_function))
void __cyg_profile_func_enter(void *fn, void *caller)
{
	(void)caller;
	measured += fn == (void *)struct_extent;
}

__attribute__((no_instrument_function))
void __cyg_profile_func_exit(void *fn, void *caller)
{
	(void)fn;
	(void)caller;
}

int main(int argc, char **argv)
{
	FILE *f = fopen(argv[1], "rb");
	size_t n = fread(img, 1, sizeof img, f);
	situ_walk_image image;
	uint32_t shape = 0u;

	fclose(f);
	if (situ_walk_open(&image, img, (uint32_t)n) != SITU_WALK_OK
	    || situ_walk_struct_find(&image, "value", 5u, &shape) != SITU_WALK_OK) {
		return 2;
	}
	for (int a = 2; a < argc; a++) {
		long count = atol(argv[a]);
		int  len   = sprintf(message, "[");
		situ_walk_err verdict = SITU_WALK_MALFORMED;

		for (long i = 0; i < count; i++) {
			len += sprintf(message + len, i ? ",%ld" : "%ld", 1000 + i);
		}
		len += sprintf(message + len, "]");
		measured = 0u;
		situ_walk_err err = situ_walk_validate(&image,
		        (const uint8_t *)message, (uint32_t)len, shape, &verdict);
		printf("%d %d %lu\n", (int)err, (int)verdict, measured);
	}
	return 0;
}
"""

LENGTHS = (40, 160)


def test_an_array_element_is_measured_a_bounded_number_of_times(tmp_path: Path) -> None:
	schema = parse(read_source(ROOT / "example" / "json" / "json.situ"))
	(tmp_path / "json.img").write_bytes(
		pack(schema, resolve(schema, solve(schema)), metadata=True)[0])
	(tmp_path / "counter.c").write_text(COUNTER, encoding="ascii")
	assert COMPILER is not None
	built = subprocess.run(
		[COMPILER, "-std=c11", "-O0", "-finstrument-functions",
		 f"-I{WALKER}", str(tmp_path / "counter.c"),
		 "-o", str(tmp_path / "counter")],
		capture_output=True, text=True, timeout=300)
	if built.returncode != 0 and "instrument-functions" in built.stderr:
		pytest.skip("the compiler cannot instrument functions")
	assert built.returncode == 0, built.stderr[-2000:]
	ran = subprocess.run(
		[str(tmp_path / "counter"), str(tmp_path / "json.img"),
		 *map(str, LENGTHS)],
		capture_output=True, text=True, timeout=120)
	assert ran.returncode == 0, ran.stderr
	rows = [tuple(map(int, line.split())) for line in ran.stdout.splitlines()]
	assert len(rows) == len(LENGTHS)
	per = []
	for (err, verdict, measured), count in zip(rows, LENGTHS):
		# A walk that refused, or measured nothing, counts nothing worth
		# bounding.
		assert (err, verdict) == (0, 0)
		assert measured >= count, f"{measured} measured for {count} numbers"
		per.append(measured / count)
	assert max(per) <= 28, f"structs measured per element at {LENGTHS}: {per}"
	assert abs(per[1] - per[0]) <= 1, f"not linear: {per}"
