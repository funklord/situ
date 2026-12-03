"""The C walker names no check for a message that validates (26.1234).

`situ_walk_failed_check` says which check refused, and its header promises
`SITU_WALK_NONE` and the no-check sentinel where the struct validates. It
poisoned `why` before the walk and returned whatever the walk recorded, and
a check that refused on the way and was then not the answer -- an open
CBOR array's `items` recording `terminated` before the break byte ended
it -- left its identity there: 38 of the corpus's 234 accepted vectors came
back naming a check, in cbor, json, http, smtp, gzip, dnsname, flac and
radiotap. The Python walker's `report.failed_check` answers CLEAN from the
verdict, so the two walkers disagreed on every one of them.

The identity comparison in `test_walker_c` could not see it: its driver
prints `clean` from the verdict and never reads `why` when the verdict is
OK, and it skips every message the Python walker calls CLEAN. So this asks
`why` itself, on every accepted vector of every corpus schema, and holds
that the refused ones still name a check -- a driver that printed the
sentinel for everything would pass the first half alone.
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

from every_schema import ROOT
from situc.cli import read_source
from situc.codegen.c.vectors import parse_vectors
from situc.layout import solve
from situc.pack import pack
from situc.parser import parse
from situc.resolve import resolve

COMPILER = shutil.which("cc") or shutil.which("gcc")
WALKER   = ROOT / "walker" / "c"

pytestmark = pytest.mark.skipif(COMPILER is None, reason="no C compiler")

#: Reads an image and lines of `STRUCT HEX`; prints, per line, the call's
#: code, the verdict, and the placement and check `why` names.
ASKER = r"""
#include <stdio.h>
#include <string.h>
#include "situ_walk.h"

static unsigned char img[1u << 20];
static unsigned char msg[1u << 16];
static char          line[1u << 18];

int main(int argc, char **argv)
{
	FILE *f = fopen(argv[1], "rb");
	size_t n = fread(img, 1, sizeof img, f);
	situ_walk_image image;

	fclose(f);
	if (argc != 3 || situ_walk_open(&image, img, (uint32_t)n) != SITU_WALK_OK) {
		return 2;
	}
	f = fopen(argv[2], "r");
	while (fgets(line, sizeof line, f) != NULL) {
		char *hex = strchr(line, ' ');
		uint32_t shape = 0u, len = 0u;
		unsigned byte;
		situ_walk_err verdict = SITU_WALK_MALFORMED;
		situ_walk_why why = {0u, 0u};

		if (hex == NULL) {
			return 3;
		}
		*hex++ = '\0';
		while (len < sizeof msg && sscanf(hex, "%2x", &byte) == 1) {
			msg[len++] = (unsigned char)byte;
			hex += 2;
		}
		if (situ_walk_struct_find(&image, line, (uint32_t)strlen(line),
		                          &shape) != SITU_WALK_OK) {
			printf("-1 0 0 0\n");
			continue;
		}
		situ_walk_err err = situ_walk_failed_check(&image, msg, len, shape,
		                                           &verdict, &why);
		printf("%d %d %u %u\n", (int)err, (int)verdict,
		       (unsigned)why.placement, (unsigned)why.check);
	}
	fclose(f);
	return 0;
}
"""

NONE     = 0xFFFFFFFF
NO_CHECK = 0xFF


def test_an_accepted_message_names_no_check(tmp_path: Path) -> None:
	(tmp_path / "asker.c").write_text(ASKER, encoding="ascii")
	assert COMPILER is not None
	built = subprocess.run(
		[COMPILER, "-std=c11", "-Os", f"-I{WALKER}",
		 str(tmp_path / "asker.c"), str(WALKER / "situ_walk.c"),
		 "-o", str(tmp_path / "asker")],
		capture_output=True, text=True, timeout=300)
	assert built.returncode == 0, built.stderr[-2000:]

	accepted = refused = 0
	stale: list[str] = []
	for vectors in sorted(ROOT.glob("example/*/*.vectors")):
		schema_path = vectors.with_suffix(".situ")
		if not schema_path.exists():
			continue
		cases = [case for case in parse_vectors(read_source(vectors))
		         if case.data]
		# Each vector, and each with its last byte gone, so that refusals
		# are asked too.
		lines = [f"{case.struct} {data.hex()}" for case in cases
		         for data in (case.data, case.data[:-1])]
		if not lines:
			continue
		schema = parse(read_source(schema_path))
		(tmp_path / "image").write_bytes(
			pack(schema, resolve(schema, solve(schema)), metadata=True)[0])
		(tmp_path / "lines").write_text("\n".join(lines) + "\n",
		                                encoding="ascii")
		ran = subprocess.run(
			[str(tmp_path / "asker"), str(tmp_path / "image"),
			 str(tmp_path / "lines")],
			capture_output=True, text=True, timeout=300)
		assert ran.returncode == 0, (vectors.name, ran.stderr)
		answers = ran.stdout.splitlines()
		assert len(answers) == len(lines), vectors.name
		for asked, answer in zip(lines, answers):
			err, verdict, placement, check = map(int, answer.split())
			if err != 0:
				continue
			if verdict == 0:
				accepted += 1
				if (placement, check) != (NONE, NO_CHECK):
					stale.append(f"{vectors.stem} {asked[:60]}: "
					             f"{placement} {check}")
			elif (placement, check) != (NONE, NO_CHECK):
				refused += 1
	assert not stale, f"{len(stale)} accepted but naming a check: {stale[:5]}"
	# The population: the corpus's accepted vectors, and refusals that
	# still name what refused them.
	assert accepted > 200, f"only {accepted} accepted vectors asked"
	assert refused > 20, f"only {refused} refusals named a check"
