"""The C walker as a library a program embeds (26.1227).

A program holding a schema it learned at run time -- a store created with
its record layout -- has a packed image and names, not the generated C's
identifiers. So the walker answers a struct and a member by name, from the
image's `--metadata` tail, and ships as a header, a static library and its
two sources.

Held here by: every struct and placement name of every corpus schema found
at the index the Python walker reads it at; an image without names
answering UNSUPPORTED and an unknown name CONSTRAINT; and a program outside
the tree, built against what `make install` staged -- linked to the
library, and again from the vendored sources -- validating a vector by its
struct's name as the Python walker does.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

from every_schema import ROOT, SCHEMAS, ids
from situc.cli import read_source
from situc.codegen.c.vectors import parse_vectors
from situc.layout import solve
from situc.pack import pack
from situc.parser import parse
from situc.resolve import resolve
from walker.image import load
from walker.report import listing_of

COMPILER = shutil.which("cc") or shutil.which("gcc")
WALKER   = ROOT / "walker" / "c"
WARNINGS = ("-std=c11", "-Os", "-Wall", "-Wextra", "-Werror", "-pedantic")

pytestmark = pytest.mark.skipif(COMPILER is None, reason="no C compiler")

#: Reads an image and a list of `s NAME` / `p PATH` lines; prints, per line,
#: the code and the index the walker found.
FINDER = r"""
#include <stdio.h>
#include <string.h>
#include "situ_walk.h"

static unsigned char img[1u << 20];

int main(int argc, char **argv)
{
	FILE *f = fopen(argv[1], "rb");
	size_t n = fread(img, 1, sizeof img, f);
	situ_walk_image image;
	char line[512];

	fclose(f);
	if (argc != 3 || situ_walk_open(&image, img, (uint32_t)n) != SITU_WALK_OK) {
		return 2;
	}
	f = fopen(argv[2], "r");
	while (fgets(line, sizeof line, f) != NULL) {
		uint32_t at = 0xffffffffu;
		uint32_t len = (uint32_t)strcspn(line + 2, "\n");
		situ_walk_err err = line[0] == 's'
			? situ_walk_struct_find(&image, line + 2, len, &at)
			: situ_walk_placement_find(&image, line + 2, len, &at);
		printf("%d %u\n", (int)err, (unsigned)at);
	}
	fclose(f);
	return 0;
}
"""


def _image(path: Path, metadata: bool = True) -> bytes:
	schema = parse(read_source(path))
	return pack(schema, resolve(schema, solve(schema)), metadata=metadata)[0]


@pytest.fixture(scope="module")
def finder(tmp_path_factory: pytest.TempPathFactory) -> Path:
	where = tmp_path_factory.mktemp("finder")
	(where / "finder.c").write_text(FINDER, encoding="ascii")
	assert COMPILER is not None
	built = subprocess.run(
		[COMPILER, *WARNINGS, f"-I{WALKER}", str(where / "finder.c"),
		 str(WALKER / "situ_walk.c"), "-o", str(where / "finder")],
		capture_output=True, text=True, timeout=300)
	assert built.returncode == 0, built.stderr
	return where / "finder"


def _ask(finder: Path, tmp_path: Path, blob: bytes,
		asks: list[str]) -> list[tuple[int, int]]:
	(tmp_path / "img").write_bytes(blob)
	(tmp_path / "asks").write_text("".join(f"{one}\n" for one in asks),
	                               encoding="ascii")
	run = subprocess.run([str(finder), str(tmp_path / "img"),
	                      str(tmp_path / "asks")],
	                     capture_output=True, text=True, timeout=60)
	assert run.returncode == 0, run.stderr
	return [(int(code), int(at)) for code, at in
	        (line.split() for line in run.stdout.splitlines())]


@pytest.mark.parametrize("path", SCHEMAS, ids=ids(SCHEMAS))
def test_every_name_is_found_where_the_python_walker_reads_it(
		path: Path, finder: Path, tmp_path: Path) -> None:
	blob  = _image(path)
	image = load(blob)
	asks  = [f"s {name}" for name in image.struct_names] \
		+ [f"p {name}" for name in image.placement_names]
	if not image.structs:
		pytest.skip(f"{path.name} declares no struct")
	assert asks, f"{path.name}: an image with names carries none"
	want  = [(0, image.struct_names.index(name))
	         for name in image.struct_names] \
		+ [(0, image.placement_names.index(name))
		   for name in image.placement_names]
	assert _ask(finder, tmp_path, blob, asks) == want


def test_no_names_and_an_unknown_name_are_told_apart(
		finder: Path, tmp_path: Path) -> None:
	path = ROOT / "example" / "matroska" / "matroska.situ"
	asks = ["s cluster", "p cluster.width", "s no_such", "p cluster.nope",
	        "s cluste", "p cluster.width.x"]
	got  = _ask(finder, tmp_path, _image(path), asks)
	shape = load(_image(path)).struct_names.index("cluster")
	assert got[0] == (0, shape)
	# CONSTRAINT: the image has names and none is this, a prefix included.
	assert [code for code, _ in got[2:]] == [2, 2, 2, 2]
	# UNSUPPORTED: a device's image, packed without them.
	bare = _ask(finder, tmp_path, _image(path, metadata=False), asks[:2])
	assert [code for code, _ in bare] == [9, 9]


#: Validates a message at a struct named on the command line.
EMBEDDER = r"""
#include <stdio.h>
#include <string.h>
#include <situ_walk.h>

static unsigned char img[1u << 20];
static unsigned char msg[1u << 20];

static size_t slurp(const char *path, unsigned char *into, size_t cap)
{
	FILE *f = fopen(path, "rb");
	size_t n = f != NULL ? fread(into, 1, cap, f) : 0u;
	if (f != NULL) {
		fclose(f);
	}
	return n;
}

int main(int argc, char **argv)
{
	situ_walk_image image;
	situ_walk_err verdict = SITU_WALK_MALFORMED;
	uint32_t shape;

	if (argc != 4) {
		return 2;
	}
	size_t n = slurp(argv[1], img, sizeof img);
	size_t m = slurp(argv[3], msg, sizeof msg);
	if (situ_walk_open(&image, img, (uint32_t)n) != SITU_WALK_OK
	    || situ_walk_struct_find(&image, argv[2], (uint32_t)strlen(argv[2]),
	                             &shape) != SITU_WALK_OK
	    || situ_walk_validate(&image, msg, (uint32_t)m, shape, &verdict)
	       != SITU_WALK_OK) {
		return 3;
	}
	printf("%d\n", (int)verdict);
	return 0;
}
"""


@pytest.fixture(scope="module")
def staged(tmp_path_factory: pytest.TempPathFactory) -> Path:
	"""What `make install` puts down, into a directory of the test's own,
	built in a build directory of its own."""
	where = tmp_path_factory.mktemp("staged")
	env = {**os.environ, "MAKEFLAGS": ""}
	run = subprocess.run(
		["make", "--no-print-directory", "-C", str(ROOT), "install",
		 f"DESTDIR={where / 'root'}", "PREFIX=/usr",
		 f"BUILD_DIR={where / 'build'}"],
		capture_output=True, text=True, timeout=900, env=env)
	assert run.returncode == 0, run.stdout[-2000:] + run.stderr[-2000:]
	return where / "root" / "usr"


@pytest.mark.parametrize("linked", [True, False], ids=["library", "vendored"])
def test_a_program_outside_the_tree_validates_by_name(
		staged: Path, linked: bool, tmp_path: Path) -> None:
	assert COMPILER is not None
	(tmp_path / "embed.c").write_text(EMBEDDER, encoding="ascii")
	if linked:
		command = [COMPILER, *WARNINGS, f"-I{staged / 'include'}",
		           str(tmp_path / "embed.c"),
		           str(staged / "lib" / "libsitu-walk.a")]
	else:
		vendored = staged / "share" / "situc" / "walker" / "c"
		command = [COMPILER, *WARNINGS, f"-I{vendored}",
		           str(tmp_path / "embed.c"), str(vendored / "situ_walk.c")]
	built = subprocess.run(command + ["-o", str(tmp_path / "embed")],
	                       capture_output=True, text=True, timeout=300)
	assert built.returncode == 0, built.stderr

	path   = ROOT / "example" / "matroska" / "matroska.situ"
	blob   = _image(path)
	image  = load(blob)
	(tmp_path / "img").write_bytes(blob)
	cases  = [case for case in parse_vectors(read_source(
		path.with_suffix(".vectors"))) if case.data]
	stream = next(case.data for case in cases if case.struct == "document")
	asked  = [(case.struct, case.data) for case in cases] \
		+ [("document", stream[:-7])]
	verdicts = set()
	for struct, data in asked:
		(tmp_path / "msg").write_bytes(data)
		run = subprocess.run([str(tmp_path / "embed"), str(tmp_path / "img"),
		                      struct, str(tmp_path / "msg")],
		                     capture_output=True, text=True, timeout=60)
		assert run.returncode == 0, (struct, run.returncode)
		lines = listing_of(image, data, image.struct_names.index(struct))
		said  = next(line for line in lines if line.startswith("validate "))
		assert run.stdout.strip() == said.split()[1], (struct, data[:16])
		verdicts.add(run.stdout.strip())
	# Something accepted and something refused, or the comparison is empty.
	assert "0" in verdicts and len(verdicts) > 1
