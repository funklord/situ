"""Every generated C file beside the accessors compiles under the stricter
warnings, with gcc and with clang (26.1247).

`test_generated_c_takes_stricter_warnings` holds the accessors to them,
and `make test-c` builds the suites, harnesses and derived codecs -- with
gcc, under -Wall alone of the flags that matter here. Asked of clang, -Wall
reports a static function its file defines and never calls, and three
generated files had one: `situ_span_byte` in the derived codecs of every
schema binding no kernel that reads through it (54 of 62), the byte or the
integer comparison in a check or vector suite that used only the other
(37), and the runner in a codec-test file with nothing to run (57).

So each file `gen-fuzz`, `gen-checks`, `gen-tamper`, `gen-derived`,
`gen-codec-tests` and `gen-tests` writes in C is compiled here as a
consumer's build would, against the accessors at the highest rung the
schema builds.
"""

from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from every_schema import ROOT, SCHEMAS, ids
from test_codegen_c import WARNINGS
from test_generated_c_takes_stricter_warnings import STRICTER

COMPILERS = [path for path in (shutil.which("gcc"), shutil.which("clang"))
             if path is not None]

GENERATORS = ("gen-fuzz", "gen-checks", "gen-tamper", "gen-derived",
              "gen-codec-tests")

LAYERS = ("drive", "converse", "frame", "relate", "edit", "view")


def _situc(arguments: list[str]) -> subprocess.CompletedProcess[str]:
	return subprocess.run([sys.executable, "-m", "situc.cli", *arguments],
	                      capture_output=True, text=True, timeout=300, cwd=ROOT)


@pytest.mark.skipif(not COMPILERS, reason="no C compiler")
@pytest.mark.parametrize("path", SCHEMAS, ids=ids(SCHEMAS))
def test_the_generated_c_takes_stricter_warnings(path: Path,
		tmp_path: Path) -> None:
	if "STATUS: needs phase" in path.read_text(encoding="ascii"):
		pytest.skip("declares itself unbuildable")
	for layer in LAYERS:
		if _situc(["build", str(path), "--target", "c", "--layer", layer,
		           "--out", str(tmp_path)]).returncode == 0:
			break
		for stale in tmp_path.iterdir():
			stale.unlink()
	else:
		pytest.fail("builds at no rung")
	# The rungs' own sources and headers too, the base module's being
	# `test_generated_c_takes_stricter_warnings`'s: clang refused an enum
	# getter narrowed into an owned copy's integer in 10 schemas' edit
	# headers, and both compilers a `const` cast away in two builders
	# (26.1252).
	rungs = sorted(one for one in tmp_path.glob("*.c")
	               if one.name != f"{path.stem}.c")
	for header in sorted(tmp_path.glob("*.h")):
		probe = tmp_path / f"probe_{header.stem}.c"
		probe.write_text(f'#include "{header.name}"\n', encoding="ascii")
		rungs.append(probe)
	accessors = set(tmp_path.glob("*.c"))
	for generator in GENERATORS:
		done = _situc([generator, str(path), "--out", str(tmp_path)])
		assert done.returncode == 0, f"{generator}:\n{done.stderr[-2000:]}"
	vectors = path.with_suffix(".vectors")
	if vectors.exists():
		done = _situc(["gen-tests", str(path), str(vectors), "--target", "c",
		               "--out", str(tmp_path)])
		assert done.returncode == 0, f"gen-tests:\n{done.stderr[-2000:]}"
	sources = sorted(set(tmp_path.glob("*.c")) - accessors)
	# The population: every schema gets at least a harness, a check suite,
	# its derived codecs and its codec tests.
	assert len(sources) >= 4, [one.name for one in sources]
	sources += rungs
	for compiler in COMPILERS:
		for source in sources:
			result = subprocess.run(
				[compiler, *WARNINGS, *STRICTER, "-DSITU_FUZZ_STANDALONE",
				 "-fsyntax-only", f"-I{ROOT / 'runtime' / 'c'}", f"-I{tmp_path}",
				 str(source)],
				capture_output=True, text=True, timeout=300)
			assert result.returncode == 0, \
				f"{source.name} ({Path(compiler).name}):\n{result.stderr[-3000:]}"
