"""The code `situc build` writes depends on the schema alone (26.1229).

A one-pass walk lifted the methods its checks still called by iterating a
`set` of their names, so the order they were written in followed Python's
string hashing, which is salted per process: `dnsname` in C++ and Python
and `wasm` in Python came out differently from one run to the next. A
consumer that commits or vendors generated code saw a diff with nothing
changed, and a build keyed on the output's bytes rebuilt for nothing.

Held here by generating every corpus schema in all four targets under two
hash seeds, one process each, and comparing the trees byte for byte.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

from every_schema import ROOT

#: The processes each seed's schemas are dealt to. One took over 20 minutes
#: on a machine running 26 shards beside it.
PARTS = 4

#: Few processes per seed, each with its salt; in-process, since a process
#: per schema and target costs ten times as long.
DRIVER = r"""
import contextlib, io, sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from situc.cli import main
out = Path(sys.argv[2])
part, parts = map(int, sys.argv[3:])
for schema in sorted(Path(sys.argv[1], "example").glob("*/*.situ"))[part::parts]:
	for target in ("c", "cpp", "rust", "python"):
		with contextlib.redirect_stdout(io.StringIO()), \
				contextlib.redirect_stderr(io.StringIO()):
			try:
				main(["build", str(schema), "--target", target,
				      "--out", str(out / target / schema.stem)])
			except SystemExit:
				pass
"""


def _tree(root: Path) -> dict[str, bytes]:
	return {str(path.relative_to(root)): path.read_bytes()
	        for path in sorted(root.rglob("*")) if path.is_file()}


def test_every_target_writes_the_same_bytes_under_any_hash_seed(
		tmp_path: Path) -> None:
	seeds = ("1", "2")
	runs = [subprocess.Popen(
		[sys.executable, "-c", DRIVER, str(ROOT), str(tmp_path / seed),
		 str(part), str(PARTS)],
		env={**os.environ, "PYTHONHASHSEED": seed},
		stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
		for seed in seeds for part in range(PARTS)]
	for run in runs:
		_, err = run.communicate(timeout=1200)
		assert run.returncode == 0, err.decode(errors="replace")[-2000:]
	first, second = (_tree(tmp_path / seed) for seed in seeds)
	# Something was written, or two empty trees agree.
	assert len(first) > 200, f"only {len(first)} files generated"
	assert first.keys() == second.keys()
	differ = sorted(name for name in first if first[name] != second[name])
	assert not differ, f"written differently under another hash seed: {differ}"
