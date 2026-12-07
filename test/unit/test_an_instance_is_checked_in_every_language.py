"""An unbounded struct's members are placed by one instance (26.1300).

C's `gen-checks` built one instance of a struct with no worst case --
every driver given two elements -- and asked each run and nested struct
where it starts, against offsets summed from the chosen sizes: the only
check of the offset functions such a struct exists for. The other
languages asked nothing; the arithmetic is shared now
(`codegen.instance`), and each language asks it of its own accessors.
"""

from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from every_schema import ROOT

SCHEMA = """endian big;
bit_order msb_first;
struct s {
	u8  n;
	u8  data[n];
	u16 count;
	u8  more[count];
	u8  rest[remaining];
}
"""


def _generate(target: str, out: Path) -> None:
	(out / "sb.situ").write_text(SCHEMA, encoding="ascii")
	for command in (["build", "--layer", "frame"], ["gen-checks"]):
		done = subprocess.run(
			[sys.executable, "-m", "situc.cli", command[0], str(out / "sb.situ"),
			 *command[1:], "--target", target, "--out", str(out)],
			cwd=ROOT, capture_output=True, text=True, timeout=300)
		assert done.returncode == 0, done.stderr[-2000:]


@pytest.mark.parametrize("broken", [False, True])
def test_python(broken: bool, tmp_path: Path) -> None:
	_generate("python", tmp_path)
	if broken:
		module = (tmp_path / "sb.py").read_text(encoding="ascii")
		head, tail = module.split("def more_offset", 1)
		assert "at += 2\n\t\treturn at" in tail
		(tmp_path / "sb.py").write_text(
			head + "def more_offset"
			+ tail.replace("at += 2\n\t\treturn at", "at += 3\n\t\treturn at", 1),
			encoding="ascii")
	shutil.copy(ROOT / "runtime" / "python" / "situ_runtime.py", tmp_path)
	ran = subprocess.run([sys.executable, "sb_checks.py", "-v"], cwd=tmp_path,
	                     capture_output=True, text=True, timeout=120)
	name = "test_s_places_its_members_in_one_instance"
	assert name in ran.stderr, ran.stderr
	if broken:
		assert ran.returncode != 0 and f"FAIL: {name}" in ran.stderr, ran.stderr
	else:
		assert ran.returncode == 0, ran.stderr
