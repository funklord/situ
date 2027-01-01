"""A name the generated Python module or its runtime has of its own.

`struct annotations` is the name the module's first import binds, and a member
`bytes` takes the place of the view's. Both ran, and neither type checked: 15
errors for the first and one for each of the second (26.2004).
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]

SHAPES = {
	"a struct annotations":
		"struct annotations { u8 a; u8 n; }"
		" struct s { annotations held; annotations annotations; }",
	"a struct bytes":
		"struct bytes { u8 a; } struct s { bytes v; bytes w[2]; u8 x[3]; }",
	"a number":
		"struct s { u32 bytes; u8 c; }",
	"a run ended by a byte":
		'struct s { u8 bytes[] until "\\0"; u8 c; }',
	"a struct":
		"struct t { u8 a; } struct s { t bytes; }",
	"a run of structs":
		"struct t { u8 a; } struct s { t bytes[3]; }",
	"a run of numbers":
		"struct s { u16 bytes[2]; }",
	"plain bytes":
		"struct s { u8 bytes[4]; }",
}


@pytest.mark.parametrize("name", SHAPES)
def test_it_imports_and_type_checks(name: str, tmp_path: Path) -> None:
	pytest.importorskip("mypy")
	schema = tmp_path / "named.situ"
	schema.write_text(f"target buffer;\nendian big;\n{SHAPES[name]}\n",
	                  encoding="ascii")
	runtime = str(ROOT / "runtime" / "python")
	for command, where in (
			([str(ROOT / "bin" / "situc"), "build", str(schema),
			  "--target", "python", "--out", str(tmp_path)], "PYTHONPATH"),
			(["-c", "import named"], "PYTHONPATH"),
			(["-m", "mypy", "--strict", "named.py"], "MYPYPATH")):
		ran = subprocess.run(
			[sys.executable, *command], cwd=tmp_path, capture_output=True,
			text=True, timeout=120, env={**os.environ, where: runtime})
		assert ran.returncode == 0, ran.stdout + ran.stderr


def test_every_file_beside_it_type_checks(tmp_path: Path) -> None:
	"""The framing, the edits and the builder each import the class."""
	pytest.importorskip("mypy")
	schema = tmp_path / "named.situ"
	schema.write_text(
		"target buffer;\nendian big;\n"
		"struct annotations { u16 size; u8 rest[size]; }\n",
		encoding="ascii")
	runtime = str(ROOT / "runtime" / "python")
	situc   = str(ROOT / "bin" / "situc")
	for command in ([situc, "build", str(schema), "--target", "python",
	                 "--layer", "relate", "--out", str(tmp_path)],
	                [situc, "gen-checks", str(schema), "--target", "python",
	                 "--out", str(tmp_path)],
	                ["-m", "mypy", "--strict", str(tmp_path)]):
		ran = subprocess.run(
			[sys.executable, *command], cwd=tmp_path, capture_output=True,
			text=True, timeout=120, env={**os.environ, "MYPYPATH": runtime})
		assert ran.returncode == 0, ran.stdout + ran.stderr
	beside = {one.stem for one in tmp_path.glob("named_*.py")}
	assert len(beside) > 2, beside
	assert any("import annotations as _situ_annotations" in one.read_text()
	           for one in tmp_path.glob("named_*.py"))
