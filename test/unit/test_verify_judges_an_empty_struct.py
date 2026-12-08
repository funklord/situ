"""`situc verify` judges a vector against an empty struct (26.1319).

Whether a struct's `at` takes a length was read from `SIZE_BYTES`, and an
empty struct's is 0: read as "variable", the length was offered, and
`at` refused it -- `TypeError`, reported as a fault in situc rather than
a verdict on the bytes. Kaitai's WAV imports as an empty root, its body
in a file the import does not read, which is how it was met. `at`'s own
signature says whether it takes a length now.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

SCHEMA = """target buffer;
endian little;
struct nothing { }
struct grows {
	u8 n;
	u8 body[n];
}
"""


def _verify(tmp_path: Path, vectors: str) -> subprocess.CompletedProcess[str]:
	(tmp_path / "unit.situ").write_text(SCHEMA, encoding="ascii")
	(tmp_path / "unit.vectors").write_text(vectors, encoding="ascii")
	return subprocess.run(
		[sys.executable, "-m", "situc", "verify", str(tmp_path / "unit.situ"),
		 str(tmp_path / "unit.vectors")],
		capture_output=True, text=True, cwd=ROOT)


def test_a_surplus_byte_is_a_verdict(tmp_path: Path) -> None:
	done = _verify(tmp_path, "nothing  one  00\n")
	said = done.stdout + done.stderr
	assert done.returncode == 1
	assert "covers 0 of the vector's 1 bytes" in said, said
	assert "fault in situc" not in said, said


def test_a_variable_struct_is_still_handed_its_length(tmp_path: Path) -> None:
	done = _verify(tmp_path, "grows  two  02 AA BB\n\tn = 2\n")
	assert done.returncode == 0, done.stdout + done.stderr
