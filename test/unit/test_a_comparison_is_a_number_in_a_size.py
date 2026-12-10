"""A comparison is 0 or 1 in a size, in Rust too (26.1367).

situ accepts `u8 d[(a > 3) * b]`, and C, C++, Python and a Rust `let` read
the comparison as the number it is. Rust renders a size from the
expression's text, where `a > 3` stayed a `bool`, and `bool * i64` did not
compile -- found when `import-ksy` spelled Kaitai's `?:` as arithmetic
(26.1366). A comparison at the top of a group in a size is cast to the
size's integer type now.
"""
from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "test" / "unit"))

import pytest							# noqa: E402

import fourway							# noqa: E402

SCHEMA = """target buffer;
endian little;
struct none { }
struct s {
	u8 a;
	u8 b;
	u8 d[(a > 3) * b];
	u8 c;
	u8 e[c > 1];
	variant v[(a == 2) * c] switch (a) { default: none n; }
	u8 shifted[(a << 1) >> 2];
	u8 last;
}
"""

MESSAGES = (bytes([5, 2, 9, 9, 2, 7, 1, 1, 1, 1]), bytes([2, 3, 1, 4, 4, 0, 1]),
            bytes([1, 9, 0, 5]), bytes([4, 1, 8, 2, 6]))


#: Joined comparisons, one compared again, and one among `max`'s arguments;
#: then gzip, whose offsets hold an `if x == 1 { .. }` among a call's
#: arguments once they are Rust -- casting the rendered text broke it.
JOINED = """target buffer;
endian little;
struct s {
	u8 a;
	u8 b;
	u8 d[((a > 3) && (b < 9)) * 2];
	u8 e[((a > 3) == 1) + max(a > 3, 0)];
	u8 last;
}
"""
GZIP = (ROOT / "example" / "gzip" / "gzip.situ").read_text(encoding="utf-8")


@pytest.mark.parametrize("schema", (SCHEMA, JOINED, GZIP),
                         ids=("sizes", "joined", "gzip"))
@pytest.mark.skipif(shutil.which("rustc") is None, reason="no rustc")
def test_it_compiles_under_deny_warnings(
		tmp_path: Path, schema: str) -> None:
	(tmp_path / "unit.situ").write_text(schema, encoding="utf-8")
	built = subprocess.run(
		[sys.executable, "-m", "situc", "build", str(tmp_path / "unit.situ"),
		 "--target", "rust", "--out", str(tmp_path)],
		capture_output=True, text=True, cwd=ROOT)
	assert built.returncode == 0, built.stderr[-1500:]
	(tmp_path / "situ_rt.rs").write_text(
		(ROOT / "runtime" / "rust" / "situ_rt.rs").read_text(encoding="ascii")
		.replace("#![no_std]\n", ""), encoding="ascii")
	(tmp_path / "main.rs").write_text(
		"mod situ_rt;\n#[allow(dead_code)]\nmod unit;\nfn main() {}\n",
		encoding="ascii")
	done = subprocess.run(
		[str(shutil.which("rustc")), "--edition", "2021", "-D", "warnings",
		 "main.rs", "-o", "main"], capture_output=True, text=True, cwd=tmp_path)
	assert done.returncode == 0, done.stderr[-2000:]


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs all four toolchains")
def test_four_backends_agree(tmp_path: Path) -> None:
	for text in (SCHEMA, JOINED):
		_agree(tmp_path, text)


def _agree(tmp_path: Path, text: str) -> None:
	schema = tmp_path / "sizes.situ"
	schema.write_text(text, encoding="ascii")
	command = fourway.build(tmp_path, schema)
	for raw in MESSAGES:
		said = {name: fourway.answers(argv, raw, tmp_path)
		        for name, argv in command.items()}
		assert len(set(said.values())) == 1, (raw, said)
