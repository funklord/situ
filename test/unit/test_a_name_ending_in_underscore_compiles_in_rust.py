"""A member named with a trailing `_` compiles in Rust, and two types Rust
would name alike are refused (26.1331).

Both importers escape a word situ keeps with a trailing `_` -- `type`
is `type_` -- and an enum-typed member gets `<name>_bits` beside its
getter, so Rust emitted `type__bits`, which rustc's `non_snake_case`
refuses under `-D warnings`. 50 schemas imported from Kaitai's gallery
did not compile for it. The names are the schema's, so the lint is
allowed in every generated module, as it already was on a module named
in capitals.

And `tv_system` beside `tv_system_` -- one imported enum per width --
are both `TvSystem` once `_pascal` drops the underscores, which rustc
called "defined multiple times". Decision 0013 makes that the
compiler's to report, and now it does, naming both.
"""

from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
RUSTC = shutil.which("rustc")

SCHEMA = """target buffer;
endian little;
enum kind : u8 { a = 1, default = pass, }
struct s { kind type_; u8 x; }
"""


@pytest.mark.skipif(RUSTC is None, reason="no rustc")
def test_it_compiles_under_deny_warnings(tmp_path: Path) -> None:
	(tmp_path / "unit.situ").write_text(SCHEMA, encoding="ascii")
	built = subprocess.run(
		[sys.executable, "-m", "situc", "build", str(tmp_path / "unit.situ"),
		 "--target", "rust", "--out", str(tmp_path)],
		capture_output=True, text=True, cwd=ROOT)
	assert built.returncode == 0, built.stderr[-1500:]
	assert "fn type__bits(" in (tmp_path / "unit.rs").read_text(
		encoding="utf-8"), "the name this test is about is not generated"
	(tmp_path / "situ_rt.rs").write_text(
		(ROOT / "runtime" / "rust" / "situ_rt.rs").read_text(encoding="ascii")
		.replace("#![no_std]\n", ""), encoding="ascii")
	(tmp_path / "main.rs").write_text("mod situ_rt;\nmod unit;\nfn main() {}\n",
	                                  encoding="ascii")
	assert RUSTC is not None
	done = subprocess.run(
		[RUSTC, "--edition", "2021", "-D", "warnings", "main.rs", "-o",
		 "main"], capture_output=True, text=True, cwd=tmp_path)
	assert done.returncode == 0, done.stderr[-2000:]


def test_two_types_rust_names_alike_are_refused(tmp_path: Path) -> None:
	from situc.codegen.rust.emit import generate
	from situc.diagnostics import SituError
	from situc.layout import solve
	from situc.parser import parse_text
	from situc.resolve import resolve

	schema = parse_text("""target buffer;
endian little;
enum tv_system : u8 { ntsc = 0, default = pass, }
enum tv_system_ : u16 { ntsc = 0, default = pass, }
struct s { tv_system a; tv_system_ b; }
""")
	with pytest.raises(SituError, match="enum `tv_system_` and enum "
	                   "`tv_system` generate the same Rust type, `TvSystem`"):
		generate(schema, resolve(schema, solve(schema)), "unit")


def test_two_labels_rust_names_alike_are_refused() -> None:
	"""WAV's `gsm610` and `gsm_610` are both the variant `Gsm610` (26.1341)."""
	from situc.codegen.rust.emit import generate
	from situc.diagnostics import SituError
	from situc.layout import solve
	from situc.parser import parse_text
	from situc.resolve import resolve

	schema = parse_text("""target buffer;
endian little;
enum f : u16 { gsm610 = 0x31, gsm_610 = 0xa10d, default = pass, }
struct s { f tag; }
""")
	with pytest.raises(SituError, match="`f.gsm_610` and `f.gsm610` generate "
	                   "the same Rust variant, `Gsm610`"):
		generate(schema, resolve(schema, solve(schema)), "unit")

