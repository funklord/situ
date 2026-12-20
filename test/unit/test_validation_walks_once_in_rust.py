"""A recursive struct is validated in one pass, in Rust too (26.1199).

The Rust spelling of 26.1196, held as the C and C++ ones are, on the
inputs `test_validation_walks_once.py` makes: every view of the three
corpus cycles has `check_fast`, `check_which` tries it before the probe,
and no fast method asks a child's extent, probe or `check_which_below`;
with and without them the two answer every input alike, verdict and
`which`, at every view of the cycle; where the fast check accepts, its span
is `extent()` and the slow check accepts too, and it accepts everything the
slow check does. A read past a view panics in Rust, so the overread the C
test needs a sanitizer for is a non-zero exit here.
"""

from __future__ import annotations

import re
import shutil
import struct as packing
import subprocess
import sys
from pathlib import Path

import pytest

ROOT    = Path(__file__).resolve().parents[2]
RUNTIME = ROOT / "runtime" / "rust" / "situ_rt.rs"
sys.path.insert(0, str(ROOT))

from situc import traverse				# noqa: E402
from situc.cli import read_source			# noqa: E402
from situc.codegen.rust import emit			# noqa: E402
from situc.layout import solve				# noqa: E402
from situc.parser import parse				# noqa: E402
from situc.resolve import resolve			# noqa: E402
from test_validation_walks_once import SCHEMAS, _inputs  # noqa: E402

RUSTC = shutil.which("rustc")


def _pascal(name: str) -> str:
	"""The emitter's own: DHCP's `option` is `Option0` (26.1575)."""
	return emit._pascal(name)


def _generate(stem: str, fast: bool,
		monkeypatch: pytest.MonkeyPatch) -> tuple[str, list[str]]:
	parsed   = parse(read_source(ROOT / "example" / stem / f"{stem}.situ"))
	resolved = resolve(parsed, solve(parsed))
	module = emit.generate(parsed, resolved, stem, one_pass=fast).module
	cycle = sorted(name for name in resolved.structs
	               if traverse.is_recursive(resolved.structs, name))
	return module, cycle


@pytest.mark.parametrize("stem", SCHEMAS)
def test_every_view_walks_once(stem: str,
		monkeypatch: pytest.MonkeyPatch) -> None:
	module, cycle = _generate(stem, True, monkeypatch)
	for name in cycle:
		start = module.index(f"impl<'a> {_pascal(name)}<'a> {{")
		check = module[module.index("pub fn check_which(&self", start):]
		assert check.index("self.check_fast(false,") \
			< check.index("nesting() >"), f"{name} probes before the pass"
		assert module.count(f"impl<'a> {_pascal(name)}<'a> {{") == 2, \
			f"{name} has no one-pass impl"
	# The cycle's impl blocks only: a flat struct's walk (26.1210) may
	# measure a struct outside its set, and is held by its own test.
	cycles = "".join(re.findall(r"cycle \(26\.1199\)\.\nimpl.*?\n\}\n", module,
	                            re.S))
	# A struct outside the cycle may be measured and validated where the
	# walk reaches it -- an arm's helper does exactly that (26.1223);
	# nothing of the cycle may be.
	inside = {_pascal(name) for name in cycle}
	outside = re.compile(r"\b(\w+) \{ bytes: &self\.bytes\[at\.\.(?: ?at \+ span)?\] \}"
	                     r"\.(?:extent|validate)\(\)")
	for body in re.findall(r"fn \w+_fast(?:_rest)?\(.*?\n\t\}", cycles, re.S):
		body = outside.sub(lambda found: "" if found.group(1) not in inside
		                   else found.group(0), body)
		assert not re.search(r"\.(?:extent|extent_at|extent_marked_at|nesting"
		                     r"|check_which_below|validate_below)\(", body), \
			"a fast method still measures a child"


MAIN = """mod situ_rt;
mod unit;

use std::io::Read;

fn main() {
	let path = std::env::args().nth(1).expect("inputs");
	let mut all = Vec::new();
	std::fs::File::open(path).unwrap().read_to_end(&mut all).unwrap();
	let mut at = 0usize;
	while at + 4 <= all.len() {
		let len = u32::from_le_bytes([all[at], all[at + 1], all[at + 2],
		                              all[at + 3]]) as usize;
		let held: Vec<u8> = all[at + 4..at + 4 + len].to_vec();
		at += 4 + len;
		let mut line = String::new();
%(checks)s
		println!("{}", line);
	}
}
"""


def _checks(cycle: list[str], fast: bool) -> str:
	lines = []
	for name in cycle:
		view = f"unit::{_pascal(name)}"
		lines.extend([
			f"\t\tmatch {view}::new(&held) {{",
			"\t\t\tErr(_) => line.push_str(\"noview \"),",
			"\t\t\tOk(one) => {",
			"\t\t\t\tlet mut which = 0u32;",
			"\t\t\t\tlet got = one.check_which(&mut which);",
			"\t\t\t\tline.push_str(&format!(\"{}/{} \", match &got { "
			"Ok(()) => \"ok\".to_string(), Err(e) => format!(\"{:?}\", e) },"
			" which));",
		])
		if fast:
			lines.extend([
				"\t\t\t\tlet mut span = 0usize;",
				"\t\t\t\tlet mut marks = [0usize; 8];",
				"\t\t\t\tif one.check_fast(false, &mut span, &mut marks, 0) {",
				"\t\t\t\t\tline.push_str(\"fast \");",
				"\t\t\t\t\tif span != one.extent() { line.push_str(\"SPAN \"); }",
				"\t\t\t\t\tif got.is_err() { line.push_str(\"SLOWER \"); }",
				"\t\t\t\t}",
			])
		lines.extend(["\t\t\t}", "\t\t}"])
	return "\n".join(lines)


def _run(tmp: Path, module: str, checks: str, blob: Path) -> list[str]:
	tmp.mkdir()
	(tmp / "situ_rt.rs").write_text(
		RUNTIME.read_text(encoding="ascii").replace("#![no_std]\n", ""),
		encoding="ascii")
	(tmp / "unit.rs").write_text(module, encoding="ascii")
	(tmp / "main.rs").write_text(MAIN % {"checks": checks}, encoding="ascii")
	assert RUSTC is not None
	made = subprocess.run([RUSTC, "--edition", "2021", "-O", "-A", "dead_code",
	                       "-A", "unused", "main.rs", "-o", "driver"],
	                      cwd=tmp, capture_output=True, text=True)
	assert made.returncode == 0, made.stderr[-3000:]
	ran = subprocess.run(["./driver", str(blob)], cwd=tmp, capture_output=True,
	                     text=True, timeout=300)
	assert ran.returncode == 0, ran.stderr[-2000:]
	return ran.stdout.splitlines()


@pytest.mark.skipif(RUSTC is None, reason="no rustc")
@pytest.mark.parametrize("stem", SCHEMAS)
def test_the_fast_check_agrees(stem: str, tmp_path: Path,
		monkeypatch: pytest.MonkeyPatch) -> None:
	data = list(_inputs(stem, 300))
	blob = tmp_path / "inputs"
	blob.write_bytes(b"".join(packing.pack("<I", len(one)) + one
	                          for one in data))
	slow, cycle = _generate(stem, False, monkeypatch)
	fast, _     = _generate(stem, True, monkeypatch)
	before = _run(tmp_path / "slow", slow, _checks(cycle, False), blob)
	after  = _run(tmp_path / "fast", fast, _checks(cycle, True), blob)
	assert len(before) == len(after) == len(data)

	accepted = taken = 0
	for at, (old, new) in enumerate(zip(before, after)):
		words = new.split()
		assert "SPAN" not in words, f"{data[at]!r}: a span not the extent"
		assert "SLOWER" not in words, \
			f"{data[at]!r}: the fast check accepts what check refuses"
		assert old.split() == [word for word in words if word != "fast"], \
			f"{data[at]!r}: {old} became {new}"
		accepted += old.split().count("ok/4294967295")
		taken += words.count("fast")
	# 80 rather than 100 since `example/json` closed its separators
	# (26.1202): the mutations it accepted dropped to 653 for seven
	# structs, every generated document still among them.
	assert accepted > len(cycle) * 80, f"{stem}: too little is accepted"
	assert taken >= accepted, f"{stem}: {taken} of {accepted} taken fast"
