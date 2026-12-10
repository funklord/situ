"""A sealed region behind variable bytes is opened from its own struct (26.1392).

`struct outer { u8 c; u8 pre[c]; inner held; }`, where `inner` seals part of
itself. The interior's offsets are measured from `held`, whose place the
message decides, and the parent offered a gate of its own that read them from
the parent's start. A caller who had verified the tag was handed other bytes
as the plaintext, in C, C++, Rust and Python alike, and `_range` named other
bytes to open. With the gate waived there was no gate and the same getter.

Every byte below is placed by hand: the four agreed with each other.
"""
from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]

SCHEMA = """target buffer;
endian little;
codec aead { tag_bytes = 2; nonce_bytes = 2; granularity = byte; length_preserving; seekable; authenticated; invertible; deterministic; }
impl aead extern "my_aead";
struct inner {
	u8 n;
	u8 nonce[2];
	sealed(aead, nonce = nonce)%s { u8 k; u16 w; }
	tag u8[2];
}
struct outer { u8 c; u8 pre[c]; inner held; u8 last; }
"""

#: c, two of pre, then n, the nonce, k = 0x11, w = 0x2233, the tag, last.
FRAME  = bytes.fromhex("02" "7879" "09" "aabb" "11" "3322" "ccdd" "77")
WANTED = "17 8755 3 3 119\n"	# k, w, the range inside `held`, last

TARGETS = ("c", "cpp", "rust", "python")
SUFFIX  = {"c": "h", "cpp": "hpp", "rust": "rs", "python": "py"}


def _situc(command: list[str], out: Path, waived: bool = False) -> None:
	(out / "unit.situ").write_text(
		SCHEMA % (" [allow_unverified_read]" if waived else ""),
		encoding="ascii")
	subprocess.run([sys.executable, str(ROOT / "bin" / "situc"), *command,
	                "--out", str(out), str(out / "unit.situ")],
	               check=True, capture_output=True)


def _said(command: list[str]) -> str:
	done = subprocess.run(command, capture_output=True, text=True, timeout=60)
	assert done.returncode == 0, done.stdout + done.stderr
	return done.stdout


def _bytes() -> str:
	return ", ".join(f"0x{one:02x}" for one in FRAME)


@pytest.mark.parametrize("target", TARGETS)
@pytest.mark.parametrize("waived", [False, True])
def test_the_parent_reads_no_interior(target: str, waived: bool,
		tmp_path: Path) -> None:
	_situc(["build", "--target", target], tmp_path, waived)
	text = (tmp_path / f"unit.{SUFFIX[target]}").read_text(encoding="utf-8")
	assert any(one in text for one in ("sealed_k_get(", " k() const",
	                                   "fn k(&self)", "def k(self)",
	                                   "def sealed_k(self)", "sealed_k()",
	                                   "fn sealed_k(")), \
	       "the nested struct offers its own"
	for name in ("outer_held_sealed_open", "outer_held_sealed_range",
	             "outer_held_sealed_k_get", "outer_held_sealed_k_ptr",
	             "with_held_sealed", "held_sealed_range", "open_held_sealed",
	             "fn held_sealed_k", " held_sealed_k()", "_held_sealed_gate"):
		assert name not in text, name


@pytest.mark.skipif(shutil.which("cc") is None, reason="no C compiler")
def test_c(tmp_path: Path) -> None:
	_situc(["build"], tmp_path)
	(tmp_path / "main.c").write_text("""#include "unit.h"
#include <stdio.h>

int main(void)
{
	uint8_t bytes[] = { %s };
	situ_msg_t msg;
	situ_view_t view, held;
	situ_inner_sealed_t gate;
	uint32_t at = 0, size = 0;

	situ_msg_init(&msg, bytes, sizeof bytes);
	if (situ_outer_view(&msg, 0, sizeof bytes, &view) != SITU_OK
	    || situ_outer_held_view(view, &held) != SITU_OK
	    || situ_inner_sealed_open(held, 1, &gate) != SITU_OK
	    || situ_inner_sealed_range(held, &at, &size) != SITU_OK) {
		return 1;
	}
	printf("%%u %%u %%u %%u %%u\\n", situ_inner_sealed_k_get(gate),
	       situ_inner_sealed_w_get(gate), at, size,
	       situ_outer_last_get(view));
	return 0;
}
""" % _bytes(), encoding="ascii")
	runtime = ROOT / "runtime" / "c"
	built = subprocess.run(
		["cc", "-std=c11", "-Wall", "-Wextra", "-Werror", f"-I{runtime}",
		 f"-I{tmp_path}", str(tmp_path / "main.c"), str(tmp_path / "unit.c"),
		 str(runtime / "situ.c"), "-o", str(tmp_path / "run")],
		capture_output=True, text=True)
	assert built.returncode == 0, built.stderr
	assert _said([str(tmp_path / "run")]) == WANTED


@pytest.mark.parametrize("waived", [False, True])
@pytest.mark.skipif(shutil.which("cc") is None, reason="no C compiler")
def test_the_c_checks_name_no_gate_of_the_parents(waived: bool,
		tmp_path: Path) -> None:
	_situc(["build", "--layer", "frame"], tmp_path, waived)
	_situc(["gen-checks"], tmp_path, waived)
	built = subprocess.run(
		["cc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-fsyntax-only",
		 f"-I{ROOT / 'runtime' / 'c'}", f"-I{tmp_path}",
		 str(tmp_path / "unit_checks.c")], capture_output=True, text=True)
	assert built.returncode == 0, built.stderr


@pytest.mark.skipif(shutil.which("rustc") is None, reason="no rustc")
def test_rust(tmp_path: Path) -> None:
	_situc(["build", "--target", "rust"], tmp_path)
	shutil.copy(ROOT / "runtime" / "rust" / "situ_rt.rs", tmp_path)
	(tmp_path / "main.rs").write_text("""mod situ_rt;
mod unit;

fn main() {
	let bytes = [%s];
	let view = unit::Outer::new(&bytes).unwrap();
	let held = view.held().unwrap();
	let gate = held.open_sealed(true).unwrap();
	let (at, size) = held.sealed_range().unwrap();
	println!("{} {} {} {} {}", gate.k(), gate.w(), at, size,
		view.last());
}
""" % _bytes(), encoding="ascii")
	built = subprocess.run(
		["rustc", "--edition", "2021", "-A", "dead_code", "-o",
		 str(tmp_path / "run"), str(tmp_path / "main.rs")],
		capture_output=True, text=True)
	assert built.returncode == 0, built.stderr
	assert _said([str(tmp_path / "run")]) == WANTED


def test_python(tmp_path: Path) -> None:
	_situc(["build", "--target", "python"], tmp_path)
	runtime = str(ROOT / "runtime" / "python")
	(tmp_path / "main.py").write_text(f"""import sys
sys.path.insert(0, {runtime!r})
from situ_runtime import Message
from unit import outer
bytes_ = bytearray.fromhex("{FRAME.hex()}")
view = outer.at(Message(bytes_), 0, len(bytes_))
held = view.held
held = held() if callable(held) else held
gate = held.open_sealed(True)
print(gate.k, gate.w, *held.sealed_range(), view.last)
""", encoding="ascii")
	assert _said([sys.executable, str(tmp_path / "main.py")]) == WANTED
