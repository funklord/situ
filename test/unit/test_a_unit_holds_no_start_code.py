"""The `emulation` stuffing code: H.264 7.4.1, H.265 7.4.2 (26.2116).

A 3 goes ahead of any byte below 4 that follows two zeros, so that the three
bytes a unit ends at are never inside one. The rule is written again here, as
the standard words it: over the output so far, not with a count of zeros.
"""

from __future__ import annotations

import ctypes
import importlib
import itertools
import random
import shutil
import subprocess
import sys
from pathlib import Path
from types import ModuleType

import pytest

ROOT = Path(__file__).resolve().parents[2]

SCHEMA = """target buffer;
endian big;
codec nal {
	kernel = stuffing(worst_case = 3, per = 2, unit = stream, code = emulation);
}
impl nal derived;
struct s { coded body(nal) before "\\x00\\x00\\x01" | end { u8 text[remaining]; } }
"""


def _rule(data: bytes) -> bytes:
	out = b""
	for byte in data:
		if out.endswith(b"\0\0") and byte < 4:
			out += b"\x03"
		out += bytes([byte])
	return out + (b"\x03" if out.endswith(b"\0\0") else b"")


def _texts() -> list[bytes]:
	"""Every one of five bytes from those that matter, and longer ones."""
	rng   = random.Random(2116)
	found = [bytes(one) for size in range(6)
	         for one in itertools.product((0, 1, 3, 4), repeat=size)]
	return found + [bytes(rng.choice((0, 0, 0, 1, 2, 3, 4, 255))
	                      for _ in range(rng.randrange(6, 60)))
	                for _ in range(300)]


TEXTS = _texts()


def _derived(out: Path, target: str, name: str) -> Path:
	source = out / "nal_unit.situ"
	source.write_text(SCHEMA, encoding="ascii")
	subprocess.run([sys.executable, "-m", "situc", "gen-derived", str(source),
	                "--target", target, "--out", str(out)],
	               check=True, capture_output=True, cwd=ROOT)
	return out / name


@pytest.fixture(scope="module")
def python(tmp_path_factory: pytest.TempPathFactory) -> ModuleType:
	out = tmp_path_factory.mktemp("nal")
	_derived(out, "python", "nal_unit_derived.py")
	sys.path[:0] = [str(out), str(ROOT / "runtime" / "python")]
	try:
		return importlib.import_module("nal_unit_derived")
	finally:
		del sys.path[:2]
		sys.modules.pop("nal_unit_derived", None)


def _encode(built: ModuleType, data: bytes) -> bytes:
	out = bytearray(len(data) * 3 // 2 + 1)
	return bytes(out[:built.nal_encode(data, len(data), out)])


def _decode(built: ModuleType, data: bytes) -> bytes:
	out = bytearray(len(data))
	return bytes(out[:built.nal_decode(data, len(data), out)])


def test_python_writes_what_the_rule_says(python: ModuleType) -> None:
	for text in TEXTS:
		wire = _encode(python, text)
		assert wire == _rule(text), text.hex()
		assert len(wire) <= len(text) * 3 // 2, text.hex()
		assert not any(one in wire for one in (b"\0\0\0", b"\0\0\1", b"\0\0\2"))
		assert _decode(python, wire) == text, text.hex()


def test_what_no_encoder_writes_is_refused(python: ModuleType) -> None:
	"""Nothing but what the encoder writes is taken, so one body has one
	spelling: each of these decodes to none, or writes back as itself."""
	for wire in TEXTS:
		back = _decode(python, wire)
		assert back == b"" or _encode(python, back) == wire, wire.hex()
	for broken in ("000001", "000000", "610000", "00000304",
	               "0000030005000002"):
		assert _decode(python, bytes.fromhex(broken)) == b"", broken


def test_c_agrees(python: ModuleType,
		tmp_path_factory: pytest.TempPathFactory) -> None:
	out    = tmp_path_factory.mktemp("nalc")
	source = _derived(out, "c", "nal_unit_derived.c")
	subprocess.run([sys.executable, "-m", "situc", "build",
	                str(out / "nal_unit.situ"), "--target", "c", "--out",
	                str(out)], check=True, capture_output=True, cwd=ROOT)
	library = out / "nal.so"
	subprocess.run(["cc", "-shared", "-fPIC", "-Wall", "-Wextra", "-Werror",
	                "-I", str(ROOT / "runtime" / "c"), "-I", str(out),
	                "-o", str(library), str(source)],
	               check=True, capture_output=True)
	loaded = ctypes.CDLL(str(library))

	def call(name: str, data: bytes, room: int) -> bytes:
		function = getattr(loaded, name)
		function.restype = ctypes.c_uint32
		held = ctypes.create_string_buffer(max(room, 1))
		used = function(data, ctypes.c_uint32(len(data)), held)
		return held.raw[:used]

	for text in TEXTS:
		assert call("situ_nal_encode", text, len(text) * 2) \
			== _encode(python, text), text.hex()
		assert call("situ_nal_decode", text, len(text)) \
			== _decode(python, text), text.hex()


@pytest.mark.skipif(shutil.which("rustc") is None, reason="needs rustc")
def test_rust_agrees(tmp_path: Path, python: ModuleType) -> None:
	source = _derived(tmp_path, "rust", "nal_unit_derived.rs")
	source.write_text(source.read_text(encoding="ascii") + """
fn main() {
	use std::io::BufRead;
	for line in std::io::stdin().lock().lines() {
		let hex = line.unwrap();
		let data: Vec<u8> = (0..hex.len() / 2)
			.map(|at| u8::from_str_radix(&hex[at * 2..at * 2 + 2], 16).unwrap())
			.collect();
		let mut back = vec![0u8; data.len()];
		let mut wide = vec![0u8; data.len() * 2];
		let got = nal_decode(&data, data.len(), &mut back);
		let put = nal_encode(&data, data.len(), &mut wide);
		let show = |bytes: &[u8]| bytes.iter()
			.map(|one| format!("{one:02x}")).collect::<String>();
		println!("{} {}", show(&back[..got]), show(&wide[..put]));
	}
}
""", encoding="ascii")
	binary = tmp_path / "nal"
	subprocess.run(["rustc", "-A", "warnings", "-o", str(binary), str(source)],
	               check=True, capture_output=True)
	said = subprocess.run([str(binary)], check=True, capture_output=True,
	                      text=True, input="".join(f"{one.hex()}\n"
	                                               for one in TEXTS)).stdout
	assert said.splitlines() == [
		f"{_decode(python, one).hex()} {_encode(python, one).hex()}"
		for one in TEXTS]
