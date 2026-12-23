"""A shift in a `when` by 64 or more, or by a negative amount, is 0 in
every reader (26.1630).

The walker's `SHL` and `SHR` answer 0 there, C and C++ through
`situ_int128_shl`, Rust through its guard, and the spans `situc.exact`
computes clamp the amount at 63. Python's `<<` is exact, so the generated
Python built `8 << (10 + log_block_size)` whole: over an ext4 superblock
nobody had validated, an integer of 2^32 bits, half a gigabyte, and a
verdict other than C's from 54 on.

Each rule below shifts by a field, or by the field and 10, over amounts at
and around the edges -- past the field's `[max]`, where `messages` is
still asked; Python, the walker and the three compiled readers say the
same rules hold, and Python says it at once.
"""
from __future__ import annotations

import importlib.util
import shutil
import struct
import subprocess
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "runtime" / "python"))
sys.path.insert(0, str(ROOT / "test" / "unit"))

from situc import pack as packer				# noqa: E402
from situc.layout import solve					# noqa: E402
from situc.parser import parse_text				# noqa: E402
from situc.resolve import resolve				# noqa: E402
from test_a_whens_arithmetic_is_exact import _built		# noqa: E402

#: `[max]` is what lets each rule be written -- situc refuses an amount not
#: provably below 64 -- and `messages` is asked of frames nobody has held to
#: it: ext4's `log_block_size [max = 6]`.
SCHEMA = """target buffer;
endian big;
struct s {
	u32 n [max = 53];
	u64 v;
}
when s.v << s.n != 0 warn r0 "r0";
when (1 << s.n) > s.v warn r1 "r1";
when s.v >> s.n == 0 warn r2 "r2";
when s.v << (s.n + 10) != 0 warn r3 "r3";
when (s.v >> (s.n + 10)) > 1 warn r4 "r4";
"""
COUNT = 5
AMOUNTS = [0, 1, 53, 54, 63, 64, 65, 99, 2**31, 2**32 - 11, 2**32 - 1]
VALUES  = [1, 3, 2**63, 2**64 - 1]


def _shifted(value: int, by: int, left: bool) -> int:
	if not 0 <= by < 64:
		return 0
	return value << by if left else value >> by


def _wanted(n: int, v: int) -> list[int]:
	held = [_shifted(v, n, True) != 0, _shifted(1, n, True) > v,
	        _shifted(v, n, False) == 0, _shifted(v, n + 10, True) != 0,
	        _shifted(v, n + 10, False) > 1]
	return [at for at, one in enumerate(held) if one]


def _messages() -> list[tuple[int, int]]:
	return [(n, v) for n in AMOUNTS for v in VALUES]


def _bytes(n: int, v: int) -> bytes:
	return struct.pack(">IQ", n, v)


def test_python_and_the_walker_shift_alike(tmp_path: Path) -> None:
	import situ_runtime					# type: ignore[import-not-found]
	from walker import report
	from walker.image import load
	from walker.walk import acquire

	(tmp_path / "s.situ").write_text(SCHEMA, encoding="ascii")
	subprocess.run([sys.executable, str(ROOT / "bin" / "situc"), "build",
	                str(tmp_path / "s.situ"), "--target", "python",
	                "--out", str(tmp_path)], check=True, capture_output=True)
	spec = importlib.util.spec_from_file_location("shifted_s",
	                                              tmp_path / "s.py")
	assert spec is not None and spec.loader is not None
	module = importlib.util.module_from_spec(spec)
	spec.loader.exec_module(module)

	parsed = parse_text(SCHEMA)
	image  = load(packer.pack(parsed, resolve(parsed, solve(parsed)),
	                          metadata=True)[0])
	for n, v in _messages():
		data  = _bytes(n, v)
		began = time.monotonic()
		python = list(module.s.at(situ_runtime.Message(bytearray(data)),
		                          0).messages())
		assert time.monotonic() - began < 1, (n, v)
		walked = [int(name[1:]) for _, name, _ in report.messages(
			image, acquire(image, data, 0), 0)]
		assert python == walked == _wanted(n, v), (n, v, python, walked)


@pytest.mark.parametrize("target", ["c", "cpp", "rust"])
def test_a_compiled_reader_shifts_alike(target: str, tmp_path: Path) -> None:
	if None in (shutil.which("gcc"), shutil.which("g++"),
	            shutil.which("rustc")):
		pytest.skip("needs gcc, g++ and rustc")
	(tmp_path / "rules.situ").write_text(
		SCHEMA, encoding="ascii")
	subprocess.run([sys.executable, str(ROOT / "bin" / "situc"), "build",
	                str(tmp_path / "rules.situ"), "--target", target,
	                "--out", str(tmp_path)], check=True, capture_output=True)
	messages = [_bytes(n, v) for n, v in _messages()]
	done = subprocess.run(_built(target, tmp_path, COUNT, len(messages[0])),
	                      input=b"".join(messages), capture_output=True,
	                      timeout=120)
	assert done.returncode == 0, done.stderr[-2000:]
	said = [[int(one) for one in line.split()]
	        for line in done.stdout.decode().splitlines()]
	assert said == [_wanted(n, v) for n, v in _messages()]


@pytest.mark.skipif(shutil.which("pil") is None, reason="no PicoLisp")
def test_picolisp_shifts_alike(tmp_path: Path) -> None:
	"""PicoLisp shifted by a constant alone, and a rule shifting by a field
	was one it could not ask: ext4's superblock had no `validate` (26.1634).
	Its `messages` now says what the others say, past `[max]` too."""
	(tmp_path / "s.situ").write_text(SCHEMA, encoding="ascii")
	subprocess.run([sys.executable, str(ROOT / "bin" / "situc"), "build",
	                str(tmp_path / "s.situ"), "--target", "picolisp",
	                "--out", str(tmp_path)], check=True, capture_output=True)
	assert "(de situ_s_messages" in (tmp_path / "s.l").read_text()
	lines = ["(load (opt))"]
	for n, v in _messages():
		lines.append(f"(prinl (glue \" \" (situ_s_messages"
		             f" '({' '.join(str(one) for one in _bytes(n, v))}))))")
	lines.append("(bye)")
	(tmp_path / "drive.l").write_text("\n".join(lines) + "\n",
	                                  encoding="ascii")
	ran = subprocess.run(["pil", str(tmp_path / "drive.l"),
	                      str(tmp_path / "s.l")], capture_output=True,
	                     text=True, timeout=60)
	assert ran.returncode == 0, ran.stderr[-2000:]
	assert ran.stdout.splitlines() == [
		" ".join(f"r{at}" for at in _wanted(n, v)) for n, v in _messages()]
