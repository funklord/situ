"""situc logs what it decides, beginning with the packer's declines.

The compiler logged nothing: a `when` the image cannot carry was recorded
in a coverage table and became, later and elsewhere, a walker's "cannot
say" with no reason beside it. `situc.*` loggers are a library's -- a
`NullHandler`, no output of their own -- and `situc --log-level` is the
program choosing stderr. Each entry sits inside `if __debug__:`, so
`python3 -O` carries none of them.
"""
from __future__ import annotations

import logging
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from situc import pack as packer				# noqa: E402
from situc.layout import solve					# noqa: E402
from situc.parser import parse_text				# noqa: E402
from situc.resolve import resolve				# noqa: E402

#: Two byte runs compared: an image compares numbers, so it is declined.
SCHEMA = """target buffer;
endian big;
struct s { u8 a[2]; u8 b[2]; }
when s.a == s.b refuse same "same";
"""


def test_a_decline_is_logged_with_its_reason(
		caplog: pytest.LogCaptureFixture) -> None:
	parsed = parse_text(SCHEMA)
	with caplog.at_level(logging.INFO, logger="situc"):
		_, coverage = packer.pack(parsed, resolve(parsed, solve(parsed)))
	assert "when same" in coverage.unencodable
	said = [(record.name, record.levelno, record.getMessage())
	        for record in caplog.records]
	assert ("situc.pack", logging.INFO,
	        "the image does not carry when same: compares two byte runs, "
	        "and an image compares numbers; a walker will not say about it"
	        ) in said, said


def _run(tmp_path: Path, *flags: str) -> str:
	source = tmp_path / "s.situ"
	source.write_text(SCHEMA, encoding="ascii")
	done = subprocess.run(
		[sys.executable, *flags, "-m", "situc.cli", "--log-level", "info",
		 "pack", str(source), "-o", str(tmp_path / "s.img")],
		cwd=ROOT, capture_output=True, text=True, timeout=120)
	assert done.returncode == 0, done.stderr
	return done.stderr


def test_the_command_line_owns_the_output(tmp_path: Path) -> None:
	assert "situc: INFO: situc.pack: the image does not carry when same" \
		in _run(tmp_path)


def test_python_O_carries_no_entry(tmp_path: Path) -> None:
	assert "situc.pack" not in _run(tmp_path, "-O")
