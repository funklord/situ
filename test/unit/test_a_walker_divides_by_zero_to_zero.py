"""Both walkers divide a length by zero to 0, as the four readers do
(26.1675).

26.1581 spelled each reader's division by a field to answer 0 "as the
walkers do"; the walkers did not. The Python walker raised `VmError` out
of `listing`, so one ext4 superblock with `blocks_per_group` 0 ended the
whole listing, and the C walker called the run and every member after it
malformed. A sweep comparing the walker with the four readers on every
input found it.
"""
from __future__ import annotations

import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from situc import pack as packer			# noqa: E402
from situc.cli import analyse				# noqa: E402
from situc.parser import parse				# noqa: E402
from walker import report				# noqa: E402
from walker.image import load				# noqa: E402

import fourway						# noqa: E402
from test_a_divisor_of_zero_is_zero import MESSAGES, SCHEMA	# noqa: E402
from test_ext4_reads_as_dumpe2fs_reads_it import _changed, _vectors	# noqa: E402


def _image(path: Path) -> bytes:
	source, resolved, _ = analyse(path)
	return packer.pack(parse(source), resolved, metadata=True)[0]


def _lines(text: str, section: str) -> list[str]:
	return text.split(f"-- {section}\n")[1].split("\n-- ")[0].splitlines()


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs all four toolchains")
def test_the_python_walker_reads_what_the_readers_read(tmp_path: Path) -> None:
	path = tmp_path / "unit.situ"
	path.write_text(SCHEMA, encoding="ascii")
	command = fourway.build(tmp_path, path)
	image = load(_image(path))
	for data in MESSAGES:
		said = _lines(fourway.answers(command["c"], data, tmp_path), "s")
		walked = _lines(report.listing(image, data), "s")
		# Every line the walker says is C's, and it says them all but
		# `required`, which is a driver's question.
		assert walked == [one for one in said
		                  if not one.startswith("required")], (data.hex())


def test_ext4s_group_count_of_zero_is_listed() -> None:
	data = _changed(dict(_vectors())["ext4_1k"], 32, bytes(4))
	text = report.listing(load(_image(ROOT / "example/ext4/ext4.situ")), data)
	assert "table ok=1 extent=0" in _lines(text, "ext4"), text
	assert "validate 2" in _lines(text, "ext4"), text


@pytest.mark.skipif(shutil.which("cc") is None and shutil.which("gcc") is None,
                    reason="no C compiler for the C walker")
def test_the_c_walker_places_what_follows(tmp_path: Path) -> None:
	built = subprocess.run(["make", "-s", "-C", str(ROOT), "walk-c",
	                        f"BUILD_DIR={tmp_path}"],
	                       capture_output=True, text=True, timeout=300)
	assert built.returncode == 0, built.stdout + built.stderr
	path = tmp_path / "unit.situ"
	path.write_text(SCHEMA, encoding="ascii")
	(tmp_path / "unit.img").write_bytes(_image(path))
	for data, places in zip(MESSAGES, (("@2 +0", "@2 +0", "@2 +4"),
	                                   ("@2 +3", "@5 +1", "@6 +2"))):
		done = subprocess.run([str(tmp_path / "situ-walk-c"),
		                       str(tmp_path / "unit.img"), data.hex(), "0"],
		                      capture_output=True, text=True, timeout=60)
		assert done.returncode == 0, done.stderr[-2000:]
		for member, place in zip((2, 3, 4), places):
			held = rf"\[{member}\] {re.escape(place)}\b"
			assert re.search(held, done.stdout), (data.hex(), done.stdout)
		assert "malformed" not in done.stdout, done.stdout
