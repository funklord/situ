"""Both walkers count a measurement's depth from the root (26.1739).

A walker follows a schema to its own ceiling and declines past it
(`WALK_DEPTH_MAX`). The C walker carries its `depth` from `validate` into
every measurement; the Python walker started each measurement at 0, so a
nested `validate` restarted the count one level down -- 26.112's fault --
and json's `[[[]`, nine structs deep where its cut array is framed by the
arm, was BOUNDS in Python and `cannot-say` in C. At the ceiling both
decline it now; with the ceiling raised past it both answer what the four
answer.
"""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

import fourway						# noqa: E402
import test_walker_c					# noqa: E402
from situc import pack as packer			# noqa: E402
from situc.cli import analyse				# noqa: E402
from situc.parser import parse				# noqa: E402
from test_walker_c import (COMPILER, VERDICT, _build_driver,	# noqa: E402
                           _run_driver)
from walker import report, walk				# noqa: E402
from walker.image import load				# noqa: E402
from walker.walk import acquire				# noqa: E402

JSON = ROOT / "example" / "json" / "json.situ"

#: (message, the four's validate, both walkers' at their own ceiling).
CASES = [
	# The sweep's, and the shortest of its shape.
	("5b5b5d2c7b7d2c5b5b5d", "1", "cannot-say"),
	("5b5b5b5d", "1", "cannot-say"),
	# Whole, and as deep.
	("5b5b5b5d5d5d", "0", "cannot-say"),
	# Shallow enough for the ceiling.
	("5b5b5d", "1", "1"),
	("5b5b5b5d5d", "1", "1"),
	("5b5b5d2c5b5d5d", "0", "0"),
]


def _image() -> bytes:
	source, resolved, _ = analyse(JSON)
	return packer.pack(parse(source), resolved, metadata=True)[0]


def _validate(text: str) -> str:
	section = text.split("-- array\n")[1].split("\n-- ")[0]
	return next(line.split()[1] for line in section.splitlines()
	            if line.startswith("validate "))


def _python(image: object, data: bytes) -> str:
	shape = image.struct_names.index("array")	# type: ignore[attr-defined]
	said = report.failed_check(image, acquire(image, data, shape),	# type: ignore[arg-type]
	                           shape)
	if said == report.CANNOT_SAY:
		return "cannot-say"
	return _validate(report.listing(image, data))	# type: ignore[arg-type]


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs all four toolchains")
def test_the_four_answer_every_case(tmp_path: Path) -> None:
	command = fourway.build(tmp_path, JSON)
	for message, want, _ in CASES:
		data = bytes.fromhex(message)
		for name, argv in command.items():
			said = fourway.answers(argv, data, tmp_path)
			assert _validate(said) == want, (name, message)


def test_the_python_walker_counts_from_the_root(
		monkeypatch: pytest.MonkeyPatch) -> None:
	image = load(_image())
	for message, _, want in CASES:
		assert _python(image, bytes.fromhex(message)) == want, message
	monkeypatch.setattr(walk, "WALK_DEPTH_MAX", 64)
	for message, want, _ in CASES:
		assert _python(image, bytes.fromhex(message)) == want, message


@pytest.mark.skipif(COMPILER is None, reason="needs a C compiler")
def test_the_c_walker_counts_from_the_root(
		tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
	blob = _image()
	shape = load(blob).struct_names.index("array")
	(tmp_path / "own").mkdir()
	(tmp_path / "deep").mkdir()
	drive = _build_driver(tmp_path / "own", blob, VERDICT)
	monkeypatch.setattr(test_walker_c, "WARNINGS",
	                    (*test_walker_c.WARNINGS, "-DWALK_DEPTH_MAX=64u"))
	deep = _build_driver(tmp_path / "deep", blob, VERDICT)
	for message, four, own in CASES:
		data = bytes.fromhex(message)
		assert _run_driver(drive, tmp_path / "own", data, shape,
		                   True) == [own], message
		assert _run_driver(deep, tmp_path / "deep", data, shape,
		                   True) == [four], message
