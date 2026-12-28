"""`u16 v[remaining] at n`, to the message's end (26.1829).

A struct's `validate` holds its own frame to whole elements, and this run is
none of its bytes. C asked anyway and did not compile, the other three
measured from the struct's first byte, and the walkers from the run's.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

import fourway						# noqa: E402

import test_walker_c as wc				# noqa: E402

from situc.cli import analyse			# noqa: E402
from situc.diagnostics import SituError			# noqa: E402
from situc.pack import pack				# noqa: E402
from situc.parser import parse				# noqa: E402
from walker.image import load				# noqa: E402
from walker.report import listing			# noqa: E402

HEADER = "target buffer;\nendian big;\n"
PLACED = "struct r { u8 n; u16 v[remaining] at n; }\n"


MESSAGES = [b"\x01\x01\x02\x03\x04", b"\x01\x01\x02\x03", b"\x02\x00\x07\x08",
            b"\x01"]


def _schema(tmp_path: Path, text: str) -> Path:
	schema = tmp_path / "unit.situ"
	schema.write_text(HEADER + text, encoding="ascii")
	return schema


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs all four toolchains")
def test_validate_leaves_it_to_the_reader(tmp_path: Path) -> None:
	schema = _schema(tmp_path, PLACED)
	for name, argv in fourway.build(tmp_path, schema).items():
		for message in MESSAGES:
			assert "validate 0" in fourway.answers(argv, message, tmp_path), \
				(name, message)


@pytest.mark.skipif(wc.COMPILER is None, reason="no C compiler")
def test_the_walkers_leave_it_too(tmp_path: Path) -> None:
	schema   = _schema(tmp_path, PLACED)
	source, resolved, _ = analyse(schema)
	blob, _  = pack(parse(source), resolved, metadata=True)
	image    = load(blob)
	drive    = wc._build_driver(tmp_path, blob, wc.VERDICT)
	for message in MESSAGES:
		assert "validate 0" in listing(image, message), message
		assert wc._run_driver(drive, tmp_path, message, 0, False) \
			== ["0"], message


def test_a_max_there_is_refused(tmp_path: Path) -> None:
	with pytest.raises(SituError, match="placed by `at` and has a `max`"):
		analyse(_schema(tmp_path,
		                "struct r { u8 n; u16 v[remaining] max 2 at n; }\n"))
