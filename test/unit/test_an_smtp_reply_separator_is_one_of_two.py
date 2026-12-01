"""An SMTP reply line's separator is `-` or a space, and nothing else
(26.1204).

It was a bare `u8`, so `250Xbad` validated, and `250\\r\\n251 ok\\r\\n` was
one line whose separator was the carriage return and whose text was
`\\n251 ok`: two lines framed as one. RFC 5321 section 4.2 allows those two
bytes; the code-alone spelling it also allows is one `example/smtp` does
not describe, and it is refused rather than misread.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from types import ModuleType

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "runtime" / "python"))

from situc.cli import read_source			# noqa: E402
from situc.codegen.python import emit			# noqa: E402
from situc.layout import solve				# noqa: E402
from situc.parser import parse				# noqa: E402
from situc.resolve import resolve			# noqa: E402


@pytest.fixture(scope="module")
def smtp(tmp_path_factory: pytest.TempPathFactory) -> ModuleType:
	parsed   = parse(read_source(ROOT / "example" / "smtp" / "smtp.situ"))
	resolved = resolve(parsed, solve(parsed))
	path     = tmp_path_factory.mktemp("smtp") / "smtp_situ.py"
	path.write_text(emit.generate(parsed, resolved, "smtp").module,
	                encoding="utf-8")
	spec = importlib.util.spec_from_file_location("smtp_situ", path)
	assert spec is not None and spec.loader is not None
	module = importlib.util.module_from_spec(spec)
	spec.loader.exec_module(module)
	return module


def _line(smtp: ModuleType, data: bytes) -> object | None:
	try:
		view = smtp.reply_line.at(smtp.Message(bytearray(data)), 0, len(data))
		view.validate()
	except smtp.SituError:
		return None
	return view


@pytest.mark.parametrize("data, text", [(b"250 ok\r\n", b"ok"),
                                        (b"250-more\r\n", b"more")])
def test_both_separators_are_read(smtp: ModuleType, data: bytes,
		text: bytes) -> None:
	view = _line(smtp, data)
	assert view is not None
	assert bytes(view.text) == text          # type: ignore[attr-defined]


@pytest.mark.parametrize("data", [b"250Xbad\r\n", b"250;bad\r\n",
                                  b"250\r\n251 ok\r\n"])
def test_any_other_byte_is_refused(smtp: ModuleType, data: bytes) -> None:
	assert _line(smtp, data) is None
