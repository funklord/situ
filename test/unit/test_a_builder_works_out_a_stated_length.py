"""A builder works out the length an `invariant` states (26.2125).

The field lost its setter to the invariant, and a builder asked its caller
for it all the same. What four builders write of it is compared over
`edges.situ`; here each message is worked out by hand.
"""

from __future__ import annotations

import importlib
import sys
from pathlib import Path
from typing import Any

import pytest

from situc.codegen.python import build as build_py
from situc.codegen.python.emit import generate
from situc.layout import solve
from situc.parser import parse_text
from situc.resolve import resolve

RUNTIME = Path(__file__).resolve().parents[2] / "runtime" / "python"
HEAD = "target buffer;\nendian big;\nbit_order msb_first;\n"


def built(text: str, name: str, tmp_path: Path,
		monkeypatch: pytest.MonkeyPatch) -> Any:
	"""The Python builders of `text`, as a module of that name."""
	parsed   = parse_text(HEAD + text, path=f"{name}.situ")
	resolved = resolve(parsed, solve(parsed))
	(tmp_path / f"{name}.py").write_text(
		generate(parsed, resolved, name).module, encoding="utf-8")
	for file, held in build_py.generate(parsed, resolved, name).items():
		(tmp_path / file).write_text(held, encoding="utf-8")
	monkeypatch.syspath_prepend(str(RUNTIME))
	monkeypatch.syspath_prepend(str(tmp_path))
	for one in (name, f"{name}_build"):
		monkeypatch.delitem(sys.modules, one, raising=False)
	return importlib.import_module(f"{name}_build")


def test_the_length_of_the_whole_message(tmp_path: Path,
		monkeypatch: pytest.MonkeyPatch) -> None:
	made = built("struct s { u8 k; u16 len; u8 n; u8 opts[n]; u8 rest[remaining]; }\n"
	             "invariant s.len == size(s);\n", "whole", tmp_path, monkeypatch)
	out  = bytearray(32)
	took = made.build_s(out, 7, b"ab", b"xyz")
	assert bytes(out[:took]) == b"\x07\x00\x09\x02abxyz"


def test_the_length_of_two_members(tmp_path: Path,
		monkeypatch: pytest.MonkeyPatch) -> None:
	made = built("struct s { u8 len; u8 n; u8 a[n]; u8 b[remaining]; }\n"
	             "invariant s.len == size(s.a) + size(s.b);\n", "pair", tmp_path,
	             monkeypatch)
	out  = bytearray(400)
	took = made.build_s(out, b"ab", b"xyz")
	assert bytes(out[:took]) == b"\x05\x02abxyz"
	with pytest.raises(made.ConstraintError):
		made.build_s(out, b"ab", bytes(254))


def test_a_length_its_field_cannot_hold_stays_stale(tmp_path: Path,
		monkeypatch: pytest.MonkeyPatch) -> None:
	"""It was cut to the field, and the message called fit to send."""
	made = built("struct s { u8 len; u8 rest[remaining]; }\n"
	             "invariant s.len == size(s);\n", "much", tmp_path, monkeypatch)
	for most, fits in ((255, True), (256, False)):
		buffer  = bytearray(most)
		message = made.Message(buffer)
		view    = made.situ_schema.s.at(message, 0, most)
		message.mark_dirty(view.DIRTY_LEN)
		view.recompute_len()
		assert (buffer[0], view.len_is_stale()) == (255 if fits else 0, not fits)


def test_a_length_of_twelve_bits(tmp_path: Path,
		monkeypatch: pytest.MonkeyPatch) -> None:
	made = built("struct s [allow_straddle] { u4 v; u12 len; u8 z[remaining]; }\n"
	             "invariant s.len == size(s);\n", "packed", tmp_path, monkeypatch)
	out  = bytearray(400)
	took = made.build_s(out, 5, bytes(300))
	assert took == 302 and bytes(out[:2]) == b"\x51\x2e"


def test_a_length_beside_an_argument(tmp_path: Path,
		monkeypatch: pytest.MonkeyPatch) -> None:
	made = built("struct s { parameter u8 n [stream]; u16 len; u8 x[n]; }\n"
	             "invariant s.len == size(s);\n", "argued", tmp_path, monkeypatch)
	out  = bytearray(16)
	took = made.build_s(out, 3, b"abc")
	assert bytes(out[:took]) == b"\x00\x05abc"


def test_a_length_behind_what_it_counts(tmp_path: Path,
		monkeypatch: pytest.MonkeyPatch) -> None:
	"""A trailer's: no backend stored a derived field that a run moves."""
	made = built("struct s { u8 n; u8 a[n]; u16 len; }\n"
	             "invariant s.len == size(s.a);\n", "late", tmp_path, monkeypatch)
	out  = bytearray(16)
	took = made.build_s(out, b"abc")
	assert bytes(out[:took]) == b"\x03abc\x00\x03"
	# One that the frame does not reach is left alone, and stale.
	message = made.Message(bytearray(b"\x03ab"))
	view    = made.situ_schema.s.at(message, 0, 3)
	message.mark_dirty(view.DIRTY_LEN)
	view.recompute_len()
	assert view.len_is_stale() and bytes(message.buffer) == b"\x03ab"


def test_a_length_in_decimal_digits(tmp_path: Path,
		monkeypatch: pytest.MonkeyPatch) -> None:
	made = built("struct s { bcd2 len; u8 a[remaining]; }\n"
	             "invariant s.len == size(s);\n", "digits", tmp_path, monkeypatch)
	out  = bytearray(200)
	took = made.build_s(out, bytes(41))
	assert took == 42 and out[0] == 0x42
	with pytest.raises(made.ConstraintError):
		made.build_s(out, bytes(99))
