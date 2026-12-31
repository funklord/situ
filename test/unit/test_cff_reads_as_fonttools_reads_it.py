"""`example/cff`: the CFF tables of fonts, read as fontTools reads them.

Fonts fontTools builds here, one to a charset of each format, and some of the
fonts installed. Every operand of a Top DICT is fontTools' value of it, every
string and subroutine its bytes, and every glyph its name or CID.
"""
from __future__ import annotations

import importlib.util
import io
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]

pytest.importorskip("fontTools")

from fontTools.cffLib import (cffStandardStrings,	# type: ignore[import-untyped]	# noqa: E402
                              topDictOperators)
from fontTools.fontBuilder import FontBuilder		# type: ignore[import-untyped]	# noqa: E402
from fontTools.pens.t2CharStringPen import T2CharStringPen	# type: ignore[import-untyped]	# noqa: E402
from fontTools.ttLib import TTFont			# type: ignore[import-untyped]	# noqa: E402

CHARACTERS = [*"0123456789.", "E", "E-", "?", "-"]
#: Operators whose operand names a string: version to Weight, and Copyright,
#: PostScript, BaseFontName and FontName.
STRINGS = {one[0] for one in topDictOperators if one[2] == "SID"}
ROS     = (12, 30)


@pytest.fixture(scope="module")
def generated(tmp_path_factory: pytest.TempPathFactory) -> Any:
	where = tmp_path_factory.mktemp("cff")
	subprocess.run([sys.executable, str(ROOT / "bin" / "situc"), "build",
	                str(ROOT / "example/cff/cff.situ"), "--target", "python",
	                "--out", str(where)], check=True, capture_output=True,
	               timeout=300)
	sys.path.insert(0, str(ROOT / "runtime" / "python"))
	spec = importlib.util.spec_from_file_location("cff_generated",
	                                              where / "cff.py")
	assert spec is not None and spec.loader is not None
	module = importlib.util.module_from_spec(spec)
	spec.loader.exec_module(module)
	return module


def _of(module: Any, kind: str, data: bytes, **handed: int) -> Any:
	return getattr(module, kind).at(module.Message(bytearray(data)), 0,
	                                len(data), **handed)


def _each(module: Any, view: Any, run: str) -> list[Any]:
	"""Every element of a run by its cursor."""
	cursor, found = module._situ_cursor(), []
	while True:
		try:
			found.append(getattr(view, f"{run}_next")(cursor))
		except IndexError:
			return found


def _objects(module: Any, index: Any) -> list[bytes]:
	if index.count == 0:
		return []
	held   = index.held_some
	starts = [one.value for one in _each(module, held, "starts")] + [held.end]
	assert len(starts) == index.count + 1 and starts[0] == 1
	return [bytes(held.objects[a - 1:b - 1]) for a, b in zip(starts, starts[1:])]


def _number(module: Any, item: Any) -> int | float:
	"""An operand by its spelling: 4's table 3, and 5's for a real."""
	kind, first = item.kind, item.first
	if kind == 2:
		return int(item.held_short)
	if kind == 3:
		return int(item.held_long)
	if kind == 6:
		return int(first) - 139
	if kind == 7:
		return (int(first) - 247) * 256 + int(item.held_above) + 108
	if kind == 8:
		return -(int(first) - 251) * 256 - int(item.held_below) - 108
	assert kind == 4, kind
	said = ""
	for pair in _each(module, item.held_real, "pairs"):
		for one in (pair.high, pair.low):
			if one == 15:
				break
			said += CHARACTERS[one]
	return float(said)


def _dict(module: Any, data: bytes) -> dict[Any, list[int | float]]:
	view = _of(module, "dict", data)
	view.validate()
	found: dict[Any, list[int | float]] = {}
	operands: list[int | float] = []
	for item in _each(module, view, "items"):
		if item.kind != 0:
			operands.append(_number(module, item))
			continue
		second = bytes(item.held_operator.second)
		found[(12, second[0]) if second else int(item.first)] = operands
		operands = []
	assert not operands
	return found


def _glyphs(module: Any, data: bytes, count: int) -> tuple[int, list[int]]:
	view = _of(module, "charset", data, arg_glyphs=count)
	view.validate()
	if view.format == 0:
		return 0, [0, *(view.held_names(k) for k in range(count - 1))]
	held = view.held_ranges if view.format == 1 else view.held_long_ranges
	runs = _each(module, held, "runs")
	assert len(runs) == held.runs_count
	return int(view.format), [0, *(k for one in runs for k in
	                         range(one.first, one.first + one.left + 1))]


def _read_alike(module: Any, font: Any) -> int:
	"""Hold the schema's reading of a font to fontTools', and the format of
	its charset, or -1 for a standard one."""
	data  = font.reader["CFF "]
	table = font["CFF "].cff
	top   = table.topDictIndex[0]
	view  = _of(module, "cff", data)
	view.validate()

	strings = _objects(module, view.strings)
	assert [one.decode() for one in _objects(module, view.names)] \
		== list(table.fontNames)
	assert [one.decode("latin1") for one in strings] \
		== list(table.strings.strings)
	assert _objects(module, view.subroutines) \
		== [one.bytecode for one in table.GlobalSubrs]

	def named(number: Any) -> str:
		return str(cffStandardStrings[number]) if number < 391 \
			else strings[number - 391].decode("latin1")

	stated = _dict(module, _objects(module, view.tops)[0])
	names  = {one[0]: one[1] for one in topDictOperators}
	for operator, operands in stated.items():
		said = top.rawDict[names[operator]]
		if operator == ROS:
			assert (named(operands[0]), named(operands[1]), operands[2]) == said
		elif operator in STRINGS:
			assert named(operands[0]) == said
		elif isinstance(said, (list, tuple)):
			assert operands == pytest.approx(list(said))
		else:
			assert operands == [pytest.approx(said)]

	where = int(stated[17][0])
	chars = _of(module, "index", data[where:])
	assert chars.count == len(top.CharStrings)
	if "Private" in top.rawDict:
		size, where = map(int, stated[18])
		_dict(module, data[where:where + size])
	if (12, 37) in stated:
		select = _of(module, "fd_select", data[int(stated[12, 37][0]):],
		             arg_glyphs=chars.count)
		assert select.format in (0, 3)
		if select.format == 3:
			held  = select.held_ranges
			each  = [held.each(k) for k in range(held.count)]
			ends  = [*(one.first for one in each[1:]), held.sentinel]
			fonts = [one.font for one, end in zip(each, ends)
			         for _ in range(one.first, end)]
		else:
			fonts = list(select.held_fonts)
		assert fonts == list(top.FDSelect.gidArray)
	where = int(stated.get(15, [0])[0])
	if where <= 2:
		return -1
	form, glyphs = _glyphs(module, data[where:], chars.count)
	said = [".notdef", *((f"cid{one:05d}" for one in glyphs[1:])
	                     if ROS in stated else map(named, glyphs[1:]))]
	# fontTools tells a name that two glyphs have apart.
	if len(set(said)) == len(said):
		assert said == list(top.charset)
	return form


def _built(glyphs: list[str]) -> Any:
	"""A font of empty glyphs by those names."""
	order = [".notdef", *glyphs]
	made  = FontBuilder(1000, isTTF=False)
	made.setupGlyphOrder(order)
	made.setupCharacterMap({})
	pen = T2CharStringPen(500, None)
	made.setupCFF("Situ-Test", {"FullName": "Situ Test", "Weight": "Book",
	                            "ItalicAngle": -12.5, "UnderlinePosition": -300,
	                            "FontBBox": [-107, -1131, 1132, 32768]},
	              dict.fromkeys(order, pen.getCharString()), {})
	made.setupHorizontalMetrics(dict.fromkeys(order, (500, 0)))
	made.setupHorizontalHeader()
	made.setupPost()
	held = io.BytesIO()
	made.save(held)
	held.seek(0)
	return TTFont(held, lazy=True)


@pytest.mark.parametrize("form,glyphs", (
	# Standard strings 1 and 34 on, no two in a row; then two runs; then one
	# past what a byte counts.
	(0, ["space", "B", "D", "F", "a", "c"]),
	(1, [*(chr(one) for one in range(65, 91)),
	     *(chr(one) for one in range(97, 123))]),
	(2, [f"glyph{one:04d}" for one in range(700)])))
def test_a_charset_of_each_format(generated: Any, form: int,
		glyphs: list[str]) -> None:
	assert _read_alike(generated, _built(glyphs)) == form


def test_installed_fonts(generated: Any) -> None:
	fonts = [path for path in sorted(Path("/usr/share/fonts").rglob("*.otf"))
	         if path.stat().st_size < 200_000][::7][:12]
	if not fonts:
		pytest.skip("no OpenType font with outlines of CFF's installed")
	read = 0
	for path in fonts:
		with TTFont(path, lazy=True) as font:
			if "CFF " in font:
				_read_alike(generated, font)
				read += 1
	assert read > 0
