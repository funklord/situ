"""example/gif: files Pillow and ImageMagick wrote, read as ImageMagick's
identify reads them (26.1577).

Each image's place and size on its screen, and the delay its graphic control
states, against identify's, frame by frame. Then what the schema refuses or
warns of, each on a copy of a real file: a colour table that runs out, an LZW
code size no twelve-bit decoder holds, a sub-block past the end, no trailer,
no image, an image beyond its screen.
"""
from __future__ import annotations

import importlib.util
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

ROOT     = Path(__file__).resolve().parents[2]
IDENTIFY = shutil.which("identify")


@pytest.fixture(scope="module")
def gif(tmp_path_factory: pytest.TempPathFactory) -> Any:
	where = tmp_path_factory.mktemp("gif")
	subprocess.run([sys.executable, str(ROOT / "bin" / "situc"), "build",
	                str(ROOT / "example/gif/gif.situ"), "--target", "python",
	                "--out", str(where)], check=True, capture_output=True,
	               timeout=300)
	sys.path.insert(0, str(ROOT / "runtime" / "python"))
	spec = importlib.util.spec_from_file_location("gif_generated",
	                                              where / "gif.py")
	assert spec is not None and spec.loader is not None
	module = importlib.util.module_from_spec(spec)
	spec.loader.exec_module(module)
	return module


def _vectors() -> "list[tuple[str, bytes]]":
	found = []
	for line in (ROOT / "example/gif/gif.vectors").read_text().splitlines():
		words = line.split()
		if len(words) > 2 and words[0] == "gif":
			found.append((words[1], bytes.fromhex("".join(words[2:]))))
	return found


def _view(gif: Any, data: bytes) -> Any:
	return gif.gif.at(gif.Message(bytearray(data)), 0, len(data))


def _frames(gif: Any, data: bytes) -> "list[str]":
	"""Each image as identify's `%W %H %w %h %X %Y %T` says it."""
	view = _view(gif, data)
	view.validate()
	frames, delay = [], 0
	for index in range(view.blocks_count):
		block = view.blocks(index)
		if block.introducer == 0x21 and block.body_extension.label == 0xF9:
			delay = block.body_extension.body_control.delay
		if block.introducer != 0x2C:
			continue
		image = block.body_image
		frames.append(f"{view.screen.width} {view.screen.height} "
		              f"{image.width} {image.height} +{image.left} "
		              f"+{image.top} {delay}")
	return frames


@pytest.mark.skipif(IDENTIFY is None, reason="no ImageMagick")
@pytest.mark.parametrize("name", [name for name, _ in _vectors()])
def test_every_image_is_where_identify_puts_it(gif: Any, name: str,
		tmp_path: Path) -> None:
	data = dict(_vectors())[name]
	(tmp_path / "one.gif").write_bytes(data)
	said = subprocess.run(
		[IDENTIFY or "identify", "-format", "%W %H %w %h %X %Y %T\n",
		 str(tmp_path / "one.gif")], check=True, capture_output=True,
		text=True, timeout=60).stdout.split("\n")
	assert _frames(gif, data) == [line for line in said if line]


def _pil() -> bytes:
	return dict(_vectors())["pil"]


#: Where in Pillow's file each thing is: the screen's packed byte, the
#: first image's descriptor, its code size and first sub-block.
SCREEN_PACKED, IMAGE, CODE_SIZE, FIRST_BLOCK = 10, 0x3C, 0x46, 0x47


@pytest.mark.parametrize("change, error", [
	# A global table of 256 colours where four are written.
	({SCREEN_PACKED: 0x87}, "ConstraintError"),
	({CODE_SIZE: 12}, "ConstraintError"),
	({CODE_SIZE: 11}, None),
	({FIRST_BLOCK: 0xF0}, "ConstraintError"),
	({4: 0x38}, "ConstraintError"),
	({4: 0x37}, None),
])
def test_what_the_schema_refuses(gif: Any, change: "dict[int, int]",
		error: "str | None") -> None:
	data = bytearray(_pil())
	assert data[IMAGE] == 0x2C and data[CODE_SIZE] == 8
	for at, value in change.items():
		data[at] = value
	view = _view(gif, bytes(data))
	if error is None:
		view.validate()
		return
	with pytest.raises((getattr(gif, error), gif.BoundsError)):
		view.validate()


def test_no_trailer_and_no_image_are_refused(gif: Any) -> None:
	data = _pil()
	with pytest.raises((gif.ConstraintError, gif.BoundsError)):
		_view(gif, data[:-1]).validate()
	# The screen and its table, then the trailer.
	alone = data[:13 + 12] + b"\x3b"
	view = _view(gif, alone)
	with pytest.raises(gif.ConstraintError):
		view.validate()
	assert view.messages() == [view.MSG_NO_IMAGE]


def test_an_image_beyond_its_screen_is_warned_of(gif: Any) -> None:
	data = bytearray(_pil())
	data[IMAGE + 1] = 1		# left 1, on a screen 3 wide, 3 wide itself
	view = _view(gif, bytes(data))
	view.validate()
	assert view.messages() == [view.MSG_OUTSIDE]
	assert _view(gif, _pil()).messages() == []


def test_the_dissector_warns_of_an_image_beyond_its_screen(
		tmp_path: Path) -> None:
	"""The image's `left` stands ahead of its colour table, so in an arm
	of no fixed size, and the dissector read through fixed arms alone:
	`outside` was a comment (26.1625)."""
	from test_dissector import LUA, read_back_experts
	if LUA is None:
		pytest.skip("no Lua interpreter")
	data = bytearray(_pil())
	data[IMAGE + 1] = 1
	lua = _lua(tmp_path)
	assert [abbrev for abbrev, _, _
	        in read_back_experts(lua, "gif", bytes(data))] == ["gif.outside"]
	assert read_back_experts(lua, "gif", _pil()) == []


def _dissected(rows: "list[tuple[str, str]]") -> "list[str]":
	"""Each image as identify's `%w %h %X %Y` says it, from the rows a
	dissector showed, in order: `(field, value)`."""
	shown: "list[str]" = []
	held: "dict[str, str]" = {}
	for field, value in rows:
		if field.startswith("image.") and field[6:] in ("left", "top",
		                                                "width", "height"):
			held[field[6:]] = value
			if field == "image.height":
				shown.append(f"{held['width']} {held['height']} "
				             f"+{held['left']} +{held['top']}")
	return shown


def _lua(tmp_path: Path) -> Path:
	from situc.cli import analyse
	from situc.dissector import generate
	from situc.parser import parse
	source, resolved, _ = analyse(ROOT / "example" / "gif" / "gif.situ")
	lua = tmp_path / "gif.lua"
	lua.write_text(generate(parse(source), resolved, "gif"), encoding="ascii")
	return lua


@pytest.mark.skipif(IDENTIFY is None, reason="no ImageMagick")
@pytest.mark.parametrize("name", [name for name, _ in _vectors()])
def test_the_dissector_shows_every_image(name: str, tmp_path: Path) -> None:
	"""The dissector stopped at the colour table: its count is `2 <<
	table_size`, a shift by a field, which it did not spell, and the bits
	of the screen's packed byte were read where the screen starts in
	itself, not in the file (26.1615). Every image now, where identify
	puts it."""
	from test_dissector import LUA, _read_all
	if LUA is None:
		pytest.skip("no Lua interpreter")
	data = dict(_vectors())[name]
	(tmp_path / "one.gif").write_bytes(data)
	said = subprocess.run(
		[IDENTIFY or "identify", "-format", "%w %h %X %Y\n",
		 str(tmp_path / "one.gif")], check=True, capture_output=True,
		text=True, timeout=60).stdout.split("\n")
	_, rows, _ = _read_all(_lua(tmp_path), "gif", data)
	assert _dissected([(row[0], row[3]) for row in rows]) \
		== [line for line in said if line]
	# And every block is one: read from the colour table on, a block of
	# no kind is a byte, and the walk finds the images all the same.
	assert {value for field, _, _, value in rows
	        if field == "block.introducer"} <= {"33", "44", "59"}, rows


@pytest.mark.skipif(IDENTIFY is None or shutil.which("tshark") is None
                    or shutil.which("text2pcap") is None,
                    reason="needs ImageMagick, tshark and text2pcap")
def test_wireshark_shows_every_image(tmp_path: Path) -> None:
	"""The same in Wireshark, Pillow's file carried in UDP."""
	data = _pil()
	(tmp_path / "one.gif").write_bytes(data)
	said = subprocess.run(
		[IDENTIFY or "identify", "-format", "%w %h %X %Y\n",
		 str(tmp_path / "one.gif")], check=True, capture_output=True,
		text=True, timeout=60).stdout.split("\n")
	script = tmp_path / "bound.lua"
	script.write_text(_lua(tmp_path).read_text(encoding="ascii")
	                  + 'DissectorTable.get("udp.port"):add(9999, gif)\n',
	                  encoding="ascii")
	dump = tmp_path / "gif.hex"
	dump.write_text("".join(f"{at:06x} {data[at:at + 16].hex(' ')}\n"
	                        for at in range(0, len(data), 16)),
	                encoding="ascii")
	capture = tmp_path / "gif.pcap"
	subprocess.run(["text2pcap", "-q", "-u", "1000,9999", str(dump),
	                str(capture)], check=True, capture_output=True)
	shown = subprocess.run(["tshark", "-r", str(capture), "-X",
	                        f"lua_script:{script}", "-T", "fields",
	                        *(arg for one in ("width", "height", "left", "top")
	                          for arg in ("-e", f"situ.image.{one}"))],
	                       capture_output=True, text=True, timeout=120)
	assert "Lua: Error" not in shown.stderr, shown.stderr
	columns = [one.split(",") for one in
	           shown.stdout.strip().splitlines()[-1].split("\t")]
	assert [f"{w} {h} +{x} +{y}" for w, h, x, y in zip(*columns)] \
		== [line for line in said if line]
