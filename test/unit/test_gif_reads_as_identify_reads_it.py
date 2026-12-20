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
