"""example/lz4 against liblz4, through Python's `lz4` (26.2118).

The text of a frame is put together from nothing but what the schema reads --
literals, distances and lengths -- and has to be the text that went in. So a
length one byte short, or a sequence that begins one byte late, cannot pass.
"""

from __future__ import annotations

import importlib.util
import random
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
lz4  = pytest.importorskip("lz4.frame", reason="needs python3-lz4")


@pytest.fixture(scope="module")
def read(tmp_path_factory: pytest.TempPathFactory) -> Any:
	where = tmp_path_factory.mktemp("lz4")
	subprocess.run([sys.executable, str(ROOT / "bin" / "situc"), "build",
	                str(ROOT / "example/lz4/lz4.situ"), "--target", "python",
	                "--out", str(where)], check=True, capture_output=True,
	               timeout=300)
	sys.path.insert(0, str(ROOT / "runtime" / "python"))
	spec = importlib.util.spec_from_file_location("lz4_generated",
	                                              where / "lz4.py")
	assert spec is not None and spec.loader is not None
	module = importlib.util.module_from_spec(spec)
	spec.loader.exec_module(module)
	return module


def _view(struct: Any, data: bytes) -> Any:
	from situ_runtime import Message	# type: ignore[import-not-found]
	view = struct.at(Message(bytearray(data)), 0, len(data))
	view.validate()
	return view


def _each(view: Any, run: str) -> list[Any]:
	from situ_runtime import Cursor
	cursor, found = Cursor(), []
	while True:
		try:
			found.append(getattr(view, f"{run}_next")(cursor))
		except IndexError:
			return found


def _inflated(frame: Any) -> tuple[bytes, set[str]]:
	"""The frame's text, and which forms its sequences took."""
	from situ_runtime import VersionError
	text = bytearray()
	said = set()
	for block in _each(frame, "blocks"):
		if block.stored:
			said.add("stored")
			text += block.content_raw
			continue
		for one in _each(block.content_compressed, "all"):
			if one.literal_length == 15:
				said.add("long literals")
				text += one.literals_long.text
			else:
				text += one.literals_short
			try:
				copy = one.then_copies
			except VersionError:
				said.add("the last")
				continue
			length = 4 + one.match_length
			if one.match_length == 15:
				said.add("long match")
				length += copy.length_more_further.more
			start = len(text) - copy.back
			assert start >= 0
			for at in range(start, start + length):
				text.append(text[at])
	return bytes(text), said


def _texts() -> list[bytes]:
	rng   = random.Random(2118)
	found = [b"", b"a", bytes(300), rng.randbytes(70000), bytes(200000)]
	for _ in range(60):
		found.append(b"".join(
			bytes(rng.choices(b"abcdefgh", k=rng.randrange(1, 9)))
			* rng.choice((1, 2, 9, 400))
			+ rng.randbytes(rng.choice((0, 3, 20, 700)))
			for _ in range(rng.randrange(1, 7))))
	return found


def test_what_is_read_makes_the_text_again(read: Any) -> None:
	rng  = random.Random(8118)
	seen = set()
	for text in _texts():
		sized, whole, each, linked = (rng.random() < 0.5 for _ in range(4))
		data = lz4.compress(text, store_size=sized, content_checksum=whole,
		                    block_checksum=each, block_linked=linked,
		                    block_size=rng.choice((4, 5, 6, 7)))
		frame, = _each(_view(read.frames, data), "all")
		frame  = frame.frame_lz4
		got, said = _inflated(frame)
		assert got == text, text[:40]
		seen |= said
		info = lz4.get_frame_info(data)
		assert frame.independent == (not info["block_linked"])
		assert frame.content_checksum_flag == info["content_checksum"]
		assert frame.block_checksum_flag == info["block_checksum"]
		assert frame.largest == info["block_size_id"]
		if sized and text:
			assert frame.content_size_stated == info["content_size"] \
				== len(text)
	assert seen == {"stored", "long literals", "long match", "the last"}


def test_a_length_past_its_block_is_refused(read: Any) -> None:
	"""The library refuses each too."""
	from situ_runtime import SituError
	data = lz4.compress(b"hello " * 9, store_size=False)
	assert _inflated(_view(read.frame, data))[0] == b"hello " * 9
	for at, byte in ((7, 0x12), (11, 0xF2)):
		broken = bytearray(data)
		assert broken[at] != byte
		broken[at] = byte
		with pytest.raises(SituError):
			_view(read.frame, bytes(broken))
		with pytest.raises(RuntimeError):
			lz4.decompress(bytes(broken))


def test_frames_follow_each_other(read: Any) -> None:
	"""With somebody's own data between two."""
	own  = bytes.fromhex("512a4d1803000000") + b"abc"
	data = lz4.compress(b"one") + own + lz4.compress(b"two " * 20)
	one, between, two = _each(_view(read.frames, data), "all")
	assert _inflated(one.frame_lz4)[0] == b"one"
	assert bytes(between.frame_skippable.data) == b"abc"
	assert _inflated(two.frame_lz4)[0] == b"two " * 20
