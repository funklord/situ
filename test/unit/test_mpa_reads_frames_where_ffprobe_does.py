"""`example/mpa`: MP3 and MP2 files as ffmpeg writes them, frame by frame.

Where each frame begins and how long it is, is what ffprobe says; the rates
are what the file was asked for. Nothing here plays anything.
"""

from __future__ import annotations

import importlib.util
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]

FFMPEG  = shutil.which("ffmpeg")
FFPROBE = shutil.which("ffprobe")

#: Encoder, its bit rate, the sample rate, the channels, what else is asked
#: for, and whether a summary stands first.
WRITTEN = [
	("libmp3lame", "128k", 44100, 2, (), True),
	("libmp3lame", "40k",  32000, 1, (), True),
	("libmp3lame", "64k",  22050, 2, ("-id3v2_version", "0"), True),
	("libmp3lame", "16k",   8000, 1, ("-write_id3v1", "1",
	                                  "-metadata", "title=tone"), True),
	("libmp3lame", "320k", 48000, 2, ("-write_xing", "0"), False),
	("mp2",        "192k", 48000, 2, (), False),
	("mp2",        "56k",  44100, 1, (), False),
	("mp2",        "64k",  24000, 2, (), False),
]


@pytest.fixture(scope="module")
def reader(tmp_path_factory: pytest.TempPathFactory) -> Any:
	where = tmp_path_factory.mktemp("mpa")
	subprocess.run([sys.executable, str(ROOT / "bin" / "situc"), "build",
	                "--target", "python", str(ROOT / "example/mpa/mpa.situ"),
	                "--out", str(where)], check=True, capture_output=True)
	shutil.copy(ROOT / "runtime/python/situ_runtime.py", where)
	sys.path.insert(0, str(where))
	try:
		spec = importlib.util.spec_from_file_location(
			"mpa_read", where / "mpa.py")
		assert spec is not None and spec.loader is not None
		module = importlib.util.module_from_spec(spec)
		spec.loader.exec_module(module)
	finally:
		sys.path.remove(str(where))
	return module


def _open(reader: Any, kind: str, held: bytes) -> Any:
	runtime = sys.modules["situ_runtime"]
	view = getattr(reader, kind).at(
		runtime.Message(memoryview(bytearray(held))), 0, len(held))
	view.validate()
	return view


@pytest.mark.skipif(FFMPEG is None or FFPROBE is None, reason="needs ffmpeg")
@pytest.mark.parametrize(
	"encoder, rate, hertz, channels, more, summary", WRITTEN)
def test_the_frames_are_ffprobes(encoder: str, rate: str, hertz: int,
		channels: int, more: tuple[str, ...], summary: bool, reader: Any,
		tmp_path: Path) -> None:
	assert FFMPEG is not None and FFPROBE is not None
	path = tmp_path / ("tone.mp2" if encoder == "mp2" else "tone.mp3")
	made = subprocess.run(
		[FFMPEG, "-loglevel", "error", "-nostdin", "-f", "lavfi", "-i",
		 f"sine=frequency=440:duration=1:sample_rate={hertz}", "-ac",
		 str(channels), "-c:a", encoder, "-b:a", rate, *more, str(path)],
		capture_output=True, text=True, timeout=60)
	if "Unknown encoder" in made.stderr:
		pytest.skip(f"this ffmpeg has no {encoder}")
	assert made.returncode == 0, made.stderr
	said = subprocess.run(
		[FFPROBE, "-loglevel", "error", "-show_entries", "packet=pos,size",
		 "-of", "csv=p=0", str(path)], capture_output=True, text=True,
		check=True, timeout=60).stdout.split()
	packets = []
	for line in said:
		size, place = line.split(",")[:2]
		packets.append((int(place), int(size)))

	whole  = path.read_bytes()
	tagged = whole[:3] == b"ID3"
	view   = _open(reader, "mpa_tagged" if tagged else "mpa_audio", whole)
	audio  = view.audio if tagged else view
	frames = [audio.frames(one) for one in range(audio.frames_count)]
	at     = 10 + len(view.tag) if tagged else 0
	found  = []
	for frame in frames:
		found.append((at, frame.bytes))
		assert whole[at] == 0xFF
		assert frame.hertz == hertz
		assert (frame.mode == reader.mpa_mode.mono) == (channels == 1)
		at += frame.bytes
	assert found[summary:] == packets and len(packets) > 10
	assert {frame.kilobits_per_second for frame in frames[summary:]} \
		== {int(rate[:-1])}
	assert whole[at:at + 3] in (b"", b"TAG")
	if summary:
		told = _open(reader, "mpa_summary", bytes(frames[0].samples_coded))
		assert told.has_frames and told.frames_frame_count == len(packets)
		assert told.has_bytes and told.length_byte_count \
			== sum(frame.bytes for frame in frames)
	if "title=tone" in more:
		assert bytes(audio.last_title.title).rstrip(b"\0 ") == b"tone"


@pytest.mark.parametrize("head, size", [
	# A length of each layer at each version, by the standard's formula, and
	# one with a check word.
	("fffa9000", 144 * 128000 // 44100),
	("fffb9000", 144 * 128000 // 44100),
	("fffb9200", 144 * 128000 // 44100 + 1),
	("fff39000", 72 * 80000 // 22050),
	("ffe39000", 72 * 80000 // 11025),
	("fffd9000", 144 * 160000 // 44100),
	("fff59000", 144 * 80000 // 22050),
	("ffff9000", 12 * 288000 // 44100 * 4),
	("ffff9200", (12 * 288000 // 44100 + 1) * 4),
	("fff79000", 12 * 144000 // 22050 * 4),
	("fff314c0", 72 * 8000 // 24000),
])
def test_a_frame_is_as_long_as_the_standard_says(head: str, size: int,
		reader: Any) -> None:
	held = bytes.fromhex(head) + bytes(size - 4)
	assert _open(reader, "mpa_frame", held).bytes == size
	runtime = sys.modules["situ_runtime"]
	with pytest.raises(runtime.SituError):
		_open(reader, "mpa_frame", held[:-1])


@pytest.mark.parametrize("head", [
	"feff9000", "ffdb9000", "fffbf000", "fffb0000", "fffb9c00", "ffeb9000",
	"fff99000"])
def test_what_is_no_frame_is_refused(head: str, reader: Any) -> None:
	runtime = sys.modules["situ_runtime"]
	with pytest.raises(runtime.SituError):
		_open(reader, "mpa_frame", bytes.fromhex(head) + bytes(4000))


@pytest.mark.parametrize("tail, held", [
	(b"", True), (b"TAG" + bytes(125), True), (b"TAG" + bytes(124), False),
	(b"TAG", False), (b"\0", False)])
def test_a_file_ends_with_its_last_frame_or_a_title(tail: bytes, held: bool,
		reader: Any) -> None:
	"""The same alone and behind an ID3 tag, where it was not (26.2040)."""
	runtime = sys.modules["situ_runtime"]
	audio   = (bytes.fromhex("fffb9000") + bytes(413)) * 2 + tail
	for kind, whole in (("mpa_audio", audio), ("mpa_tagged",
			b"ID3\4\0\0\0\0\0\3abc" + audio)):
		if held:
			view = _open(reader, kind, whole)
			view = view.audio if kind == "mpa_tagged" else view
			assert view.frames_count == 2
		else:
			with pytest.raises(runtime.SituError):
				_open(reader, kind, whole)
