"""example/h264 against ffmpeg's `trace_headers` (26.2117).

Every byte stream among the vectors is handed to both: the units in order,
their kinds and importance, and of each message beside a picture its type and
its size, which ffmpeg prints byte by byte as it adds them up.
"""

from __future__ import annotations

import importlib.util
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

ROOT   = Path(__file__).resolve().parents[2]
FFMPEG = shutil.which("ffmpeg")


@pytest.fixture(scope="module")
def h264(tmp_path_factory: pytest.TempPathFactory) -> Any:
	where = tmp_path_factory.mktemp("h264")
	subprocess.run([sys.executable, str(ROOT / "bin" / "situc"), "build",
	                str(ROOT / "example/h264/h264.situ"), "--target",
	                "python", "--out", str(where)], check=True,
	               capture_output=True, timeout=300)
	sys.path.insert(0, str(ROOT / "runtime" / "python"))
	spec = importlib.util.spec_from_file_location("h264_generated",
	                                              where / "h264.py")
	assert spec is not None and spec.loader is not None
	module = importlib.util.module_from_spec(spec)
	spec.loader.exec_module(module)
	return module


def _vectors(struct: str) -> dict[str, bytes]:
	held = {}
	for line in (ROOT / "example/h264/h264.vectors").read_text(
			encoding="ascii").splitlines():
		if line.startswith(f"{struct} "):
			_, name, data = line.split(" ", 2)
			held[name] = bytes.fromhex(data)
	return held


def _view(struct: Any, data: bytes) -> Any:
	from situ_runtime import Message	# type: ignore[import-not-found]
	view = struct.at(Message(bytearray(data)), 0, len(data))
	view.validate()
	return view


def _each(h264: Any, view: Any, run: str) -> list[Any]:
	from situ_runtime import Cursor
	cursor, found = Cursor(), []
	while True:
		try:
			found.append(getattr(view, f"{run}_next")(cursor))
		except IndexError:
			return found


def _read(h264: Any, data: bytes) -> list[str]:
	said = []
	for unit in _each(h264, _view(h264.byte_stream, data), "units"):
		kind = int(unit.head.kind)
		said.append(f"unit {kind} {unit.head.importance}")
		if kind == int(h264.unit_kind.sei):
			body = _view(h264.sei_body, bytes(unit.body_view.rbsp_decode()))
			said += [f"message {one.kind} {one.size}"
			         for one in _each(h264, body.messages_view, "each")]
	return said


def _by_ffmpeg(data: bytes) -> list[str]:
	"""The same, out of what `trace_headers` prints of the packets. What it
	says of the headers it found ahead of them comes first, and is left out."""
	assert FFMPEG is not None
	shown = subprocess.run(
		[FFMPEG, "-hide_banner", "-f", "h264", "-i", "pipe:0", "-c", "copy",
		 "-bsf:v", "trace_headers", "-f", "null", "-"], input=data,
		capture_output=True, timeout=120).stderr.decode("utf-8", "replace")
	said: list[str] = []
	importance = added = 0
	kind = 0
	for line in shown[shown.index("Packet:"):].splitlines():
		found = re.search(r"(nal_ref_idc|nal_unit_type|ff_byte|"
		                  r"last_payload_\w+_byte)\s+[01]+ = (\d+)", line)
		if found is None:
			continue
		name, value = found[1], int(found[2])
		if name == "nal_ref_idc":
			importance = value
		elif name == "nal_unit_type":
			said.append(f"unit {value} {importance}")
		elif name == "ff_byte":
			added += value
		elif name == "last_payload_type_byte":
			kind, added = added + value, 0
		else:
			said.append(f"message {kind} {added + value}")
			added = 0
	return said


@pytest.mark.skipif(FFMPEG is None, reason="no ffmpeg")
@pytest.mark.parametrize("name", ["x264_two_pictures",
                                  "timing_ahead_of_a_picture"])
def test_units_and_messages_are_ffmpeg_s(h264: Any, name: str) -> None:
	data = _vectors("byte_stream")[name]
	ours = _read(h264, data)
	assert ours == _by_ffmpeg(data)
	assert any(one.startswith("message 5 ") for one in ours), ours


def test_x264_says_how_it_was_run(h264: Any) -> None:
	"""600 bytes, whose size is written 255, 255 and 90."""
	body = _view(h264.sei_body, _vectors("sei_body")["x264_settings"])
	said, = _each(h264, body.messages_view, "each")
	assert (said.kind, said.size) == (5, 600)
	assert bytes(said.payload_unregistered.said).startswith(
		b"x264 - core 164 ")


def test_a_body_is_decoded_before_it_is_read(h264: Any) -> None:
	"""The buffering period's five bytes hold two zeros and a 3 that is not
	there once decoded; the sequence set has two such."""
	units = _each(h264, _view(h264.byte_stream, _vectors("byte_stream")[
		"timing_ahead_of_a_picture"]), "units")
	taken = [len(bytes(unit.body_view.rbsp_raw))
	         - len(bytes(unit.body_view.rbsp_decode())) for unit in units]
	assert sum(taken) > 0 and min(taken) == 0, taken
	for unit in units:
		raw = bytes(unit.body_view.rbsp_raw)
		out = bytearray(len(raw) * 3 // 2 + 1)
		decoded = bytes(unit.body_view.rbsp_decode())
		assert bytes(out[:h264.emulation_prevention_encode(
			decoded, len(decoded), out)]) == raw
