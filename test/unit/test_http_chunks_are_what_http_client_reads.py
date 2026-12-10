"""HTTP's chunked bodies, read beside Python's own client (26.1401).

`chunk chunks[] while (size != 0)`, where `size` is hex digits on a line. A
run condition took no text number, "a run of bytes, which has no value", and
there was no writing this down. Digits are one number, and the readers parse
it for a length already.

The pieces here are made of the characters that frame them -- digits, CR and
LF -- so a reader that scanned for a piece's end would stop inside one.
"""
from __future__ import annotations

import http.client
import importlib
import importlib.util
import io
import random
import subprocess
import sys
from pathlib import Path
from types import ModuleType

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "test" / "unit"))

import fourway							# noqa: E402
from situc import pack as packer				# noqa: E402
from situc.diagnostics import SituError				# noqa: E402
from situc.layout import solve					# noqa: E402
from situc.parser import parse_text				# noqa: E402
from situc.resolve import resolve				# noqa: E402
from situc.wellformed import check				# noqa: E402
from walker import report					# noqa: E402
from walker.image import load					# noqa: E402

HTTP = ROOT / "example" / "http" / "http.situ"


def _bodies() -> list[tuple[list[bytes], bytes]]:
	"""Pieces, and the trailer after them."""
	rng   = random.Random(26)
	found = []
	for count, trailer in ((0, b""), (1, b""), (3, b""), (2, b"Sum: 9\r\n"),
	                       (4, b"One: 1\r\nTwo: 2\r\n")):
		found.append(([bytes(rng.choice(b"0a\r\n") for _ in range(size))
		               for size in rng.sample((1, 5, 16, 255, 300), count)],
		              trailer))
	return found


def _sent(pieces: list[bytes], trailer: bytes) -> bytes:
	return b"".join(b"%x\r\n%s\r\n" % (len(one), one) for one in pieces) \
		+ b"0\r\n" + trailer + b"\r\n"


def _client_reads(body: bytes) -> bytes:
	class Socket:
		def makefile(self, *_args: object) -> io.BytesIO:
			return io.BytesIO(b"HTTP/1.1 200 OK\r\n"
			                  b"Transfer-Encoding: chunked\r\n\r\n" + body)

	response = http.client.HTTPResponse(Socket())	# type: ignore[arg-type]
	response.begin()
	return response.read()


def _generated(out: Path) -> ModuleType:
	subprocess.run([sys.executable, str(ROOT / "bin" / "situc"), "build",
	                "--target", "python", "--out", str(out), str(HTTP)],
	               check=True, capture_output=True)
	sys.path.insert(0, str(ROOT / "runtime" / "python"))
	spec = importlib.util.spec_from_file_location("situ_http", out / "http.py")
	assert spec is not None and spec.loader is not None
	module = importlib.util.module_from_spec(spec)
	spec.loader.exec_module(module)
	return module


def test_the_pieces_are_the_body(tmp_path: Path) -> None:
	unit = _generated(tmp_path)
	runtime = importlib.import_module("situ_runtime")
	for pieces, trailer in _bodies():
		raw   = bytearray(_sent(pieces, trailer))
		assert unit.chunked_body.required(bytes(raw)) == len(raw)
		view  = unit.chunked_body.at(runtime.Message(raw), 0, len(raw))
		view.validate()
		read  = b"".join(bytes(view.chunks(at).data)
		                 for at in range(view.chunks_count))
		assert read == _client_reads(bytes(raw)) == b"".join(pieces)


@pytest.mark.skipif(not fourway.COMPLETE, reason="a backend is missing")
def test_five_readers_agree(tmp_path: Path) -> None:
	command = fourway.build(tmp_path, HTTP)
	parsed  = parse_text(HTTP.read_text(encoding="utf-8"))
	image   = load(packer.pack(parsed, resolve(parsed, solve(parsed)),
	                           metadata=True)[0])
	for pieces, trailer in _bodies():
		raw  = _sent(pieces, trailer)
		said = [fourway.answers(one, raw, tmp_path)
		        for one in command.values()] + [report.listing(image, raw)]
		for text in said:
			lines = text.split("-- write")[0].split("-- chunked_body\n")[1] \
				.split("\n-- ")[0].splitlines()
			assert f"chunks count={len(pieces) + 1}" in lines
			assert f"trailer count={trailer.count(b':')}" in lines
			assert "validate 0" in lines
	# A piece longer than it says, and a size that is no number.
	for broken in (b"5\r\nhello!\r\n0\r\n\r\n", b"g\r\n\r\n\r\n"):
		for one in command.values():
			lines = fourway.answers(one, broken, tmp_path).split("-- write")[0] \
				.split("-- chunked_body\n")[1].split("\n-- ")[0].splitlines()
			assert "validate 0" not in lines


def test_a_scaled_number_is_still_none() -> None:
	"""Its value is a pair, which no condition compares."""
	with pytest.raises(SituError) as raised:
		check(parse_text("target buffer;\n"
		                 'struct e { scaled i64 v until ","; }\n'
		                 "struct s { e x[] while (v != 0); }\n"))
	assert "is a run of bytes" in str(raised.value)
