"""A number whose spelling is open is written in the fewest digits (26.1402).

`hex u32 size until "\\r\\n"` takes `5`, `05` and `0005`, so a builder declined
it: how many digits to write was stated nowhere. Nor were digits ended by two
bytes, or by either of two, or with no `max`, written at all, and HTTP's
chunks could be read and not sent. A varint with several encodings is written
in its shortest and a byte run with two delimiters ends with the first; so are
these.
"""
from __future__ import annotations

import http.client
import io
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]

SCHEMA = """target buffer;
endian little;
struct plain {
	decimal u32  a until ":";
	hex u16      b until "\\r\\n";
	decimal i16  c until " " | "\\t" max 8;
}
struct netstring { decimal u32 size until ":"; u8 text[size]; u8 comma; }
"""

PLAIN = b"4294967295:BEEF\r\n-120 "
NET   = b"11:hello world,"


def _situc(out: Path, target: str, schema: Path | None = None) -> None:
	if schema is None:
		schema = out / "unit.situ"
		schema.write_text(SCHEMA, encoding="ascii")
	subprocess.run([sys.executable, str(ROOT / "bin" / "situc"), "build",
	                "--target", target, "--layer", "edit", "--out", str(out),
	                str(schema)], check=True, capture_output=True)


def _said(command: list[str], tmp_path: Path) -> None:
	done = subprocess.run(command, capture_output=True, timeout=60)
	assert done.returncode == 0, done.stderr
	assert done.stdout == PLAIN + NET


CALLS = """#include "unit_build.%s"
#include <stdio.h>

int main(void)
{
	uint8_t out[64];
	uint32_t size = 0;

	if (%s(out, sizeof out, 4294967295u, 0xBEEF, -120, %ssize) != %s) {
		return 1;
	}
	fwrite(out, 1, size, stdout);
	if (%s(out, sizeof out, (const uint8_t *)"hello world", 11, ',',
	       %ssize) != %s) {
		return 2;
	}
	fwrite(out, 1, size, stdout);
	/* One byte short of the two that end `b`. */
	return %s(out, 16, 4294967295u, 0xBEEF, -120, %ssize) == %s;
}
"""


@pytest.mark.skipif(shutil.which("cc") is None, reason="no C compiler")
def test_c(tmp_path: Path) -> None:
	_situc(tmp_path, "c")
	ok = "SITU_OK"
	(tmp_path / "main.c").write_text(CALLS % (
		"h", "situ_plain_build", "&", ok, "situ_netstring_build", "&", ok,
		"situ_plain_build", "&", ok), encoding="ascii")
	runtime = ROOT / "runtime" / "c"
	built = subprocess.run(
		["cc", "-std=c11", "-Wall", "-Wextra", "-Werror", f"-I{runtime}",
		 f"-I{tmp_path}", str(tmp_path / "main.c"), str(tmp_path / "unit.c"),
		 str(runtime / "situ.c"), "-o", str(tmp_path / "run")],
		capture_output=True, text=True)
	assert built.returncode == 0, built.stderr
	_said([str(tmp_path / "run")], tmp_path)


@pytest.mark.skipif(shutil.which("c++") is None, reason="no C++ compiler")
def test_cpp(tmp_path: Path) -> None:
	_situc(tmp_path, "cpp")
	ok = "::situ::rt::err::ok"
	(tmp_path / "main.cpp").write_text(CALLS % (
		"hpp", "::situ_build::plain", "", ok, "::situ_build::netstring", "",
		ok, "::situ_build::plain", "", ok), encoding="ascii")
	runtime = ROOT / "runtime"
	subprocess.run(["cc", "-std=c11", "-c", f"-I{runtime / 'c'}",
	                str(runtime / "c" / "situ.c"), "-o",
	                str(tmp_path / "situ.o")], check=True)
	built = subprocess.run(
		["c++", "-std=c++17", "-Wall", "-Wextra", "-Werror",
		 f"-I{runtime / 'c'}", f"-I{runtime / 'cpp'}", f"-I{tmp_path}",
		 str(tmp_path / "main.cpp"), str(tmp_path / "situ.o"),
		 "-o", str(tmp_path / "run")], capture_output=True, text=True)
	assert built.returncode == 0, built.stderr
	_said([str(tmp_path / "run")], tmp_path)


@pytest.mark.skipif(shutil.which("rustc") is None, reason="no rustc")
def test_rust(tmp_path: Path) -> None:
	_situc(tmp_path, "rust")
	shutil.copy(ROOT / "runtime" / "rust" / "situ_rt.rs", tmp_path)
	(tmp_path / "main.rs").write_text("""mod situ_rt;
mod unit;
mod unit_build;
use std::io::Write;

fn main() {
	let mut out = [0u8; 64];
	let size = unit_build::build_plain(&mut out, 4294967295, 0xBEEF, -120).unwrap();
	std::io::stdout().write_all(&out[..size]).unwrap();
	let size = unit_build::build_netstring(&mut out, b"hello world", b',').unwrap();
	std::io::stdout().write_all(&out[..size]).unwrap();
	assert!(unit_build::build_plain(&mut out[..16], 4294967295, 0xBEEF, -120).is_err());
}
""", encoding="ascii")
	built = subprocess.run(
		["rustc", "--edition", "2021", "-A", "dead_code", "-o",
		 str(tmp_path / "run"), str(tmp_path / "main.rs")],
		capture_output=True, text=True)
	assert built.returncode == 0, built.stderr
	_said([str(tmp_path / "run")], tmp_path)


def _python(tmp_path: Path, body: str) -> bytes:
	paths = [str(ROOT / "runtime" / "python"), str(tmp_path)]
	done = subprocess.run(
		[sys.executable, "-c",
		 f"import sys\nsys.path[:0] = {paths!r}\nout = bytearray(4096)\n"
		 "put = sys.stdout.buffer.write\n" + body],
		capture_output=True, timeout=60)
	assert done.returncode == 0, done.stderr.decode()
	return done.stdout


def test_python(tmp_path: Path) -> None:
	_situc(tmp_path, "python")
	assert _python(tmp_path, """from unit_build import build_netstring, build_plain
put(out[:build_plain(out, 4294967295, 0xBEEF, -120)])
put(out[:build_netstring(out, b"hello world", ord(","))])
""") == PLAIN + NET


def test_a_chunked_body_is_sent(tmp_path: Path) -> None:
	"""Built here, and read by Python's own client."""
	# Not beside a module named `http`, which the client would import.
	schema = tmp_path / "sent.situ"
	shutil.copy(ROOT / "example" / "http" / "http.situ", schema)
	_situc(tmp_path, "python", schema)
	pieces = [b"situ", b"x" * 300, b"\r\n0\r\n"]
	body   = _python(tmp_path, f"""import sent_build
chunks = b""
for piece in {pieces!r}:
	size    = sent_build.build_chunk_line(out, len(piece), piece, b"\\r\\n")
	chunks += bytes(out[:size])
size    = sent_build.build_chunk_last(out, b"", b"")
chunks += bytes(out[:size])
put(out[:sent_build.build_chunked_body(out, chunks, b"")])
""")
	assert body.startswith(b"4\r\nsitu\r\n12C\r\n")

	class Socket:
		def makefile(self, *_args: object) -> io.BytesIO:
			return io.BytesIO(b"HTTP/1.1 200 OK\r\n"
			                  b"Transfer-Encoding: chunked\r\n\r\n" + body)

	response = http.client.HTTPResponse(Socket())	# type: ignore[arg-type]
	response.begin()
	assert response.read() == b"".join(pieces)
