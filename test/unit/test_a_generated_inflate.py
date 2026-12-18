"""situ decodes deflate, zlib and LZ4 blocks itself (26.1532).

Plan C's third step: an `lz77` kernel, so that a schema holding a
compressed region needs no decoder of the caller's. The judges are zlib and
liblz4, never situ: streams they wrote decode to what went in, and streams
broken after they were written are refused where they refuse and decoded
where they decode, to the same bytes. C, Rust and Python are asked the same
streams; C++ calls the C.
"""
from __future__ import annotations

import ctypes
import ctypes.util
import gzip
import importlib.util
import random
import shutil
import subprocess
import sys
import zlib
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from situc.diagnostics import SituError				# noqa: E402
from situc.layout import solve					# noqa: E402
from situc.parser import parse_text				# noqa: E402

CC    = shutil.which("gcc") or shutil.which("cc")
CXX   = shutil.which("g++") or shutil.which("clang++")
RUSTC = shutil.which("rustc")
LZ4   = ctypes.util.find_library("lz4")
CODES = ("deflate", "zlib", "lz4_block")
STRICT = ["-std=c11", "-Wall", "-Wextra", "-Werror", "-Wconversion",
          "-Wsign-conversion", "-Wcast-qual", "-Wshadow"]

SCHEMA = "target buffer;\nendian big;\n" + "".join(
	f"codec {one} {{ kernel = lz77(code = {one}); }}\nimpl {one} derived;\n"
	f"struct in_{one} {{ coded body({one}) [size = remaining, max = 9] "
	"{ u8 content[remaining]; } }\n" for one in CODES)

Case = tuple[str, bytes, int]


def _situc(where: Path, *words: str) -> None:
	done = subprocess.run([sys.executable, str(ROOT / "bin" / "situc"), *words,
	                       "--out", str(where)], capture_output=True, text=True,
	                      timeout=300)
	assert done.returncode == 0, done.stderr[-2000:]


def _module(path: Path) -> Any:
	sys.path.insert(0, str(ROOT / "runtime" / "python"))
	spec = importlib.util.spec_from_file_location(f"held_{path.stem}", path)
	assert spec is not None and spec.loader is not None
	module = importlib.util.module_from_spec(spec)
	spec.loader.exec_module(module)
	return module


def _text(draw: random.Random, size: int) -> bytes:
	"""Bytes that compress badly, well, and to overlapping copies."""
	kind = draw.randrange(4)
	if kind == 0:
		return draw.randbytes(size)
	if kind == 1:
		return (draw.randbytes(draw.randrange(1, 40)) * (size + 1))[:size]
	if kind == 2:
		return bytes(draw.choice(b"abc") for _ in range(size))
	words = [draw.randbytes(draw.randrange(1, 9)) for _ in range(30)]
	return b"".join(draw.choice(words) for _ in range(size))[:size]


def _packed(code: str, text: bytes, draw: random.Random) -> bytes:
	if code == "lz4_block":
		out = ctypes.create_string_buffer(len(text) * 2 + 64)
		size = ctypes.CDLL(LZ4).LZ4_compress_default(text, out, len(text),
		                                             len(out))
		return out.raw[:size]
	window = draw.randrange(9, 16)
	pack = zlib.compressobj(draw.randrange(10), zlib.DEFLATED,
	                        -window if code == "deflate" else window,
	                        draw.randrange(1, 10), draw.randrange(5))
	half = len(text) // 2
	out_ = pack.compress(text[:half])
	if draw.random() < .3:
		out_ += pack.flush(draw.choice((zlib.Z_SYNC_FLUSH, zlib.Z_FULL_FLUSH,
		                                zlib.Z_PARTIAL_FLUSH)))
	return out_ + pack.compress(text[half:]) + pack.flush()


def _judge(code: str, data: bytes, room: int) -> bytes | None:
	"""What zlib or liblz4 makes of it, filling `data` and within `room`."""
	if code == "lz4_block":
		# Its end rules are held to the room and not to the block, so it is
		# asked again with the room the block fills. An offset of zero it
		# copies from nowhere, and the format calls invalid.
		for _ in range(2):
			out = ctypes.create_string_buffer(max(room, 1))
			size = ctypes.CDLL(LZ4).LZ4_decompress_safe(data, out, len(data),
			                                            room)
			if size < 0:
				return None
			room = size
		return out.raw[:room]
	held = zlib.decompressobj(-15 if code == "deflate" else 15)
	try:
		got = held.decompress(data, room + 1)
	except zlib.error:
		return None
	return got if len(got) <= room and held.eof and not held.unused_data \
		else None


def _cases(codes: tuple[str, ...], many: int) -> list[Case]:
	draw = random.Random(1532)
	cases: list[Case] = []
	for at in range(many):
		code = codes[at % len(codes)]
		text = _text(draw, draw.choice((13, 50, 300, 1500)))
		whole = _packed(code, text, draw)
		cases += [(code, whole, len(text)), (code, whole, len(text) - 1)]
		for _ in range(6):
			broken = bytearray(whole)
			kind = draw.randrange(4)
			if kind == 0:
				del broken[draw.randrange(len(broken)):]
			elif kind == 1:
				broken += draw.randbytes(draw.randrange(1, 4))
			else:
				broken[draw.randrange(min(len(broken), 40))] \
					^= 1 << draw.randrange(8)
			cases.append((code, bytes(broken),
			              len(text) + draw.choice((0, 0, 200))))
	return cases


@pytest.fixture(scope="module")
def built(tmp_path_factory: pytest.TempPathFactory) -> Path:
	where = tmp_path_factory.mktemp("inflate")
	schema = where / "held.situ"
	schema.write_text(SCHEMA, encoding="ascii")
	for target in ("c", "cpp", "rust", "python"):
		_situc(where, "build", str(schema), "--target", target)
	for target in ("c", "rust", "python"):
		_situc(where, "gen-derived", str(schema), "--target", target)
	return where


def _said(got: bytes) -> str:
	return f"0 {len(got)} {zlib.crc32(got):08x}"


def _python(where: Path, cases: list[Case]) -> list[str]:
	module = _module(where / "held_derived.py")
	said = []
	for code, data, room in cases:
		try:
			said.append(_said(getattr(module, f"{code}_decode")(data, room)))
		except module.BoundsError:
			said.append("1")
		except module.ConstraintError:
			said.append("2")
	return said


def _c(where: Path, cases: list[Case]) -> list[str]:
	shared = where / "held.so"
	done = subprocess.run(
		[CC or "cc", *STRICT, "-O2", "-fPIC", "-shared",
		 f"-I{ROOT / 'runtime' / 'c'}", f"-I{where}",
		 str(where / "held_derived.c"), "-o", str(shared)],
		capture_output=True, text=True, timeout=300)
	assert done.returncode == 0, done.stderr[-3000:]
	library = ctypes.CDLL(str(shared))
	said = []
	for code, data, room in cases:
		out = ctypes.create_string_buffer(b"\xa5" * (room + 16), room + 16)
		size = ctypes.c_uint32(77)
		got = getattr(library, f"situ_{code}_decode")(
			data, len(data), out, room, ctypes.byref(size))
		assert out.raw[room:] == b"\xa5" * 16, "wrote past its room"
		said.append(_said(out.raw[:size.value]) if got == 0 else str(got))
		assert got == 0 or size.value == 0
	return said


RUST = """
#[allow(dead_code, clippy::all)]
mod situ_rt;
mod held_derived;

fn main() {
	let mut text = String::new();
	std::io::Read::read_to_string(&mut std::io::stdin(), &mut text).unwrap();
	for line in text.lines() {
		let words: Vec<&str> = line.split(' ').collect();
		let data: Vec<u8> = (0..words[2].len() / 2).map(|at|
			u8::from_str_radix(&words[2][at * 2..at * 2 + 2], 16).unwrap())
			.collect();
		let mut out = vec![0u8; words[1].parse().unwrap()];
		let got = match words[0] {
			"deflate" => held_derived::deflate_decode(&data, &mut out),
			"zlib" => held_derived::zlib_decode(&data, &mut out),
			_ => held_derived::lz4_block_decode(&data, &mut out),
		};
		match got {
			Ok(size) => {
				let hex: String = out[..size].iter()
					.map(|one| format!("{:02x}", one)).collect();
				println!("0 {}", hex);
			}
			Err(situ_rt::Error::Bounds) => println!("1"),
			Err(_) => println!("2"),
		}
	}
}
"""


def _rust(where: Path, cases: list[Case]) -> list[str]:
	(where / "situ_rt.rs").write_text(
		(ROOT / "runtime" / "rust" / "situ_rt.rs").read_text(encoding="ascii")
		.replace("#![no_std]\n", ""), encoding="ascii")
	(where / "main.rs").write_text(RUST, encoding="ascii")
	done = subprocess.run(
		[RUSTC or "rustc", "--edition", "2021", "-D", "warnings",
		 "-C", "overflow-checks=on", "main.rs", "-o", "rusty"],
		cwd=where, capture_output=True, text=True, timeout=600)
	assert done.returncode == 0, done.stderr[-3000:]
	ran = subprocess.run(
		[str(where / "rusty")], capture_output=True, text=True, timeout=300,
		input="".join(f"{code} {room} {data.hex()}\n"
		              for code, data, room in cases))
	assert ran.returncode == 0, ran.stderr[-2000:]
	return [_said(bytes.fromhex(line[2:])) if line.startswith("0") else line
	        for line in ran.stdout.splitlines()]


@pytest.mark.parametrize("language", ("c", "rust", "python"))
def test_it_decodes_and_refuses_as_the_reference_does(built: Path,
		language: str) -> None:
	need = {"c": CC, "rust": RUSTC, "python": "here"}[language]
	if need is None:
		pytest.skip(f"no compiler for {language}")
	codes = CODES if LZ4 else CODES[:2]
	cases = _cases(codes, 240)
	said = {"c": _c, "rust": _rust, "python": _python}[language](built, cases)
	assert len(said) == len(cases)
	decoded = 0
	for (code, data, room), got in zip(cases, said):
		want = _judge(code, data, room)
		if code == "lz4_block" and want is not None and got == "2":
			assert b"\0\0" in data, data.hex()	# an offset of zero
			continue
		assert (got == _said(want)) if want is not None \
			else not got.startswith("0"), (code, data.hex(), room, got)
		decoded += want is not None
	# Every stream as it was written, and some that survived a flipped bit.
	assert decoded > 240
	# One byte less room than a whole stream needs is BOUNDS by name.
	assert all(got == "1" for got in said[1::8])


@pytest.mark.skipif(CC is None, reason="no C compiler")
def test_blocks_of_nothing_cost_what_they_are_long(built: Path) -> None:
	"""Ten bits open and close a fixed block, and its tables are 2 KB: built
	for each, two megabytes of them are a billion steps. Built once."""
	bits = "".join("0" "10" "0000000" for _ in range(1_600_000)) + "1100000000"
	bits += "0" * (-len(bits) % 8)
	data = int(bits[::-1], 2).to_bytes(len(bits) // 8, "little")
	assert zlib.decompress(data, -15) == b""
	import time
	before = time.process_time()
	assert _c(built, [("deflate", data, 0)]) == ["0 0 00000000"]
	assert time.process_time() - before < 2.0


GZIP_C = r"""
#include "gzip.HEADER"
#include <stdio.h>
#include <string.h>
int main(int argc, char **argv)
{
	static uint8_t data[1 << 16], out[1 << 16];
	uint32_t len = 0u;
	FILE *file = fopen(argv[argc - 1], "rb");
	uint32_t have = (uint32_t)fread(data, 1, sizeof data, file);
	int err;

	fclose(file);
	BODY
	printf("%d", err);
	for (uint32_t at = 0u; err == 0 && at < len; at++) {
		printf("%s%02x", at == 0u ? " " : "", (unsigned)out[at]);
	}
	printf("\n");
	return 0;
}
"""
BODIES = {
	"c": """situ_msg_t msg;
	situ_view_t view;
	situ_msg_init(&msg, data, have);
	if (situ_member_view(&msg, 0u, have, &view) != SITU_OK
	    || situ_member_validate(view) != SITU_OK) { return 3; }
	err = (int)situ_member_deflated_decode(view, out, sizeof out, &len);""",
	"cpp": """::situ::rt::message msg(data, have);
	::situ::member view;
	if (::situ::member::at(msg, 0u, have, view) != ::situ::rt::err::ok
	    || view.validate() != ::situ::rt::err::ok) { return 3; }
	err = static_cast<int>(view.deflated_decode(out, sizeof out, len));""",
}


def _gzips() -> list[tuple[bytes, str]]:
	"""Members CPython's gzip wrote, then with the size stated one less and
	one more than they hold."""
	text = b"".join(b"situ reads gzip, line %d\n" % one for one in range(90))
	whole = gzip.compress(text)
	size = len(text)
	return [(whole, "0 " + text.hex()), (gzip.compress(b""), "0"),
	        (whole[:-4] + (size - 1).to_bytes(4, "little"), "1"),
	        (whole[:-4] + (size + 1).to_bytes(4, "little"), "2")]


@pytest.mark.parametrize("language", ("c", "cpp", "python"))
def test_a_gzip_member_inflates_to_the_size_behind_it(tmp_path: Path,
		language: str) -> None:
	"""gzip states its size in its last four bytes, after the stream: the one
	place a size may read a field behind it, since `[size]` has already said
	where the stream ends."""
	schema = ROOT / "example" / "gzip" / "gzip.situ"
	_situc(tmp_path, "build", str(schema), "--target", language)
	if language == "python":
		module = _module(tmp_path / "gzip.py")
		for data, want in _gzips():
			view = module.member.at(module.Message(bytearray(data)), 0,
			                        len(data))
			view.validate()
			for given in ((), (lambda held, room: zlib.decompressobj(-15)
			                   .decompress(held, room),)):
				try:
					said = f"0 {view.deflated_decode(*given).hex()}".strip()
				except module.BoundsError:
					said = "1"
				except module.ConstraintError:
					said = "2"
				assert said == want
		return
	if CC is None or CXX is None:
		pytest.skip("no C and C++ compiler")
	_situc(tmp_path, "build", str(schema), "--target", "c")
	_situc(tmp_path, "gen-derived", str(schema))
	source = GZIP_C.replace("HEADER", "h" if language == "c" else "hpp") \
		.replace("BODY", BODIES[language])
	(tmp_path / f"probe.{language}").write_text(source, encoding="ascii")
	held = [f"-I{ROOT / 'runtime' / 'c'}", f"-I{ROOT / 'runtime' / 'cpp'}",
	        f"-I{tmp_path}"]
	for command in (
			[CC, *STRICT, *held, "-c", "gzip_derived.c", "-o", "derived.o"],
			[CC, *STRICT, *held, "-c", "gzip.c", "-o", "gzip.o"],
			[CC, *STRICT, *held, "-c", str(ROOT / "runtime/c/situ.c"), "-o",
			 "situ.o"],
			[CC if language == "c" else CXX, *held, f"probe.{language}",
			 "derived.o", "gzip.o", "situ.o", "-o", "probe"]):
		done = subprocess.run(command, cwd=tmp_path, capture_output=True,
		                      text=True, timeout=300)
		assert done.returncode == 0, done.stderr[-3000:]
	for data, want in _gzips():
		(tmp_path / "member").write_bytes(data)
		ran = subprocess.run([str(tmp_path / "probe"),
		                      str(tmp_path / "member")], capture_output=True,
		                     text=True, timeout=60)
		assert (ran.returncode, ran.stdout.strip()) == (0, want)


@pytest.mark.skipif(RUSTC is None, reason="no rustc")
def test_the_whole_rust_module_compiles_without_warnings(built: Path) -> None:
	(built / "situ_rt.rs").write_text(
		(ROOT / "runtime" / "rust" / "situ_rt.rs").read_text(encoding="ascii")
		.replace("#![no_std]\n", ""), encoding="ascii")
	(built / "whole.rs").write_text("""
#[allow(dead_code, clippy::all)]
mod situ_rt;
mod held;
fn main() {
	let wire = [0x78, 0x9c, 0x4b, 0x4c, 0x4a, 0x06, 0x00, 0x02, 0x4d, 0x01, 0x27];
	let mut out = [0u8; 9];
	let view = held::InZlib::new(&wire).unwrap();
	assert_eq!(view.body_decode(&mut out).unwrap(), 3);
	assert_eq!(&out[..3], b"abc");
	assert!(view.body_decode(&mut out[..8]).is_err());
}
""", encoding="ascii")
	done = subprocess.run([RUSTC or "rustc", "--edition", "2021", "-D",
	                       "warnings", "whole.rs", "-o", "whole"], cwd=built,
	                      capture_output=True, text=True, timeout=600)
	assert done.returncode == 0, done.stderr[-3000:]
	subprocess.run([str(built / "whole")], check=True, timeout=60)


@pytest.mark.parametrize("text, reason", [
	("codec x { kernel = lz77(code = lzma); }\nstruct s { u8 a; }",
	 "names no LZ77 code this build decodes"),
	("codec x { kernel = lz77; }\nstruct s { u8 a; }",
	 "names no LZ77 code this build decodes"),
	("codec x { kernel = lz77(code = deflate); length_preserving; }\n"
	 "struct s { u8 a; }", "its kernel implies"),
	# Behind a region only where the region states its own bytes.
	("codec x { length_preserving; }\nstruct s { coded b(x) { u8 c[n]; } "
	 "u16 n; }", "`n` is not in scope here"),
	("codec x { kernel = lz77(code = zlib); }\nstruct s { coded b(x) "
	 "[size = n] { u8 c[4]; } u16 n; }", "`n` is not in scope here"),
])
def test_what_it_refuses(text: str, reason: str) -> None:
	with pytest.raises(SituError) as caught:
		solve(parse_text("target buffer;\nendian big;\n" + text))
	assert reason in caught.value.diagnostic.render()


def test_a_byte_after_a_zlib_stream_is_said_as_one(tmp_path: Path) -> None:
	"""A zlib stream with a byte appended was refused as "not what its
	Adler-32 says", the trailer read from the last four bytes, where raw
	deflate says "bytes after the stream" (a reader's report, 2026-12-18).
	The refusal was right; the reason is now that one, and a wrong checksum
	keeps its own."""
	schema = tmp_path / "z.situ"
	schema.write_text("target buffer;\nendian big;\n"
	                  "codec x { kernel = lz77(code = zlib); }\n"
	                  "impl x derived;\nstruct s { u8 a; }\n", encoding="ascii")
	subprocess.run([sys.executable, str(ROOT / "bin" / "situc"), "gen-derived",
	                "--target", "python", "--out", str(tmp_path), str(schema)],
	               check=True, capture_output=True, timeout=300)
	shutil.copy(ROOT / "runtime" / "python" / "situ_runtime.py", tmp_path)
	stream = zlib.compress(b"situ " * 20)
	probe = (
		"import z_derived\nfrom situ_runtime import ConstraintError\n"
		"def said(data):\n\ttry:\n\t\tz_derived.x_decode(data, 1000)\n"
		"\texcept ConstraintError as why:\n\t\treturn str(why)\n\treturn 'ok'\n"
		f"print(said({stream!r}))\n"
		f"print(said({stream + b'!'!r}))\n"
		f"print(said({stream[:-1] + bytes([stream[-1] ^ 1])!r}))\n")
	ran = subprocess.run([sys.executable, "-c", probe], cwd=tmp_path,
	                     capture_output=True, text=True, timeout=60, check=True)
	assert ran.stdout.splitlines() == [
		"ok", "x: bytes after the stream", "x: not what its Adler-32 says"]
