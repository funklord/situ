"""PNG's inflated image data is held to its rows and filters (26.1507).

Plan C's second step without a new construct: the IDAT bodies, joined in
order and inflated by the caller, are `image_data(rows, stride)` -- a
filter byte that is one of five and `stride` bytes per row, filling the
inflated bytes exactly. The images are PngSuite's non-interlaced basic set
(as matplotlib ships it), never written by situ; CPython's zlib inflates
them and the generated C and Python validate the result. A filter byte of
5, a stream one byte short and one byte over are each refused by both.
"""
from __future__ import annotations

import importlib.util
import shutil
import struct
import subprocess
import sys
import zlib
from pathlib import Path

import pytest

ROOT   = Path(__file__).resolve().parents[2]
SCHEMA = ROOT / "example" / "png" / "png.situ"
SUITE  = Path("/usr/lib/python3/dist-packages/matplotlib/tests/baseline_images"
              "/pngsuite")
CC     = shutil.which("gcc") or shutil.which("cc")
IMAGES = sorted(SUITE.glob("basn*.png")) if SUITE.is_dir() else []
#: Samples per pixel, by IHDR's colour type, as PNG's IHDR table gives them.
CHANNELS = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}

PROBE = r"""
#include <stdio.h>
#include <stdlib.h>
#include "png.h"
int main(int argc, char **argv)
{
	static uint8_t data[1 << 20];
	situ_msg_t  msg;
	situ_image_data_view_t view;
	FILE       *file = fopen(argv[1], "rb");
	size_t      have;

	if (file == NULL || argc != 4) {
		return 2;
	}
	have = fread(data, 1, sizeof data, file);
	fclose(file);
	situ_msg_init(&msg, data, (uint32_t)have);
	if (situ_image_data_view(&msg, 0, (uint32_t)have,
		(uint32_t)strtoul(argv[2], NULL, 10),
		(uint32_t)strtoul(argv[3], NULL, 10), &view) != SITU_OK) {
		printf("view\n");
		return 0;
	}
	printf("%d\n", (int)situ_image_data_validate(view));
	return 0;
}
"""


def _decoded(path: Path) -> tuple[bytes, int, int]:
	"""The inflated image data, its rows and its stride."""
	data = path.read_bytes()
	at, idat, ihdr = 8, b"", b""
	while at + 8 <= len(data):
		length = struct.unpack(">I", data[at:at + 4])[0]
		kind   = data[at + 4:at + 8]
		body   = data[at + 8:at + 8 + length]
		if kind == b"IHDR":
			ihdr = body
		elif kind == b"IDAT":
			idat += body
		at += 12 + length
	width, height, depth, colour, _, _, interlace = struct.unpack(">IIBBBBB",
	                                                              ihdr)
	assert interlace == 0
	stride = (width * CHANNELS[colour] * depth + 7) // 8
	return zlib.decompress(idat), height, stride


@pytest.fixture(scope="module")
def probe(tmp_path_factory: pytest.TempPathFactory) -> Path:
	if CC is None:
		pytest.skip("no C compiler")
	where = tmp_path_factory.mktemp("png_rows")
	subprocess.run([sys.executable, str(ROOT / "bin" / "situc"), "build",
	                "--target", "c", str(SCHEMA), "--out", str(where)],
	               check=True, capture_output=True, timeout=300)
	(where / "probe.c").write_text(PROBE, encoding="ascii")
	runtime = ROOT / "runtime" / "c"
	built = subprocess.run(
		[CC or "cc", "-std=c11", "-Wall", "-Wextra", "-Werror", f"-I{runtime}",
		 f"-I{where}", "probe.c", "png.c", str(runtime / "situ.c"), "-o",
		 "probe"], cwd=where, capture_output=True, text=True, timeout=300)
	assert built.returncode == 0, built.stderr[-3000:]
	return where / "probe"


@pytest.fixture(scope="module")
def python(tmp_path_factory: pytest.TempPathFactory) -> object:
	where = tmp_path_factory.mktemp("png_rows_py")
	subprocess.run([sys.executable, str(ROOT / "bin" / "situc"), "build",
	                "--target", "python", str(SCHEMA), "--out", str(where)],
	               check=True, capture_output=True, timeout=300)
	sys.path.insert(0, str(ROOT / "runtime" / "python"))
	spec = importlib.util.spec_from_file_location("png_rows", where / "png.py")
	assert spec is not None and spec.loader is not None
	module = importlib.util.module_from_spec(spec)
	spec.loader.exec_module(module)
	return module


def _c(probe: Path, tmp_path: Path, data: bytes, rows: int,
		stride: int) -> str:
	(tmp_path / "rows").write_bytes(data)
	ran = subprocess.run([str(probe), str(tmp_path / "rows"), str(rows),
	                      str(stride)], capture_output=True, text=True,
	                     timeout=60)
	assert ran.returncode == 0, ran.stderr
	return ran.stdout.strip()


def _python(module: object, data: bytes, rows: int, stride: int) -> str:
	msg = module.Message(bytearray(data))			# type: ignore[attr-defined]
	try:
		view = module.image_data.at(msg, 0, len(data),	# type: ignore[attr-defined]
		                            arg_rows=rows, arg_stride=stride)
		view.validate()
	except Exception as refusal:				# noqa: BLE001
		return f"{type(refusal).__name__}: {refusal}"
	return "ok"


@pytest.mark.skipif(not IMAGES, reason="no PngSuite (matplotlib's tests)")
@pytest.mark.parametrize("image", IMAGES, ids=lambda one: one.stem if isinstance(one, Path) else "none")
def test_an_image_is_its_rows(image: Path, probe: Path, python: object,
		tmp_path: Path) -> None:
	data, rows, stride = _decoded(image)
	assert _c(probe, tmp_path, data, rows, stride) == "0"
	assert _python(python, data, rows, stride) == "ok"

	# A filter byte that is none of the five, in the last row: CONSTRAINT.
	bad = bytearray(data)
	bad[(rows - 1) * (stride + 1)] = 5
	assert _c(probe, tmp_path, bytes(bad), rows, stride) == "2"
	assert "scanline.filter is 5, not a filter_type" \
		in _python(python, bytes(bad), rows, stride)
	# One byte short of the header's rows, BOUNDS: the last row is not there.
	assert _c(probe, tmp_path, data[:-1], rows, stride) == "1"
	assert "the frame does not hold every declared element" \
		in _python(python, data[:-1], rows, stride)
	# One byte over, CONSTRAINT: `[fills_frame]` refuses a byte after.
	assert _c(probe, tmp_path, data + b"\0", rows, stride) == "2"
	assert "image_data_bytes_after" in _python(python, data + b"\0", rows,
	                                           stride)


def _idat(path: Path) -> bytes:
	"""The IDAT bodies, joined in order by hand."""
	data, at, joined = path.read_bytes(), 8, b""
	while at + 8 <= len(data):
		length = struct.unpack(">I", data[at:at + 4])[0]
		if data[at + 4:at + 8] == b"IDAT":
			joined += data[at + 8:at + 8 + length]
		at += 12 + length
	return joined


JOIN_C = r"""
#include <stdio.h>
#include <stdlib.h>
#include "png.h"
int main(int argc, char **argv)
{
	static uint8_t data[1 << 20], out[1 << 20];
	situ_msg_t  msg;
	situ_view_t view;
	uint32_t    len = 0, sum = 0;
	FILE       *file = fopen(argv[1], "rb");
	size_t      have;
	situ_err_t  err;

	if (file == NULL || argc != 3) {
		return 2;
	}
	have = fread(data, 1, sizeof data, file);
	fclose(file);
	situ_msg_init(&msg, data, (uint32_t)have);
	if (situ_png_file_view(&msg, 0, (uint32_t)have, &view) != SITU_OK) {
		printf("view\n");
		return 0;
	}
	err = situ_png_file_chunks_join(view, out,
		(uint32_t)strtoul(argv[2], NULL, 10), &len);
	for (uint32_t i = 0; i < len; i++) {
		sum = sum * 31u + out[i];
	}
	printf("%d %u %u\n", (int)err, len, sum);
	return 0;
}
"""


def _sum(data: bytes) -> int:
	total = 0
	for byte in data:
		total = (total * 31 + byte) & 0xFFFFFFFF
	return total


@pytest.fixture(scope="module")
def joiner(tmp_path_factory: pytest.TempPathFactory) -> Path:
	if CC is None:
		pytest.skip("no C compiler")
	where = tmp_path_factory.mktemp("png_join")
	subprocess.run([sys.executable, str(ROOT / "bin" / "situc"), "build",
	                "--target", "c", str(SCHEMA), "--out", str(where)],
	               check=True, capture_output=True, timeout=300)
	(where / "join.c").write_text(JOIN_C, encoding="ascii")
	runtime = ROOT / "runtime" / "c"
	built = subprocess.run(
		[CC or "cc", "-std=c11", "-Wall", "-Wextra", "-Werror", f"-I{runtime}",
		 f"-I{where}", "join.c", "png.c", str(runtime / "situ.c"), "-o",
		 "join"], cwd=where, capture_output=True, text=True, timeout=300)
	assert built.returncode == 0, built.stderr[-3000:]
	return where / "join"


@pytest.mark.skipif(not IMAGES, reason="no PngSuite (matplotlib's tests)")
@pytest.mark.parametrize("image", IMAGES, ids=lambda one: one.stem if isinstance(one, Path) else "none")
def test_the_join_is_the_idat_stream(image: Path, joiner: Path,
		python: object, probe: Path, tmp_path: Path) -> None:
	"""`join png_file.chunks ... take (body.data)` (26.1508): the IDAT
	bodies in order, which inflate to the image's rows -- the whole
	pipeline, join, inflate, `image_data` -- and a buffer one byte short
	is refused."""
	want = _idat(image)
	ran = subprocess.run([str(joiner), str(image), str(1 << 20)],
	                     capture_output=True, text=True, timeout=60)
	assert ran.stdout.split() == ["0", str(len(want)), str(_sum(want))]
	ran = subprocess.run([str(joiner), str(image), str(len(want) - 1)],
	                     capture_output=True, text=True, timeout=60)
	assert ran.stdout.split()[0] == "1"			# SITU_ERR_BOUNDS

	data = image.read_bytes()
	view = python.png_file.at(python.Message(bytearray(data)),	# type: ignore[attr-defined]
	                          0, len(data))
	joined = view.chunks_join()
	assert joined == want
	inflated, rows, stride = _decoded(image)
	assert zlib.decompress(joined) == inflated
	assert _c(probe, tmp_path, inflated, rows, stride) == "0"


CXX   = shutil.which("g++") or shutil.which("clang++")
RUSTC = shutil.which("rustc")


@pytest.mark.skipif(not IMAGES or CXX is None or RUSTC is None or CC is None,
                    reason="needs PngSuite, a C++ compiler and rustc")
def test_cpp_and_rust_join_the_same_stream(tmp_path: Path) -> None:
	"""C++'s and Rust's `chunks_join` give the bytes C's and Python's do:
	the IDAT bodies in order, and a buffer short of them is refused."""
	runtime = ROOT / "runtime"
	for target in ("cpp", "rust"):
		subprocess.run([sys.executable, str(ROOT / "bin" / "situc"), "build",
		                "--target", target, str(SCHEMA), "--out",
		                str(tmp_path / target)],
		               check=True, capture_output=True, timeout=300)
	(tmp_path / "cpp" / "join.cpp").write_text(r"""
#include <cstdio>
#include <cstdlib>
#include <vector>
#include "png.hpp"
int main(int argc, char **argv)
{
	std::FILE *file = std::fopen(argv[1], "rb");
	static std::uint8_t data[1 << 20], out[1 << 20];
	const std::size_t have = std::fread(data, 1, sizeof data, file);
	std::fclose(file);
	::situ::rt::message msg(data, static_cast<std::uint32_t>(have));
	::situ::png_file view;
	if (::situ::png_file::at(msg, 0u, static_cast<std::uint32_t>(have), view)
			!= ::situ::rt::err::ok) {
		std::printf("view\n");
		return 0;
	}
	std::uint32_t len = 0, sum = 0;
	const auto err = view.chunks_join(out,
		static_cast<std::uint32_t>(std::strtoul(argv[2], nullptr, 10)), len);
	for (std::uint32_t i = 0; i < len; i++) sum = sum * 31u + out[i];
	std::printf("%d %u %u\n", static_cast<int>(err), len, sum);
	(void)argc;
	return 0;
}
""", encoding="ascii")
	for command in (
			[CC or "cc", "-std=c11", "-c", f"-I{runtime / 'c'}",
			 str(runtime / "c" / "situ.c"), "-o", "situ.o"],
			[CXX or "c++", "-std=c++17", "-Wall", "-Wextra", "-Werror",
			 f"-I{runtime / 'c'}", f"-I{runtime / 'cpp'}", "join.cpp", "situ.o",
			 "-o", "join"]):
		done = subprocess.run(command, cwd=tmp_path / "cpp",
		                      capture_output=True, text=True, timeout=600)
		assert done.returncode == 0, done.stderr[-3000:]
	(tmp_path / "rust" / "situ_rt.rs").write_text(
		(runtime / "rust" / "situ_rt.rs").read_text(encoding="ascii")
		.replace("#![no_std]\n", ""), encoding="ascii")
	(tmp_path / "rust" / "main.rs").write_text("""
mod situ_rt;
#[allow(dead_code, clippy::all)]
mod png;
fn main() {
	let args: Vec<String> = std::env::args().collect();
	let data = std::fs::read(&args[1]).unwrap();
	let view = match png::PngFile::new(&data) { Ok(v) => v, Err(_) => { println!("view"); return; } };
	let mut out = vec![0u8; args[2].parse::<usize>().unwrap()];
	match view.chunks_join(&mut out) {
		Ok(len) => {
			let mut sum: u32 = 0;
			for b in &out[..len] { sum = sum.wrapping_mul(31).wrapping_add(*b as u32); }
			println!("0 {} {}", len, sum);
		}
		Err(situ_rt::Error::Bounds) => println!("1"),
		Err(other) => println!("{:?}", other),
	}
}
""", encoding="ascii")
	done = subprocess.run([RUSTC or "rustc", "--edition", "2021", "-A",
	                       "dead_code", "main.rs", "-o", "join"],
	                      cwd=tmp_path / "rust", capture_output=True, text=True,
	                      timeout=600)
	assert done.returncode == 0, done.stderr[-3000:]
	for image in IMAGES[::3]:
		want = _idat(image)
		for target in ("cpp", "rust"):
			run = [str(tmp_path / target / "join"), str(image)]
			whole = subprocess.run(run + [str(1 << 20)], capture_output=True,
			                       text=True, timeout=60).stdout.split()
			assert whole == ["0", str(len(want)), str(_sum(want))], \
				(target, image.name, whole)
			short = subprocess.run(run + [str(len(want) - 1)],
			                       capture_output=True, text=True,
			                       timeout=60).stdout.split()
			assert short[0] == "1", (target, image.name, short)


JOIN_BASE = """target buffer;
endian big;
enum k : u8 { a = 1, b = 2 }
struct rec { k kind; u8 n; u8 data[n]; }
struct file { u8 count; rec recs[count]; }
"""


@pytest.mark.parametrize("join, said", [
	("join file.recs when (kind == k.a) take (data);",
	 "a `join` states the most bytes it may join"),
	("join file.recs when (kind == k.a) take (data) [max = 8, hops = 1];",
	 "`hops` is not a `join` attribute"),
	("join file.recs when (kind == k.a) take (nothing) [max = 8];",
	 "the take reads `nothing`, which is not a member of `rec`"),
	("join file.count when (kind == k.a) take (data) [max = 8];",
	 "a `join` names a run of structs"),
	("join file.recs when (kind == k.a) take (data) [max = 0];",
	 "a `join` states `[max = N]`, 1 to 2^32 - 1"),
])
def test_a_join_that_cannot_be_made_is_refused(join: str, said: str) -> None:
	"""Each by its own reason (26.1508): no bound, a word it does not take,
	a member the element has not got, no run, a bound of nothing."""
	sys.path.insert(0, str(ROOT))
	from situc.diagnostics import SituError
	from situc.parser import parse_text
	with pytest.raises(SituError) as caught:
		parse_text(JOIN_BASE + join + "\n")
	assert said in caught.value.diagnostic.render()


def test_a_join_that_can_be_made_parses() -> None:
	sys.path.insert(0, str(ROOT))
	from situc.parser import parse_text
	parse_text(JOIN_BASE
	           + "join file.recs when (kind == k.a) take (data) [max = 8];\n")


PIL_LISP = shutil.which("pil")


def _lisp_join(source: Path, tmp_path: Path, image: Path) -> str:
	"""What PicoLisp's `situ_png_file_chunks:join` answers for `image`:
	the joined bytes' length and `_sum`, or NIL."""
	subprocess.run([sys.executable, str(ROOT / "bin" / "situc"), "build",
	                "--target", "picolisp", str(source), "--out",
	                str(tmp_path / "pl")], check=True, capture_output=True,
	               timeout=300)
	driver = tmp_path / "join.l"
	driver.write_text(
		f'(load "{tmp_path / "pl" / f"{source.stem}.l"}")\n'
		f'(setq M (make (in "{image}" (while (rd 1) (link @)))))\n'
		"(let J (situ_png_file_chunks:join M 0)\n"
		"\t(if J\n"
		"\t\t(let S 0\n"
		"\t\t\t(for B J (setq S (& (+ (* S 31) B) 4294967295)))\n"
		"\t\t\t(prinl (length J) \" \" S) )\n"
		"\t\t(prinl \"NIL\") ) )\n(bye)\n", encoding="ascii")
	ran = subprocess.run([PIL_LISP or "pil", str(driver)], capture_output=True,
	                     text=True, timeout=120)
	assert ran.returncode == 0, ran.stderr[-2000:]
	return ran.stdout.strip()


@pytest.mark.skipif(not IMAGES or PIL_LISP is None,
                    reason="needs PngSuite and PicoLisp")
def test_picolisp_joins_the_same_stream(tmp_path: Path) -> None:
	"""PicoLisp's join (26.1613) gives the IDAT bodies in order, as the four
	others do; and past its `[max]` it answers NIL, where they refuse.
	It could not reach a chunk's type, a byte-run enum, so it walked no
	chunk at all."""
	for image in IMAGES:
		want = _idat(image)
		assert _lisp_join(SCHEMA, tmp_path, image) \
			== f"{len(want)} {_sum(want)}", image
	# The same schema with a bound the first image's stream passes.
	image = IMAGES[0]
	small = tmp_path / "small" / "png.situ"
	small.parent.mkdir()
	text = SCHEMA.read_text(encoding="utf-8")
	assert text.count("[max = 268435456]") == 1
	small.write_text(text.replace("[max = 268435456]",
	                              f"[max = {len(_idat(image)) - 1}]"),
	                 encoding="utf-8")
	assert _lisp_join(small, tmp_path / "small", image) == "NIL"


def _dissector(source: Path, where: Path) -> Path:
	from situc.cli import analyse
	from situc.dissector import generate
	from situc.parser import parse
	text, resolved, _ = analyse(source)
	lua = where / "png.lua"
	lua.write_text(generate(parse(text), resolved, "png"), encoding="ascii")
	return lua


@pytest.mark.skipif(not IMAGES, reason="no PngSuite (matplotlib's tests)")
def test_the_dissector_shows_the_join(tmp_path: Path) -> None:
	"""The dissector shows the join as a data source of its own, the IDAT
	stream a reader of the capture would inflate (26.1620): every image's
	bodies in order, and nothing with `[max]` one byte short."""
	from test_dissector import LUA, _read_all
	if LUA is None:
		pytest.skip("no Lua interpreter")
	lua = _dissector(SCHEMA, tmp_path)
	for image in IMAGES:
		_, rows, _ = _read_all(lua, "png_file", image.read_bytes())
		joined = [value for field, _, _, value in rows
		          if field == "png_file.chunks.join"]
		assert joined == [_idat(image).hex()], image
	image = IMAGES[0]
	small = tmp_path / "small"
	small.mkdir()
	text = SCHEMA.read_text(encoding="utf-8").replace(
		"[max = 268435456]", f"[max = {len(_idat(image)) - 1}]")
	(small / "png.situ").write_text(text, encoding="utf-8")
	_, rows, _ = _read_all(_dissector(small / "png.situ", small), "png_file",
	                       image.read_bytes())
	assert not [row for row in rows if row[0] == "png_file.chunks.join"], rows


@pytest.mark.skipif(not IMAGES or shutil.which("tshark") is None
                    or shutil.which("text2pcap") is None,
                    reason="needs PngSuite, tshark and text2pcap")
def test_wireshark_shows_the_join(tmp_path: Path) -> None:
	"""In Wireshark, the PNG carried in UDP: ByteArray and its tvb are the
	real API's, which the harness only stands in for."""
	image = IMAGES[3]
	data  = image.read_bytes()
	script = tmp_path / "bound.lua"
	script.write_text(_dissector(SCHEMA, tmp_path).read_text(encoding="ascii")
	                  + 'DissectorTable.get("udp.port"):add(9999, png_file)\n',
	                  encoding="ascii")
	dump = tmp_path / "png.hex"
	dump.write_text("".join(f"{at:06x} {data[at:at + 16].hex(' ')}\n"
	                        for at in range(0, len(data), 16)),
	                encoding="ascii")
	capture = tmp_path / "png.pcap"
	subprocess.run(["text2pcap", "-q", "-u", "1000,9999", str(dump),
	                str(capture)], check=True, capture_output=True)
	shown = subprocess.run(["tshark", "-r", str(capture), "-X",
	                        f"lua_script:{script}", "-T", "fields", "-e",
	                        "situ.png_file.chunks.join"],
	                       capture_output=True, text=True, timeout=120)
	assert "Lua: Error" not in shown.stderr, shown.stderr
	said = shown.stdout.strip().splitlines()[-1].replace(":", "")
	assert said == _idat(image).hex()
