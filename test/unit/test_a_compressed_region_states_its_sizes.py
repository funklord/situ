"""A compressed region states its sizes, and decoding is held to them
(26.1498).

Plan C's first step. A `coded` region over a codec whose output says
nothing of its input -- deflate, xz, zstd -- had no accessor at all: its
encoded extent was "the codec's to report", nothing after it could be
placed, and `--layer view` refused it as 0031's case E. `[size = n]` now
states the bytes it occupies on the wire, as ZIP's compressed size does,
and the interior's own extent is what decoding must give. The decode
wrapper hands the bound tier-1 decoder the caller's buffer with exactly
that much room -- so output beyond it is the decoder's refusal, the bomb
-- refuses output that stops short, the mismatch, and refuses a caller's
buffer smaller than the message says. Case C, not E.
"""
from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "test" / "unit"))

import fourway							# noqa: E402
from situc.diagnostics import SituError				# noqa: E402
from situc.layout import solve					# noqa: E402
from situc.parser import parse_text				# noqa: E402

CC    = shutil.which("gcc") or shutil.which("cc")
CXX   = shutil.which("g++") or shutil.which("clang++")
RUSTC = shutil.which("rustc")

SCHEMA = """target buffer;
endian big;
codec deflate {
	expansion = unbounded;
	granularity = stream;
	not seekable;
	invertible;
}
impl deflate extern "my_inflate";
struct blob {
	u16 n;
	u32 size;
	coded body(deflate) [size = n] {
		u8 content[size];
	}
	u8 trailer;
}
"""

#: The stand-in decoder copies its input and refuses output past its room,
#: as 13.2a's ABI asks. (message, caller's room) -> (code, length): a whole
#: decode; a stated size of 2 under three bytes of output, the bomb; a
#: stated size of 4 over three, the mismatch; a caller's buffer of 2.
CASES = [
	(bytes([0, 3, 0, 0, 0, 3]) + b"abc" + bytes([9]), 16, (0, 3)),
	(bytes([0, 3, 0, 0, 0, 2]) + b"abc" + bytes([9]), 16, (1, None)),
	(bytes([0, 3, 0, 0, 0, 4]) + b"abc" + bytes([9]), 16, (2, None)),
	(bytes([0, 3, 0, 0, 0, 3]) + b"abc" + bytes([9]), 2, (1, None)),
]

#: `[max]` where no field states the decoded size (26.1503): a PNG zTXt's
#: shape. The decoder is handed `[max]`, four, whatever the caller offers:
#: three bytes decode, four do, five are the bomb, and a caller's buffer of
#: three is short of the bound.
SCHEMA_MAX = SCHEMA.replace("coded body(deflate) [size = n] {\n\t\tu8 content[size];",
                            "coded body(deflate) [size = n, max = 4] {\n\t\tu8 content[remaining];")
CASES_MAX = [
	(bytes([0, 3, 0, 0, 0, 0]) + b"abc" + bytes([9]), 16, (0, 3)),
	(bytes([0, 4, 0, 0, 0, 0]) + b"abcd" + bytes([9]), 16, (0, 4)),
	(bytes([0, 5, 0, 0, 0, 0]) + b"abcde" + bytes([9]), 16, (1, None)),
	(bytes([0, 3, 0, 0, 0, 0]) + b"abc" + bytes([9]), 3, (1, None)),
]
#: An interior that is one struct (26.1509): what was decoded is validated
#: as the message is, so a decode whose first byte is not the pinned 7 is
#: a constraint, in every backend.
SCHEMA_CHECKED = SCHEMA_MAX.replace(
	"struct blob {",
	"struct inner { u8 tag [must_eq = 7]; u8 rest[remaining]; }\nstruct blob {"
).replace("u8 content[remaining];", "inner held;")
CASES_CHECKED = [
	(bytes([0, 3, 0, 0, 0, 0]) + b"\x07ab" + bytes([9]), 16, (0, 3)),
	(bytes([0, 3, 0, 0, 0, 0]) + b"\x08ab" + bytes([9]), 16, (2, None)),
	(bytes([0, 5, 0, 0, 0, 0]) + b"\x07abcd" + bytes([9]), 16, (1, None)),
]
FORMS = pytest.mark.parametrize("schema, vectors", [
	(SCHEMA, CASES), (SCHEMA_MAX, CASES_MAX), (SCHEMA_CHECKED, CASES_CHECKED)],
	ids=["stated", "max", "checked"])

C_DECODER = """
situ_err_t my_inflate_decode(const uint8_t *in, uint32_t in_len,
                             uint8_t *out, uint32_t out_cap, uint32_t *out_len)
{
	if (in_len > out_cap) { *out_len = 0; return SITU_ERR_BOUNDS; }
	memcpy(out, in, in_len); *out_len = in_len; return SITU_OK;
}
"""


def _cases_c(cases: list) -> str:  # type: ignore[type-arg]
	lines = []
	for raw, room, _ in cases:
		data = ", ".join(str(one) for one in raw)
		lines.append(f"\tone((const uint8_t[]){{{data}}}, {len(raw)}u, {room}u);")
	return "\n".join(lines)


def _expected(cases: list) -> list[str]:  # type: ignore[type-arg]
	return [f"{code} {length}" if length is not None else f"{code}"
	        for _, _, (code, length) in cases]


def _generate(target: str, out: Path, schema: str = SCHEMA) -> None:
	(out / "cz.situ").write_text(schema, encoding="ascii")
	done = subprocess.run(
		[sys.executable, "-m", "situc.cli", "build", str(out / "cz.situ"),
		 "--target", target, "--out", str(out)],
		cwd=ROOT, capture_output=True, text=True, timeout=300)
	assert done.returncode == 0, done.stderr[-2000:]


@pytest.mark.skipif(CC is None, reason="no C compiler")
@FORMS
def test_c_holds_decoding_to_the_stated_sizes(tmp_path: Path,
		schema: str, vectors: list) -> None:  # type: ignore[type-arg]
	_generate("c", tmp_path, schema)
	(tmp_path / "probe.c").write_text(
		"#include <stdio.h>\n#include <string.h>\n#include \"cz.h\"\n"
		+ C_DECODER + """
static void one(const uint8_t *m, uint32_t n, uint32_t cap)
{
	situ_msg_t msg; situ_view_t v; uint8_t out[16]; uint32_t len = 0;
	situ_msg_init(&msg, (uint8_t *)(uintptr_t)m, n);
	if (situ_blob_view(&msg, 0, n, &v) != SITU_OK) { printf("noview\\n"); return; }
	situ_err_t got = situ_blob_body_decode(v, out, cap, &len);
	if (got == SITU_OK) printf("%d %u\\n", (int)got, (unsigned)len);
	else printf("%d\\n", (int)got);
}
int main(void)
{
""" + _cases_c(vectors) + "\n\treturn 0;\n}\n", encoding="ascii")
	runtime = ROOT / "runtime" / "c"
	built = subprocess.run(
		[CC or "cc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-Wconversion",
		 "-Wsign-conversion", f"-I{runtime}", f"-I{tmp_path}", "probe.c",
		 "cz.c", str(runtime / "situ.c"), "-o", "probe"],
		cwd=tmp_path, capture_output=True, text=True, timeout=300)
	assert built.returncode == 0, built.stderr[-3000:]
	ran = subprocess.run([str(tmp_path / "probe")], capture_output=True,
	                     text=True, timeout=60)
	assert ran.stdout.split("\n")[:len(vectors)] == _expected(vectors), ran.stdout


@pytest.mark.skipif(CC is None or CXX is None, reason="no C and C++ compiler")
@FORMS
def test_cpp_holds_decoding_to_the_stated_sizes(tmp_path: Path,
		schema: str, vectors: list) -> None:  # type: ignore[type-arg]
	_generate("cpp", tmp_path, schema)
	cases = []
	for raw, room, _ in vectors:
		data = ", ".join(str(one) for one in raw)
		cases.append(f"\t{{ std::uint8_t m[] = {{{data}}}; one(m, {len(raw)}u,"
		             f" {room}u); }}")
	(tmp_path / "probe.cpp").write_text(
		"#include <cstdio>\n#include <cstring>\n#include \"cz.hpp\"\n"
		"extern \"C\" " + C_DECODER.replace("situ_err_t my", "situ_err_t my",
		                                    1) + """
static void one(std::uint8_t *m, std::uint32_t n, std::uint32_t cap)
{
	::situ::rt::message msg(m, n);
	::situ::blob view;
	if (::situ::blob::at(msg, 0u, n, view) != ::situ::rt::err::ok) {
		std::printf("noview\\n"); return;
	}
	std::uint8_t out[16]; std::uint32_t len = 0;
	const auto got = view.body_decode(out, cap, len);
	if (got == ::situ::rt::err::ok) std::printf("0 %u\\n", (unsigned)len);
	else std::printf("%d\\n", static_cast<int>(got));
}
int main()
{
""" + "\n".join(cases) + "\n\treturn 0;\n}\n", encoding="ascii")
	runtime = ROOT / "runtime"
	for command in (
			[CC or "cc", "-std=c11", "-c", f"-I{runtime / 'c'}",
			 str(runtime / "c" / "situ.c"), "-o", "situ.o"],
			[CXX or "c++", "-std=c++17", "-Wall", "-Wextra", "-Werror",
			 f"-I{runtime / 'c'}", f"-I{runtime / 'cpp'}", f"-I{tmp_path}",
			 "probe.cpp", "situ.o", "-o", "probe"]):
		done = subprocess.run(command, cwd=tmp_path, capture_output=True,
		                      text=True, timeout=600)
		assert done.returncode == 0, done.stderr[-3000:]
	ran = subprocess.run([str(tmp_path / "probe")], capture_output=True,
	                     text=True, timeout=60)
	assert ran.stdout.split("\n")[:len(vectors)] == _expected(vectors), ran.stdout


@pytest.mark.skipif(RUSTC is None, reason="no rustc")
@FORMS
def test_rust_holds_decoding_to_the_stated_sizes(tmp_path: Path,
		schema: str, vectors: list) -> None:  # type: ignore[type-arg]
	_generate("rust", tmp_path, schema)
	(tmp_path / "situ_rt.rs").write_text(
		(ROOT / "runtime" / "rust" / "situ_rt.rs").read_text(encoding="ascii")
		.replace("#![no_std]\n", ""), encoding="ascii")
	cases = []
	for raw, room, _ in vectors:
		data = ", ".join(str(one) for one in raw)
		cases.append(f"\tone(&[{data}], {room});")
	(tmp_path / "main.rs").write_text("""
mod situ_rt;
#[allow(dead_code, clippy::all)]
mod cz;

/// # Safety
/// The stand-in decoder 13.2a binds: pointers and lengths as given.
#[no_mangle]
pub unsafe extern "C" fn my_inflate_decode(input: *const u8, in_len: u32,
		out: *mut u8, out_cap: u32, out_len: *mut u32) -> u32 {
	if in_len > out_cap {
		*out_len = 0;
		return 1;
	}
	core::ptr::copy_nonoverlapping(input, out, in_len as usize);
	*out_len = in_len;
	0
}

fn one(m: &[u8], room: usize) {
	let view = match cz::Blob::new(m) {
		Ok(view) => view,
		Err(_) => { println!("noview"); return; }
	};
	let mut out = vec![0u8; room];
	match view.body_decode(&mut out) {
		Ok(len) => println!("0 {}", len),
		Err(situ_rt::Error::Bounds) => println!("1"),
		Err(situ_rt::Error::Constraint) => println!("2"),
		Err(other) => println!("{:?}", other),
	}
}

fn main() {
""" + "\n".join(cases) + "\n}\n", encoding="ascii")
	built = subprocess.run(
		[RUSTC or "rustc", "--edition", "2021", "-A", "dead_code",
		 "main.rs", "-o", "probe"],
		cwd=tmp_path, capture_output=True, text=True, timeout=600)
	assert built.returncode == 0, built.stderr[-3000:]
	ran = subprocess.run([str(tmp_path / "probe")], capture_output=True,
	                     text=True, timeout=60)
	assert ran.stdout.split("\n")[:len(vectors)] == _expected(vectors), ran.stdout


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs all four toolchains")
def test_four_backends_place_what_follows_it(tmp_path: Path) -> None:
	"""Nothing after such a region could be placed before; now the trailer
	is read where the stated size puts it, and a size past the frame is
	malformed, in all four."""
	schema = tmp_path / "cz.situ"
	schema.write_text(SCHEMA, encoding="ascii")
	command = fourway.build(tmp_path, schema)
	for raw, want in [(CASES[0][0], ("trailer 9", "validate 0")),
	                  (bytes([0, 9, 0, 0, 0, 3]) + b"abc",
	                   ("trailer 0", "validate 1"))]:
		for name, argv in command.items():
			said = fourway.answers(argv, raw, tmp_path).splitlines()
			got = tuple(line for line in said
			            if line.startswith(("trailer ", "validate "))
			            and "<-" not in line)
			assert got == want, (name, raw.hex(), got)


def test_size_is_refused_where_the_codec_already_says() -> None:
	text = SCHEMA.replace("expansion = unbounded;",
	                      "expansion = ratio_exact(2, 1);")
	with pytest.raises(SituError) as caught:
		solve(parse_text(text))
	assert "for a codec whose output says nothing of its input" \
		in caught.value.diagnostic.render()


def _codecs() -> list[str]:
	text = (ROOT / "std" / "codecs.situ").read_text(encoding="ascii")
	return [line.split()[1] for line in text.splitlines()
	        if line.startswith("codec ")]


@pytest.mark.skipif(CC is None, reason="no C compiler")
@pytest.mark.parametrize("codec", _codecs())
def test_a_region_a_parameter_sizes_compiles_in_c(tmp_path: Path,
		codec: str) -> None:
	"""A ZIP entry's data is sized by the central entry's sizes, handed in
	as arguments, and the C region accessors and decode spelled `(view)`
	alone: `arg_packed` undeclared, in every C compiler, since every view
	took its arguments (d4468227). Every codec std/ ships, with `[size]`
	where its expansion is unbounded and without it where it is not."""
	stated = " [size = m]" if codec in ("deflate", "lz4", "xz", "zstd") else ""
	schema = tmp_path / "pz.situ"
	schema.write_text(f"""target buffer;
import std "std/codecs.situ";
endian little;
impl {codec} extern "x_{codec}";
struct inner {{
	parameter u16 n [stream];
	parameter u16 m [stream];
	coded body({codec}){stated} {{
		u8 content[n];
	}}
	u8 after;
}}
struct outer {{
	u16 n;
	u16 m;
	inner(n = n, m = m) one;
}}
""", encoding="ascii")
	subprocess.run([sys.executable, str(ROOT / "bin" / "situc"), "build",
	                "--target", "c", str(schema), "--out", str(tmp_path)],
	               check=True, capture_output=True, timeout=300)
	runtime = ROOT / "runtime" / "c"
	built = subprocess.run(
		[CC or "cc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-Wconversion",
		 "-Wsign-conversion", f"-I{runtime}", f"-I{tmp_path}", "-c", "pz.c",
		 "-o", "pz.o"],
		cwd=tmp_path, capture_output=True, text=True, timeout=300)
	assert built.returncode == 0, built.stderr[-3000:]


def test_both_walkers_measure_the_region_by_its_stated_size(
		tmp_path: Path) -> None:
	"""The size reached the four backends and not the walkers: the packer
	gives a size program to fields, opaque runs and sized variants, and a
	region is none of them, so both walkers measured `body` as nothing --
	a wrong length rather than a declined one, and the trailer read from
	the region's first byte. Found when ZIP's entries reached the
	differential (26.1500)."""
	sys.path.insert(0, str(ROOT / "test" / "unit"))
	from test_walker_c import (COMPILER, c_answers, c_widths,	# noqa: E402
	                           python_answers, python_widths)
	from situc import pack as packer				# noqa: E402
	from situc.resolve import resolve				# noqa: E402
	parsed = parse_text(SCHEMA)
	blob, _ = packer.pack(parsed, resolve(parsed, solve(parsed)))
	message = CASES[0][0]
	widths = python_widths(blob, message)
	answers = python_answers(blob, message)
	# In bytes: n, size, body -- the three it states -- and the trailer.
	assert widths == ["2", "4", "3", "1"], widths
	assert answers == ["3", "3", "refused", "9"], answers
	if COMPILER is not None:
		assert c_widths(tmp_path, blob, message) == widths
		assert c_answers(tmp_path, blob, message) == answers


@pytest.mark.parametrize("change, said", [
	(("expansion = unbounded;", "expansion = ratio_exact(2, 1);"),
	 "`[max]` means nothing here"),
	(("max = 4]", "max = size]"),
	 "a region's `[max]` is a constant from 1 to 2^32 - 1"),
	(("max = 4]", "max = 0]"),
	 "a region's `[max]` is a constant from 1 to 2^32 - 1"),
])
def test_max_is_refused_where_it_cannot_bound(change: tuple[str, str],
		said: str) -> None:
	"""A bound on a codec whose output is already bounded says nothing; one
	read from the message is the attacker's to choose; a zero bounds
	nothing a caller could use (26.1503)."""
	text = SCHEMA_MAX.replace(*change)
	if "ratio_exact" in text:
		# No `[size]` either, whose own refusal would come first.
		text = text.replace("[size = n, max = 4]", "[max = 4]")
	assert text != SCHEMA_MAX
	with pytest.raises(SituError) as caught:
		solve(parse_text(text))
	assert said in caught.value.diagnostic.render()


@FORMS
def test_python_holds_decoding_to_the_stated_sizes(tmp_path: Path,
		schema: str, vectors: list) -> None:  # type: ignore[type-arg]
	"""Python takes the caller's decoder as a callable, `decoder(data,
	room)`, and holds it to C's contract: offered one byte past what the
	message allows, more is the bomb (BoundsError, C's 1) and less than an
	exact size the mismatch (ConstraintError, C's 2). The stand-in copies
	what it is given, at most `room` of it, as C's refuses past its room.
	A caller's buffer short of the size has no Python form: there is no
	buffer, so that case is not asked."""
	import importlib.util
	_generate("python", tmp_path, schema)
	sys.path.insert(0, str(ROOT / "runtime" / "python"))
	spec = importlib.util.spec_from_file_location("cz_python", tmp_path / "cz.py")
	assert spec is not None and spec.loader is not None
	module = importlib.util.module_from_spec(spec)
	spec.loader.exec_module(module)

	def copy(data: bytes, room: int) -> bytes:
		return data[:room]

	asked = 0
	for raw, room, (code, length) in vectors:
		if room < 16:
			continue
		view = module.blob.at(module.Message(bytearray(raw)), 0, len(raw))
		try:
			got = f"0 {len(view.body_decode(copy))}"
		except module.BoundsError:
			got = "1"
		except module.ConstraintError:
			got = "2"
		assert got == (f"{code} {length}" if length is not None else f"{code}")
		asked += 1
	assert asked >= 3
