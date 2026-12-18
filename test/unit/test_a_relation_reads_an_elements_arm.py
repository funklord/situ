"""A relation's rule reads a member of a run element's arm (26.1561), and
a rule inside a rule (26.1562).

`must any(x in r.exts.all: x.kind == 51 && x.body.share.id == h.wanted)`:
the group a reply's key-share extension names, which sits in an arm of the
extension the kind selects, against what the hello wanted -- the reply half
of a server choosing a group the client never offered (CVE-2026-25832). It
was declined, "`x.body.share.id` is not a number of `ext`". Read as a `when`
reads an arm (26.1548): the comparison is false where another arm is there.
Held by verdicts worked by hand, asked of the relate predicate in C, C++,
Rust and Python over the same bytes.

And the whole of it, three walks deep (26.1562): every key share a reply
names is a group some supported-groups extension of the hello offers, the
innermost run inside the middle element's arm and the outermost element's
arm read from inside it.
"""
from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT  = Path(__file__).resolve().parents[2]
SITUC = [sys.executable, str(ROOT / "bin" / "situc")]
CC    = shutil.which("gcc") or shutil.which("cc")
CXX   = shutil.which("g++") or shutil.which("c++")
RUSTC = shutil.which("rustc")

SCHEMA = """target buffer;
endian big;
struct group { u16 id; }
struct ext {
	u16 kind;
	u16 length;
	variant body[length] switch (kind) {
		case 51: group share;
		default: u8 raw[remaining];
	}
}
struct ext_list { ext all[remaining]; }
struct hello { u16 wanted; }
struct reply { u8 n; u8 exts[n] [holds = ext_list]; }
relation offered(h: hello, r: reply) {
	must any(x in r.exts.all: x.kind == 51 && x.body.share.id == h.wanted);
}
"""

NESTED = """target buffer;
endian big;
struct group { u16 id; }
struct group_list { u16 n; group all[n]; }
struct ext {
	u16 kind;
	u16 length;
	variant body[length] switch (kind) {
		case 10: group_list groups;
		case 51: group share;
		default: u8 raw[remaining];
	}
}
struct ext_list { ext all[remaining]; }
struct hello { u8 n; u8 exts[n] [holds = ext_list]; }
struct reply { u8 n; u8 exts[n] [holds = ext_list]; }
relation offered(h: hello, r: reply) {
	must all(x in r.exts.all: x.kind != 51 || any(e in h.exts.all:
		e.kind == 10 && any(g in e.body.groups.all:
			g.id == x.body.share.id)));
}
"""
HELLO = [0x00, 0x17]


def _ext(kind: int, body: list[int]) -> list[int]:
	return [kind >> 8, kind & 0xFF, 0, len(body), *body]


def _reply(*exts: list[int]) -> list[int]:
	held = [byte for ext in exts for byte in ext]
	return [len(held), *held]


REPLIES = [
	_reply(_ext(51, [0x00, 0x17])),				# the group wanted
	_reply(_ext(51, [0x00, 0x1D])),				# another
	_reply(_ext(10, [0x00, 0x17])),				# another arm
	_reply(_ext(10, [0x00, 0x17]), _ext(51, [0x00, 0x17])),
	_reply(),						# none at all
]
#: Worked by hand: held, refused, refused (the right number, the wrong arm),
#: held, refused (`any` over nothing).
WANT = "1 0 0 1 0"


def _build(tmp_path: Path, target: str, text: str = SCHEMA) -> Path:
	schema = tmp_path / "r.situ"
	schema.write_text(text, encoding="ascii")
	out = tmp_path / target
	done = subprocess.run([*SITUC, "build", "--target", target, "--layer",
	                       "relate", str(schema), "--out", str(out)],
	                      capture_output=True, text=True, timeout=300)
	assert done.returncode == 0, done.stderr
	assert "no predicate" not in done.stderr, done.stderr
	return out


def _run(argv: list[str], cwd: Path) -> str:
	ran = subprocess.run(argv, cwd=cwd, capture_output=True, text=True,
	                     timeout=300)
	assert ran.returncode == 0, ran.stderr[-3000:]
	return ran.stdout.strip()


def _rows(open_: str, close: str) -> str:
	return ", ".join(open_ + ", ".join(map(str, reply)) + close
	                 for reply in REPLIES)


def _sizes() -> str:
	return ", ".join(str(len(reply)) for reply in REPLIES)


#: Spelled once, outside the probes: Python 3.11, the floor, takes no
#: string inside an f-string that reuses its quote.
HELLO_C   = ", ".join(map(str, HELLO))
ROWS_C    = _rows("{", "}")
ROWS_RUST = _rows("vec![", "]")

C_PROBE = f"""
#include <stdio.h>
#include "r_relate.h"
static const uint8_t h[] = {{{HELLO_C}}};
static const uint8_t y[][16] = {{{ROWS_C}}};
static const uint32_t n[] = {{{_sizes()}}};
int main(void)
{{
	for (int i = 0; i < {len(REPLIES)}; i++) {{
		situ_msg_t hm, ym;
		situ_view_t hv, yv;
		situ_msg_init(&hm, (uint8_t *)(uintptr_t)h, sizeof h);
		situ_msg_init(&ym, (uint8_t *)(uintptr_t)y[i], n[i]);
		if (situ_hello_view(&hm, 0u, &hv) != SITU_OK
		    || situ_reply_view(&ym, 0u, n[i], &yv) != SITU_OK) {{
			return 7;
		}}
		printf("%s%d", i ? " " : "", situ_rel_offered(hv, yv) == SITU_OK);
	}}
	printf("\\n");
	return 0;
}}
"""

CPP_PROBE = f"""
#include <cstdint>
#include <cstdio>
#include "r_relate.hpp"
static std::uint8_t h[] = {{{HELLO_C}}};
static std::uint8_t y[][16] = {{{ROWS_C}}};
static const std::uint32_t n[] = {{{_sizes()}}};
int main()
{{
	for (int i = 0; i < {len(REPLIES)}; i++) {{
		::situ::rt::message hm(h, sizeof h), ym(y[i], n[i]);
		::situ::hello hv;
		::situ::reply yv;
		if (::situ::hello::at(hm, 0, hv) != ::situ::rt::err::ok
		    || ::situ::reply::at(ym, 0, n[i], yv) != ::situ::rt::err::ok) {{
			return 7;
		}}
		std::printf("%s%d", i ? " " : "",
		            ::situ::rel_offered(hv, yv) == ::situ::rt::err::ok);
	}}
	std::printf("\\n");
	return 0;
}}
"""

RUST_PROBE = f"""pub mod situ_rt;
pub mod r;
pub mod r_relate;

fn main() {{
	let h: [u8; 2] = {HELLO};
	let replies: Vec<Vec<u8>> = vec![{ROWS_RUST}];
	let said: Vec<String> = replies.iter().map(|y| {{
		let hv = r::Hello::new(&h).expect("a hello");
		let yv = r::Reply::new(y).expect("a reply");
		u8::from(r_relate::rel_offered(&hv, &yv).is_ok()).to_string()
	}}).collect();
	println!("{{}}", said.join(" "));
}}
"""

PYTHON_PROBE = f"""
import r, r_relate
from situ_runtime import ConstraintError

def ask(y):
	hv = r.hello.at(r.Message(bytes({HELLO})), 0)
	yv = r.reply.at(r.Message(bytes(y)), 0, len(y))
	try:
		r_relate.rel_offered(hv, yv)
	except ConstraintError:
		return 0
	return 1

print(" ".join(str(ask(y)) for y in {REPLIES}))
"""


@pytest.mark.skipif(CC is None, reason="needs cc")
def test_c(tmp_path: Path) -> None:
	out = _build(tmp_path, "c")
	(out / "probe.c").write_text(C_PROBE, encoding="ascii")
	runtime = ROOT / "runtime" / "c"
	_run([CC or "cc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-Wconversion",
	      "-Wsign-conversion", f"-I{runtime}", "-I.", "probe.c", "r.c",
	      "r_relate.c", str(runtime / "situ.c"), "-o", "probe"], out)
	assert _run([str(out / "probe")], out) == WANT


@pytest.mark.skipif(CXX is None, reason="needs c++")
def test_cpp(tmp_path: Path) -> None:
	out = _build(tmp_path, "cpp")
	(out / "probe.cpp").write_text(CPP_PROBE, encoding="ascii")
	_run([CXX or "c++", "-std=c++17", "-Wall", "-Wextra", "-Werror",
	      "-Wconversion", "-Wsign-conversion", "-I.",
	      f"-I{ROOT / 'runtime' / 'cpp'}", f"-I{ROOT / 'runtime' / 'c'}",
	      "probe.cpp", str(ROOT / "runtime" / "c" / "situ.c"), "-o", "probe"],
	     out)
	assert _run([str(out / "probe")], out) == WANT


@pytest.mark.skipif(RUSTC is None, reason="needs rustc")
def test_rust(tmp_path: Path) -> None:
	out = _build(tmp_path, "rust")
	(out / "situ_rt.rs").write_text(
		(ROOT / "runtime" / "rust" / "situ_rt.rs").read_text(encoding="ascii")
		.replace("#![no_std]\n", ""), encoding="ascii")
	(out / "main.rs").write_text(RUST_PROBE, encoding="ascii")
	_run([RUSTC or "rustc", "--edition", "2021", "-D", "warnings", "main.rs",
	      "-o", "probe"], out)
	assert _run([str(out / "probe")], out) == WANT


def test_python(tmp_path: Path) -> None:
	out = _build(tmp_path, "python")
	shutil.copy(ROOT / "runtime" / "python" / "situ_runtime.py", out)
	(out / "probe.py").write_text(PYTHON_PROBE, encoding="ascii")
	assert _run([sys.executable, "probe.py"], out) == WANT


#: A hello offering groups 0x17 and 0x1d, and one offering none.
OFFERS = _reply(_ext(10, [0, 2, 0x00, 0x17, 0x00, 0x1D]))
NO_OFFER = _reply(_ext(43, [0x03, 0x04]))
PAIRS = [
	(OFFERS, _reply(_ext(51, [0x00, 0x17]))),		# offered
	(OFFERS, _reply(_ext(51, [0x00, 0x18]))),		# not offered
	(OFFERS, _reply()),					# no key share at all
	(OFFERS, _reply(_ext(10, [0x00, 0x18]), _ext(51, [0x00, 0x1D]))),
	(OFFERS, _reply(_ext(51, [0x00, 0x17]), _ext(51, [0x00, 0x18]))),
	(NO_OFFER, _reply(_ext(51, [0x00, 0x17]))),
	(NO_OFFER, _reply()),
]
#: Worked by hand: `all` over the reply's key shares, each needing a hello
#: extension of kind 10 whose groups hold it; the 0x18 in the fourth reply
#: is a kind-10 extension's bytes, not a key share, and asks nothing.
NESTED_WANT = "1 0 1 1 0 0 1"


def _pairs(open_: str, close: str) -> tuple[str, str, str, str]:
	hellos = ", ".join(open_ + ", ".join(map(str, h)) + close for h, _ in PAIRS)
	replies = ", ".join(open_ + ", ".join(map(str, y)) + close
	                    for _, y in PAIRS)
	return (hellos, replies, ", ".join(str(len(h)) for h, _ in PAIRS),
	        ", ".join(str(len(y)) for _, y in PAIRS))


HS, YS, HN, YN = _pairs("{", "}")
NESTED_C = f"""
#include <stdio.h>
#include "r_relate.h"
static const uint8_t h[][16] = {{{HS}}};
static const uint8_t y[][16] = {{{YS}}};
static const uint32_t hn[] = {{{HN}}}, yn[] = {{{YN}}};
int main(void)
{{
	for (int i = 0; i < {len(PAIRS)}; i++) {{
		situ_msg_t hm, ym;
		situ_view_t hv, yv;
		situ_msg_init(&hm, (uint8_t *)(uintptr_t)h[i], hn[i]);
		situ_msg_init(&ym, (uint8_t *)(uintptr_t)y[i], yn[i]);
		if (situ_hello_view(&hm, 0u, hn[i], &hv) != SITU_OK
		    || situ_reply_view(&ym, 0u, yn[i], &yv) != SITU_OK) {{
			return 7;
		}}
		printf("%s%d", i ? " " : "", situ_rel_offered(hv, yv) == SITU_OK);
	}}
	printf("\\n");
	return 0;
}}
"""
NESTED_CPP = f"""
#include <cstdint>
#include <cstdio>
#include "r_relate.hpp"
static std::uint8_t h[][16] = {{{HS}}};
static std::uint8_t y[][16] = {{{YS}}};
static const std::uint32_t hn[] = {{{HN}}}, yn[] = {{{YN}}};
int main()
{{
	for (int i = 0; i < {len(PAIRS)}; i++) {{
		::situ::rt::message hm(h[i], hn[i]), ym(y[i], yn[i]);
		::situ::hello hv;
		::situ::reply yv;
		if (::situ::hello::at(hm, 0, hn[i], hv) != ::situ::rt::err::ok
		    || ::situ::reply::at(ym, 0, yn[i], yv) != ::situ::rt::err::ok) {{
			return 7;
		}}
		std::printf("%s%d", i ? " " : "",
		            ::situ::rel_offered(hv, yv) == ::situ::rt::err::ok);
	}}
	std::printf("\\n");
	return 0;
}}
"""
RS_H, RS_Y, _, _ = _pairs("vec![", "]")
NESTED_RUST = f"""pub mod situ_rt;
pub mod r;
pub mod r_relate;

fn main() {{
	let hellos: Vec<Vec<u8>> = vec![{RS_H}];
	let replies: Vec<Vec<u8>> = vec![{RS_Y}];
	let said: Vec<String> = hellos.iter().zip(replies.iter()).map(|(h, y)| {{
		let hv = r::Hello::new(h).expect("a hello");
		let yv = r::Reply::new(y).expect("a reply");
		u8::from(r_relate::rel_offered(&hv, &yv).is_ok()).to_string()
	}}).collect();
	println!("{{}}", said.join(" "));
}}
"""
NESTED_PYTHON = f"""
import r, r_relate
from situ_runtime import ConstraintError

def ask(h, y):
	hv = r.hello.at(r.Message(bytes(h)), 0, len(h))
	yv = r.reply.at(r.Message(bytes(y)), 0, len(y))
	try:
		r_relate.rel_offered(hv, yv)
	except ConstraintError:
		return 0
	return 1

print(" ".join(str(ask(h, y)) for h, y in {PAIRS}))
"""


@pytest.mark.skipif(CC is None, reason="needs cc")
def test_nested_c(tmp_path: Path) -> None:
	out = _build(tmp_path, "c", NESTED)
	(out / "probe.c").write_text(NESTED_C, encoding="ascii")
	runtime = ROOT / "runtime" / "c"
	_run([CC or "cc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-Wconversion",
	      "-Wsign-conversion", f"-I{runtime}", "-I.", "probe.c", "r.c",
	      "r_relate.c", str(runtime / "situ.c"), "-o", "probe"], out)
	assert _run([str(out / "probe")], out) == NESTED_WANT


@pytest.mark.skipif(CXX is None, reason="needs c++")
def test_nested_cpp(tmp_path: Path) -> None:
	out = _build(tmp_path, "cpp", NESTED)
	(out / "probe.cpp").write_text(NESTED_CPP, encoding="ascii")
	_run([CXX or "c++", "-std=c++17", "-Wall", "-Wextra", "-Werror",
	      "-Wconversion", "-Wsign-conversion", "-I.",
	      f"-I{ROOT / 'runtime' / 'cpp'}", f"-I{ROOT / 'runtime' / 'c'}",
	      "probe.cpp", str(ROOT / "runtime" / "c" / "situ.c"), "-o", "probe"],
	     out)
	assert _run([str(out / "probe")], out) == NESTED_WANT


@pytest.mark.skipif(RUSTC is None, reason="needs rustc")
def test_nested_rust(tmp_path: Path) -> None:
	out = _build(tmp_path, "rust", NESTED)
	(out / "situ_rt.rs").write_text(
		(ROOT / "runtime" / "rust" / "situ_rt.rs").read_text(encoding="ascii")
		.replace("#![no_std]\n", ""), encoding="ascii")
	(out / "main.rs").write_text(NESTED_RUST, encoding="ascii")
	_run([RUSTC or "rustc", "--edition", "2021", "-D", "warnings", "main.rs",
	      "-o", "probe"], out)
	assert _run([str(out / "probe")], out) == NESTED_WANT


def test_nested_python(tmp_path: Path) -> None:
	out = _build(tmp_path, "python", NESTED)
	shutil.copy(ROOT / "runtime" / "python" / "situ_runtime.py", out)
	(out / "probe.py").write_text(NESTED_PYTHON, encoding="ascii")
	assert _run([sys.executable, "probe.py"], out) == NESTED_WANT


def test_a_when_still_walks_one_run() -> None:
	"""Only a relation nests: a `when`'s rules are every reader's, in one
	pass, and a rule inside one is refused as it was."""
	from situc.diagnostics import SituError
	from situc.parser import parse_text
	with pytest.raises(SituError, match="inside another rule over a run"):
		parse_text(NESTED.split("relation")[0]
		           + "when any(x in reply.exts.all: any(e in hello.exts.all:"
		           " e.kind == x.kind)) refuse r \"b\";\n")
