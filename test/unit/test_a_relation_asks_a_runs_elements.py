"""A relation's rule over one message's run, asked against the other's
fields (26.1511, plan F of 26.1464).

`must any(g in h.groups: g.group == r.group && g.weight >= r.weight)` is
the shape of a server selecting a group the client never offered
(CVE-2026-25832): the reply is well formed alone and wrong only against
the hello. Held here by verdicts worked by hand, asked of the relate
predicate in C, C++, Rust and Python over the same bytes -- `any` false
over an empty run and `all` true -- and by the refusals: a struct rule
that is not `any` or `all`, elements that are not one size, and every
other consumer of a relation, which does not walk a run yet.
"""
from __future__ import annotations

import os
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
struct offer { u16 group; u8 weight; }
struct hello { u8 n; offer groups[n]; }
struct reply { u16 group; u8 weight; }
relation agreed(h: hello, r: reply) {
	must any(g in h.groups: g.group == r.group && g.weight >= r.weight);
}
relation bounded(h: hello, r: reply) {
	must all(g in h.groups: g.weight <= r.weight);
}
"""

HELLO   = [2, 0, 23, 5, 0, 29, 1]
REPLIES = [[0, 23, 5], [0, 29, 1], [0, 29, 2], [0, 24, 0], [0, 24, 9]]
# Worked by hand: `agreed` wants an offered group at least as heavy as the
# reply's weight; `bounded` wants every offer no heavier than it. Then the
# empty hello against the first reply: no element, so `any` fails and
# `all` holds.
WANT = "11 10 00 00 01 e01"


def _c_array(values: list[int]) -> str:
	return "{" + ", ".join(str(value) for value in values) + "}"


REPLY_ROWS = ", ".join(_c_array(reply) for reply in REPLIES)

C_PROBE = f"""
#include <stdio.h>
#include "r_relate.h"
static int ask(int which, const uint8_t *h, uint32_t hn, const uint8_t *y)
{{
	situ_msg_t hm, ym;
	situ_view_t hv, yv;
	situ_msg_init(&hm, (uint8_t *)(uintptr_t)h, hn);
	situ_msg_init(&ym, (uint8_t *)(uintptr_t)y, 3u);
	if (situ_hello_view(&hm, 0u, hn, &hv) != SITU_OK
	    || situ_reply_view(&ym, 0u, &yv) != SITU_OK) {{
		return 7;
	}}
	return (which ? situ_rel_bounded(hv, yv) : situ_rel_agreed(hv, yv))
	       == SITU_OK;
}}
int main(void)
{{
	static const uint8_t h[] = {_c_array(HELLO)}, e[] = {{0}};
	static const uint8_t y[][3] = {{{REPLY_ROWS}}};
	for (int i = 0; i < {len(REPLIES)}; i++) {{
		printf("%d%d ", ask(0, h, sizeof h, y[i]), ask(1, h, sizeof h, y[i]));
	}}
	printf("e%d%d\\n", ask(0, e, 1u, y[0]), ask(1, e, 1u, y[0]));
	return 0;
}}
"""

CPP_PROBE = f"""
#include <cstdint>
#include <cstdio>
#include "r_relate.hpp"
static int ask(int which, std::uint8_t *h, std::uint32_t hn, std::uint8_t *y)
{{
	::situ::rt::message hm(h, hn), ym(y, 3u);
	::situ::hello hv;
	::situ::reply yv;
	if (::situ::hello::at(hm, 0, hn, hv) != ::situ::rt::err::ok
	    || ::situ::reply::at(ym, 0, yv) != ::situ::rt::err::ok) {{
		return 7;
	}}
	return (which ? ::situ::rel_bounded(hv, yv) : ::situ::rel_agreed(hv, yv))
	       == ::situ::rt::err::ok;
}}
int main()
{{
	std::uint8_t h[] = {_c_array(HELLO)}, e[] = {{0}};
	std::uint8_t y[][3] = {{{REPLY_ROWS}}};
	for (int i = 0; i < {len(REPLIES)}; i++) {{
		std::printf("%d%d ", ask(0, h, sizeof h, y[i]), ask(1, h, sizeof h, y[i]));
	}}
	std::printf("e%d%d\\n", ask(0, e, 1u, y[0]), ask(1, e, 1u, y[0]));
	return 0;
}}
"""

RUST_PROBE = f"""pub mod situ_rt;
pub mod r;
pub mod r_relate;

fn ask(which: u8, h: &[u8], y: &[u8]) -> u8 {{
	let hv = r::Hello::new(h).expect("a hello");
	let yv = r::Reply::new(y).expect("a reply");
	let said = if which == 1 {{ r_relate::rel_bounded(&hv, &yv) }}
	           else {{ r_relate::rel_agreed(&hv, &yv) }};
	u8::from(said.is_ok())
}}

fn main() {{
	let h: [u8; {len(HELLO)}] = {HELLO};
	let e: [u8; 1] = [0];
	let replies: [[u8; 3]; {len(REPLIES)}] = {REPLIES};
	let mut out = String::new();
	for y in replies.iter() {{
		out += &format!("{{}}{{}} ", ask(0, &h, y), ask(1, &h, y));
	}}
	out += &format!("e{{}}{{}}", ask(0, &e, &replies[0]), ask(1, &e, &replies[0]));
	println!("{{}}", out);
}}
"""

PYTHON_PROBE = f"""
import r, r_relate
from situ_runtime import ConstraintError

def ask(which, h, y):
	hv = r.hello.at(r.Message(bytes(h)), 0, len(h))
	yv = r.reply.at(r.Message(bytes(y)), 0)
	try:
		(r_relate.rel_bounded if which else r_relate.rel_agreed)(hv, yv)
	except ConstraintError:
		return 0
	return 1

replies = {REPLIES}
said = " ".join(f"{{ask(0, {HELLO}, y)}}{{ask(1, {HELLO}, y)}}" for y in replies)
print(f"{{said}} e{{ask(0, [0], replies[0])}}{{ask(1, [0], replies[0])}}")
"""


#: The same offers, each led by a length and that many bytes of padding: so
#: the elements measure themselves, and the relation walks them with the
#: run's cursor rather than by index.
MEASURED = SCHEMA.replace("struct offer { u16 group; u8 weight; }",
                          "struct offer { u8 len; u8 pad[len]; u16 group; "
                          "u8 weight; }")
HELLO_MEASURED = [2, 1, 0xAA, 0, 23, 5, 0, 0, 29, 1]
SHAPES = ["one-size", "measured"]


def _shaped(text: str, shape: str) -> str:
	"""A probe asking the measured shape: the hello's bytes swapped."""
	if shape == "one-size":
		return text
	said = ", ".join(str(one) for one in HELLO)
	assert said in text
	return (text.replace(said, ", ".join(str(one) for one in HELLO_MEASURED))
	        .replace(f"[u8; {len(HELLO)}]", f"[u8; {len(HELLO_MEASURED)}]"))


def _build(tmp_path: Path, target: str, shape: str = "one-size") -> Path:
	schema = tmp_path / "r.situ"
	schema.write_text(SCHEMA if shape == "one-size" else MEASURED,
	                  encoding="ascii")
	out = tmp_path / target
	done = subprocess.run([*SITUC, "build", "--target", target, "--layer",
	                       "relate", str(schema), "--out", str(out)],
	                      capture_output=True, text=True, timeout=300)
	assert done.returncode == 0, done.stderr
	assert "no predicate" not in done.stderr, done.stderr
	return out


def _run(argv: list[str], cwd: Path, env: dict[str, str] | None = None) -> str:
	ran = subprocess.run(argv, cwd=cwd, capture_output=True, text=True,
	                     timeout=300, env=env)
	assert ran.returncode == 0, ran.stderr[-3000:]
	return ran.stdout.strip()


@pytest.mark.skipif(CC is None, reason="needs cc")
@pytest.mark.parametrize("shape", SHAPES)
def test_c(tmp_path: Path, shape: str) -> None:
	out = _build(tmp_path, "c", shape)
	(out / "probe.c").write_text(_shaped(C_PROBE, shape), encoding="ascii")
	runtime = ROOT / "runtime" / "c"
	_run([CC or "cc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-Wconversion",
	      "-Wsign-conversion", f"-I{runtime}", "-I.", "probe.c", "r.c",
	      "r_relate.c", str(runtime / "situ.c"), "-o", "probe"], out)
	assert _run([str(out / "probe")], out) == WANT


@pytest.mark.skipif(CXX is None, reason="needs c++")
@pytest.mark.parametrize("shape", SHAPES)
def test_cpp(tmp_path: Path, shape: str) -> None:
	out = _build(tmp_path, "cpp", shape)
	(out / "probe.cpp").write_text(_shaped(CPP_PROBE, shape), encoding="ascii")
	_run([CXX or "c++", "-std=c++17", "-Wall", "-Wextra", "-Werror",
	      "-Wconversion", "-Wsign-conversion", "-I.",
	      f"-I{ROOT / 'runtime' / 'cpp'}", f"-I{ROOT / 'runtime' / 'c'}",
	      "probe.cpp", str(ROOT / "runtime" / "c" / "situ.c"), "-o", "probe"],
	     out)
	assert _run([str(out / "probe")], out) == WANT


@pytest.mark.skipif(RUSTC is None, reason="needs rustc")
@pytest.mark.parametrize("shape", SHAPES)
def test_rust(tmp_path: Path, shape: str) -> None:
	out = _build(tmp_path, "rust", shape)
	(out / "situ_rt.rs").write_text(
		(ROOT / "runtime" / "rust" / "situ_rt.rs").read_text(encoding="ascii")
		.replace("#![no_std]\n", ""), encoding="ascii")
	(out / "main.rs").write_text(_shaped(RUST_PROBE, shape), encoding="ascii")
	_run([RUSTC or "rustc", "--edition", "2021", "-D", "warnings", "main.rs",
	      "-o", "probe"], out)
	assert _run([str(out / "probe")], out) == WANT


@pytest.mark.parametrize("shape", SHAPES)
def test_python(tmp_path: Path, shape: str) -> None:
	out = _build(tmp_path, "python", shape)
	(out / "probe.py").write_text(_shaped(PYTHON_PROBE, shape), encoding="ascii")
	env = {**os.environ, "PYTHONPATH": f"{ROOT / 'runtime' / 'python'}"}
	assert _run([sys.executable, "probe.py"], out, env) == WANT


def _said(tmp_path: Path, schema: str, *argv: str) -> str:
	path = tmp_path / "s.situ"
	path.write_text(schema, encoding="ascii")
	done = subprocess.run([*SITUC, *argv, str(path), "--out",
	                       str(tmp_path / "out")],
	                      capture_output=True, text=True, timeout=300)
	return done.stderr


def test_a_count_is_refused_by_name(tmp_path: Path) -> None:
	"""`count` is a number inside an expression, not the whole `must`: the
	planner takes a rule only as the whole constraint, and says so."""
	said = _said(tmp_path, SCHEMA.replace(
		"all(g in h.groups: g.weight <= r.weight)",
		"count(g in h.groups: g.group == r.group) == 1"),
		"build", "--target", "c", "--layer", "relate")
	assert "no predicate for relation `bounded`" in said, said


@pytest.mark.parametrize("target", ["c", "cpp", "rust", "python"])
def test_the_conversation_table_keys_beside_it(tmp_path: Path,
		target: str) -> None:
	"""The table matches a reply on the relation's equalities alone and
	the caller's predicate asks the rest, so a rule over a run is no part
	of the key and costs the table nothing: it is built, keyed on `id`."""
	schema = (SCHEMA
	          .replace("struct hello { u8 n;", "struct hello { u8 id; u8 n;")
	          .replace("struct reply { u16 group;",
	                   "struct reply { u8 id; u16 group;")
	          .replace("\tmust any(", "\tmust r.id == h.id;\n\tmust any("))
	said = _said(tmp_path, schema, "build", "--target", target, "--layer",
	             "drive")
	assert "no conversation table for `agreed`" not in said, said
	out = tmp_path / "out"
	converse = next(out.glob("s_converse.*"))
	assert converse.stat().st_size > 0
	if target == "c" and CC is not None:
		built = subprocess.run(
			[CC, "-std=c11", "-Wall", "-Wextra", "-Werror", "-fsyntax-only",
			 f"-I{ROOT / 'runtime' / 'c'}", f"-I{out}", "-x", "c",
			 str(converse)], capture_output=True, text=True, timeout=300)
		assert built.returncode == 0, built.stderr[-2000:]


def test_a_rule_reading_one_message_is_refused(tmp_path: Path) -> None:
	said = _said(tmp_path, SCHEMA.replace(
		"all(g in h.groups: g.weight <= r.weight)",
		"all(g in h.groups: g.weight <= h.n)"),
		"build", "--target", "c", "--layer", "relate")
	assert "reads one message" in said, said


HELD = """target buffer;
endian big;
struct suite { u16 id; }
struct suite_list { suite all[remaining]; }
struct hello { u16 suites_length; u8 suites[suites_length] [holds = suite_list]; }
struct reply { u16 cipher_suite; }
relation offered(h: hello, r: reply) {
	must any(s in h.suites.all: s.id == r.cipher_suite);
}
"""

#: Two suites offered, 0x1301 and 0x1302; a reply choosing each, and one
#: choosing 0x1303, which was not offered.
HELD_HELLO = [0, 4, 0x13, 0x01, 0x13, 0x02]
HELD_REPLIES = [[0x13, 0x01], [0x13, 0x02], [0x13, 0x03]]
HELD_WANT = "1 1 0"
HELD_ROWS = ", ".join(_c_array(reply) for reply in HELD_REPLIES)


def _held_build(tmp_path: Path, target: str) -> Path:
	schema = tmp_path / "t.situ"
	schema.write_text(HELD, encoding="ascii")
	out = tmp_path / target
	done = subprocess.run([*SITUC, "build", "--target", target, "--layer",
	                       "relate", str(schema), "--out", str(out)],
	                      capture_output=True, text=True, timeout=300)
	assert done.returncode == 0, done.stderr
	return out


@pytest.mark.skipif(CC is None, reason="needs cc")
def test_c_walks_a_run_inside_a_held_struct(tmp_path: Path) -> None:
	"""`h.suites.all`: the struct `suites` holds, viewed, then its run
	(26.1515) -- TLS's cipher suites, a byte run framing a list."""
	out = _held_build(tmp_path, "c")
	(out / "probe.c").write_text(f"""
#include <stdio.h>
#include "t_relate.h"
int main(void)
{{
	static const uint8_t h[] = {_c_array(HELD_HELLO)};
	static const uint8_t y[][2] = {{{HELD_ROWS}}};
	situ_msg_t hm, ym;
	situ_view_t hv, yv;
	situ_msg_init(&hm, (uint8_t *)(uintptr_t)h, sizeof h);
	if (situ_hello_view(&hm, 0u, sizeof h, &hv) != SITU_OK) return 1;
	for (int i = 0; i < {len(HELD_REPLIES)}; i++) {{
		situ_msg_init(&ym, (uint8_t *)(uintptr_t)y[i], 2u);
		if (situ_reply_view(&ym, 0u, &yv) != SITU_OK) return 2;
		printf("%s%d", i ? " " : "", situ_rel_offered(hv, yv) == SITU_OK);
	}}
	printf("\\n");
	return 0;
}}
""", encoding="ascii")
	runtime = ROOT / "runtime" / "c"
	_run([CC or "cc", "-std=c11", "-Wall", "-Wextra", "-Werror",
	      f"-I{runtime}", "-I.", "probe.c", "t.c", "t_relate.c",
	      str(runtime / "situ.c"), "-o", "probe"], out)
	assert _run([str(out / "probe")], out) == HELD_WANT


def test_python_walks_a_run_inside_a_held_struct(tmp_path: Path) -> None:
	out = _held_build(tmp_path, "python")
	(out / "probe.py").write_text(f"""
import t, t_relate
from situ_runtime import ConstraintError
h = t.hello.at(t.Message(bytes({HELD_HELLO})), 0, {len(HELD_HELLO)})
said = []
for y in {HELD_REPLIES}:
	try:
		t_relate.rel_offered(h, t.reply.at(t.Message(bytes(y)), 0))
		said.append("1")
	except ConstraintError:
		said.append("0")
print(" ".join(said))
""", encoding="ascii")
	env = {**os.environ, "PYTHONPATH": f"{ROOT / 'runtime' / 'python'}"}
	assert _run([sys.executable, "probe.py"], out, env) == HELD_WANT


@pytest.mark.skipif(RUSTC is None, reason="needs rustc")
def test_rust_walks_a_run_inside_a_held_struct(tmp_path: Path) -> None:
	out = _held_build(tmp_path, "rust")
	(out / "situ_rt.rs").write_text(
		(ROOT / "runtime" / "rust" / "situ_rt.rs").read_text(encoding="ascii")
		.replace("#![no_std]\n", ""), encoding="ascii")
	(out / "main.rs").write_text(f"""pub mod situ_rt;
pub mod t;
pub mod t_relate;

fn main() {{
	let h: [u8; {len(HELD_HELLO)}] = {HELD_HELLO};
	let hv = t::Hello::new(&h).expect("a hello");
	let replies: [[u8; 2]; {len(HELD_REPLIES)}] = {HELD_REPLIES};
	let said: Vec<String> = replies.iter().map(|y| {{
		let yv = t::Reply::new(y).expect("a reply");
		u8::from(t_relate::rel_offered(&hv, &yv).is_ok()).to_string()
	}}).collect();
	println!("{{}}", said.join(" "));
}}
""", encoding="ascii")
	_run([RUSTC or "rustc", "--edition", "2021", "-D", "warnings", "main.rs",
	      "-o", "probe"], out)
	assert _run([str(out / "probe")], out) == HELD_WANT


@pytest.mark.skipif(CXX is None, reason="needs c++")
def test_cpp_walks_a_run_inside_a_held_struct(tmp_path: Path) -> None:
	out = _held_build(tmp_path, "cpp")
	(out / "probe.cpp").write_text(f"""
#include <cstdint>
#include <cstdio>
#include "t_relate.hpp"
int main()
{{
	std::uint8_t h[] = {_c_array(HELD_HELLO)};
	std::uint8_t y[][2] = {{{HELD_ROWS}}};
	::situ::rt::message hm(h, sizeof h);
	::situ::hello hv;
	if (::situ::hello::at(hm, 0, sizeof h, hv) != ::situ::rt::err::ok) return 1;
	for (int i = 0; i < {len(HELD_REPLIES)}; i++) {{
		::situ::rt::message ym(y[i], 2u);
		::situ::reply yv;
		if (::situ::reply::at(ym, 0, yv) != ::situ::rt::err::ok) return 2;
		std::printf("%s%d", i ? " " : "",
			::situ::rel_offered(hv, yv) == ::situ::rt::err::ok);
	}}
	std::printf("\\n");
	return 0;
}}
""", encoding="ascii")
	_run([CXX or "c++", "-std=c++17", "-Wall", "-Wextra", "-Werror",
	      "-Wconversion", "-Wsign-conversion", "-I.",
	      f"-I{ROOT / 'runtime' / 'cpp'}", f"-I{ROOT / 'runtime' / 'c'}",
	      "probe.cpp", str(ROOT / "runtime" / "c" / "situ.c"), "-o", "probe"],
	     out)
	assert _run([str(out / "probe")], out) == HELD_WANT


#: tls.situ reaches `relate` with `chose_offered`, and no driver builds it:
#: `test_a_schema_above_view_is_compiled_at_its_reach` counts it compiled
#: here, by this name.
COMPILED_AT_REACH = ROOT / "example" / "tls" / "tls.situ"


@pytest.mark.parametrize("target", ["c", "cpp", "rust", "python"])
def test_tls_compiles_at_its_reach(tmp_path: Path, target: str) -> None:
	"""tls.situ built at its reach, `relate`, and compiled under the strict
	flags -- the upper rung no corpus sweep reaches (26.604)."""
	sys.path.insert(0, str(ROOT))
	from situc import layers, parser
	from situc.diagnostics import Source

	schema = parser.parse(Source(str(COMPILED_AT_REACH),
	                             COMPILED_AT_REACH.read_text(encoding="utf-8")))
	assert layers.reach(schema) == "relate"
	out = tmp_path / target
	done = subprocess.run([*SITUC, "build", "--target", target, "--layer",
	                       "relate", str(COMPILED_AT_REACH), "--out", str(out)],
	                      capture_output=True, text=True, timeout=300)
	assert done.returncode == 0, done.stderr
	assert "no predicate" not in done.stderr, done.stderr
	runtime = ROOT / "runtime"
	if target == "c":
		if CC is None:
			pytest.skip("needs cc")
		_run([CC, "-std=c11", "-Wall", "-Wextra", "-Werror", "-Wconversion",
		      "-Wsign-conversion", f"-I{runtime / 'c'}", "-I.", "-c",
		      "tls_relate.c", "-o", "tls_relate.o"], out)
	elif target == "cpp":
		if CXX is None:
			pytest.skip("needs c++")
		(out / "m.cpp").write_text('#include "tls_relate.hpp"\n'
		                           "int main() { return 0; }\n",
		                           encoding="ascii")
		_run([CXX, "-std=c++17", "-Wall", "-Wextra", "-Werror", "-Wconversion",
		      "-Wsign-conversion", "-I.", f"-I{runtime / 'cpp'}",
		      f"-I{runtime / 'c'}", "-fsyntax-only", "m.cpp"], out)
	elif target == "rust":
		if RUSTC is None:
			pytest.skip("needs rustc")
		(out / "situ_rt.rs").write_text(
			(runtime / "rust" / "situ_rt.rs").read_text(encoding="ascii")
			.replace("#![no_std]\n", ""), encoding="ascii")
		(out / "lib.rs").write_text("pub mod situ_rt;\npub mod tls;\n"
		                            "pub mod tls_relate;\n", encoding="ascii")
		_run([RUSTC, "--edition", "2021", "--crate-type", "lib", "-D",
		      "warnings", "lib.rs", "-o", "libtls.rlib"], out)
	else:
		env = {**os.environ, "PYTHONPATH": f"{runtime / 'python'}"}
		_run([sys.executable, "-c", "import tls_relate"], out, env)


#: The ServerHello `example/tls/tls.vectors` holds, out of its record and
#: handshake headers: it selects 0xc02b.
SERVER_RECORD = bytes.fromhex(
	"16030300410200003d0303ed8d1339f1813f95dd07651fcc76208415fe7cdab91035dd"
	"8c8073382b2ef9d800c02b000015ff01000100000b0004030001020023000000170000")


def _client_hello(suites: bytes) -> bytes:
	"""A ClientHello body offering `suites`, no session and no extensions."""
	return (b"\x03\x03" + bytes(32) + b"\x00" + len(suites).to_bytes(2, "big")
	        + suites + b"\x01\x00" + b"\x00\x00")


def test_tls_server_chose_a_suite_the_client_offered(tmp_path: Path) -> None:
	"""tls.situ's `chose_offered` over real ServerHello bytes: held when
	the ClientHello offered 0xc02b, refused when it offered only TLS 1.3
	suites -- each message well formed alone (26.1515). An odd suite
	length, half a suite, is refused by the ClientHello's own validate."""
	out = tmp_path / "py"
	done = subprocess.run([*SITUC, "build", "--target", "python", "--layer",
	                       "relate", str(ROOT / "example" / "tls" / "tls.situ"),
	                       "--out", str(out)], capture_output=True, text=True,
	                      timeout=300)
	assert done.returncode == 0, done.stderr
	server = SERVER_RECORD[9:]
	assert server[35:37] == b"\xc0\x2b"	# version, random, no session id
	offered = (bytes.fromhex("c02bc02f"), bytes.fromhex("13011302"))
	head = _client_hello(b"")[:35]
	odd = _client_hello(bytes.fromhex("c02b13"))
	(out / "probe.py").write_text(f"""
import tls, tls_relate
from situ_runtime import ConstraintError, SituError
reply = tls.server_hello.at(tls.Message({server!r}), 0, {len(server)})
reply.validate()
for suites in {offered!r}:
	body = {head!r} + len(suites).to_bytes(2, "big") \\
		+ suites + bytes([1, 0, 0, 0])
	hello = tls.client_hello.at(tls.Message(body), 0, len(body))
	hello.validate()
	try:
		tls_relate.rel_chose_offered(hello, reply)
		print("held")
	except ConstraintError:
		print("refused")
odd = {odd!r}
try:
	tls.client_hello.at(tls.Message(odd), 0, len(odd)).validate()
	print("odd accepted")
except SituError:
	print("odd refused")
""", encoding="ascii")
	env = {**os.environ, "PYTHONPATH": f"{ROOT / 'runtime' / 'python'}"}
	assert _run([sys.executable, "probe.py"], out, env).split("\n") == \
		["held", "refused", "odd refused"]
