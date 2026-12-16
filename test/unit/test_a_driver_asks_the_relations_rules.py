"""A driver asks a matched reply the relation's rules (26.1518), and a key
is an identity (26.1517).

`must a.ack == s.seq + 1` reads one field of each message, and was taken
for a key part: the table held `seq` against `ack` and dropped the `+ 1`,
so the right reply was refused and the wrong one accepted, in all four
backends. It is a rule. And the driver, which holds the request's bytes
for the resend, asks the rules itself: a reply that matches the key and
breaks one is refused and the exchange stays open for the reply that keeps
it. Verdicts worked by hand, the same in C, C++, Rust and Python, beside
the relation asked over both messages' bytes in one call.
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
struct option { u8 kind; u8 size; u8 data[size]; }
struct syn { u16 id; u32 seq [min = 1]; u8 count; option offered[count]; }
struct synack { u16 id; u32 ack; u8 chosen; }
relation opens(s: syn, a: synack) [timeout_ms = 1000, retries = 2] {
	must a.id == s.id;
	must a.ack == s.seq + 1;
	must any(o in s.offered: o.kind == a.chosen);
}
"""

#: id 7, seq 9, options 3 (two bytes of data) and 5 (none).
SYN = [0, 7, 0, 0, 0, 9, 2, 3, 2, 1, 1, 5, 0]
#: The request sent inside an envelope of three bytes before it.
SENT = [0xEE, 0xEE, 0xEE, *SYN]
REPLIES = [
	[0, 7, 0, 0, 0, 9, 3],		# acknowledges the wrong number
	[0, 7, 0, 0, 0, 10, 4],		# chooses an option not offered
	[0, 8, 0, 0, 0, 10, 3],		# another exchange's id
	[0, 7, 0, 0, 0, 10, 5],		# the answer, the exchange still open
	[0, 7, 0, 0, 0, 10, 5],		# again: nothing is waiting for it
]
#: Through the driver, then over the bytes: there the last answers too,
#: since the pair is asked and no exchange is held. Then a syn whose seq 0
#: breaks its own `[min]`, refused before the pair is asked.
WANT = "00010 00011 0"


def _build(tmp_path: Path, target: str) -> Path:
	schema, out = tmp_path / "o.situ", tmp_path / target
	schema.write_text(SCHEMA, encoding="ascii")
	done = subprocess.run([*SITUC, "build", "--target", target, "--layer",
	                       "drive", str(schema), "--out", str(out)],
	                      capture_output=True, text=True, timeout=300)
	assert done.returncode == 0, done.stderr
	assert "no driver" not in done.stderr, done.stderr
	return out


def _run(argv: list[str], cwd: Path, env: dict[str, str] | None = None) -> str:
	ran = subprocess.run(argv, cwd=cwd, capture_output=True, text=True,
	                     timeout=300, env=env)
	assert ran.returncode == 0, ran.stderr[-3000:] + ran.stdout
	return ran.stdout.strip()


def _row(values: list[int]) -> str:
	return "{" + ", ".join(str(one) for one in values) + "}"


ROWS = ", ".join(_row(one) for one in REPLIES)
BAD  = [0, 7, 0, 0, 0, 0, 1, 5, 0]

C_PROBE = f"""
#include <stdio.h>
#include "o_drive.h"
static situ_err_t put(void *ctx, const uint8_t *data, uint32_t len)
{{
	(void)ctx; (void)data; (void)len;
	return SITU_OK;
}}
int main(void)
{{
	static uint8_t sent[] = {_row(SENT)}, bad[] = {_row(BAD)};
	static uint8_t elsewhere[] = {_row(SYN)};
	static uint8_t y[][7] = {{{ROWS}}};
	situ_drive_opens_slot_t slots[4];
	situ_conv_opens_slot_t keys[4];
	situ_drive_opens_t drive;
	situ_io_t io = {{0}};
	situ_msg_t m;
	situ_view_t s, a;
	uint32_t id = 0u;

	io.submit = put;
	situ_drive_opens_init(&drive, slots, keys, 4u, io, 1000u, 2u);
	situ_msg_init(&m, elsewhere, sizeof elsewhere);
	if (situ_syn_view(&m, 0u, sizeof elsewhere, &s) != SITU_OK) return 1;
	/* A request outside the bytes kept cannot be asked later. */
	if (situ_drive_opens_send(&drive, s, sent, sizeof sent, 1u, 0u)
	    != SITU_ERR_CONSTRAINT) return 2;
	situ_msg_init(&m, sent, sizeof sent);
	if (situ_syn_view(&m, 3u, {len(SYN)}u, &s) != SITU_OK) return 3;
	if (situ_drive_opens_send(&drive, s, sent, sizeof sent, 1u, 0u)
	    != SITU_OK) return 4;
	for (int i = 0; i < {len(REPLIES)}; i++) {{
		situ_msg_init(&m, y[i], 7u);
		if (situ_synack_view(&m, 0u, &a) != SITU_OK) return 5;
		printf("%d", situ_drive_opens_on_message(&drive, a, &id) == SITU_OK);
	}}
	printf(" ");
	for (int i = 0; i < {len(REPLIES)}; i++) {{
		printf("%d", situ_rel_opens_bytes(sent + 3, {len(SYN)}u, y[i], 7u) == SITU_OK);
	}}
	printf(" %d\\n", situ_rel_opens_bytes(bad, sizeof bad, y[3], 7u) == SITU_OK);
	return 0;
}}
"""


@pytest.mark.skipif(CC is None, reason="needs cc")
def test_c(tmp_path: Path) -> None:
	out, runtime = _build(tmp_path, "c"), ROOT / "runtime" / "c"
	(out / "probe.c").write_text(C_PROBE, encoding="ascii")
	_run([CC or "cc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-Wconversion",
	      "-Wsign-conversion", "-fsanitize=address,undefined",
	      "-fno-sanitize-recover", f"-I{runtime}", "-I.", "probe.c", "o.c",
	      "o_relate.c", str(runtime / "situ.c"), "-o", "probe"], out)
	assert _run([str(out / "probe")], out) == WANT


CPP_PROBE = f"""
#include <cstdio>
#include "o_drive.hpp"
struct sink : ::situ::io {{
	::situ::rt::err submit(const std::uint8_t *, std::uint32_t) noexcept override
	{{
		return ::situ::rt::err::ok;
	}}
}};
int main()
{{
	using ::situ::rt::err;
	static std::uint8_t sent[] = {_row(SENT)}, bad[] = {_row(BAD)};
	static std::uint8_t elsewhere[] = {_row(SYN)};
	static std::uint8_t y[][7] = {{{ROWS}}};
	::situ::opens_driver::slot slots[4];
	sink io;
	::situ::opens_driver drive(slots, 4u, io, 1000u, 2u);
	::situ::rt::message far(elsewhere, sizeof elsewhere), m(sent, sizeof sent);
	::situ::syn s;
	std::uint32_t id = 0u;
	if (::situ::syn::at(far, 0u, sizeof elsewhere, s) != err::ok) return 1;
	if (drive.send(s, sent, sizeof sent, 1u, 0u) != err::constraint) return 2;
	if (::situ::syn::at(m, 3u, {len(SYN)}u, s) != err::ok) return 3;
	if (drive.send(s, sent, sizeof sent, 1u, 0u) != err::ok) return 4;
	for (auto &row : y) {{
		::situ::rt::message r(row, 7u);
		::situ::synack a;
		if (::situ::synack::at(r, 0u, a) != err::ok) return 5;
		std::printf("%d", drive.on_message(a, id) == err::ok);
	}}
	std::printf(" ");
	for (auto &row : y) {{
		std::printf("%d", ::situ::rel_opens_bytes(sent + 3, {len(SYN)}u, row, 7u)
		            == err::ok);
	}}
	std::printf(" %d\\n", ::situ::rel_opens_bytes(bad, sizeof bad, y[3], 7u)
	            == err::ok);
	return 0;
}}
"""


@pytest.mark.skipif(CXX is None, reason="needs c++")
def test_cpp(tmp_path: Path) -> None:
	out = _build(tmp_path, "cpp")
	(out / "probe.cpp").write_text(CPP_PROBE, encoding="ascii")
	_run([CXX or "c++", "-std=c++17", "-Wall", "-Wextra", "-Werror",
	      "-Wconversion", "-Wsign-conversion", "-fsanitize=address,undefined",
	      "-fno-sanitize-recover", "-I.", f"-I{ROOT / 'runtime' / 'cpp'}",
	      f"-I{ROOT / 'runtime' / 'c'}", "probe.cpp",
	      str(ROOT / "runtime" / "c" / "situ.c"), "-o", "probe"], out)
	assert _run([str(out / "probe")], out) == WANT


RUST_PROBE = f"""pub mod situ_rt;
pub mod o;
pub mod o_relate;
pub mod o_converse;
pub mod o_drive;

struct Sink;
impl o_drive::Io for Sink {{
	fn submit(&mut self, _data: &[u8]) -> situ_rt::Result<()> {{ Ok(()) }}
}}

fn main() {{
	let sent: [u8; {len(SENT)}] = {SENT};
	let bad: [u8; {len(BAD)}] = {BAD};
	let replies: [[u8; 7]; {len(REPLIES)}] = {REPLIES};
	let mut slots = [o_drive::OpensSlot::default(); 4];
	let mut drive = o_drive::OpensDriver::new(&mut slots, Sink, 1000, 2);
	let s = o::Syn::new(&sent[3..]).expect("a syn");
	drive.send(&s, &sent, 1, 0).expect("sent");
	let mut said = String::new();
	for y in replies.iter() {{
		let a = o::Synack::new(y).expect("a synack");
		said += if drive.on_message(&a).is_ok() {{ "1" }} else {{ "0" }};
	}}
	said += " ";
	for y in replies.iter() {{
		said += if o_relate::rel_opens_bytes(&sent[3..], y).is_ok() {{ "1" }}
		        else {{ "0" }};
	}}
	println!("{{}} {{}}", said,
		u8::from(o_relate::rel_opens_bytes(&bad, &replies[3]).is_ok()));
}}
"""


@pytest.mark.skipif(RUSTC is None, reason="needs rustc")
def test_rust(tmp_path: Path) -> None:
	out = _build(tmp_path, "rust")
	(out / "situ_rt.rs").write_text(
		(ROOT / "runtime" / "rust" / "situ_rt.rs").read_text(encoding="ascii")
		.replace("#![no_std]\n", ""), encoding="ascii")
	(out / "main.rs").write_text(RUST_PROBE, encoding="ascii")
	_run([RUSTC or "rustc", "--edition", "2021", "-D", "warnings", "-A",
	      "dead_code", "main.rs", "-o", "probe"], out)
	assert _run([str(out / "probe")], out) == WANT


PYTHON_PROBE = f"""
import o, o_drive, o_relate
from situ_runtime import ConstraintError, SituError
sent = bytearray({SENT})
drive = o_drive.opens_driver(lambda data: None, 4)
drive.send(o.syn.at(o.Message(sent), 3, {len(SYN)}), bytes(sent), 1, 0)
sent[:] = bytes(len(sent))	# the driver kept its own
said = ""
for y in {REPLIES}:
	try:
		drive.on_message(o.synack.at(o.Message(bytearray(y)), 0))
		said += "1"
	except ConstraintError:
		said += "0"
assert not drive._asked, "an ended exchange's request is let go"
said += " "
for s, y in [*(({SYN}, y) for y in {REPLIES}), (None, None), ({BAD}, {REPLIES[3]})]:
	if s is None:
		said += " "
		continue
	try:
		o_relate.rel_opens_bytes(bytes(s), bytes(y))
		said += "1"
	except SituError:
		said += "0"
print(said)
"""


def test_python(tmp_path: Path) -> None:
	out = _build(tmp_path, "python")
	(out / "probe.py").write_text(PYTHON_PROBE, encoding="ascii")
	env = {**os.environ, "PYTHONPATH": f"{ROOT / 'runtime' / 'python'}"}
	assert _run([sys.executable, "probe.py"], out, env) == WANT
	# And as `--strict` reads it: `Message` came in by a star import, which
	# runs and is no export mypy knows of.
	pytest.importorskip("mypy")
	_run([sys.executable, "-m", "mypy", "--strict", "--cache-dir", os.devnull,
	      "o_drive.py", "o_relate.py"], out,
	     {**os.environ, "MYPYPATH": f"{ROOT / 'runtime' / 'python'}"})


def test_a_relation_of_equalities_alone_asks_nothing(tmp_path: Path) -> None:
	"""dns's relation is all key, which the match already held it to: its
	driver carries no request for rules and includes no predicate."""
	schema = ROOT / "example" / "dns" / "dns.situ"
	done = subprocess.run([*SITUC, "build", "--target", "c", "--layer", "drive",
	                       str(schema), "--out", str(tmp_path)],
	                      capture_output=True, text=True, timeout=300)
	assert done.returncode == 0, done.stderr
	text = (tmp_path / "dns_drive.h").read_text(encoding="ascii")
	assert "asked_at" not in text and "_relate.h" not in text


#: A reply matched only once its tag verified (26.1122): its key and one
#: rule are behind the gate, the other rule reads a clear field.
GATED = """target buffer;
endian big;
codec ae { tag_bytes = 4; length_preserving; seekable = linear;
	granularity = byte; authenticated; invertible; deterministic; }
struct ask { u16 id; u8 most; }
struct answer {
	u16 id;
	u8  hops;
	sealed inner (ae) { u16 ref; u8 count; }
	tag u8[4];
}
relation replies(q: ask, r: answer)
		[timeout_ms = 1000, retries = 2, after = inner] {
	must r.inner.ref == q.id;
	must r.inner.count <= q.most;
	must r.hops < q.most;
}
"""

ASK = [0, 7, 5]
ANSWERS = [
	[0, 1, 4, 0, 7, 6, 0, 0, 0, 0],		# sealed count past the most asked
	[0, 1, 5, 0, 7, 5, 0, 0, 0, 0],		# the clear hops past it
	[0, 1, 4, 0, 7, 5, 0, 0, 0, 0],		# the answer, the exchange open
	[0, 1, 4, 0, 7, 5, 0, 0, 0, 0],		# again: nothing waits for it
]
GATED_WANT = "0010"
GATED_ROWS = ", ".join(_row(one) for one in ANSWERS)


def _gated(tmp_path: Path, target: str) -> Path:
	schema, out = tmp_path / "g.situ", tmp_path / target
	schema.write_text(GATED, encoding="ascii")
	done = subprocess.run([*SITUC, "build", "--target", target, "--layer",
	                       "drive", str(schema), "--out", str(out)],
	                      capture_output=True, text=True, timeout=300)
	assert done.returncode == 0, done.stderr
	assert "no driver" not in done.stderr, done.stderr
	return out


@pytest.mark.skipif(CC is None, reason="needs cc")
def test_c_asks_a_gated_reply(tmp_path: Path) -> None:
	out, runtime = _gated(tmp_path, "c"), ROOT / "runtime" / "c"
	(out / "probe.c").write_text(f"""
#include <stdio.h>
#include "g_drive.h"
static situ_err_t put(void *ctx, const uint8_t *data, uint32_t len)
{{
	(void)ctx; (void)data; (void)len;
	return SITU_OK;
}}
int main(void)
{{
	static uint8_t sent[] = {_row(ASK)};
	static uint8_t y[][10] = {{{GATED_ROWS}}};
	situ_drive_replies_slot_t slots[2];
	situ_conv_replies_slot_t keys[2];
	situ_drive_replies_t drive;
	situ_io_t io = {{0}};
	situ_msg_t m;
	situ_view_t q, a;
	uint32_t id = 0u;

	io.submit = put;
	situ_drive_replies_init(&drive, slots, keys, 2u, io, 1000u, 2u);
	situ_msg_init(&m, sent, sizeof sent);
	if (situ_ask_view(&m, 0u, &q) != SITU_OK) return 1;
	if (situ_drive_replies_send(&drive, q, sent, sizeof sent, 1u, 0u)
	    != SITU_OK) return 2;
	for (int i = 0; i < {len(ANSWERS)}; i++) {{
		situ_answer_inner_t gate;
		situ_msg_init(&m, y[i], 10u);
		if (situ_answer_view(&m, 0u, &a) != SITU_OK) return 3;
		if (situ_answer_inner_open(a, 1, &gate) != SITU_OK) return 4;
		printf("%d", situ_drive_replies_on_message(&drive, gate, &id)
		       == SITU_OK);
	}}
	printf("\\n");
	return 0;
}}
""", encoding="ascii")
	_run([CC or "cc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-Wconversion",
	      "-Wsign-conversion", f"-I{runtime}", "-I.", "probe.c", "g.c",
	      "g_relate.c", str(runtime / "situ.c"), "-o", "probe"], out)
	assert _run([str(out / "probe")], out) == GATED_WANT


@pytest.mark.skipif(CXX is None, reason="needs c++")
def test_cpp_asks_a_gated_reply(tmp_path: Path) -> None:
	out = _gated(tmp_path, "cpp")
	(out / "probe.cpp").write_text(f"""
#include <cstdio>
#include "g_drive.hpp"
struct sink : ::situ::io {{
	::situ::rt::err submit(const std::uint8_t *, std::uint32_t) noexcept override
	{{
		return ::situ::rt::err::ok;
	}}
}};
int main()
{{
	using ::situ::rt::err;
	static std::uint8_t sent[] = {_row(ASK)};
	static std::uint8_t y[][10] = {{{GATED_ROWS}}};
	::situ::replies_driver::slot slots[2];
	sink io;
	::situ::replies_driver drive(slots, 2u, io, 1000u, 2u);
	::situ::rt::message m(sent, sizeof sent);
	::situ::ask q;
	if (::situ::ask::at(m, 0u, q) != err::ok) return 1;
	if (drive.send(q, sent, sizeof sent, 1u, 0u) != err::ok) return 2;
	for (auto &row : y) {{
		::situ::rt::message r(row, 10u);
		::situ::answer a;
		err said = err::stage;
		std::uint32_t id = 0u;
		if (::situ::answer::at(r, 0u, a) != err::ok) return 3;
		if (a.with_inner(true, [&](const auto &gate) {{
			said = drive.on_message(gate, id);
		}}) != err::ok) return 4;
		std::printf("%d", said == err::ok);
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
	assert _run([str(out / "probe")], out) == GATED_WANT


@pytest.mark.skipif(RUSTC is None, reason="needs rustc")
def test_rust_asks_a_gated_reply(tmp_path: Path) -> None:
	out = _gated(tmp_path, "rust")
	(out / "situ_rt.rs").write_text(
		(ROOT / "runtime" / "rust" / "situ_rt.rs").read_text(encoding="ascii")
		.replace("#![no_std]\n", ""), encoding="ascii")
	(out / "main.rs").write_text(f"""pub mod situ_rt;
pub mod g;
pub mod g_relate;
pub mod g_converse;
pub mod g_drive;

struct Sink;
impl g_drive::Io for Sink {{
	fn submit(&mut self, _data: &[u8]) -> situ_rt::Result<()> {{ Ok(()) }}
}}

fn main() {{
	let sent: [u8; 3] = {ASK};
	let replies: [[u8; 10]; {len(ANSWERS)}] = {ANSWERS};
	let mut slots = [g_drive::RepliesSlot::default(); 2];
	let mut drive = g_drive::RepliesDriver::new(&mut slots, Sink, 1000, 2);
	let q = g::Ask::new(&sent).expect("an ask");
	drive.send(&q, &sent, 1, 0).expect("sent");
	for y in replies.iter() {{
		let a = g::Answer::new(y).expect("an answer");
		let gate = a.open_inner(true).expect("verified");
		print!("{{}}", u8::from(drive.on_message(&gate).is_ok()));
	}}
	println!();
}}
""", encoding="ascii")
	_run([RUSTC or "rustc", "--edition", "2021", "-D", "warnings", "-A",
	      "dead_code", "main.rs", "-o", "probe"], out)
	assert _run([str(out / "probe")], out) == GATED_WANT


def test_python_asks_a_gated_reply(tmp_path: Path) -> None:
	out = _gated(tmp_path, "python")
	(out / "probe.py").write_text(f"""
import g, g_drive
from situ_runtime import ConstraintError
sent = bytes({ASK})
drive = g_drive.replies_driver(lambda data: None, 2)
drive.send(g.ask.at(g.Message(bytearray(sent)), 0), sent, 1, 0)
said = ""
for y in {ANSWERS}:
	gate = g.answer.at(g.Message(bytearray(y)), 0).open_inner(True)
	try:
		drive.on_message(gate)
		said += "1"
	except ConstraintError:
		said += "0"
print(said)
""", encoding="ascii")
	env = {**os.environ, "PYTHONPATH": f"{ROOT / 'runtime' / 'python'}"}
	assert _run([sys.executable, "probe.py"], out, env) == GATED_WANT
