"""A compressed name, copied out whole, is the name tshark reads (26.1482).

`follow`'s second deliverable: `name_labels_copy` writes a name's labels
across every pointer, the pointers left out -- the uncompressed wire form
-- into a caller's buffer of the follow's `total` bytes. Each name of the
real reply in dnsname.vectors, owners and the names inside CNAME and MX
data, is copied by C, C++, Rust and Python, and held to the names tshark
decodes from the same bytes sent over UDP.
"""
from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "test" / "unit"))

import pytest							# noqa: E402

import fourway							# noqa: E402
from test_a_dns_message_reads_as_tshark_reads_it import (dns, reply,	# noqa: E402,F401
                                                         view)

SCHEMA = ROOT / "example" / "dnsname" / "dnsname.situ"
RUNTIME = ROOT / "runtime"

C_PROBE = """#include <stdio.h>
#include <stdlib.h>
#include "unit.h"
static uint8_t buf[4096];
int main(int argc, char **argv)
{
	uint32_t n = 0;
	for (const char *s = argv[1]; s[0] && s[1]; s += 2) {
		unsigned v;
		sscanf(s, "%2x", &v);
		buf[n++] = (uint8_t)v;
	}
	situ_msg_t m;
	situ_msg_init(&m, buf, n);
	for (int i = 2; i < argc; i++) {
		uint32_t at = (uint32_t)atoi(argv[i]), len = 0;
		uint8_t out[255];
		situ_view_t v;
		if (situ_name_view(&m, at, n - at, &v) != SITU_OK
		    || situ_name_labels_copy(v, out, sizeof out, &len) != SITU_OK) {
			puts("refused");
			continue;
		}
		for (uint32_t k = 0; k < len; k++) printf("%02x", out[k]);
		puts("");
	}
	return 0;
}
"""

CPP_PROBE = """#include <cstdio>
#include <cstdlib>
#include "unit.hpp"
static std::uint8_t buf[4096];
int main(int argc, char **argv)
{
	std::uint32_t n = 0;
	for (const char *s = argv[1]; s[0] && s[1]; s += 2) {
		unsigned v;
		std::sscanf(s, "%2x", &v);
		buf[n++] = static_cast<std::uint8_t>(v);
	}
	::situ::rt::message m(buf, n);
	for (int i = 2; i < argc; i++) {
		const auto at = static_cast<std::uint32_t>(std::atoi(argv[i]));
		std::uint32_t len = 0;
		std::uint8_t out[255];
		::situ::name v{situ_view_t{}};
		if (::situ::name::at(m, at, n - at, v) != ::situ::rt::err::ok
		    || v.labels_copy(out, sizeof out, len) != ::situ::rt::err::ok) {
			std::puts("refused");
			continue;
		}
		for (std::uint32_t k = 0; k < len; k++) std::printf("%02x", out[k]);
		std::puts("");
	}
	return 0;
}
"""

RUST_PROBE = """mod situ_rt;
mod unit;
fn main() {
	let args: Vec<String> = std::env::args().collect();
	let hex = &args[1];
	let msg: Vec<u8> = (0..hex.len() / 2)
		.map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap())
		.collect();
	for one in &args[2..] {
		let at: usize = one.parse().unwrap();
		let mut out = [0u8; 255];
		match unit::Name::new(&msg[at..]).and_then(|v| v.labels_copy(&msg, &mut out)) {
			Ok(len) => println!("{}", out[..len].iter().map(|b| format!("{:02x}", b)).collect::<String>()),
			Err(_) => println!("refused"),
		}
	}
}
"""


def _dotted(wire: bytes) -> str:
	out, at = [], 0
	while wire[at]:
		out.append(wire[at + 1:at + 1 + wire[at]].decode("ascii"))
		at += 1 + wire[at]
	return ".".join(out)


def _offsets(dns_module: Any) -> list[int]:
	"""Where each name of the reply starts: the question's, each record's
	owner, and the names inside CNAME and MX data."""
	message = view(dns_module, reply())
	records = [message.answers(at) for at in range(message.answers_count)] \
		+ [message.authority(at) for at in range(message.authority_count)] \
		+ [message.additional(at) for at in range(message.additional_count)]
	found = [message.questions(0).qname._at]
	found += [record.owner._at for record in records]
	found.append(records[0].rdata_cname.data_view._at)
	found.append(records[3].rdata_mx.data_view.exchange._at)
	return found


def _tshark(tmp_path: Path, data: bytes) -> list[str]:
	"""The names tshark decodes, in the order `_offsets` lists them."""
	dump = tmp_path / "reply.hex"
	dump.write_text(f"0000 {data.hex(' ')}\n", encoding="ascii")
	capture = tmp_path / "reply.pcap"
	subprocess.run(["text2pcap", "-q", "-u", "53,53", str(dump), str(capture)],
	               check=True, capture_output=True)
	shown = subprocess.run(
		["tshark", "-r", str(capture), "-T", "fields", "-E", "separator=|",
		 "-E", "aggregator=,", "-e", "dns.qry.name", "-e", "dns.resp.name",
		 "-e", "dns.cname", "-e", "dns.mx.mail_exchange"],
		capture_output=True, text=True, timeout=120, check=True)
	query, owners, cname, mail = shown.stdout.strip().split("|")
	return [query, *owners.split(","), cname, mail]


@pytest.mark.skipif(not fourway.COMPLETE or shutil.which("tshark") is None
                    or shutil.which("text2pcap") is None,
                    reason="needs all four toolchains and tshark")
def test_every_name_is_copied_as_tshark_reads_it(tmp_path: Path,
		dns: object) -> None:
	data = bytes(reply())
	where = [str(one) for one in _offsets(dns)]
	want = _tshark(tmp_path, data)
	assert len(want) == len(where), (want, where)
	# A copy that only ever saw uncompressed names compared nothing.
	assert any(b"\xc0" in data[int(at):int(at) + 64] for at in where)

	from situc.cli import analyse
	from situc.codegen.c import generate as generate_c
	from situc.codegen.cpp import generate as generate_cpp
	from situc.codegen.rust import generate as generate_rs
	from situc.parser import parse
	source, resolved, _ = analyse(SCHEMA)
	parsed = parse(source)
	for name, text in generate_c(parsed, resolved, "unit").files().items():
		(tmp_path / name).write_text(text, encoding="ascii")
	(tmp_path / "unit.hpp").write_text(
		generate_cpp(parsed, resolved, "unit").header, encoding="ascii")
	(tmp_path / "unit.rs").write_text(
		generate_rs(parsed, resolved, "unit").module, encoding="ascii")
	(tmp_path / "situ_rt.rs").write_text(
		(RUNTIME / "rust" / "situ_rt.rs").read_text(encoding="ascii"),
		encoding="ascii")
	(tmp_path / "c.c").write_text(C_PROBE, encoding="ascii")
	(tmp_path / "cpp.cpp").write_text(CPP_PROBE, encoding="ascii")
	(tmp_path / "main.rs").write_text(RUST_PROBE, encoding="ascii")
	built = [
		[fourway.HOST_CC, "-std=c11", f"-I{RUNTIME / 'c'}", f"-I{tmp_path}",
		 str(tmp_path / "c.c"), str(tmp_path / "unit.c"),
		 str(RUNTIME / "c" / "situ.c"), "-o", str(tmp_path / "c")],
		[fourway.HOST_CC, "-std=c11", "-c", f"-I{RUNTIME / 'c'}",
		 str(RUNTIME / "c" / "situ.c"), "-o", str(tmp_path / "situ.o")],
		[fourway.HOST_CXX, "-std=c++17", f"-I{RUNTIME / 'c'}",
		 f"-I{RUNTIME / 'cpp'}", f"-I{tmp_path}", str(tmp_path / "cpp.cpp"),
		 str(tmp_path / "situ.o"), "-o", str(tmp_path / "cpp")],
		[fourway.RUSTC, "--edition", "2021", "-A", "warnings",
		 str(tmp_path / "main.rs"), "-o", str(tmp_path / "rs")],
	]
	for command in built:
		made = subprocess.run([str(one) for one in command],
		                      capture_output=True, text=True, cwd=tmp_path)
		assert made.returncode == 0, made.stderr[-2000:]

	said = {}
	for backend in ("c", "cpp", "rs"):
		ran = subprocess.run([str(tmp_path / backend), data.hex(), *where],
		                     capture_output=True, text=True, timeout=60,
		                     check=True)
		said[backend] = [_dotted(bytes.fromhex(line))
		                 for line in ran.stdout.split()]
	message = dns.Message(bytearray(data))			# type: ignore[attr-defined]
	said["python"] = [
		_dotted(dns.name.at(message, int(at),		# type: ignore[attr-defined]
		                    len(data) - int(at)).labels_copy())
		for at in where]
	for backend, names in said.items():
		assert names == want, (backend, names, want)
