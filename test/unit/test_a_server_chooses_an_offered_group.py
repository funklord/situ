"""TLS's `chose_offered_group`: a ServerHello's key share must be in a group
the ClientHello offered (CVE-2026-25832, Mbed TLS took one it had not).

Over the exchange OpenSSL's s_client and s_server had (tls.vectors,
`tls13_groups`): the pair as sent is held, and the same ServerHello naming
P-521, which the client did not offer, is refused, in Python and in C. The
rule is three walks deep (26.1562) and reads the server's key share through
an arm of its extension (26.1561).
"""
from __future__ import annotations

import importlib
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
TLS  = ROOT / "example" / "tls" / "tls.situ"
CC   = shutil.which("gcc") or shutil.which("cc")


def _vector(struct: str) -> bytes:
	text = TLS.with_suffix(".vectors").read_text(encoding="utf-8")
	found = re.search(rf"(?m)^{struct} tls13_groups ([0-9a-f]+)$", text)
	assert found is not None, struct
	return bytes.fromhex(found.group(1))


HELLO = _vector("client_hello")
REPLY = _vector("server_hello")


def _naming(group: int) -> bytes:
	"""The reply with its key share naming `group`."""
	reply = bytearray(REPLY)
	at = 35 + reply[34] + 3 + 2		# past random, session id, suite, method
	while at < len(reply):
		kind, size = int.from_bytes(reply[at:at + 2], "big"), \
			int.from_bytes(reply[at + 2:at + 4], "big")
		if kind == 51:
			reply[at + 4:at + 6] = group.to_bytes(2, "big")
			return bytes(reply)
		at += 4 + size
	raise AssertionError("no key share in the reply")


#: As sent (P-256, offered), P-521 (not), X25519 (offered, no key share
#: for it was sent, which the rule does not ask).
CASES = [(REPLY, "held"), (_naming(0x0019), "refused"),
         (_naming(0x001D), "held")]


def test_python(tmp_path: Path) -> None:
	subprocess.run([sys.executable, str(ROOT / "bin" / "situc"), "build",
	                "--layer", "relate", "--target", "python", "--out",
	                str(tmp_path), str(TLS)], check=True, capture_output=True,
	               timeout=300)
	shutil.copy(ROOT / "runtime" / "python" / "situ_runtime.py", tmp_path)
	sys.path.insert(0, str(tmp_path))
	try:
		for name in ("tls", "tls_relate", "situ_runtime"):
			sys.modules.pop(name, None)
		tls = importlib.import_module("tls")
		relate = importlib.import_module("tls_relate")
		runtime = importlib.import_module("situ_runtime")
		hello = tls.client_hello.at(runtime.Message(bytearray(HELLO)), 0,
		                            len(HELLO))
		hello.validate()
		for reply_bytes, want in CASES:
			reply = tls.server_hello.at(runtime.Message(bytearray(reply_bytes)),
			                            0, len(reply_bytes))
			reply.validate()
			try:
				relate.rel_chose_offered_group(hello, reply)
				said = "held"
			except runtime.ConstraintError:
				said = "refused"
			assert said == want, reply_bytes.hex()
	finally:
		sys.path.remove(str(tmp_path))
		for name in ("tls", "tls_relate", "situ_runtime"):
			sys.modules.pop(name, None)


def _c_array(data: bytes) -> str:
	return "{" + ", ".join(str(byte) for byte in data) + "}"


@pytest.mark.skipif(CC is None, reason="needs cc")
def test_c(tmp_path: Path) -> None:
	subprocess.run([sys.executable, str(ROOT / "bin" / "situc"), "build",
	                "--layer", "relate", "--target", "c", "--out",
	                str(tmp_path), str(TLS)], check=True, capture_output=True,
	               timeout=300)
	replies = ", ".join(_c_array(reply) for reply, _ in CASES)
	(tmp_path / "probe.c").write_text(f"""
#include <stdio.h>
#include "tls_relate.h"
static uint8_t h[] = {_c_array(HELLO)};
static uint8_t y[][{len(REPLY)}] = {{{replies}}};
int main(void)
{{
	situ_msg_t hm, ym;
	situ_view_t hv, yv;
	situ_msg_init(&hm, h, sizeof h);
	if (situ_client_hello_view(&hm, 0u, sizeof h, &hv) != SITU_OK) {{
		return 7;
	}}
	for (int i = 0; i < {len(CASES)}; i++) {{
		situ_msg_init(&ym, y[i], {len(REPLY)}u);
		if (situ_server_hello_view(&ym, 0u, {len(REPLY)}u, &yv) != SITU_OK) {{
			return 8;
		}}
		printf("%s%s", i ? " " : "",
		       situ_rel_chose_offered_group(hv, yv) == SITU_OK
		       ? "held" : "refused");
	}}
	printf("\\n");
	return 0;
}}
""", encoding="ascii")
	runtime = ROOT / "runtime" / "c"
	subprocess.run([CC or "cc", "-std=c11", "-Wall", "-Wextra", "-Werror",
	                f"-I{runtime}", "-I.", "probe.c", "tls.c", "tls_relate.c",
	                str(runtime / "situ.c"), "-o", "probe"], cwd=tmp_path,
	               check=True, capture_output=True, timeout=300)
	ran = subprocess.run([str(tmp_path / "probe")], cwd=tmp_path,
	                     capture_output=True, text=True, timeout=60,
	                     check=True)
	assert ran.stdout.split() == [want for _, want in CASES]


#: And the signature a TLS 1.2 server makes, against the algorithms the
#: client listed (`tls12_sigalgs`): ecdsa_secp256r1_sha256 as sent, held;
#: ecdsa_secp521r1_sha512, not listed, refused (CVE-2026-25834, 26.1565).
def _named(struct: str) -> bytes:
	text = TLS.with_suffix(".vectors").read_text(encoding="utf-8")
	found = re.search(rf"(?m)^{struct} tls12_sigalgs ([0-9a-f]+)$", text)
	assert found is not None, struct
	return bytes.fromhex(found.group(1))


def _signed(scheme: int) -> bytes:
	exchange = bytearray(_named("ecdhe_key_exchange"))
	at = 4 + exchange[3]		# past curve type, curve and the point
	exchange[at:at + 2] = scheme.to_bytes(2, "big")
	return bytes(exchange)


def test_python_signature(tmp_path: Path) -> None:
	subprocess.run([sys.executable, str(ROOT / "bin" / "situc"), "build",
	                "--layer", "relate", "--target", "python", "--out",
	                str(tmp_path), str(TLS)], check=True, capture_output=True,
	               timeout=300)
	shutil.copy(ROOT / "runtime" / "python" / "situ_runtime.py", tmp_path)
	sys.path.insert(0, str(tmp_path))
	try:
		for name in ("tls", "tls_relate", "situ_runtime"):
			sys.modules.pop(name, None)
		tls = importlib.import_module("tls")
		relate = importlib.import_module("tls_relate")
		runtime = importlib.import_module("situ_runtime")
		hello_bytes = _named("client_hello")
		hello = tls.client_hello.at(runtime.Message(bytearray(hello_bytes)),
		                            0, len(hello_bytes))
		hello.validate()
		said = []
		for scheme in (0x0403, 0x0603, 0x0401):
			signed = _signed(scheme)
			exchange = tls.ecdhe_key_exchange.at(
				runtime.Message(bytearray(signed)), 0, len(signed))
			exchange.validate()
			try:
				relate.rel_chose_offered_signature(hello, exchange)
				said.append("held")
			except runtime.ConstraintError:
				said.append("refused")
		assert said == ["held", "refused", "held"]
	finally:
		sys.path.remove(str(tmp_path))
		for name in ("tls", "tls_relate", "situ_runtime"):
			sys.modules.pop(name, None)
