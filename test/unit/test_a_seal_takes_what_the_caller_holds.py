"""A seal is handed the nonce and key the caller holds (26.1512, plan G
of 26.1464).

`parameter u8 iv[12]; parameter u8 k[32] [secret]; sealed(aead, nonce =
iv, key = k)` -- material held outside the message -- had no builder and
no unseal ("not a member this struct writes before it"), so its sender
sealed by hand and could hand the primitive any width. Now both take the
two as arguments, at the widths the schema states, and pass them in
`situ_sealing_t` as `nonce`/`key` with their lengths.

The seal and the open are OpenSSL's AES-256-GCM keyed from `s->key`; what
the builder sealed is opened by Python's `cryptography` with the key and
IV this test holds, a second implementation. A wrong key is refused by
the unseal and the region zeroed; a NULL key is refused before the
primitive is called.
"""
from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
CC   = shutil.which("gcc") or shutil.which("cc")

try:
	from cryptography.hazmat.primitives.ciphers.aead import AESGCM
except ImportError:			# pragma: no cover - the host decides
	AESGCM = None			# type: ignore[assignment,misc]

SCHEMA = """target buffer;
endian big;
codec held_aead {
	tag_bytes = 16;
	nonce_bytes = 12;
	key_bytes = 32;
	length_preserving;
	seekable = linear;
	granularity = byte;
	authenticated;
	invertible;
	deterministic;
}
struct held_material {
	parameter u8  iv[12];
	parameter u8  k[32] [secret];
	u8            kind;
	sealed(held_aead, nonce = iv, key = k) {
		u8  body[kind];
	}
	tag u8[16];
}
"""

KEY  = bytes(range(0x20, 0x40))
IV   = bytes(range(0x50, 0x5C))
BODY = b"held outside"

PROBE = r"""
#include <stdio.h>
#include <string.h>
#include <openssl/evp.h>
#include "h_build.h"

static const uint8_t KEY[32] = {KEYBYTES}, IV[12] = {IVBYTES};
static const uint8_t body[] = {BODYBYTES};
static uint32_t seen_key_len, seen_nonce_len;
static int called;

static int gcm(const situ_sealing_t *s, int seal)
{
	EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
	int n = 0, ok;

	called++;
	seen_key_len = s->key_len;
	seen_nonce_len = s->nonce_len;
	ok = (seal ? EVP_EncryptInit_ex(c, EVP_aes_256_gcm(), NULL, NULL, NULL)
	           : EVP_DecryptInit_ex(c, EVP_aes_256_gcm(), NULL, NULL, NULL))
	     && s->key_len == 32u
	     && EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_SET_IVLEN, (int)s->nonce_len, NULL)
	     && (seal ? EVP_EncryptInit_ex(c, NULL, NULL, s->key, s->nonce)
	              : EVP_DecryptInit_ex(c, NULL, NULL, s->key, s->nonce))
	     && (seal ? EVP_EncryptUpdate(c, NULL, &n, s->aad, (int)s->aad_len)
	              : EVP_DecryptUpdate(c, NULL, &n, s->aad, (int)s->aad_len))
	     && (seal ? EVP_EncryptUpdate(c, s->text, &n, s->text, (int)s->text_len)
	              : EVP_DecryptUpdate(c, s->text, &n, s->text, (int)s->text_len));
	if (ok && seal) {
		ok = EVP_EncryptFinal_ex(c, s->text + n, &n)
		     && EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_GET_TAG, (int)s->tag_len, s->tag);
	} else if (ok) {
		ok = EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_SET_TAG, (int)s->tag_len, s->tag)
		     && EVP_DecryptFinal_ex(c, s->text + n, &n) > 0;
	}
	EVP_CIPHER_CTX_free(c);
	return ok ? 0 : -1;
}
static int seal(void *ctx, const situ_sealing_t *s) { (void)ctx; return gcm(s, 1); }
static int open_(void *ctx, const situ_sealing_t *s) { (void)ctx; return gcm(s, 0); }

static int unseal(uint8_t *buf, uint32_t len, const uint8_t *k)
{
	situ_msg_t msg;
	situ_view_t view;
	situ_held_material_sealed_t gate;
	situ_msg_init(&msg, buf, len);
	if (situ_held_material_view(&msg, 0u, len, &view) != SITU_OK) {
		return 99;
	}
	return (int)situ_held_material_sealed_unseal(view, open_, NULL, &gate, IV, k);
}

int main(void)
{
	uint8_t out[128], copy[128], wrong[32];
	uint32_t wrote = 0;
	situ_err_t err;

	err = situ_held_material_build(out, sizeof out, (uint8_t)sizeof body,
	                               body, (uint32_t)sizeof body, IV, KEY,
	                               seal, NULL, &wrote);
	printf("built %d %u %u %u\n", (int)err, wrote, seen_key_len, seen_nonce_len);
	for (uint32_t i = 0; i < wrote; i++) printf("%02x", out[i]);
	printf("\n");

	memcpy(copy, out, wrote);
	printf("unsealed %d ", unseal(copy, wrote, KEY));
	for (uint32_t i = 0; i < (uint32_t)sizeof body; i++) printf("%02x", copy[1 + i]);
	printf("\n");

	memcpy(copy, out, wrote);
	memcpy(wrong, KEY, sizeof wrong);
	wrong[0] ^= 1u;
	printf("wrong %d ", unseal(copy, wrote, wrong));
	for (uint32_t i = 0; i < (uint32_t)sizeof body; i++) printf("%02x", copy[1 + i]);
	printf("\n");

	called = 0;
	err = situ_held_material_build(out, sizeof out, (uint8_t)sizeof body,
	                               body, (uint32_t)sizeof body, IV, NULL,
	                               seal, NULL, &wrote);
	printf("null %d %d\n", (int)err, called);
	return 0;
}
"""


def _bytes(data: bytes) -> str:
	return ", ".join(f"0x{one:02x}" for one in data)


@pytest.mark.skipif(CC is None or AESGCM is None,
                    reason="needs cc, OpenSSL and cryptography")
def test_the_seal_gets_the_callers_key_and_nonce(tmp_path: Path) -> None:
	(tmp_path / "h.situ").write_text(SCHEMA, encoding="ascii")
	done = subprocess.run([sys.executable, str(ROOT / "bin" / "situc"),
	                       "build", "--target", "c", "--layer", "edit",
	                       str(tmp_path / "h.situ"), "--out", str(tmp_path)],
	                      capture_output=True, text=True, timeout=300)
	assert done.returncode == 0, done.stderr
	assert "no builder for `held_material`" not in done.stderr, done.stderr
	probe = (PROBE.replace("{KEYBYTES}", "{" + _bytes(KEY) + "}")
	         .replace("{IVBYTES}", "{" + _bytes(IV) + "}")
	         .replace("{BODYBYTES}", "{" + _bytes(BODY) + "}"))
	(tmp_path / "probe.c").write_text(probe, encoding="ascii")
	runtime = ROOT / "runtime" / "c"
	built = subprocess.run(
		[CC or "cc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-Wconversion",
		 "-Wsign-conversion", f"-I{runtime}", f"-I{tmp_path}", "probe.c", "h.c",
		 str(runtime / "situ.c"), "-lcrypto", "-o", "probe"],
		cwd=tmp_path, capture_output=True, text=True, timeout=300)
	assert built.returncode == 0, built.stderr[-3000:]
	said = subprocess.run([str(tmp_path / "probe")], capture_output=True,
	                      text=True, timeout=60).stdout.split("\n")

	# Built, and the seal was handed the schema's widths.
	size = 1 + len(BODY) + 16
	assert said[0] == f"built 0 {size} 32 12", said
	message = bytes.fromhex(said[1])
	# A second implementation opens it with the key and IV this test holds.
	# The tag here covers the region alone, so there is no additional data:
	# `kind` is outside what the tag authenticates.
	opened = AESGCM(KEY).decrypt(IV, message[1:], b"")
	assert opened == BODY
	# The generated unseal, with the right key, gives the plaintext back.
	assert said[2] == f"unsealed 0 {BODY.hex()}", said
	# With a wrong one: SITU_ERR_TAG, and the region zeroed.
	tag_error = 4
	assert said[3] == f"wrong {tag_error} {bytes(len(BODY)).hex()}", said
	# A NULL key never reaches the primitive.
	assert said[4] == f"null {tag_error} 0", said


def _generated(tmp_path: Path, target: str) -> Path:
	(tmp_path / "h.situ").write_text(SCHEMA, encoding="ascii")
	out = tmp_path / target
	done = subprocess.run([sys.executable, str(ROOT / "bin" / "situc"),
	                       "build", "--target", target, "--layer", "edit",
	                       str(tmp_path / "h.situ"), "--out", str(out)],
	                      capture_output=True, text=True, timeout=300)
	assert done.returncode == 0, done.stderr
	assert "no builder for `held_material`" not in done.stderr, done.stderr
	return out


CXX = shutil.which("g++") or shutil.which("c++")


@pytest.mark.skipif(CXX is None or AESGCM is None,
                    reason="needs c++, OpenSSL and cryptography")
def test_cpp(tmp_path: Path) -> None:
	"""C++'s builder and unseal over the same OpenSSL seal as C's."""
	out = _generated(tmp_path, "cpp")
	head = PROBE[:PROBE.index("static int unseal(")]
	probe = (head.replace('#include "h_build.h"', '#include "h_build.hpp"')
	         .replace("{KEYBYTES}", "{" + _bytes(KEY) + "}")
	         .replace("{IVBYTES}", "{" + _bytes(IV) + "}")
	         .replace("{BODYBYTES}", "{" + _bytes(BODY) + "}")) + r"""
static int unseal(uint8_t *buf, uint32_t len, const uint8_t *k)
{
	return (int)::situ_build::held_material_sealed_unseal(buf, len, open_, nullptr,
		IV, k, [](auto) { return ::situ::rt::err::ok; });
}
int main()
{
	uint8_t out[128], copy[128], wrong[32];
	uint32_t wrote = 0;
	::situ::rt::err err = ::situ_build::held_material(out, sizeof out,
		(uint8_t)sizeof body, body, (uint32_t)sizeof body, IV, KEY, seal,
		nullptr, wrote);
	printf("built %d %u %u %u\n", (int)err, wrote, seen_key_len, seen_nonce_len);
	for (uint32_t i = 0; i < wrote; i++) printf("%02x", out[i]);
	printf("\n");
	memcpy(copy, out, wrote);
	printf("unsealed %d\n", unseal(copy, wrote, KEY));
	memcpy(copy, out, wrote);
	memcpy(wrong, KEY, sizeof wrong);
	wrong[0] ^= 1u;
	int refused = unseal(copy, wrote, wrong);
	printf("wrong %d %d\n", refused, copy[1] | copy[2]);
	return 0;
}
"""
	(out / "probe.cpp").write_text(probe, encoding="ascii")
	built = subprocess.run(
		[CXX or "c++", "-std=c++17", "-Wall", "-Wextra", "-Werror", "-I.",
		 f"-I{ROOT / 'runtime' / 'cpp'}", f"-I{ROOT / 'runtime' / 'c'}",
		 "probe.cpp", str(ROOT / "runtime" / "c" / "situ.c"), "-lcrypto",
		 "-o", "probe"], cwd=out, capture_output=True, text=True, timeout=300)
	assert built.returncode == 0, built.stderr[-3000:]
	said = subprocess.run([str(out / "probe")], capture_output=True,
	                      text=True, timeout=60).stdout.split("\n")
	assert said[0] == f"built 0 {1 + len(BODY) + 16} 32 12", said
	message = bytes.fromhex(said[1])
	assert AESGCM(KEY).decrypt(IV, message[1:], b"") == BODY
	assert said[2] == "unsealed 0", said
	assert said[3] == "wrong 4 0", said


@pytest.mark.skipif(AESGCM is None, reason="needs cryptography")
def test_python(tmp_path: Path) -> None:
	"""Python's builder and unseal with AES-256-GCM from `cryptography`,
	keyed from `Sealing.key`; a short IV and a wrong key refused."""
	out = _generated(tmp_path, "python")
	probe = '''
import h, h_build
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from situ_runtime import ConstraintError, TagError
KEY, IV = bytes.fromhex("%s"), bytes.fromhex("%s")
def seal(s):
	sealed = AESGCM(s.key).encrypt(s.nonce, bytes(s.text), bytes(s.aad))
	s.text[:] = sealed[:-16]
	s.tag[:] = sealed[-16:]
def open_(s):
	s.text[:] = AESGCM(s.key).decrypt(s.nonce, bytes(s.text) + bytes(s.tag),
	                                  bytes(s.aad))
out = bytearray(64)
n = h_build.build_held_material(out, %d, bytes.fromhex("%s"), IV, KEY, seal)
print(bytes(out[:n]).hex())
view = h.held_material.at(h.Message(bytearray(out[:n])), 0, n)
print(bytes(h_build.unseal_held_material_sealed(view, open_, IV, KEY).body).hex())
try:
	h_build.build_held_material(bytearray(64), 1, b"x", IV[:8], KEY, seal)
	print("short accepted")
except ConstraintError:
	print("short refused")
wrong = bytes([KEY[0] ^ 1]) + KEY[1:]
view = h.held_material.at(h.Message(bytearray(out[:n])), 0, n)
try:
	h_build.unseal_held_material_sealed(view, open_, IV, wrong)
	print("wrong accepted")
except TagError:
	print("wrong refused")
''' % (KEY.hex(), IV.hex(), len(BODY), BODY.hex())
	(out / "probe.py").write_text(probe, encoding="ascii")
	env = {**__import__("os").environ,
	       "PYTHONPATH": str(ROOT / "runtime" / "python")}
	ran = subprocess.run([sys.executable, "probe.py"], cwd=out, env=env,
	                     capture_output=True, text=True, timeout=60)
	assert ran.returncode == 0, ran.stderr
	said = ran.stdout.split("\n")
	message = bytes.fromhex(said[0])
	assert AESGCM(KEY).decrypt(IV, message[1:], b"") == BODY
	assert said[1:4] == [BODY.hex(), "short refused", "wrong refused"], said


RUSTC = shutil.which("rustc")

RUST_PROBE = """pub mod situ_rt;
pub mod h;
pub mod h_build;

fn toy(s: &mut situ_rt::Sealing<'_>, seal: bool) -> bool {
	if s.key.len() != 32 || s.nonce.len() != 12 { return false; }
	let mut sum: u8 = 0;
	for (i, b) in s.text.iter_mut().enumerate() {
		if !seal { sum = sum.wrapping_add(*b); }
		*b ^= s.key[i % 32] ^ s.nonce[i % 12];
		if seal { sum = sum.wrapping_add(*b); }
	}
	let want: Vec<u8> = (0..s.tag.len())
		.map(|i| sum ^ s.key[i % 32] ^ s.nonce[i % 12]).collect();
	if seal { s.tag.copy_from_slice(&want); true } else { s.tag[..] == want[..] }
}

fn main() {
	let key = [7u8; 32];
	let iv = [9u8; 12];
	let mut out = [0u8; 64];
	let n = h_build::build_held_material(&mut out, 3, b"abc", &iv, &key,
		&mut |s| toy(s, true)).expect("built");
	let mut wrong = key;
	wrong[0] ^= 1;
	let mut copy = out;
	let bad = h_build::unseal_held_material_sealed(&mut copy[..n],
		&mut |s| toy(s, false), &iv, &wrong, |g| g.body().to_vec());
	let good = h_build::unseal_held_material_sealed(&mut out[..n],
		&mut |s| toy(s, false), &iv, &key, |g| g.body().to_vec());
	println!("{} {} {:02x?} {:?}", n, bad.is_err(), &copy[1..4],
		good.map(|b| String::from_utf8(b).unwrap()));
}
"""


@pytest.mark.skipif(RUSTC is None, reason="needs rustc")
def test_rust(tmp_path: Path) -> None:
	"""Rust's take the material as `&[u8; N]`, so another width does not
	compile; a toy keyed by both opens with the right key only, and a
	refused open zeroes the region."""
	out = _generated(tmp_path, "rust")
	(out / "situ_rt.rs").write_text(
		(ROOT / "runtime" / "rust" / "situ_rt.rs").read_text(encoding="ascii")
		.replace("#![no_std]\n", ""), encoding="ascii")
	(out / "main.rs").write_text(RUST_PROBE, encoding="ascii")
	built = subprocess.run([RUSTC or "rustc", "--edition", "2021", "-D",
	                        "warnings", "main.rs", "-o", "probe"], cwd=out,
	                       capture_output=True, text=True, timeout=300)
	assert built.returncode == 0, built.stderr[-3000:]
	said = subprocess.run([str(out / "probe")], capture_output=True,
	                      text=True, timeout=60).stdout.strip()
	assert said == '20 true [00, 00, 00] Ok("abc")', said
