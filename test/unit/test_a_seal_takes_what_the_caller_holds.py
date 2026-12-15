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
