"""example/ssh: OpenSSH's greeting as tshark reads it, and a rule across the
seal of an encrypted packet (26.1533).

The vectors' first two are what OpenSSH's client sent, so the lists are
compared with tshark's. The encrypted packet is sealed by `cryptography`'s
AES-GCM, never by situ, with padding lengths a conforming peer cannot send;
each verifies, since the peer holds the key, and only the rule asked at the
open stands between its padding length and the subtraction a reader makes.
"""
from __future__ import annotations

import importlib.util
import os
import shutil
import struct
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
TSHARK = shutil.which("tshark")
LISTS = {
	"kex":                   "ssh.kex_algorithms",
	"host_key":              "ssh.server_host_key_algorithms",
	"encryption_to_server":  "ssh.encryption_algorithms_client_to_server",
	"encryption_to_client":  "ssh.encryption_algorithms_server_to_client",
	"mac_to_server":         "ssh.mac_algorithms_client_to_server",
	"mac_to_client":         "ssh.mac_algorithms_server_to_client",
	"compression_to_server": "ssh.compression_algorithms_client_to_server",
	"compression_to_client": "ssh.compression_algorithms_server_to_client",
	"languages_to_server":   "ssh.languages_client_to_server",
	"languages_to_client":   "ssh.languages_server_to_client",
}


@pytest.fixture(scope="module")
def ssh(tmp_path_factory: pytest.TempPathFactory) -> Any:
	where = tmp_path_factory.mktemp("ssh")
	subprocess.run([sys.executable, str(ROOT / "bin" / "situc"), "build",
	                str(ROOT / "example/ssh/ssh.situ"), "--target", "python",
	                "--out", str(where)], check=True, capture_output=True,
	               timeout=300)
	sys.path.insert(0, str(ROOT / "runtime" / "python"))
	spec = importlib.util.spec_from_file_location("ssh_generated",
	                                              where / "ssh.py")
	assert spec is not None and spec.loader is not None
	module = importlib.util.module_from_spec(spec)
	spec.loader.exec_module(module)
	return module


def _vector(name: str) -> bytes:
	for line in (ROOT / "example/ssh/ssh.vectors").read_text().splitlines():
		words = line.split()
		if len(words) > 2 and words[1] == name:
			return bytes.fromhex("".join(words[2:]))
	raise AssertionError(name)


def _at(module: Any, struct_name: str, data: bytes) -> Any:
	return getattr(module, struct_name).at(
		module.Message(bytearray(data)), 0, len(data))


@pytest.mark.skipif(TSHARK is None, reason="no tshark")
def test_every_list_is_the_one_tshark_reads(ssh: Any, tmp_path: Path) -> None:
	hello, proposal = _vector("openssh_hello"), _vector("openssh_proposal")
	capture, at = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1), 1
	for part in (hello, proposal):
		tcp = struct.pack(">HHIIBBHHH", 40000, 22, at, 1, 0x50, 0x18, 65535, 0,
		                  0) + part
		frame = bytes(12) + b"\x08\0" + struct.pack(
			">BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp), 1, 0, 64, 6, 0,
			bytes((127, 0, 0, 1)), bytes((127, 0, 0, 1))) + tcp
		capture += struct.pack("<IIII", 1, 0, len(frame), len(frame)) + frame
		at += len(part)
	(tmp_path / "hello.pcap").write_bytes(capture)
	asked = ["ssh.protocol", "ssh.packet_length", "ssh.padding_length",
	         *LISTS.values()]
	ran = subprocess.run(
		[TSHARK or "tshark", "-r", "hello.pcap", "-T", "fields", "-E",
		 "separator=|", *(word for one in asked for word in ("-e", one))],
		cwd=tmp_path, capture_output=True, text=True, timeout=120)
	lines = [line.split("|") for line in ran.stdout.splitlines()]
	assert len(lines) == 2, ran.stderr

	greeting = _at(ssh, "identification", hello)
	greeting.validate()
	assert lines[0][0] == (f"SSH-{bytes(greeting.protocol).decode()}-"
	                       f"{bytes(greeting.software).decode()}")
	view = _at(ssh, "packet", proposal)
	view.validate()
	assert lines[1][1:3] == [str(view.packet_length), str(view.padding_length)]
	lists = [bytes(getattr(view.payload_proposal, one).names).decode()
	         for one in LISTS]
	assert lines[1][3:] == lists
	assert sum(map(bool, lists)) == 8	# OpenSSH names no languages


def test_a_proposal_with_an_empty_name_is_refused(ssh: Any) -> None:
	"""A list one byte into which is a comma: an empty name, which a reader
	splitting on commas hands on as an algorithm called "" (RFC 4251, 5)."""
	data = bytearray(_vector("openssh_proposal"))
	data[data.index(b"mlkem") if b"mlkem" in data else 26] = ord(",")
	with pytest.raises(ssh.ConstraintError):
		_at(ssh, "packet", bytes(data)).validate()


def test_padding_behind_the_seal_is_held_to_the_length_before_it(
		ssh: Any) -> None:
	aead = pytest.importorskip("cryptography.hazmat.primitives.ciphers.aead")
	key, nonce = os.urandom(16), os.urandom(12)
	cipher = aead.AESGCM(key)

	def sealed(length: int, padding: int) -> Any:
		"""A packet whose peer holds the key, opened in place as a caller's
		codec does it; what is left is the gate's to ask."""
		clear = struct.pack(">I", length)
		inner = bytes([padding]) + bytes(length - 1)
		wire = clear + cipher.encrypt(nonce, inner, clear)
		opened = cipher.decrypt(nonce, wire[4:], clear)
		view = _at(ssh, "sealed_packet", clear + opened + wire[-16:])
		view.validate()		# whatever is inside: it may not look
		with pytest.raises(ssh.SituError):
			view.open_body(False)
		return view

	assert sealed(32, 30).open_body(True).padding_length == 30
	assert sealed(32, 4).open_body(True).padding_length == 4
	for padding in (31, 32, 255):	# no room for a message, and past the end
		with pytest.raises(ssh.ConstraintError, match="sealed_padding"):
			sealed(32, padding).open_body(True)
	with pytest.raises(ssh.ConstraintError):
		sealed(32, 3).open_body(True)	# its own bound, as before
