"""example/dtls's handshake: OpenSSL's, as tshark reads it, and broken.

The vectors are a ClientHello, the cookie sent back and the ClientHello with
it, caught between OpenSSL's client and its server (26.1537). What a peer
that nothing has authenticated may send instead is refused in four languages:
a fragment past its message, CVE-2014-0195, and lists past theirs, as Mbed TLS
was read past by (CVE-2022-35409).
"""
from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

import fourway

ROOT   = Path(__file__).resolve().parents[2]
SCHEMA = ROOT / "example" / "dtls" / "dtls.situ"
TOOLS  = shutil.which("tshark") and shutil.which("text2pcap")


def _vector(name: str) -> bytes:
	for line in SCHEMA.with_suffix(".vectors").read_text().splitlines():
		words = line.split()
		if len(words) > 2 and words[1] == name:
			return bytes.fromhex("".join(words[2:]))
	raise AssertionError(name)


def _with(data: bytes, at: int, held: bytes) -> bytes:
	return data[:at] + held + data[at + len(held):]


HELLO  = _vector("hello_whole")
RECORD = _vector("client_hello")
#: Where the cookie's length is: behind twelve bytes of header, the version,
#: the random and an empty session.
COOKIE = 12 + 2 + 32 + 1


def _broken() -> list[tuple[str, str, bytes, bool]]:
	assert HELLO[COOKIE - 1] == 0 and HELLO[COOKIE] == 20
	suites = COOKIE + 1 + 20
	return [
		("message", "as it came", HELLO, True),
		("message", "the session past the hello", _with(
			HELLO, COOKIE - 1, b"\x20"), False),
		("message", "the cookie past the hello", _with(HELLO, COOKIE, b"\xff"),
		 False),
		("message", "half a suite", _with(HELLO, suites, b"\0\1"), False),
		("message", "the suites past the hello", _with(
			HELLO, suites, b"\xff\xfe"), False),
		("message", "a message of one piece of two", _with(
			HELLO, 9, b"\0\0\x10"), False),
		("message", "a byte behind the extensions", _with(
			HELLO, 1, (len(HELLO) - 11).to_bytes(3, "big")
			+ HELLO[4:9] + (len(HELLO) - 11).to_bytes(3, "big")) + b"\0", False),
		("plain_record", "as it came", RECORD, True),
		("plain_record", "a fragment past its message", _with(
			RECORD, 13 + 6, b"\0\0\1"), False),
		("plain_record", "one whose end comes round", _with(
			RECORD, 13 + 6, b"\xff\xff\xff"), False),
		("plain_record", "a piece past the record", _with(
			RECORD, 13 + 9, b"\0\xff\xff"), False),
		("plain_record", "a second piece cut short", _with(
			RECORD, 11, (len(RECORD) - 13 + 5).to_bytes(2, "big")) + bytes(5),
		 False),
	]


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs all four toolchains")
def test_four_backends_refuse_what_passes_its_lengths(tmp_path: Path) -> None:
	command = fourway.build(tmp_path, SCHEMA)
	for struct, what, data, fine in _broken():
		for name, argv in command.items():
			said = fourway.answers(argv, data, tmp_path)
			section = said.split(f"-- {struct}\n")[1].split("\n-- ")[0]
			verdict = [line for line in section.splitlines()
			           if line.startswith("validate ")]
			assert (verdict == ["validate 0"]) == fine, (name, what, verdict)


@pytest.mark.skipif(not TOOLS, reason="no tshark")
def test_tshark_reads_the_same_hello(tmp_path: Path) -> None:
	(tmp_path / "hello.txt").write_text("".join(
		"000000 " + " ".join(f"{one:02x}" for one in _vector(name)) + "\n"
		for name in ("client_hello", "hello_verify", "hello_with_cookie")),
		encoding="ascii")
	subprocess.run(["text2pcap", "-q", "-u", "45000,4433", "hello.txt",
	                "hello.pcap"], cwd=tmp_path, check=True,
	               capture_output=True, timeout=60)
	fields = ["dtls.handshake.type", "dtls.handshake.length",
	          "dtls.handshake.fragment_offset",
	          "dtls.handshake.fragment_length", "dtls.handshake.cookie_length",
	          "dtls.handshake.cipher_suites_length"]
	shown = subprocess.run(
		["tshark", "-r", "hello.pcap", "-d", "udp.port==4433,dtls", "-T",
		 "fields", "-E", "separator=|",
		 *(word for one in fields for word in ("-e", one))],
		cwd=tmp_path, capture_output=True, text=True, timeout=120).stdout
	rows = [line.split("|") for line in shown.splitlines()]
	assert [row[0] for row in rows] == ["1", "3", "1"], shown
	for row, name in zip(rows, ("client_hello", "hello_verify",
	                            "hello_with_cookie")):
		piece = _vector(name)[13:]
		assert [int(one) for one in row[1:4]] == [
			int.from_bytes(piece[at:at + 3], "big") for at in (1, 6, 9)]
	# The cookie and the suites behind it, where situ has just placed them.
	assert (rows[2][4], rows[2][5]) == (
		str(HELLO[COOKIE]), str(int.from_bytes(
			HELLO[COOKIE + 21:COOKIE + 23], "big")))
