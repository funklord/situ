"""`example/stun`: RFC 5769's own messages, and what tshark reads of others.

RFC 5769 publishes a request and two answers with every value in them, which
are in the vectors: here their FINGERPRINT and their MESSAGE-INTEGRITY are
checked with `zlib` and `hmac`, so the bytes are the document's. The others
are written here for what those three have none of, TURN's above all, and
read back by tshark.
"""

from __future__ import annotations

import hashlib
import hmac
import importlib.util
import ipaddress
import json
import shutil
import struct
import subprocess
import sys
import zlib
from pathlib import Path
from typing import Any

import pytest

ROOT   = Path(__file__).resolve().parents[2]
HAVE   = shutil.which("tshark") is not None and shutil.which("text2pcap") is not None
COOKIE = 0x2112A442
WHO    = bytes(range(0xA0, 0xAC))

#: RFC 5769, 2.1 to 2.3, and the password they are keyed with.
PASSWORD = b"VOkJxbRl1RmTxUk/WvJxBt"
REQUEST  = bytes.fromhex(
	"000100582112a442b7e7a701bc34d686fa87dfae802200105354554e207465737420636c"
	"69656e74002400046e0001ff80290008932ff9b151263b36000600096576746a3a683676"
	"59202020000800149aeaa70cbfd8cb56781ef2b5b2d3f249c1b571a280280004e57a3bcf")
ANSWER_V4 = bytes.fromhex(
	"0101003c2112a442b7e7a701bc34d686fa87dfae8022000b7465737420766563746f7220"
	"002000080001a147e112a643000800142b91f599fd9e90c38c7489f92af9ba53f06be7d7"
	"80280004c07d4c96")
ANSWER_V6 = bytes.fromhex(
	"010100482112a442b7e7a701bc34d686fa87dfae8022000b7465737420766563746f7220"
	"002000140002a1470113a9faa5d3f179bc25f4b5bed2b9d900080014a382954e4be67bf1"
	"1784c97c8292c275bfe3ed4180280004c8fb0b4c")


def xored(address: str, port: int) -> bytes:
	held  = ipaddress.ip_address(address)
	key   = struct.pack(">I", COOKIE) + WHO
	masked = bytes(a ^ b for a, b in zip(held.packed, key))
	return struct.pack(">BBH", 0, 1 if held.version == 4 else 2,
	                   port ^ COOKIE >> 16) + masked


def message(kind: int, *held: tuple[int, bytes], sealed: bool = True) -> bytes:
	body = b"".join(struct.pack(">HH", type_, len(value)) + value
	                + bytes(-len(value) % 4) for type_, value in held)
	head = struct.pack(">HHI", kind, len(body) + 8 * sealed, COOKIE) + WHO
	if not sealed:
		return head + body
	return head + body + struct.pack(
		">HHI", 0x8028, 4, zlib.crc32(head + body) ^ 0x5354554E)


OTHERS = [
	message(0x0003, (0x0019, b"\x11\0\0\0"), (0x000D, struct.pack(">I", 600)),
	        (0x0006, "k\u00e4yttaja".encode()), (0x0014, b"example.org"),
	        (0x0015, b"obMatJos2gAAAadl7W7PeDU4hKE72jda")),
	message(0x0103, (0x0016, xored("203.0.113.9", 49152)),
	        (0x0020, xored("2001:db8::7", 4242)), (0x000D, struct.pack(">I", 600))),
	message(0x0113, (0x0009, b"\0\0\x04\x01Unauthorized"), (0x0015, b"n" * 7)),
	message(0x0111, (0x0009, b"\0\0\x04\x14Unknown"),
	        (0x000A, b"\x00\x02\x7f\xff\x80\x01")),
	message(0x0016, (0x0012, xored("198.51.100.4", 9)), (0x0013, b"abcde")),
	message(0x0009, (0x000C, b"\x40\x01\0\0"), (0x0012, xored("::1", 65535))),
	message(0x0101, (0x0001, b"\0\x01\x12\x34\x0a\0\0\x01"), sealed=False),
	message(0x0001, (0x0025, b""), (0x802A, bytes(range(8))), (0x0024, b"\x6e\0\1\2")),
]


@pytest.fixture(scope="module")
def stun(tmp_path_factory: pytest.TempPathFactory) -> Any:
	out = tmp_path_factory.mktemp("stun")
	subprocess.run([sys.executable, "-m", "situc", "build", "--target", "python",
	                str(ROOT / "example" / "stun" / "stun.situ"), "--out",
	                str(out)], cwd=ROOT, check=True, capture_output=True)
	sys.path.insert(0, str(ROOT / "runtime" / "python"))
	spec = importlib.util.spec_from_file_location("stun_made", out / "stun.py")
	assert spec is not None and spec.loader is not None
	module = importlib.util.module_from_spec(spec)
	sys.modules["stun_made"] = module
	spec.loader.exec_module(module)
	return module


def _view(stun: Any, data: bytes, kind: str = "message") -> Any:
	held = getattr(stun, kind).at(stun.Message(bytearray(data)), 0, len(data))
	held.validate()
	return held


def _address(held: Any) -> str:
	if held.kind == 1:
		return str(ipaddress.ip_address(held.address_v4.address))
	six = held.address_v6
	return str(ipaddress.ip_address(struct.pack(
		">4I", six.word_0, six.word_1, six.word_2, six.word_3)))


def _attributes(stun: Any, data: bytes) -> list[Any]:
	body = _view(stun, data).body_modern
	return [body.each(at) for at in range(body.each_count)]


@pytest.mark.parametrize("data", [REQUEST, ANSWER_V4, ANSWER_V6])
def test_the_rfcs_own_messages(stun: Any, data: bytes) -> None:
	"""The bytes are the document's, both of its sums say so, and situ's CRC
	is the one in them."""
	assert zlib.crc32(data[:-8]) ^ 0x5354554E == int.from_bytes(data[-4:], "big")
	told = data[:2] + struct.pack(">H", len(data) - 20 - 8) + data[4:-32]
	assert hmac.digest(PASSWORD, told, hashlib.sha1) == data[-28:-8]
	_view(stun, data, "fingerprinted").crc_check()
	held = _attributes(stun, data)
	assert bytes(held[-2].value_hmac_sha1) == data[-28:-8]
	assert held[-1].value_crc == int.from_bytes(data[-4:], "big")


def test_what_the_rfc_says_is_in_them(stun: Any) -> None:
	asked = _view(stun, REQUEST)
	assert (asked.class_, asked.method) == (0, 1)
	held = _attributes(stun, REQUEST)
	assert bytes(held[0].value_software) == b"STUN test client"
	assert held[1].value_priority == 0x6E0001FF
	assert held[2].value_controlled == 0x932FF9B151263B36
	assert bytes(held[3].value_username) == b"evtj:h6vY"
	for data, address in ((ANSWER_V4, "192.0.2.1"),
	                      (ANSWER_V6, "2001:db8:1234:5678:11:2233:4455:6677")):
		answer = _view(stun, data)
		assert (answer.class_, answer.method) == (2, 1)
		held = _attributes(stun, data)
		assert bytes(held[0].value_software) == b"test vector"
		assert held[1].value_reflexive.port == 32853
		assert _address(held[1].value_reflexive) == address


def _tshark(data: bytes, tmp: Path) -> dict[str, list[str]]:
	"""Every field tshark gives of it, by name and in order."""
	dump = tmp / "s.od"
	dump.write_text("".join(f"{at:06x} {data[at:at + 16].hex(' ')}\n"
	                        for at in range(0, len(data), 16)))
	subprocess.run(["text2pcap", "-q", "-u", "40000,3478", str(dump),
	                str(tmp / "s.pcap")], check=True, timeout=60)
	said = json.loads(subprocess.run(
		["tshark", "-r", str(tmp / "s.pcap"), "-T", "json", "-o",
		 "stun.stunversion:Auto", "--no-duplicate-keys"],
		capture_output=True, text=True, check=True, timeout=120).stdout)
	found: dict[str, list[str]] = {}

	def walk(node: object) -> None:
		if isinstance(node, list):
			for one in node:
				walk(one)
		elif isinstance(node, dict):
			for name, one in node.items():
				if isinstance(one, str):
					found.setdefault(name, []).append(one)
				elif isinstance(one, list) and one and isinstance(one[0], str):
					found.setdefault(name, []).extend(one)
				else:
					walk(one)
	walk(said[0]["_source"]["layers"]["stun"])
	return found


@pytest.mark.skipif(not HAVE, reason="no tshark and text2pcap")
@pytest.mark.parametrize("data", [REQUEST, ANSWER_V4, ANSWER_V6, *OTHERS],
                         ids=lambda data: data[:2].hex())
def test_situ_reads_what_tshark_reads(stun: Any, data: bytes,
		tmp_path: Path) -> None:
	said = _tshark(data, tmp_path)
	held = _view(stun, data)
	assert int(said["stun.type.class"][0], 0) \
		== (held.class_ >> 1) << 4 | held.class_ & 1
	assert int(said["stun.length"][0]) == held.length
	assert [int(one, 0) for one in said["stun.att.type"]] \
		== [int(one.type) for one in _attributes(stun, data)]
	assert [int(one) for one in said["stun.att.length"]] \
		== [one.length for one in _attributes(stun, data)]
	ours: dict[str, list[str]] = {}
	for one in _attributes(stun, data):
		def say(name: str, value: object) -> None:
			ours.setdefault(f"stun.att.{name}", []).append(str(value))
		name = int(one.type)
		if name in (0x12, 0x16, 0x20):
			where = {0x12: "peer", 0x16: "relayed", 0x20: "reflexive"}[name]
			place = getattr(one, f"value_{where}")
			say("port", place.port)
			say("ipv4" if place.kind == 1 else "ipv6", _address(place))
		elif name == 0x01:
			say("port", one.value_mapped.port)
			say("ipv4", ipaddress.ip_address(
				bytes(one.value_mapped.address_v4.octets)))
		elif name == 0x09:
			say("error.class", one.value_failure.hundreds)
			say("error", one.value_failure.rest)
			say("error.reason", bytes(one.value_failure.reason).decode())
		elif name == 0x0A:
			for at in range(one.value_unknown_count):
				say("unknown", int(one.value_unknown(at)))
		elif name == 0x0C:
			say("channelnum", one.value_channel.number)
		elif name == 0x0D:
			say("lifetime", one.value_seconds)
		elif name == 0x19:
			say("transp", one.value_transport.protocol)
		elif name == 0x24:
			say("priority", one.value_priority)
		elif name in (0x06, 0x14, 0x15, 0x8022):
			where = {0x06: "username", 0x14: "realm", 0x15: "nonce",
			         0x8022: "software"}[name]
			say(where, bytes(getattr(one, f"value_{where}")).decode())
	for field, values in ours.items():
		told = said[field]
		if values[0].isdigit():
			assert [int(one, 0) for one in told] == [int(one) for one in values], field
		else:
			assert told == values, field
	if "stun.att.crc32.status" in said:
		assert said["stun.att.crc32.status"] == ["1"]
		_view(stun, data, "fingerprinted").crc_check()


@pytest.mark.parametrize("name, at, value", [
	("the top bits set", 0, 0x40), ("a length of no whole words", 3, 0x3E),
	("a length past the end", 3, 0x40), ("a third address family", 41, 3),
	("an address of another length", 39, 9), ("no cookie", 4, 0x22)])
def test_what_is_refused(stun: Any, name: str, at: int, value: int) -> None:
	data = bytearray(ANSWER_V4)
	assert data[at] != value, name
	data[at] = value
	with pytest.raises(stun.SituError):
		_view(stun, bytes(data), "message")
		_view(stun, bytes(data), "fingerprinted")


def test_a_changed_byte_is_the_fingerprints(stun: Any) -> None:
	data = bytearray(ANSWER_V4)
	data[30] ^= 1
	with pytest.raises(stun.ChecksumError):
		_view(stun, bytes(data), "fingerprinted").crc_check()
