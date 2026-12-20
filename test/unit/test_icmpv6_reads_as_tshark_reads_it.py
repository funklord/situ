"""example/icmpv6: neighbour discovery as Linux and dnsmasq wrote it, read as
tshark reads it (26.1578).

Each message is put back in the IPv6 packet it came in and read by tshark's
dissector; the options' types and lengths, a router advertisement's numbers,
its prefix, MTU and DNS server, and a neighbour's target and flags, are
compared. Then the two ways of trusting an option's length that have been
exploited: a length of zero, and a DNS servers option of even length, which
is CVE-2020-16898's.
"""
from __future__ import annotations

import importlib.util
import ipaddress
import json
import shutil
import struct
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

ROOT   = Path(__file__).resolve().parents[2]
TSHARK = shutil.which("tshark")

#: Each message's IPv6 source and destination as they were captured.
ADDRESSES = {
	"neighbour_solicitation_dad": ("00000000000000000000000000000000", "ff0200000000000000000001ff000001"),
	"neighbour_solicitation_dad_2": ("00000000000000000000000000000000", "ff0200000000000000000001ff000001"),
	"router_solicitation": ("fe80000000000000000000fffe000001", "ff020000000000000000000000000002"),
	"router_solicitation_2": ("fe80000000000000000000fffe000002", "ff020000000000000000000000000002"),
	"neighbour_solicitation": ("fe80000000000000000000fffe000001", "ff0200000000000000000001ff000002"),
	"neighbour_advertisement": ("fe80000000000000000000fffe000002", "fe80000000000000000000fffe000001"),
	"router_advertisement": ("fe80000000000000000000fffe000001", "fe80000000000000000000fffe000002"),
	"neighbour_solicitation_2": ("fe80000000000000000000fffe000002", "fe80000000000000000000fffe000001"),
	"neighbour_advertisement_2": ("fe80000000000000000000fffe000001", "fe80000000000000000000fffe000002"),
	"echo_request": ("20010db8000100000000000000000001", "20010db8000100000000000000000001"),
	"router_advertisement_2": ("fe80000000000000000000fffe000001", "ff020000000000000000000000000001"),
}


@pytest.fixture(scope="module")
def icmpv6(tmp_path_factory: pytest.TempPathFactory) -> Any:
	where = tmp_path_factory.mktemp("icmpv6")
	subprocess.run([sys.executable, str(ROOT / "bin" / "situc"), "build",
	                str(ROOT / "example/icmpv6/icmpv6.situ"), "--target",
	                "python", "--out", str(where)], check=True,
	               capture_output=True, timeout=300)
	sys.path.insert(0, str(ROOT / "runtime" / "python"))
	spec = importlib.util.spec_from_file_location("icmpv6_generated",
	                                              where / "icmpv6.py")
	assert spec is not None and spec.loader is not None
	module = importlib.util.module_from_spec(spec)
	spec.loader.exec_module(module)
	return module


def _vectors() -> "list[tuple[str, bytes]]":
	found = []
	for line in (ROOT / "example/icmpv6/icmpv6.vectors").read_text().splitlines():
		words = line.split()
		if len(words) > 2 and words[0] == "icmpv6":
			found.append((words[1], bytes.fromhex("".join(words[2:]))))
	return found


def _view(icmpv6: Any, data: bytes) -> Any:
	return icmpv6.icmpv6.at(icmpv6.Message(bytearray(data)), 0, len(data))


def _address(view: Any) -> str:
	return str(ipaddress.IPv6Address(bytes(view.octets)))


def _said(icmpv6: Any, data: bytes) -> "dict[str, list[str]]":
	"""What the schema reads, under tshark's names."""
	view = _view(icmpv6, data)
	view.validate()
	said: dict[str, list[str]] = {"icmpv6.type": [str(view.type)],
	                              "icmpv6.code": [str(view.code)]}
	body = {133: "body_router_solicitation",
	        134: "body_router_advertisement",
	        135: "body_neighbour_solicitation",
	        136: "body_neighbour_advertisement"}.get(view.type)
	if body is None:
		return said
	message = getattr(view, body)
	if view.type == 134:
		said["icmpv6.nd.ra.cur_hop_limit"] = [str(message.hop_limit)]
		said["icmpv6.nd.ra.router_lifetime"] = [str(message.router_lifetime)]
	if view.type in (135, 136):
		kind = "ns" if view.type == 135 else "na"
		said[f"icmpv6.nd.{kind}.target_address"] = [_address(message.target)]
	if view.type == 136:
		for flag, name in (("r", "router"), ("s", "solicited"),
		                   ("o", "override")):
			said[f"icmpv6.nd.na.flag.{flag}"] = [str(bool(getattr(message, name)))]
	for index in range(message.options_count):
		option = message.options(index)
		said.setdefault("icmpv6.opt.type", []).append(str(option.type))
		said.setdefault("icmpv6.opt.length", []).append(str(option.length))
		if option.type in (1, 2):
			link = bytes(option.body_source_link if option.type == 1
			             else option.body_target_link)
			said.setdefault("icmpv6.opt.linkaddr", []).append(
				":".join(f"{byte:02x}" for byte in link))
		if option.type == 3:
			prefix = option.body_prefix
			said["icmpv6.opt.prefix"] = [_address(prefix.prefix)]
			said["icmpv6.opt.prefix.length"] = [str(prefix.prefix_length)]
			said["icmpv6.opt.prefix.valid_lifetime"] = [str(prefix.valid_lifetime)]
			said["icmpv6.opt.prefix.preferred_lifetime"] = [
				str(prefix.preferred_lifetime)]
		if option.type == 5:
			said["icmpv6.opt.mtu"] = [str(option.body_mtu.mtu)]
		if option.type == 25:
			servers = option.body_dns
			said["icmpv6.opt.rdnss"] = [_address(servers.servers(at))
			                            for at in range(servers.servers_count)]
	return said


@pytest.mark.skipif(TSHARK is None, reason="no tshark")
def test_every_message_is_the_one_tshark_reads(icmpv6: Any,
		tmp_path: Path) -> None:
	vectors = _vectors()
	capture = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
	for name, data in vectors:
		source, destination = ADDRESSES[name]
		frame = (bytes(12) + b"\x86\xdd"
		         + struct.pack(">IHBB", 0x60000000, len(data), 58, 255)
		         + bytes.fromhex(source) + bytes.fromhex(destination) + data)
		capture += struct.pack("<IIII", 1, 0, len(frame), len(frame)) + frame
	(tmp_path / "nd.pcap").write_bytes(capture)
	fields = sorted({key for _, data in vectors
	                 for key in _said(icmpv6, data)})
	assert len(fields) > 15, fields
	shown = json.loads(subprocess.run(
		[TSHARK or "tshark", "-r", str(tmp_path / "nd.pcap"), "-T", "json",
		 *[word for field in fields for word in ("-e", field)]],
		check=True, capture_output=True, text=True, timeout=120).stdout)
	assert len(shown) == len(vectors)
	for (name, data), packet in zip(vectors, shown):
		said = _said(icmpv6, data)
		theirs = packet["_source"]["layers"]
		assert said == {key: theirs[key] for key in said}, name
		assert set(theirs) <= set(said), (name, set(theirs) - set(said))


def _advertisement() -> bytes:
	return dict(_vectors())["router_advertisement"]


def _with_option(option: bytes) -> bytes:
	"""Dnsmasq's advertisement with one option more."""
	return _advertisement() + option


SERVER = bytes.fromhex("20010db8000100000000000000000053")


@pytest.mark.parametrize("option, error", [
	# A DNS servers option of one server and of two: lengths 3 and 5.
	(b"\x19\x03\x00\x00\x00\x00\x0e\x10" + SERVER, None),
	(b"\x19\x05\x00\x00\x00\x00\x0e\x10" + SERVER * 2, None),
	# CVE-2020-16898: an even length, which no number of servers fills.
	# Windows counted (4 - 1) / 2 = 1 server and read the eight bytes left
	# over as the start of another option.
	(b"\x19\x04\x00\x00\x00\x00\x0e\x10" + SERVER + bytes(8), "ConstraintError"),
	(b"\x19\x02\x00\x00\x00\x00\x0e\x10" + bytes(8), "ConstraintError"),
	# None at all.
	(b"\x19\x01\x00\x00\x00\x00\x0e\x10", "ConstraintError"),
	# A length of zero, which a reader stepping by it never leaves.
	(b"\x01\x00\x02\x00\x00\x00\x00\x01", "ConstraintError"),
	# A length past the message's end.
	(b"\x01\x02\x02\x00\x00\x00\x00\x01", "BoundsError"),
	# A prefix option of five units, eight bytes more than the prefix.
	(b"\x03\x05" + bytes(38), "ConstraintError"),
	# An MTU option of one unit, as it is.
	(b"\x05\x01\x00\x00\x00\x00\x05\xdc", None),
])
def test_an_options_length_is_held(icmpv6: Any, option: bytes,
		error: "str | None") -> None:
	view = _view(icmpv6, _with_option(option))
	if error is None:
		view.validate()
		return
	with pytest.raises((getattr(icmpv6, error), icmpv6.BoundsError)):
		view.validate()


def test_a_neighbour_discovery_code_is_zero(icmpv6: Any) -> None:
	data = bytearray(dict(_vectors())["neighbour_solicitation"])
	data[1] = 1
	view = _view(icmpv6, bytes(data))
	with pytest.raises(icmpv6.ConstraintError):
		view.validate()
	echo = bytearray(dict(_vectors())["echo_request"])
	echo[1] = 1
	_view(icmpv6, bytes(echo)).validate()


def test_a_variant_is_not_sized_by_the_frame(tmp_path: Path) -> None:
	"""`variant body[remaining]` crashed every generator with an unknown
	name; it is refused by name, saying to leave the size out (26.1578)."""
	path = tmp_path / "unit.situ"
	path.write_text("target buffer;\nendian big;\n"
	                "struct m { u8 t; variant body[remaining] switch (t) {"
	                " case 1: u16 one; default: u8 other[remaining]; } }\n",
	                encoding="ascii")
	done = subprocess.run([sys.executable, str(ROOT / "bin" / "situc"), "map",
	                       str(path)], capture_output=True, text=True,
	                      timeout=120)
	assert done.returncode != 0
	assert "states its size with `remaining`" in done.stderr
	assert "Traceback" not in done.stderr
