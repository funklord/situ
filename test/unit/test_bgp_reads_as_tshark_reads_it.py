"""example/bgp: messages of a session, read as tshark reads them (26.1772).

Each vector is one TCP segment of a session, and what the schema reads of it
is held to what tshark's own BGP dissector prints: every message's length and
type, every path attribute's flags, type and length with its value, every
route withdrawn and announced, and the capabilities of an OPEN. An AS number
is four octets in one kind of session and two in the other, which tshark
finds out by itself and the schema is told.

Then what RFC 4271 says a message may not be, each on a message made for it.
"""
from __future__ import annotations

import importlib.util
import ipaddress
import re
import shutil
import struct
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

ROOT   = Path(__file__).resolve().parents[2]
TSHARK = shutil.which("tshark")

#: What `_shown` picks out of tshark's text: the line, and what is said of it.
LINES = [
	(r"Length: (\d+)$", "length"),
	(r"Type: .*\((\d+)\)$", "type"),
	(r"Withdrawn Routes Length: (\d+)$", "withdrawn"),
	(r"Total Path Attribute Length: (\d+)$", "attributes"),
	(r"Flags: (0x[0-9a-f]+)", "flags"),
	(r"Type Code: .*\((\d+)\)$", "attribute"),
	(r"Origin: .*\((\d+)\)$", "origin"),
	(r"Segment type: .*\((\d+)\)$", "segment"),
	(r"Segment length \(number of ASN\): (\d+)$", "count"),
	(r"AS[24]: (\d+)", "as"),
	(r"Next hop: ([\d.]+)$", "address"),
	(r"Multiple exit discriminator: (\d+)$", "number"),
	(r"Local preference: (\d+)$", "number"),
	(r"Aggregator AS: (\d+)$", "as"),
	(r"Aggregator origin: ([\d.]+)$", "address"),
	(r"Community: (\d+:\d+) ?$", "community"),
	(r"Community Well-known: .*\((0x[0-9a-f]+)\)$", "well-known"),
	(r"Originator identifier: ([\d.]+)$", "address"),
	(r"Cluster ID: ([\d.]+)$", "address"),
	(r"Global Administrator: (\d+)$", "number"),
	(r"Local Data Part \d: (\d+)$", "number"),
	(r"Address family identifier \(AFI\): .*\((\d+)\)$", "afi"),
	(r"AFI: .*\((\d+)\)$", "afi"),
	(r"Subsequent address family identifier \(SAFI\): .*\((\d+)\)$", "safi"),
	(r"SAFI: .*\((\d+)\)$", "safi"),
	(r"(?:IPv6|Link-local) Address: (\S+)$", "address"),
	(r"([0-9a-f.:]+/\d+)$", "route"),
	(r"Version: (\d+)$", "version"),
	(r"My AS: (\d+)", "as"),
	(r"Hold Time: (\d+)$", "hold"),
	(r"BGP Identifier: ([\d.]+)$", "address"),
	(r"Optional Parameters Length: (\d+)$", "parameters"),
	(r"Parameter Type: .*\((\d+)\)$", "type"),
	(r"Parameter Length: (\d+)$", "length"),
	(r"AS Number: (\d+)$", "as"),
	(r"Major error Code: .*\((\d+)\)$", "code"),
	(r"Minor error Code .*\((\d+)\)$", "subcode"),
	(r"Data: ([0-9a-f]+)$", "data"),
]

Said = list[tuple[str, str]]


@pytest.fixture(scope="module")
def bgp(tmp_path_factory: pytest.TempPathFactory) -> Any:
	where = tmp_path_factory.mktemp("bgp")
	subprocess.run([sys.executable, str(ROOT / "bin" / "situc"), "build",
	                str(ROOT / "example/bgp/bgp.situ"), "--target", "python",
	                "--out", str(where)], check=True, capture_output=True,
	               timeout=300)
	sys.path.insert(0, str(ROOT / "runtime" / "python"))
	spec = importlib.util.spec_from_file_location("bgp_generated",
	                                              where / "bgp.py")
	assert spec is not None and spec.loader is not None
	module = importlib.util.module_from_spec(spec)
	spec.loader.exec_module(module)
	return module


def _vectors() -> "list[tuple[str, str, bytes]]":
	found = []
	for line in (ROOT / "example/bgp/bgp.vectors").read_text().splitlines():
		words = line.split()
		if len(words) == 3 and not line[0].isspace() and words[0] != "#":
			found.append((words[0], words[1], bytes.fromhex(words[2])))
	return found


def _shown(data: bytes, where: Path) -> Said:
	"""What tshark prints of one segment, in its order."""
	tcp   = struct.pack(">HHIIBBHHH", 179, 40000, 1, 1, 0x50, 0x18, 8192, 0,
	                    0) + data
	frame = bytes(12) + b"\x08\0" + struct.pack(
		">BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp), 1, 0, 64, 6, 0,
		bytes((192, 0, 2, 1)), bytes((192, 0, 2, 2))) + tcp
	(where / "bgp.pcap").write_bytes(
		struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
		+ struct.pack("<IIII", 1, 0, len(frame), len(frame)) + frame)
	text = subprocess.run(
		[TSHARK or "tshark", "-r", str(where / "bgp.pcap"), "-O", "bgp"],
		check=True, capture_output=True, text=True, timeout=120).stdout
	found: Said = []
	for line in text[text.index("Border Gateway"):].splitlines():
		for pattern, label in LINES:
			held = re.match(pattern, line.strip())
			if held:
				found.append((label, held.group(1)))
				break
	return found


def _address(octets: Any) -> str:
	return str(ipaddress.ip_address(bytes(octets)))


def _route(one: Any, size: int) -> "tuple[str, str]":
	"""A route's bytes, and the address they are the start of."""
	held = bytes(one.octets)
	assert len(held) == (one.bits + 7) // 8
	return "route", f"{_address(held + bytes(size - len(held)))}/{one.bits}"


def _reached(view: Any) -> Said:
	"""The routes of an MP_REACH_NLRI or MP_UNREACH_NLRI."""
	routes = view.routes_ipv6
	return [_route(routes.all(at), 16) for at in range(routes.all_count)]


def _value(one: Any) -> Said:
	"""An attribute's value, in the order tshark prints it."""
	kind = int(one.kind)
	if kind == 1:
		return [("origin", str(int(one.value_origin)))]
	if kind == 2:
		found: Said = []
		path = one.value_path
		for at in range(path.segments_count):
			part = path.segments(at)
			read = (part.numbers_four if part.arg_as_octets == 4
			        else part.numbers_two)
			found += [("segment", str(int(part.kind))),
			          ("count", str(part.count))]
			found += [("as", str(read(n))) for n in range(part.count)]
		return found
	if kind == 3:
		return [("address", _address(one.value_next_hop.octets))]
	if kind == 4:
		return [("number", str(one.value_metric))]
	if kind == 5:
		return [("number", str(one.value_preference))]
	if kind == 7:
		last = one.value_aggregator
		return [("as", str(last.number_four if last.arg_as_octets == 4
		                   else last.number_two)),
		        ("address", _address(last.speaker.octets))]
	if kind == 8:
		numbers = [one.value_communities(at)
		           for at in range(one.value_communities_count)]
		return [("well-known", hex(n)) if n >> 16 == 0xFFFF
		        else ("community", f"{n >> 16}:{n & 0xFFFF}") for n in numbers]
	if kind == 9:
		return [("address", _address(one.value_originator.octets))]
	if kind == 10:
		return [("address", _address(one.value_clusters(at).octets))
		        for at in range(one.value_clusters_count)]
	if kind in (14, 15):
		view   = one.value_reach if kind == 14 else one.value_unreach
		found  = [("afi", str(view.family >> 8)),
		          ("safi", str(view.family & 0xFF))]
		hops   = bytes(view.next_hop) if kind == 14 else b""
		found += [("address", _address(hops[at:at + 16]))
		          for at in range(0, len(hops), 16)]
		return found + _reached(view)
	if kind == 32:
		return [("number", str(n)) for at in range(one.value_large_count)
		        for n in (one.value_large(at).administrator,
		                  one.value_large(at).local_data_1,
		                  one.value_large(at).local_data_2)]
	assert kind == 6, kind
	return []


def _attribute(one: Any) -> Said:
	flags = (one.optional << 7 | one.transitive << 6 | one.partial << 5
	         | one.extended << 4)
	high  = bytes(one.length_high)
	assert len(high) == one.extended
	return [("flags", f"0x{flags:02x}"), ("attribute", str(int(one.kind))),
	        ("length", str(int.from_bytes(high + bytes([one.length_low])))),
	        *_value(one)]


def _update(view: Any) -> Said:
	found: Said = [("withdrawn", str(view.withdrawn_length))]
	gone = view.withdrawn_view
	found += [_route(gone.all(at), 4) for at in range(gone.all_count)]
	found.append(("attributes", str(view.attributes_length)))
	held = view.attributes_list
	for at in range(held.all_count):
		found += _attribute(held.all(at))
	return found + [_route(view.announced(at), 4)
	                for at in range(view.announced_count)]


def _open(view: Any) -> Said:
	found: Said = [
		("version", str(view.version)), ("as", str(view.as_number)),
		("hold", str(view.hold_time)),
		("address", _address(view.identifier.octets)),
		("parameters", str(view.parameters_length))]
	held = view.parameters_view
	for at in range(held.all_count):
		one = held.all(at)
		found += [("type", str(one.kind)), ("length", str(one.length))]
		inner = one.value_capabilities
		for each in range(inner.all_count):
			what = inner.all(each)
			found += [("type", str(int(what.kind))),
			          ("length", str(what.length))]
			if what.kind == 1:
				found += [("afi", str(what.value_family.afi)),
				          ("safi", str(what.value_family.safi))]
			if what.kind == 65:
				found.append(("as", str(what.value_as_number)))
	return found


def _read(module: Any, kind: str, data: bytes) -> Said:
	view = getattr(module, kind).at(module.Message(bytearray(data)), 0,
	                                len(data))
	view.validate()
	found: Said = []
	for at in range(view.messages_count):
		one = view.messages(at)
		found += [("length", str(one.length)), ("type", str(int(one.kind)))]
		if one.kind == 1:
			found += _open(one.body_open)
		elif one.kind == 2:
			found += _update(one.body_update)
		elif one.kind == 3:
			said   = one.body_notification
			found += [("code", str(said.code)), ("subcode", str(said.subcode))]
			if len(said.data):
				found.append(("data", bytes(said.data).hex()))
		elif one.kind == 5:
			found += [("afi", str(one.body_refresh.afi)),
			          ("safi", str(one.body_refresh.safi))]
	return found


@pytest.mark.skipif(TSHARK is None, reason="no tshark")
@pytest.mark.parametrize("kind, name, data", _vectors(),
                         ids=lambda one: one if isinstance(one, str) else "")
def test_a_session_is_the_one_tshark_reads(bgp: Any, kind: str, name: str,
		data: bytes, tmp_path: Path) -> None:
	assert _read(bgp, kind, data) == _shown(data, tmp_path)


def test_the_vectors_hold_what_the_schema_is_for() -> None:
	"""Both widths of an AS number, and every attribute it types."""
	held = b"".join(data for _, _, data in _vectors())
	assert {kind for kind, _, _ in _vectors()} == {"session", "old_session"}
	assert len(held) > 700


def _message(kind: int, body: bytes = b"") -> bytes:
	return b"\xff" * 16 + struct.pack(">HB", 19 + len(body), kind) + body


def _with(attributes: str, routes: str = "", withdrawn: str = "") -> bytes:
	held, gone = bytes.fromhex(attributes), bytes.fromhex(withdrawn)
	return _message(2, struct.pack(">H", len(gone)) + gone
	                + struct.pack(">H", len(held)) + held
	                + bytes.fromhex(routes))


#: ORIGIN IGP, an AS_PATH of one AS, NEXT_HOP 192.0.2.1.
ORIGIN, PATH, HOP = "40010100", "400206020100000001", "400304c0000201"
GOOD = ORIGIN + PATH + HOP


@pytest.mark.parametrize("data, refused", [
	(_with(GOOD, "18cb0071"), False),
	(_with(GOOD, "00"), False),				# the default route
	(_with(HOP + PATH + ORIGIN, "18cb0071"), False),	# 5: any order
	# 4.3: bits past the length are irrelevant, and the flags' low four are.
	(_with("4f010100" + PATH + HOP, "01ff"), False),
	(_with(GOOD, "21cb00710000"), True),			# 33 bits
	(_with(GOOD, "18cb00"), True),				# a route cut short
	(_with("", "", "18cb00"), True),
	(_with(PATH + HOP, "18cb0071"), True),			# 6.3: mandatory
	(_with(ORIGIN + HOP, "18cb0071"), True),
	(_with(ORIGIN + PATH, "18cb0071"), True),
	(_with(ORIGIN + PATH), False),				# no route needs one
	(_with(PATH, "", "18cb0071"), False),
	(_with(GOOD + ORIGIN, "18cb0071"), True),		# twice
	(_with("40010103"), True),				# no such ORIGIN
	(_with("4001020000"), True),				# its length
	(_with("400100"), True),
	(_with("800403000001"), True),
	(_with("8004050000000100"), True),
	(_with("40060100"), True),
	(_with("c0070600010a000001"), True),			# six, with four octets
	(_with("c00800"), True),
	(_with("c00806fbf00001fbf0"), True),
	(_with("c0010100"), True),				# 6.3: flags
	(_with("00010100"), True),
	(_with("60010100"), True),
	(_with("c0040400000001"), True),
	(_with("40020205 00".replace(" ", "")), True),		# a fifth segment kind
	(_with("4002020200"), True),				# RFC 7606, 7.2: no AS
	(_with("400205020100000 1".replace(" ", "")), True),	# its path cut
	(_with("5001000100"), False),				# two bytes of length
	(_with("50010001"), True),				# and one of them gone
	(_with("c06300"), False),				# an unknown attribute
	(_message(4), False),
	(_message(4, b"\0"), True),				# 4.4: the header alone
	(_message(6), True),
	(_message(3, b"\6"), True),
	(_message(1, bytes.fromhex("04fbf0005ac000020100")), False),
	(_message(1, bytes.fromhex("04fbf00000c000020100")), False),
	(_message(1, bytes.fromhex("04fbf00002c000020100")), True),
	(_message(1, bytes.fromhex("03fbf0005ac000020100")), True),
	(_message(1, bytes.fromhex("04fbf0005ac00002010000")), True),
	(b"\xfe" + _message(4)[1:], True),			# 4.1: the marker
	(b"\xff" * 16 + b"\0\x12\4", True),			# shorter than itself
])
def test_what_a_message_may_not_be(bgp: Any, data: bytes,
		refused: bool) -> None:
	view = bgp.session.at(bgp.Message(bytearray(data)), 0, len(data))
	if not refused:
		view.validate()
		return
	with pytest.raises((bgp.ConstraintError, bgp.BoundsError,
	                    bgp.VersionError)):
		view.validate()


def test_a_width_is_the_sessions(bgp: Any) -> None:
	"""No UPDATE says how wide its AS numbers are: one path of six bytes is
	an AS of four octets, or a segment of one AS of two and two bytes that
	are no segment."""
	data = _with(PATH)
	bgp.session.at(bgp.Message(data), 0, len(data)).validate()
	with pytest.raises((bgp.ConstraintError, bgp.BoundsError)):
		bgp.old_session.at(bgp.Message(data), 0, len(data)).validate()
