"""`example/sctp`: packets drawn at random, and what tshark says of them.

Chunks of every kind the schema types, parameters and causes inside them,
each padded to four bytes or, as the last of its chunk, left for the chunk to
pad; and a CRC-32C that is right, or stored the other way round.
"""

from __future__ import annotations

import importlib.util
import ipaddress
import random
import shutil
import struct
import subprocess
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import Any
from xml.etree import ElementTree

import pytest

ROOT = Path(__file__).resolve().parents[2]
HAVE = shutil.which("tshark") is not None and shutil.which("text2pcap") is not None


@pytest.fixture(scope="module")
def sctp(tmp_path_factory: pytest.TempPathFactory) -> Any:
	where = tmp_path_factory.mktemp("sctp")
	subprocess.run([sys.executable, str(ROOT / "bin" / "situc"), "build",
	                "--target", "python", str(ROOT / "example/sctp/sctp.situ"),
	                "--out", str(where)], check=True, capture_output=True)
	shutil.copy(ROOT / "runtime/python/situ_runtime.py", where)
	sys.path.insert(0, str(where))
	try:
		spec = importlib.util.spec_from_file_location("sctp_read",
		                                              where / "sctp.py")
		assert spec is not None and spec.loader is not None
		module = importlib.util.module_from_spec(spec)
		spec.loader.exec_module(module)
		setattr(module, "runtime", sys.modules["situ_runtime"])
	finally:
		sys.path.remove(str(where))
	return module


def crc32c(data: bytes) -> int:
	crc = 0xFFFFFFFF
	for byte in data:
		crc ^= byte
		for _ in range(8):
			crc = crc >> 1 ^ (0x82F63B78 if crc & 1 else 0)
	return crc ^ 0xFFFFFFFF


def padded(data: bytes) -> bytes:
	return data + bytes(-len(data) % 4)


def joined(items: list[bytes]) -> bytes:
	"""Each padded but the last, which its chunk pads."""
	return b"".join(padded(one) for one in items[:-1]) + (
		items[-1] if items else b"")


def parameter(draw: random.Random) -> bytes:
	kind = draw.choice((5, 6, 7, 9, 12, 0x8000, 0x8008, 0xC000))
	body = {5: draw.randbytes(4), 6: draw.randbytes(16),
	        7: draw.randbytes(draw.randrange(1, 30)), 9: draw.randbytes(4),
	        12: struct.pack(">HH", 5, 6)[:draw.choice((2, 4))],
	        0x8008: bytes(draw.choices((192, 130, 193, 128), k=draw.randrange(1, 5))),
	        }.get(kind, b"")
	return struct.pack(">HH", kind, 4 + len(body)) + body


def cause(draw: random.Random) -> bytes:
	kind = draw.choice((1, 2, 3, 4, 5, 7, 8, 9, 10, 11, 12, 13))
	if kind == 2:
		count = draw.randrange(1, 4)
		body  = struct.pack(">I", count) + b"".join(
			struct.pack(">H", draw.choice((5, 7, 12))) for _ in range(count))
	elif kind in (8, 11):
		body = joined([parameter(draw) for _ in range(draw.randrange(1, 3))])
	else:
		body = {1: struct.pack(">HH", draw.randrange(99), 0),
		        3: draw.randbytes(4), 5: struct.pack(">HH", 5, 8) + draw.randbytes(4),
		        9: draw.randbytes(4), 12: draw.randbytes(draw.randrange(9)),
		        13: draw.randbytes(draw.randrange(9))}.get(kind, b"")
	return struct.pack(">HH", kind, 4 + len(body)) + body


def chunk(draw: random.Random) -> bytes:
	kind = draw.choice((0, 0, 1, 2, 3, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 192))
	if kind == 0:
		body = struct.pack(">IHHI", draw.randrange(1 << 32), draw.randrange(99),
		                   draw.randrange(99), 0) + draw.randbytes(
			draw.randrange(1, 20))
	elif kind in (1, 2):
		body = struct.pack(">IIHHI", draw.randrange(1, 1 << 32),
		                   draw.randrange(1500, 1 << 20), draw.randrange(1, 99),
		                   draw.randrange(1, 99), draw.randrange(1 << 32)) \
			+ joined([parameter(draw) for _ in range(draw.randrange(4))])
	elif kind == 3:
		gaps, twice = draw.randrange(4), draw.randrange(4)
		body = struct.pack(">IIHH", draw.randrange(1 << 31),
		                   draw.randrange(1 << 20), gaps, twice)
		for at in range(gaps):
			body += struct.pack(">HH", 10 * at + 2, 10 * at + 5)
		body += draw.randbytes(4 * twice)
	elif kind in (4, 5):
		held = draw.randbytes(draw.randrange(1, 20))
		body = struct.pack(">HH", 1, 4 + len(held)) + held
	elif kind in (6, 9):
		body = joined([cause(draw) for _ in range(draw.randrange(1, 3))])
	elif kind in (7, 12, 13):
		body = draw.randbytes(4)
	elif kind == 10:
		body = draw.randbytes(draw.randrange(1, 20))
	elif kind == 192:
		body = draw.randbytes(4) + struct.pack(">HH", 3, 4) * draw.randrange(3)
	else:
		body = b""
	flags = 3 if kind == 0 else 0
	return struct.pack(">BBH", kind, flags, 4 + len(body)) + body


def packet(draw: random.Random) -> bytes:
	data = struct.pack(">HHII", draw.randrange(20000, 30000),
	                   draw.randrange(20000, 30000), draw.randrange(1, 1 << 32), 0)
	data += b"".join(padded(chunk(draw)) for _ in range(draw.randrange(1, 5)))
	stored = crc32c(data).to_bytes(4, "little")
	return data[:8] + (stored if draw.random() < .8 else stored[::-1]) \
		+ data[12:]


def told_by_tshark(packets: list[bytes], tmp: Path) -> list[dict[str, list[str]]]:
	"""Every `sctp.` field of each, by name and in order."""
	dump = tmp / "s.od"
	dump.write_text("\n".join(
		"".join(f"{at:06x} {data[at:at + 16].hex(' ')}\n"
		        for at in range(0, len(data), 16)) for data in packets))
	subprocess.run(["text2pcap", "-q", "-i", "132", str(dump),
	                str(tmp / "s.pcap")], check=True, timeout=60)
	# PDML and not JSON, which puts fields of one name side by side.
	said = ElementTree.fromstring(subprocess.run(
		["tshark", "-r", str(tmp / "s.pcap"), "-T", "pdml",
		 "-o", "sctp.checksum:CRC 32c", "-o", "sctp.ulp_dissection:FALSE",
		 "-o", "sctp.reassembly:FALSE"],
		capture_output=True, text=True, check=True, timeout=120).stdout)
	every = []
	for one in said.iter("packet"):
		found: dict[str, list[str]] = {}
		for proto in one.findall("proto[@name='sctp']"):
			for field in proto.iter("field"):
				found.setdefault(field.get("name", ""), []).append(
					field.get("show", ""))
		every.append(found)
	return every


def told_by_situ(sctp: Any, data: bytes) -> dict[str, list[int | str]]:
	"""The same, of the fields the schema has."""
	held: dict[str, list[int | str]] = {}

	def say(name: str, value: int | str) -> None:
		held.setdefault(f"sctp.{name}", []).append(value)

	def each(view: Any, name: str) -> Iterator[Any]:
		for at in range(getattr(view, f"{name}_count")):
			yield getattr(view, name)(at)

	def parameters(one: Any) -> None:
		say("parameter_type", int(one.type))
		say("parameter_length", one.length)
		if one.type == sctp.setting_kind.ipv4_address:
			say("parameter_ipv4_address",
			    str(ipaddress.ip_address(bytes(one.value_v4))))
		elif one.type == sctp.setting_kind.ipv6_address:
			say("parameter_ipv6_address",
			    str(ipaddress.ip_address(bytes(one.value_v6))))
		elif one.type == sctp.setting_kind.cookie_preservative:
			say("parameter_cookie_preservative_incr", one.value_milliseconds)
		elif one.type == sctp.setting_kind.supported_addresses:
			for family in each(one, "value_families"):
				say("parameter_supported_address_type", family)
		elif one.type == sctp.setting_kind.supported_extensions:
			for kind in bytes(one.value_chunks):
				say("supported_chunk_type", kind)

	def causes(one: Any) -> None:
		say("cause_code", int(one.code))
		say("cause_length", one.length)
		code = sctp.cause_kind
		if one.code == code.invalid_stream:
			say("cause_stream_identifier", one.detail_stream.stream)
		elif one.code == code.missing_parameter:
			say("cause_nr_of_missing_parameters", one.detail_missing.count)
			for kind in each(one.detail_missing, "types"):
				say("cause_missing_parameter_type", int(kind))
		elif one.code == code.stale_cookie:
			say("cause_measure_of_staleness", one.detail_microseconds)
		elif one.code == code.no_user_data:
			say("cause_tsn", one.detail_tsn)
		elif one.code == code.unresolvable_address:
			parameters(one.detail_address)
		elif one.code == code.unrecognized_params:
			for inner in each(one, "detail_parameters"):
				parameters(inner)
		elif one.code == code.restart_new_addresses:
			for inner in each(one, "detail_addresses"):
				parameters(inner)

	view = sctp.packet.at(sctp.runtime.Message(data), 0, len(data))
	view.validate()
	say("srcport", view.source)
	say("dstport", view.destination)
	say("verification_tag", view.tag)
	try:
		view.crc_check()
		say("checksum.status", 1)
	except sctp.runtime.ChecksumError:
		say("checksum.status", 0)
	for one in each(view, "chunks"):
		say("chunk_type", int(one.type))
		say("chunk_flags", one.flags)
		say("chunk_length", one.length)
		kind = sctp.chunk_kind
		if one.type == kind.data:
			body = one.body_data
			say("data_tsn_raw", body.tsn)
			say("data_sid", body.stream)
			say("data_ssn", body.sequence)
			say("data_payload_proto_id", body.protocol)
		elif one.type in (kind.init, kind.init_ack):
			body = one.body_init
			lead = "init" if one.type == kind.init else "initack"
			say(f"{lead}_initiate_tag", body.tag)
			say(f"{lead}_credit", body.window)
			say(f"{lead}_nr_out_streams", body.streams_out)
			say(f"{lead}_nr_in_streams", body.streams_in)
			say(f"{lead}_initial_tsn", body.tsn)
			for inner in each(body, "parameters"):
				parameters(inner)
		elif one.type == kind.sack:
			body = one.body_sack
			say("sack_cumulative_tsn_ack_raw", body.acknowledged)
			say("sack_a_rwnd", body.window)
			say("sack_number_of_gap_blocks", body.gap_count)
			say("sack_number_of_duplicated_tsns", body.duplicate_count)
			for gap in each(body, "gaps"):
				say("sack_gap_block_start", gap.first)
				say("sack_gap_block_end", gap.last)
			for twice in each(body, "duplicates"):
				say("sack_duplicate_tsn", twice)
		elif one.type in (kind.heartbeat, kind.heartbeat_ack):
			parameters(one.body_info)
		elif one.type in (kind.abort, kind.error):
			for inner in each(one, "body_causes"):
				causes(inner)
		elif one.type == kind.shutdown:
			say("shutdown_cumulative_tsn_ack", one.body_acknowledged)
		elif one.type == kind.cookie_echo:
			say("cookie", bytes(one.body_cookie).hex(":"))
		elif one.type == kind.ecne:
			say("ecne_lowest_tsn", one.body_lowest_tsn)
		elif one.type == kind.cwr:
			say("cwr_lowest_tsn", one.body_lowest_tsn)
		elif one.type == kind.forward_tsn:
			say("forward_tsn_tsn", one.body_forward.tsn)
			for skipped in each(one.body_forward, "streams"):
				say("forward_tsn_sid", skipped.stream)
				say("forward_tsn_ssn", skipped.sequence)
	return held


@pytest.mark.skipif(not HAVE, reason="no tshark and text2pcap")
def test_situ_reads_what_tshark_reads(sctp: Any, tmp_path: Path) -> None:
	draw    = random.Random(9260)
	packets = [packet(draw) for _ in range(300)]
	theirs  = told_by_tshark(packets, tmp_path)
	assert len(theirs) == len(packets)
	seen: dict[str, int] = {}
	for data, said in zip(packets, theirs):
		for name, values in told_by_situ(sctp, data).items():
			told = [one if isinstance(ours, str) else int(one, 0)
			        for one, ours in zip(said.get(name, []), values)]
			assert told == values and len(said[name]) == len(values), (
				name, data.hex(), said.get(name), values)
			seen[name] = seen.get(name, 0) + len(values)
	assert len(seen) > 45 and sum(seen.values()) > 5000, seen


def test_what_no_peer_may_send_is_refused(sctp: Any) -> None:
	def told(body: str) -> None:
		data = bytes(12) + bytes.fromhex(body)
		sctp.packet.at(sctp.runtime.Message(data), 0, len(data)).validate()
	told("0b000004")
	for body in ("0b000003",			# shorter than its own head
	             "0b000008",			# and than what it says
	             "01000014" "00000000" "00010000" "0001" "0001" "00000001",
	             "00000006" "0000"):		# DATA without its TSN
		with pytest.raises(sctp.runtime.SituError):
			told(body)
