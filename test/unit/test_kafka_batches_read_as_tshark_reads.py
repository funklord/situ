"""`example/kafka`: record batches, read as tshark's Kafka dissector does.

The batches are written here from the documentation's "Message Format" and put
in a produce request, which is how tshark meets one. Its CRC verdict, each
batch's facts, and each record's key, value, time and headers have to be what
situ reads; so a batch this file wrote wrongly is one tshark says is wrong.
"""

from __future__ import annotations

import gzip
import importlib.util
import json
import shutil
import struct
import subprocess
import sys
from pathlib import Path
from typing import Any, NamedTuple

import pytest

ROOT = Path(__file__).resolve().parents[2]
HAVE = shutil.which("tshark") is not None and shutil.which("text2pcap") is not None


class Record(NamedTuple):
	key:     bytes | None
	value:   bytes | None
	time:    int = 0
	headers: tuple[tuple[str, bytes | None], ...] = ()


def crc32c(data: bytes) -> int:
	"""RFC 3720's, bit by bit: nothing of situ's own."""
	crc = 0xFFFFFFFF
	for byte in data:
		crc ^= byte
		for _ in range(8):
			crc = crc >> 1 ^ (0x82F63B78 if crc & 1 else 0)
	return crc ^ 0xFFFFFFFF


def varint(value: int) -> bytes:
	value = value * 2 if value >= 0 else -value * 2 - 1
	out = bytearray()
	while value > 127:
		out.append(value & 127 | 128)
		value >>= 7
	return bytes([*out, value])


def _bytes(data: bytes | None) -> bytes:
	return varint(-1) if data is None else varint(len(data)) + data


def batch(records: list[Record], base: int = 0, packed: bool = False,
		flags: int = 0, producer: tuple[int, int, int] = (-1, -1, -1)) -> bytes:
	held = b""
	for at, one in enumerate(records):
		body = (b"\0" + varint(one.time) + varint(at) + _bytes(one.key)
		        + _bytes(one.value) + varint(len(one.headers))
		        + b"".join(_bytes(name.encode()) + _bytes(value)
		                   for name, value in one.headers))
		held += varint(len(body)) + body
	if packed:
		held = gzip.compress(held, mtime=0)
	start = 1_700_000_000_000
	after = struct.pack(
		">HiqqqhiI", flags | packed, len(records) - 1, start,
		start + max(one.time for one in records), *producer, len(records)) + held
	return struct.pack(">qiibI", base, 9 + len(after), 0, 2, crc32c(after)) + after


SEGMENT = [
	([Record(b"k1", b"v1"), Record(None, b"no key", 5),
	  Record(b"gone", None, 300), Record(b"", b"", 70_000)], {}),
	([Record(b"id", b"x" * 200, 1, (("trace", b"\x01\x02"), ("none", None)))],
	 dict(base=4, flags=0x18, producer=(4_000_000_001, 7, 90))),
	([Record(None, b"packed " * 30)] * 3, dict(base=5, packed=True)),
]


def _segment() -> bytes:
	return b"".join(batch(held, **how) for held, how in SEGMENT)  # type: ignore[arg-type]


def _tshark(data: bytes, tmp: Path) -> list[dict[str, Any]]:
	"""The batches as tshark's tree has them, in a produce request."""
	def text(value: bytes) -> bytes:
		return struct.pack(">h", len(value)) + value
	body = (struct.pack(">hhi", 0, 7, 1) + text(b"situ") + struct.pack(
		">hhii", -1, 1, 1000, 1) + text(b"topic")
		+ struct.pack(">iii", 1, 0, len(data)) + data)
	wire = struct.pack(">i", len(body)) + body
	dump = tmp / "k.od"
	dump.write_text("".join(f"{at:06x} {wire[at:at + 16].hex(' ')}\n"
	                        for at in range(0, len(wire), 16)))
	subprocess.run(["text2pcap", "-q", "-T", "40000,9092", str(dump),
	                str(tmp / "k.pcap")], check=True, timeout=60)
	said = subprocess.run(
		["tshark", "-r", str(tmp / "k.pcap"), "-T", "json", "--no-duplicate-keys"],
		capture_output=True, text=True, check=True, timeout=120).stdout
	found: list[dict[str, Any]] = []

	def walk(node: object) -> None:
		if isinstance(node, list):
			for one in node:
				walk(one)
		elif isinstance(node, dict):
			if "kafka.batch_crc" in node:
				found.append(node)
				return
			for one in node.values():
				walk(one)
	walk(json.loads(said))
	return found


@pytest.fixture(scope="module")
def kafka(tmp_path_factory: pytest.TempPathFactory) -> Any:
	out = tmp_path_factory.mktemp("kafka")
	subprocess.run([sys.executable, "-m", "situc", "build", "--target", "python",
	                str(ROOT / "example" / "kafka" / "kafka.situ"), "--out",
	                str(out)], cwd=ROOT, check=True, capture_output=True)
	sys.path.insert(0, str(ROOT / "runtime" / "python"))
	spec = importlib.util.spec_from_file_location("kafka_made", out / "kafka.py")
	assert spec is not None and spec.loader is not None
	module = importlib.util.module_from_spec(spec)
	sys.modules["kafka_made"] = module
	spec.loader.exec_module(module)
	return module


def _records(data: Any) -> list[dict[str, Any]]:
	"""Each record as the schema reads it, in tshark's names."""
	found = []
	for at in range(data.each_count):
		one = data.each(at).held_view
		found.append({
			"offset":  one.offset_delta,
			"time":    one.timestamp_delta,
			"key":     bytes(one.key).hex(":"),
			"value":   bytes(one.value).hex(":"),
			"null":    (one.key_length < 0, one.value_length < 0),
			"headers": [(bytes(held.key).decode(), bytes(held.value).hex(":"))
			            for held in map(one.headers, range(one.headers_count))]})
	return found


@pytest.mark.skipif(not HAVE, reason="no tshark and text2pcap")
def test_situ_reads_the_batches_tshark_reads(kafka: Any, tmp_path: Path) -> None:
	data  = _segment()
	said  = _tshark(data, tmp_path)
	whole = kafka.segment.at(kafka.Message(bytearray(data)), 0, len(data))
	whole.validate()
	assert whole.each_count == len(said) == len(SEGMENT)
	for at, held in enumerate(said):
		one = whole.each(at)
		one.crc_check()
		assert one.crc_compute() == int(held["kafka.batch_crc"], 16)
		for ours, theirs in (
				("base_offset", "offset"), ("length", "message_size"),
				("leader_epoch", "leader_epoch"),
				("compression", "batch_codec"),
				("log_append_time", "batch_timestamp_type"),
				("transactional", "batch_transactional"),
				("control", "batch_control_batch"),
				("last_offset_delta", "batch_last_offset_delta"),
				("producer_id", "producer_id"),
				("producer_epoch", "producer_epoch"),
				("base_sequence", "batch_base_sequence"),
				("record_count", "batch_size")):
			assert int(getattr(one, ours)) == int(held[f"kafka.{theirs}"]), ours
		shown = held["Record"]
		shown = shown if isinstance(shown, list) else [shown]
		assert len(shown) == one.record_count
		if one.compression:
			assert b"packed packed" in gzip.decompress(bytes(one.data_packed))
			continue
		for index, record in enumerate(_records(one.data_plain)):
			seen = shown[index]
			assert one.base_offset + record["offset"] == int(seen["kafka.offset"])
			assert record["key"]   == seen["kafka.message_key"]
			assert record["value"] == seen["kafka.message_value"]
			notes = seen["Headers"] or {}
			assert record["headers"] == [
				(note["kafka.header_key"], note["kafka.header_value"])
				for note in notes.values()]


def test_no_key_is_not_an_empty_one(kafka: Any) -> None:
	data  = batch(SEGMENT[0][0])
	whole = kafka.batch.at(kafka.Message(bytearray(data)), 0, len(data))
	whole.validate()
	assert [one["null"] for one in _records(whole.data_plain)] \
		== [(False, False), (True, False), (False, True), (False, False)]


@pytest.mark.parametrize("name, at, value", [
	("a length below the least",  11, 48), ("magic 1", 16, 1),
	("a codec nobody has",        22, 5),  ("one record too many", 60, 5),
	("one record too few", 60, 3),
	("a record past the batch",   61, 0x7E), ("a key of -2 bytes", 65, 3)])
def test_what_is_refused(kafka: Any, name: str, at: int, value: int) -> None:
	data = bytearray(batch(SEGMENT[0][0]))
	assert data[at] != value, name
	data[at] = value
	with pytest.raises(kafka.SituError):
		kafka.segment.at(kafka.Message(data), 0, len(data)).validate()


def test_a_record_past_its_batchs_last_is_refused(kafka: Any) -> None:
	"""The fourth record's offset is 3; the CRC is not what refuses it."""
	for last, refused in ((3, False), (4, False), (2, True), (-1, True)):
		data = bytearray(batch(SEGMENT[0][0]))
		data[23:27] = struct.pack(">i", last)
		data[17:21] = struct.pack(">I", crc32c(bytes(data[21:])))
		whole = kafka.segment.at(kafka.Message(data), 0, len(data))
		if refused:
			with pytest.raises(kafka.ConstraintError, match="offset_past_last"):
				whole.validate()
		else:
			whole.validate()


def test_a_changed_byte_is_the_crcs(kafka: Any) -> None:
	data = bytearray(batch(SEGMENT[0][0]))
	data[-3] ^= 1
	whole = kafka.batch.at(kafka.Message(data), 0, len(data))
	with pytest.raises(kafka.ChecksumError):
		whole.crc_check()
