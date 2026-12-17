"""MQTT 5's properties: each in the packets it belongs to, once (26.1535).

The judge is paho's own table, `Properties.properties`, of which packets each
of the 27 may be in and what it holds. Every one is put in every packet that
has a list, alone and twice, and a packet is taken where paho allows it. Then
the packets behind CVE-2024-10525 and its like, in the four languages.
"""
from __future__ import annotations

import importlib.util
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

import fourway

ROOT   = Path(__file__).resolve().parents[2]
SCHEMA = ROOT / "example" / "mqtt5" / "mqtt5.situ"

#: A value of each of paho's types, `Properties.types` in its order.
VALUES = [b"\1", b"\0\7", b"\0\0\0\7", b"\5", b"\0\2\0\xff", b"\0\1a",
          b"\0\1a\0\1b"]
#: Given once only but these; a subscription's only in a PUBLISH (3.3.2.3.8).
USER, SUBSCRIPTION = 0x26, 0x0B


def _vint(value: int) -> bytes:
	out = b""
	while True:
		value, low = value >> 7, value & 127
		out += bytes([low | (128 if value else 0)])
		if not value:
			return out


def _packet(kind: int, held: bytes) -> bytes:
	"""A packet of `kind` with these properties and little else; 0 is the
	will's, in a CONNECT."""
	listed = _vint(len(held)) + held
	name   = b"\0\4MQTT\5"
	body   = {
		0:  name + b"\6\0\1\0" + b"\0\1i" + listed + b"\0\1t\0\1m",
		1:  name + b"\2\0\1" + listed + b"\0\1i",
		2:  b"\0\0" + listed, 3: b"\0\1t" + listed + b"x",
		8:  b"\0\1" + listed + b"\0\1t\0", 10: b"\0\1" + listed + b"\0\1t",
		9:  b"\0\1" + listed + b"\0", 11: b"\0\1" + listed + b"\0",
		14: b"\0" + listed, 15: b"\0" + listed,
	}.get(kind, b"\0\1\0" + listed)
	flags = 2 if kind in (6, 8, 10) else 0
	return bytes([(kind or 1) << 4 | flags]) + _vint(len(body)) + body


@pytest.fixture(scope="module")
def mqtt5(tmp_path_factory: pytest.TempPathFactory) -> Any:
	where = tmp_path_factory.mktemp("mqtt5")
	subprocess.run([sys.executable, str(ROOT / "bin" / "situc"), "build",
	                str(SCHEMA), "--target", "python", "--out", str(where)],
	               check=True, capture_output=True, timeout=300)
	sys.path.insert(0, str(ROOT / "runtime" / "python"))
	spec = importlib.util.spec_from_file_location("mqtt5_held",
	                                              where / "mqtt5.py")
	assert spec is not None and spec.loader is not None
	module = importlib.util.module_from_spec(spec)
	spec.loader.exec_module(module)
	return module


def _takes(module: Any, data: bytes) -> bool:
	try:
		module.packet.at(module.Message(bytearray(data)), 0,
		                 len(data)).validate()
	except module.SituError:
		return False
	return True


def test_every_property_is_taken_where_paho_allows_it(mqtt5: Any) -> None:
	properties = pytest.importorskip("paho.mqtt.properties")
	kinds = pytest.importorskip("paho.mqtt.packettypes").PacketTypes
	table = properties.Properties(kinds.CONNECT).properties
	assert len(table) == 27
	asked = 0
	for number, (held, where) in table.items():
		one = bytes([number]) + VALUES[held]
		# Its data alone says nothing: the method names what it is of.
		lead = b"\x15\0\1m" if number == 0x16 else b""
		for kind in (0, *range(1, 12), 14, 15):
			allowed = (kinds.WILLMESSAGE if kind == 0 else kind) in where
			assert _takes(mqtt5, _packet(kind, lead + one)) == allowed, \
				(number, kind)
			if allowed:
				again = number == USER or number == SUBSCRIPTION and kind == 3
				assert _takes(mqtt5, _packet(kind, lead + one + one)) == again, \
					(number, kind)
			asked += 1
	assert asked == 27 * 14


#: A packet, and whether MQTT 5 has it.
PACKETS = [
	(_packet(9, b""), True),
	# A SUBACK without a reason, which a client indexed (CVE-2024-10525).
	(b"\x90\x03\0\1\0", False),
	(b"\x82\x03\0\1\0", False),
	(b"\x82\x07\0\1\0\0\1t\0", True),
	# The same with flags 0, and with an identifier of zero.
	(b"\x80\x07\0\1\0\0\1t\0", False), (b"\x82\x07\0\0\0\0\1t\0", False),
	# PUBACK short, with a reason, and with a reason and no properties.
	(b"\x40\x02\0\1", True), (b"\x40\x03\0\1\0", True),
	(b"\x40\x04\0\1\0\0", True), (b"\x40\x02\0\0", False),
	# A list longer than the packet, and one a property runs out of.
	(b"\xe0\x02\0\5", False), (b"\xe0\x04\0\2\x11\0", False),
	# The client's name not UTF-8 (CVE-2017-7653), and with a NUL in it.
	(_packet(1, b"").replace(b"\0\1i", b"\0\1\xff"), False),
	(_packet(1, b"").replace(b"\0\1i", b"\0\1\0"), False),
	(_packet(1, b""), True),
	# A topic or a filter not UTF-8: held to its grammar, which lets it by.
	(_packet(3, b"").replace(b"\0\1t", b"\0\1\xff"), False),
	(_packet(8, b"").replace(b"\0\1t", b"\0\1\xff"), False),
	(_packet(10, b"").replace(b"\0\1t", b"\0\1\xff"), False),
	(b"\xc0\0", True), (b"\xc1\0", False),
]


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs all four toolchains")
def test_four_backends_judge_the_packets_alike(tmp_path: Path) -> None:
	command = fourway.build(tmp_path, SCHEMA)
	for data, fine in PACKETS:
		given = {}
		for name, run in command.items():
			said = fourway.answers(run, data, tmp_path)
			section = said.split("-- packet\n")[1].split("\n-- ")[0]
			given[name] = next(line for line in section.splitlines()
			                   if line.startswith(("validate ", "noview")))
		assert {line == "validate 0" for line in given.values()} == {fine}, \
			(data.hex(), given)
