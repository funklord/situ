"""`example/pci`: configuration space drawn at random, and what `lspci` says.

`lspci -F` decodes a dump as it decodes a device, so it is asked about
functions no machine here has: every kind of address register beside every
other, and capabilities in any order in the 256 bytes.
"""

from __future__ import annotations

import importlib.util
import random
import re
import shutil
import struct
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]

LSPCI = shutil.which("lspci") or shutil.which("lspci", path="/usr/sbin:/sbin")


@pytest.fixture(scope="module")
def pci(tmp_path_factory: pytest.TempPathFactory) -> Any:
	where = tmp_path_factory.mktemp("pci")
	subprocess.run([sys.executable, str(ROOT / "bin" / "situc"), "build",
	                "--target", "python", str(ROOT / "example/pci/pci.situ"),
	                "--out", str(where)], check=True, capture_output=True)
	shutil.copy(ROOT / "runtime/python/situ_runtime.py", where)
	sys.path.insert(0, str(where))
	try:
		spec = importlib.util.spec_from_file_location("pci_read", where / "pci.py")
		assert spec is not None and spec.loader is not None
		module = importlib.util.module_from_spec(spec)
		spec.loader.exec_module(module)
		setattr(module, "runtime", sys.modules["situ_runtime"])
	finally:
		sys.path.remove(str(where))
	return module


def function(draw: random.Random, bridge: bool) -> bytes:
	"""A function's 256 bytes: addresses of each kind, and a list of what it
	can do that goes back and forth."""
	data = bytearray(256)
	struct.pack_into("<HHHHBBBBBBBB", data, 0, 0x8086, draw.randrange(0xFFFF),
	                 draw.randrange(0x800) & ~0x80,
	                 draw.randrange(0x10000) & 0xF9E8 | 0x10,
	                 draw.randrange(256), 0, 4 if bridge else 0,
	                 6 if bridge else 2, 16, 0, int(bridge), 0)
	at, last = 0x10, 0x18 if bridge else 0x28
	while at < last:
		kind = draw.choice("iwmz" if at + 8 <= last else "imz")
		if kind == "i":
			struct.pack_into("<I", data, at, draw.randrange(4, 0x10000) & ~3 | 1)
		elif kind == "m":
			struct.pack_into("<I", data, at, draw.randrange(1 << 12, 1 << 32)
			                 & ~0xFFF | draw.choice((0, 8)))
		elif kind == "w":
			struct.pack_into("<Q", data, at, draw.randrange(1 << 12, 1 << 44)
			                 & ~0xFFF | 4 | draw.choice((0, 8)))
			at += 4
		at += 4
	places = list(range(0x40, 0x100, 0x18))
	draw.shuffle(places)
	places = places[:draw.randrange(7)]
	if places:
		data[0x34] = places[0]
	else:
		data[6] &= ~0x10
	for at, then in zip(places, [*places[1:], 0]):
		data[at:at + 0x18] = draw.randbytes(0x18)
		data[at]     = draw.choice((1, 3, 5, 9, 0x0D, 0x10, 0x11))
		data[at + 1] = then | draw.randrange(4)		# two bits say nothing
		if data[at] == 9:
			data[at + 2] = 0x18
	data[0x3D] = draw.randrange(5)
	return bytes(data)


def said_by_lspci(data: bytes, where: Path) -> str:
	dump = where / "dump"
	dump.write_text("00:1f.0 x\n" + "".join(
		f"{at:02x}: {data[at:at + 16].hex(' ')}\n" for at in range(0, 256, 16)))
	assert LSPCI is not None
	return subprocess.run([LSPCI, "-F", str(dump), "-nvv"], check=True,
	                      capture_output=True, text=True).stdout


def sign(on: int) -> str:
	return "+" if on else "-"


def regions(held: Any) -> list[str]:
	"""The addresses, each by the register it begins in."""
	found, at = [], 0
	for index in range(held.addresses_count):
		one = held.addresses(index)
		if one.low & 1:
			if one.low & ~3:
				found.append(f"Region {at}: I/O ports at {one.low & ~3:04x}")
		else:
			place = one.low & ~15 | (one.high_upper << 32 if one.wide else 0)
			if place:
				found.append(
					f"Region {at}: Memory at {place:08x} "
					f"({64 if one.wide else 32}-bit, "
					f"{'' if one.low & 8 else 'non-'}prefetchable)")
		at += 1 + one.wide
	return found


def printed(said: str) -> list[str]:
	"""`lspci`'s lines for them, without one it has too many: of a dump it
	prints an address's upper half again, as the address register it is not.
	Of a device the kernel tells it which registers those are."""
	lines = [line.split(" [")[0].strip() for line in said.splitlines()
	         if "Region " in line]
	wide  = {int(line.split()[1][:-1]) + 1 for line in lines
	         if "(64-bit" in line}
	kept: list[str] = []
	for line in lines:
		at = int(line.split()[1][:-1])
		if at in wide and any(f"Region {at - 1}:" in one for one in kept):
			continue
		kept.append(line)
	return kept


def capabilities(pci: Any, config: Any) -> list[str]:
	"""What the list says, in `lspci`'s words."""
	found: list[str] = []
	if not config.state.has_capabilities:
		return found
	one, at = config.first_list_view, config.capabilities & 0xFC
	while True:
		told = f"[{at:02x}] "
		if one.id == pci.feature.power_management:
			held  = one.body_management
			told += f"Power Management version {held.version}"
			found += [told, f"PME-Enable{sign(held.pme_enabled)} "
			                f"DSel={held.data_select} DScale={held.data_scale} "
			                f"PME{sign(held.pme_status)}"]
		elif one.id == pci.feature.msi:
			held  = one.body_signalled
			told += (f"MSI: Enable{sign(held.enabled)} Count="
			         f"{1 << held.in_use}/{1 << held.capable} "
			         f"Maskable{sign(held.masked)} 64bit{sign(held.wide)}")
			high  = f"{held.upper_address_high:08x}" if held.wide else ""
			found += [told, f"Address: {high}{held.address_low:08x}  "
			                f"Data: {held.data:04x}"]
			if held.masked:
				found.append(f"Masking: {held.masks_vectors.masked:08x}  "
				             f"Pending: {held.masks_vectors.pending:08x}")
		elif one.id == pci.feature.vendor:
			found.append(told + "Vendor Specific Information: "
			             f"Len={one.body_private.length:02x}")
		elif one.id == pci.feature.bridge_subsystem:
			held = one.body_board
			found.append(told + f"Subsystem: {held.vendor:04x}:{held.device:04x}")
		elif one.id == pci.feature.express:
			found += [told + f"Express (v{one.body_link.version})",
			          f"IntMsgNum {one.body_link.message}"]
		elif one.id == pci.feature.msi_x:
			held = one.body_table
			found += [told + f"MSI-X: Enable{sign(held.enabled)} "
			                 f"Count={held.last + 1} "
			                 f"Masked{sign(held.all_masked)}",
			          f"Vector table: BAR={held.table_address} "
			          f"offset={held.table_offset << 3:08x}",
			          f"PBA: BAR={held.pending_address} "
			          f"offset={held.pending_offset << 3:08x}"]
		else:
			assert one.id == pci.feature.vital_product
			found.append(told + "Vital Product Data")
		if not one.next & 0xFC:
			return found
		one, at = one.then_following_view, one.next & 0xFC


@pytest.mark.skipif(LSPCI is None, reason="no lspci")
@pytest.mark.parametrize("bridge", [False, True], ids=["device", "bridge"])
def test_a_drawn_function_is_read_as_lspci_reads_it(pci: Any, bridge: bool,
		tmp_path: Path) -> None:
	draw  = random.Random(int(bridge))
	asked = 0
	for _ in range(150):
		data   = function(draw, bridge)
		config = pci.config.at(pci.runtime.Message(data), 0, len(data))
		config.validate()
		said = said_by_lspci(data, tmp_path)
		held = config.header_bridge if bridge else config.header_device
		told = regions(held)
		assert printed(said) == told, (data.hex(), said)
		told = capabilities(pci, config)
		at   = 0
		for one in told:
			found = said.find(one, at)
			assert found >= 0, (one, data.hex(), said)
			at = found
		assert len(re.findall(r"Capabilities: \[", said)) == len(
			[one for one in told if one.startswith("[")]), (data.hex(), said)
		control = config.control
		assert (f"Control: I/O{sign(control.io)} Mem{sign(control.memory)} "
		        f"BusMaster{sign(control.master)} "
		        f"SpecCycle{sign(control.special_cycles)} "
		        f"MemWINV{sign(control.write_invalidate)} "
		        f"VGASnoop{sign(control.palette_snoop)} "
		        f"ParErr{sign(control.parity_response)} Stepping- "
		        f"SERR{sign(control.serr)} "
		        f"FastB2B{sign(control.fast_back_to_back)} "
		        f"DisINTx{sign(control.interrupt_disable)}") in said
		if bridge:
			assert (f"primary={held.primary:02x}, "
			        f"secondary={held.secondary:02x}, "
			        f"subordinate={held.subordinate:02x}, "
			        f"sec-latency={held.secondary_latency}") in said, said
		asked += len(told)
	assert asked > 300


def test_a_list_that_comes_back_to_itself_is_refused(pci: Any) -> None:
	"""Of a device that answers at random: 0x40 to 0x58 and back."""
	data = bytearray(256)
	struct.pack_into("<HHHH", data, 0, 0x8086, 1, 0, 0x10)
	data[0x34], data[0x40:0x42], data[0x58:0x5A] = 0x40, b"\3\x58", b"\3\x40"
	with pytest.raises(pci.runtime.SituError):
		pci.config.at(pci.runtime.Message(bytes(data)), 0, 256).validate()
	data[0x59] = 0
	pci.config.at(pci.runtime.Message(bytes(data)), 0, 256).validate()


def test_a_slot_nothing_answers_from_is_refused(pci: Any) -> None:
	with pytest.raises(pci.runtime.ConstraintError, match="absent"):
		pci.config.at(pci.runtime.Message(b"\xff" * 256), 0, 256).validate()
