"""example/dhcp: an exchange two clients had with dnsmasq, as tshark reads it
(26.1575).

Each message is put in a UDP datagram and read by tshark's own DHCP dissector,
and every option is compared: its code and its length in order, and the value
of those the schema types. Then the faults an option's length is where to find:
one whose length is shorter than its type, longer, or past the options' end.
"""
from __future__ import annotations

import importlib.util
import json
import os
import shutil
import struct
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

ROOT   = Path(__file__).resolve().parents[2]
TSHARK = shutil.which("tshark")


@pytest.fixture(scope="module")
def dhcp(tmp_path_factory: pytest.TempPathFactory) -> Any:
	where = tmp_path_factory.mktemp("dhcp")
	subprocess.run([sys.executable, str(ROOT / "bin" / "situc"), "build",
	                str(ROOT / "example/dhcp/dhcp.situ"), "--target", "python",
	                "--out", str(where)], check=True, capture_output=True,
	               timeout=300)
	sys.path.insert(0, str(ROOT / "runtime" / "python"))
	spec = importlib.util.spec_from_file_location("dhcp_generated",
	                                              where / "dhcp.py")
	assert spec is not None and spec.loader is not None
	module = importlib.util.module_from_spec(spec)
	spec.loader.exec_module(module)
	return module


def _vectors() -> "list[tuple[str, bytes]]":
	found = []
	for line in (ROOT / "example/dhcp/dhcp.vectors").read_text().splitlines():
		words = line.split()
		if len(words) > 2 and words[0] == "message":
			found.append((words[1], bytes.fromhex("".join(words[2:]))))
	return found


def _view(module: Any, data: bytes) -> Any:
	return module.message.at(module.Message(bytearray(data)), 0, len(data))


def _options(module: Any, view: Any) -> "list[tuple[int, int]]":
	"""Each option's code and length, pad and end left out as tshark does
	where they say nothing."""
	found = []
	for index in range(view.options_count):
		one = view.options(index)
		if one.code in (0, 255):
			continue
		found.append((one.code, one.body_data.length))
	return found


@pytest.mark.skipif(TSHARK is None, reason="no tshark")
def test_every_option_is_the_one_tshark_reads(dhcp: Any, tmp_path: Path) -> None:
	vectors = _vectors()
	capture = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
	for _, data in vectors:
		udp = struct.pack(">HHHH", 68, 67, 8 + len(data), 0) + data
		frame = bytes(12) + b"\x08\0" + struct.pack(
			">BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 1, 0, 64, 17, 0,
			bytes(4), bytes((255, 255, 255, 255))) + udp
		capture += struct.pack("<IIII", 1, 0, len(frame), len(frame)) + frame
	(tmp_path / "dhcp.pcap").write_bytes(capture)
	shown = json.loads(subprocess.run(
		[TSHARK or "tshark", "-r", str(tmp_path / "dhcp.pcap"), "-T", "json",
		 "-e", "dhcp.option.type", "-e", "dhcp.option.length",
		 "-e", "dhcp.id", "-e", "dhcp.ip.your", "-e", "dhcp.option.dhcp",
		 "-e", "dhcp.option.ip_address_lease_time",
		 "-e", "dhcp.option.dhcp_server_id", "-e", "dhcp.flags.bc"],
		check=True, capture_output=True, text=True, timeout=120).stdout)
	assert len(shown) == len(vectors)
	for (name, data), packet in zip(vectors, shown):
		said = packet["_source"]["layers"]
		view = _view(dhcp, data)
		view.validate()
		mine = _options(dhcp, view)
		theirs = [(int(code), int(length)) for code, length in zip(
			said["dhcp.option.type"], said.get("dhcp.option.length", []))
			if int(code) not in (0, 255)]
		assert mine == theirs, name
		assert view.transaction == int(said["dhcp.id"][0], 16), name
		assert ".".join(map(str, bytes(view.yours.octets))) \
			== said["dhcp.ip.your"][0], name
		assert view.broadcast == int(said["dhcp.flags.bc"][0] in ("1", "True")), name
		by_code = {view.options(i).code: view.options(i)
		           for i in range(view.options_count)}
		assert int(by_code[53].body_data.value_kind) \
			== int(said["dhcp.option.dhcp"][0]), name
		if 51 in by_code:
			assert by_code[51].body_data.value_lease_seconds \
				== int(said["dhcp.option.ip_address_lease_time"][0]), name
		if 54 in by_code:
			assert ".".join(map(str, bytes(
				by_code[54].body_data.value_server.octets))) \
				== said["dhcp.option.dhcp_server_id"][0], name


def _with(data: bytes, options: bytes) -> bytes:
	"""A message of the capture with other options."""
	return data[:240] + options


@pytest.mark.parametrize("options, error", [
	# A message type and nothing else, then a lease time of each length.
	(b"\x35\x01\x01\xff", None),
	(b"\x35\x01\x01\x33\x04\0\0\x0e\x10\xff", None),
	(b"\x35\x01\x01\x33\x03\0\0\x0e\xff", "BoundsError"),
	(b"\x35\x01\x01\x33\x05\0\0\x0e\x10\x00\xff", None),
	# The length past the end of the message: the options then have no end,
	# which every reader of a run cut short says (26.926).
	(b"\x35\x01\x01\x0c\x09ab", "ConstraintError"),
	# No message type, two, and no end.
	(b"\x01\x04\xff\xff\xff\0\xff", "ConstraintError"),
	(b"\x35\x01\x01\x35\x01\x03\xff", "ConstraintError"),
	(b"\x35\x01\x01", "ConstraintError"),
	# A list of addresses that is not whole ones, and an empty one.
	(b"\x35\x01\x01\x03\x05\xc0\0\x02\x01\x00\xff", "BoundsError"),
	(b"\x35\x01\x01\x03\x00\xff", "ConstraintError"),
	(b"\x35\x01\x01\x3d\x01\x01\xff", "ConstraintError"),
	(b"\x35\x01\x01\x3d\x07\x01\x3a\xe5\xf6\x3b\x11\x20\xff\0\0", None),
])
def test_an_options_length_frames_its_value(dhcp: Any, options: bytes,
		error: "str | None") -> None:
	data = _with(_vectors()[0][1], options)
	view = _view(dhcp, data)
	if error is None:
		view.validate()
		return
	with pytest.raises(getattr(dhcp, error)):
		view.validate()


@pytest.mark.parametrize("identifier, short", [
	(b"\x3d\x01\x01", True),
	(b"\x3d\x07\x01\x3a\xe5\xf6\x3b\x11\x20", False),
	(b"", False),
])
def test_the_dissector_says_a_short_identifier(dhcp: Any, tmp_path: Path,
		identifier: bytes, short: bool) -> None:
	"""`o.body.data.length` is read through the option's `default` arm,
	which names no case, and the dissector read through a named one alone:
	`short_identifier` was a comment (26.1628). Said as Python says it."""
	sys.path.insert(0, str(ROOT / "test" / "unit"))
	from test_dissector import LUA, read_back_experts
	from situc.cli import analyse
	from situc.dissector import generate
	from situc.parser import parse
	if LUA is None:
		pytest.skip("no Lua interpreter")
	source, resolved, _ = analyse(ROOT / "example" / "dhcp" / "dhcp.situ")
	lua = tmp_path / "dhcp.lua"
	lua.write_text(generate(parse(source), resolved, "dhcp"),
	               encoding="ascii")
	data = _with(_vectors()[0][1], b"\x35\x01\x01" + identifier + b"\xff")
	view = _view(dhcp, data)
	python = view.MSG_SHORT_IDENTIFIER in view.messages()
	said = "message.short_identifier" in [
		abbrev for abbrev, _, _ in read_back_experts(lua, "message", data)]
	assert said == python == short


#: dhcp.situ reaches `relate` with `answers`, and no driver builds it:
#: `test_a_schema_above_view_is_compiled_at_its_reach` counts it compiled
#: here, by this name.
COMPILED_AT_REACH = ROOT / "example" / "dhcp" / "dhcp.situ"
CC    = shutil.which("gcc") or shutil.which("cc")
CXX   = shutil.which("g++") or shutil.which("c++")
RUSTC = shutil.which("rustc")


def _run(argv: "list[str]", cwd: Path,
		env: "dict[str, str] | None" = None) -> None:
	ran = subprocess.run(argv, cwd=cwd, capture_output=True, text=True,
	                     timeout=300, env=env)
	assert ran.returncode == 0, ran.stderr[-3000:]


@pytest.mark.parametrize("target", ["c", "cpp", "rust", "python"])
def test_dhcp_compiles_at_its_reach(tmp_path: Path, target: str) -> None:
	"""dhcp.situ built at `relate` and compiled under the strict flags, the
	rung no corpus sweep reaches (26.604)."""
	from situc import layers, parser
	from situc.diagnostics import Source
	schema = parser.parse(Source(str(COMPILED_AT_REACH),
	                             COMPILED_AT_REACH.read_text(encoding="utf-8")))
	assert layers.reach(schema) == "relate"
	out = tmp_path / target
	done = subprocess.run([sys.executable, str(ROOT / "bin" / "situc"),
	                       "build", "--target", target, "--layer", "relate",
	                       str(COMPILED_AT_REACH), "--out", str(out)],
	                      capture_output=True, text=True, timeout=300)
	assert done.returncode == 0, done.stderr
	runtime = ROOT / "runtime"
	if target == "c":
		if CC is None:
			pytest.skip("needs cc")
		_run([CC, "-std=c11", "-Wall", "-Wextra", "-Werror", "-Wconversion",
		      "-Wsign-conversion", f"-I{runtime / 'c'}", "-I.", "-c",
		      "dhcp_relate.c", "-o", "dhcp_relate.o"], out)
	elif target == "cpp":
		if CXX is None:
			pytest.skip("needs c++")
		(out / "m.cpp").write_text('#include "dhcp_relate.hpp"\n'
		                           "int main() { return 0; }\n",
		                           encoding="ascii")
		_run([CXX, "-std=c++17", "-Wall", "-Wextra", "-Werror", "-Wconversion",
		      "-Wsign-conversion", "-I.", f"-I{runtime / 'cpp'}",
		      f"-I{runtime / 'c'}", "-fsyntax-only", "m.cpp"], out)
	elif target == "rust":
		if RUSTC is None:
			pytest.skip("needs rustc")
		(out / "situ_rt.rs").write_text(
			(runtime / "rust" / "situ_rt.rs").read_text(encoding="ascii")
			.replace("#![no_std]\n", ""), encoding="ascii")
		(out / "lib.rs").write_text("pub mod situ_rt;\npub mod dhcp;\n"
		                            "pub mod dhcp_relate;\n", encoding="ascii")
		_run([RUSTC, "--edition", "2021", "--crate-type", "lib", "-D",
		      "warnings", "lib.rs", "-o", "libdhcp.rlib"], out)
	else:
		_run([sys.executable, "-c", "import dhcp_relate"], out,
		     {**os.environ, "PYTHONPATH": str(runtime / "python")})


def test_an_answer_is_to_its_own_query(dhcp: Any, tmp_path: Path) -> None:
	"""`answers` over the captured exchange: each offer and acknowledgement
	answers the discover and request of its own client, and not the other's
	(26.1575)."""
	out = tmp_path / "relate"
	subprocess.run([sys.executable, str(ROOT / "bin" / "situc"), "build",
	                str(COMPILED_AT_REACH), "--target", "python", "--layer",
	                "relate", "--out", str(out)], check=True,
	               capture_output=True, timeout=300)
	# In a process of its own: `import dhcp` by that name, which the
	# relation's module does, would find whatever another test cached.
	pairs = [("udhcpc_discover", "udhcpc_offer"),
	         ("udhcpc_request", "udhcpc_ack"),
	         ("dhclient_request", "dhclient_ack"),
	         ("udhcpc_discover", "dhclient_offer"),
	         ("dhclient_request", "udhcpc_ack")]
	vectors = dict(_vectors())
	(out / "probe.py").write_text(f"""
import dhcp, dhcp_relate
from situ_runtime import ConstraintError
for one, two in {[(vectors[a], vectors[b]) for a, b in pairs]!r}:
	try:
		dhcp_relate.rel_answers(dhcp.message.at(dhcp.Message(one), 0, len(one)),
		                        dhcp.message.at(dhcp.Message(two), 0, len(two)))
		print("held")
	except ConstraintError:
		print("refused")
""", encoding="ascii")
	said = subprocess.run([sys.executable, "probe.py"], cwd=out,
	                      capture_output=True, text=True, timeout=120,
	                      env={**os.environ,
	                           "PYTHONPATH": str(ROOT / "runtime" / "python")})
	assert said.returncode == 0, said.stderr
	assert said.stdout.split() == ["held"] * 3 + ["refused"] * 2
