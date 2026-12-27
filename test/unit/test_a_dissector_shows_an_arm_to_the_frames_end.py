"""An arm of a struct's last variant that runs to the frame's end is shown
(26.1627).

The dissector gave such an arm the rest of the frame where the arm was one
struct ending in the frame, and declined the whole variant where it was a
run: `u8 rest[remaining]`, `u8 to_end[remaining]`, PNG's sPLT entries. So
every ICMPv6 message's body went unshown -- its options, its target
address -- and every ISO-BMFF box's, and sPLT's `bytes_after` was a
comment. The arm takes the rest of the frame, as a run to the end outside
an arm does: a part of an sPLT entry is no `bytes_after` to the readers,
which refuse it as BOUNDS and say nothing.

Each held to the generated Python reader over the example's vectors, or
over a chunk body built here.
"""
from __future__ import annotations

import importlib.util
import subprocess
import sys
from pathlib import Path
from types import ModuleType

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "runtime" / "python"))
sys.path.insert(0, str(ROOT / "test" / "unit"))

from situc.cli import analyse					# noqa: E402
from situc.dissector import generate				# noqa: E402
from situc.parser import parse					# noqa: E402
from test_dissector import LUA, read_back, read_back_experts	# noqa: E402


def _lua(name: str, where: Path) -> Path:
	source, resolved, _ = analyse(ROOT / "example" / name / f"{name}.situ")
	lua = where / f"{name}.lua"
	lua.write_text(generate(parse(source), resolved, name), encoding="ascii")
	return lua


def _python(name: str, where: Path) -> ModuleType:
	subprocess.run([sys.executable, str(ROOT / "bin" / "situc"), "build",
	                str(ROOT / "example" / name / f"{name}.situ"), "--target",
	                "python", "--out", str(where)], check=True,
	               capture_output=True)
	spec = importlib.util.spec_from_file_location(f"arm_end_{name}",
	                                              where / f"{name}.py")
	assert spec is not None and spec.loader is not None
	module = importlib.util.module_from_spec(spec)
	spec.loader.exec_module(module)
	return module


def _vectors(name: str, struct: str) -> list[tuple[str, bytes]]:
	found = []
	for line in (ROOT / "example" / name / f"{name}.vectors").read_text(
			encoding="ascii").splitlines():
		words = line.split()
		if len(words) > 2 and words[0] == struct:
			found.append((words[1], bytes.fromhex("".join(words[2:]))))
	return found


BODIES = {128: "echo_request", 129: "echo_reply",
          133: "router_solicitation", 134: "router_advertisement",
          135: "neighbour_solicitation", 136: "neighbour_advertisement"}


@pytest.mark.skipif(LUA is None, reason="no Lua")
def test_every_icmpv6_option_is_where_python_reads_it(tmp_path: Path) -> None:
	import situ_runtime					# type: ignore[import-not-found]
	lua = _lua("icmpv6", tmp_path)
	module = _python("icmpv6", tmp_path)
	compared = 0
	for name, data in _vectors("icmpv6", "icmpv6"):
		view = module.icmpv6.at(situ_runtime.Message(bytearray(data)), 0,
		                        len(data))
		_, rows = read_back(lua, "icmpv6", data)
		shown = [(at, int(value)) for field, at, _, value in rows
		         if field == "option.type"]
		body = getattr(view, f"body_{BODIES[data[0]]}", None)
		if body is None or not hasattr(body, "options_count"):
			assert shown == [], name
			continue
		read = [(option._at, option.type)
		        for option in (body.options(index)
		                       for index in range(body.options_count))]
		assert shown == read, name
		if hasattr(body, "target"):
			assert ("ipv6_address.octets", 8, 16,
			        bytes(body.target.octets).hex()) in rows, name
		compared += len(read)
	assert compared >= 10, compared


@pytest.mark.skipif(LUA is None, reason="no Lua")
def test_every_box_body_is_as_long_as_python_reads_it(tmp_path: Path) -> None:
	import situ_runtime
	lua = _lua("isobmff", tmp_path)
	module = _python("isobmff", tmp_path)
	for name, data in _vectors("isobmff", "box"):
		view = module.box.at(situ_runtime.Message(bytearray(data)), 0,
		                     len(data))
		_, rows = read_back(lua, "box", data)
		arm = {0: "body_to_end", 1: None}.get(view.size, "body_data")
		if arm is None:
			continue			# a struct of its own, shown as before
		assert (f"box.{arm.replace('_', '.', 1)}", 8,
		        len(getattr(view, arm)),
		        bytes(getattr(view, arm)).hex()) in rows, (name, rows)


@pytest.mark.skipif(LUA is None, reason="no Lua")
@pytest.mark.parametrize("extra", [0, 1, 5])
def test_a_part_of_an_splt_entry_is_bytes_after(tmp_path: Path,
		extra: int) -> None:
	import situ_runtime
	lua = _lua("png", tmp_path)
	module = _python("png", tmp_path)
	body = b"six\0\x08" + bytes(12) + bytes(extra)
	view = module.splt_body.at(situ_runtime.Message(bytearray(body)), 0,
	                           len(body))
	python = [name for name in ("splt_body_bytes_after",)
	          if getattr(view, f"MSG_{name.upper()}") in view.messages()]
	said = [abbrev.split(".", 1)[1]
	        for abbrev, _, _ in read_back_experts(lua, "splt_body", body)]
	assert python == []
	# Cut short, as `validate` has it, since the entries are walked (26.1763).
	assert said == (["entries_fits_frame"] if extra else [])
	if extra:
		with pytest.raises(situ_runtime.BoundsError):
			view.validate()
