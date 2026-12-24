"""A rule one of whose sides may pass 2^64, in the dissector (26.1646).

ext4's `x > 8 << (10 + log_block_size)` and GPT's `entries_lba + (count *
128 + sector - 1) / sector > first_usable` compare a number that 64 bits
may not hold, and the dissector wrote both as comments. It carries
whether an unsigned sum or shift reached 2^64 beside its bits now, and a
number that did is above every one that did not. What it says of each
header is compared with what Python's generated reader's `messages` says:
the shift's count on both sides of 61, where 8's bits leave, and 64, past
which it is 0; the sum on both sides of 2^64.
"""
from __future__ import annotations

import binascii
import importlib.util
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "test" / "unit"))

from test_dissector import LUA, read_back_experts		# noqa: E402

TOP32 = (1 << 32) - 1
TOP64 = (1 << 64) - 1


def _reader(example: str, where: Path) -> Any:
	subprocess.run([sys.executable, str(ROOT / "bin" / "situc"), "build",
	                str(ROOT / "example" / example / f"{example}.situ"),
	                "--target", "python", "--out", str(where)],
	               check=True, capture_output=True, timeout=300)
	sys.path.insert(0, str(ROOT / "runtime" / "python"))
	spec = importlib.util.spec_from_file_location(f"{example}_past_64",
	                                              where / f"{example}.py")
	assert spec is not None and spec.loader is not None
	module = importlib.util.module_from_spec(spec)
	spec.loader.exec_module(module)
	return module


def _dissector(example: str, where: Path) -> Path:
	from situc.cli import analyse
	from situc.dissector import generate
	from situc.parser import parse
	source, resolved, _ = analyse(ROOT / "example" / example
	                              / f"{example}.situ")
	lua = where / f"{example}.lua"
	lua.write_text(generate(parse(source), resolved, example),
	               encoding="ascii")
	return lua


def _vector(example: str, name: str) -> bytes:
	for line in (ROOT / "example" / example / f"{example}.vectors"
	             ).read_text().splitlines():
		words = line.split()
		if len(words) > 2 and words[1] == name:
			return bytes.fromhex("".join(words[2:]))
	raise AssertionError(name)


def _disagree(lua: Path, proto: str, module: Any, reader: Any,
		cases: "list[bytes]", names: "list[str]"
		) -> "tuple[list[str], dict[str, int]]":
	"""Each case where the dissector and `messages` differ on one of
	`names`, and how often each name held."""
	wrong: list[str] = []
	held = dict.fromkeys(names, 0)
	for data in cases:
		view = reader.at(module.Message(bytearray(data)), 0)
		ids = set(view.messages())
		said = {abbrev for abbrev, _, _ in
		        read_back_experts(lua, proto, data)}
		for name in names:
			python = getattr(view, f"MSG_{name.upper()}") in ids
			held[name] += python
			if (f"{proto}.{name}" in said) != python:
				wrong.append(f"{name}: python {python} for {data.hex()}")
	return wrong, held


def test_ext4s_bitmap_rules_past_64_bits(tmp_path: Path) -> None:
	if LUA is None:
		pytest.skip("no Lua interpreter")
	module = _reader("ext4", tmp_path)
	lua = _dissector("ext4", tmp_path)
	sb = _vector("ext4", "ext4_1k")[1024:2048]
	assert len(sb) == 1024

	def made(log: int, blocks: int, inodes: int) -> bytes:
		data = bytearray(sb)
		data[24:28] = log.to_bytes(4, "little")
		data[32:36] = blocks.to_bytes(4, "little")
		data[40:44] = inodes.to_bytes(4, "little")
		return bytes(data)

	cases = []
	for log in [*range(71), TOP32 - 54, TOP32]:
		count = 10 + log
		edge = 8 << count if count < 64 else 0
		cases.append(made(log, min(edge, TOP32), min(edge + 1, TOP32)))
		cases.append(made(log, min(max(edge - 1, 0), TOP32), TOP32))
		cases.append(made(log, min(edge + 1, TOP32), min(edge, TOP32)))
		cases.append(made(log, 0, 1))
	wrong, held = _disagree(lua, "superblock", module, module.superblock,
	                        cases, ["blocks_per_group", "inodes_per_group"])
	assert not wrong, wrong[:10]
	# Each rule both held and did not.
	assert all(0 < count < len(cases) for count in held.values()), held


def test_gpts_entries_rule_past_64_bits(tmp_path: Path) -> None:
	if LUA is None:
		pytest.skip("no Lua interpreter")
	module = _reader("gpt", tmp_path)
	lua = _dissector("gpt", tmp_path)
	header = _vector("gpt", "sfdisk_small")[512:1024]

	def made(entries: int, count: int, first: int, last: int) -> bytes:
		data = bytearray(header)
		data[40:48] = first.to_bytes(8, "little")
		data[48:56] = last.to_bytes(8, "little")
		data[72:80] = entries.to_bytes(8, "little")
		data[80:84] = count.to_bytes(4, "little")
		data[16:20] = bytes(4)
		data[16:20] = binascii.crc32(bytes(data[:92])).to_bytes(4, "little")
		return bytes(data)

	cases = [made(entries, count, first, last)
	         for entries in [2, 1 << 63, TOP64 - (1 << 30), TOP64 - 4,
	                         TOP64 - 1, TOP64]
	         for count in [0, 1, 4, 5, TOP32]
	         for first in [0, 34, TOP64 - 3, TOP64 - 1, TOP64]
	         for last in [33, TOP64]]
	wrong, held = _disagree(lua, "gpt_header", module, module.gpt_header,
	                        cases, ["entries_inside"])
	assert not wrong, wrong[:10]
	assert 0 < held["entries_inside"] < len(cases), held


#: Rules over `u64`s whose sums, products and shifts may pass 2^64, and
#: one each that the dissector cannot decide by whether they did.
RULES = {
	"product":  "s.g * s.e > s.k",
	"equal":    "s.g * s.e == s.k",
	"sum_by":   "(s.g + s.k) * s.e > s.k",
	"shifted":  "s.g << s.n > s.k",
	"chained":  "s.g + s.k + s.g > s.e",
	"either":   "s.g + s.k < s.e || s.e == 0",
	"negated":  "!(s.g * s.e) == 1",
	"right":    "s.e < s.g + s.k",
	"halved":   "(s.g + s.k) / 2 > s.e",
	"both":     "s.g + s.k > s.k + s.g",
}
#: Which the dissector declines: a quotient of what may pass 2^64, and
#: two sides that may.
DECLINED = {"halved", "both"}


def test_sums_products_and_shifts_past_64_bits(tmp_path: Path) -> None:
	if LUA is None:
		pytest.skip("no Lua interpreter")
	import random
	import struct
	schema = tmp_path / "wide.situ"
	schema.write_text(
		"target buffer;\nendian big;\n"
		"struct s { u64 g; u64 k; u32 e; u8 n [max = 63]; }\n"
		+ "".join(f'when {rule} warn {name} "{name}";\n'
		          for name, rule in RULES.items()), encoding="ascii")
	subprocess.run([sys.executable, str(ROOT / "bin" / "situc"), "build",
	                str(schema), "--target", "python", "--out", str(tmp_path)],
	               check=True, capture_output=True, timeout=300)
	subprocess.run([sys.executable, str(ROOT / "bin" / "situc"),
	                "gen-dissector", str(schema), "--out", str(tmp_path)],
	               check=True, capture_output=True, timeout=300)
	lua = tmp_path / "wide.lua"
	text = lua.read_text()
	assert {name for name in RULES if f"-- {name}: " in text} == DECLINED
	sys.path.insert(0, str(ROOT / "runtime" / "python"))
	spec = importlib.util.spec_from_file_location("wide_past_64",
	                                              tmp_path / "wide.py")
	assert spec is not None and spec.loader is not None
	module = importlib.util.module_from_spec(spec)
	spec.loader.exec_module(module)
	rng = random.Random(261646)
	wides = [0, 1, 2, 1 << 32, (1 << 63) - 1, 1 << 63, TOP64 - 1, TOP64]
	cases = [struct.pack(">QQIB", rng.choice(wides), rng.choice(wides),
	                     rng.choice([0, 1, 2, TOP32]),
	                     rng.choice([0, 1, 31, 32, 33, 63, 64, 200]))
	         for _ in range(150)]
	names = [name for name in RULES if name not in DECLINED]
	wrong, held = _disagree(lua, "s", module, module.s, cases, names)
	assert not wrong, wrong[:10]
	assert all(0 < count < len(cases) for count in held.values()), held
