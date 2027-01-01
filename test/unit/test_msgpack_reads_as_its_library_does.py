"""`example/msgpack`: every value the MessagePack library writes, read back.

What the library writes is read by the generated reader into the same values;
of what it writes, broken, each takes what the other does.
"""

from __future__ import annotations

import importlib.util
import math
import random
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]

msgpack = pytest.importorskip("msgpack")


@pytest.fixture(scope="module")
def reader(tmp_path_factory: pytest.TempPathFactory) -> Any:
	where = tmp_path_factory.mktemp("msgpack")
	subprocess.run([sys.executable, str(ROOT / "bin" / "situc"), "build",
	                "--target", "python",
	                str(ROOT / "example/msgpack/msgpack.situ"),
	                "--out", str(where)], check=True, capture_output=True)
	shutil.copy(ROOT / "runtime/python/situ_runtime.py", where)
	sys.path.insert(0, str(where))
	try:
		spec = importlib.util.spec_from_file_location(
			"msgpack_read", where / "msgpack.py")
		assert spec is not None and spec.loader is not None
		module = importlib.util.module_from_spec(spec)
		spec.loader.exec_module(module)
	finally:
		sys.path.remove(str(where))
	return module


class Pairs(tuple[Any, ...]):
	"""A map as it stands: a key may be a list, or there twice."""


def extended(held: Any, size: int) -> Any:
	"""An extension's value: a time as the library has it, or its bytes."""
	if held.type != -1:
		return held.type, bytes(held.data_bytes)
	stamp = held.data_when_it_was
	if size == 4:
		return msgpack.Timestamp(stamp.form_seconds, 0)
	part = stamp.form_fine if size == 8 else stamp.form_late
	return msgpack.Timestamp(part.seconds, part.nanoseconds)


def value(reader: Any, held: Any) -> Any:
	lead = held.lead
	if lead < 0x80:
		return lead
	if lead >= 0xe0:
		return lead - 256
	if lead in (0xc0, 0xc2, 0xc3):
		return {0xc0: None, 0xc2: False, 0xc3: True}[lead]
	if lead < 0x90:
		return pairs(reader, held.body_few_pairs)
	if lead < 0xa0:
		return items(reader, held.body_few_items)
	if lead < 0xc0:
		return bytes(held.body_short_text)
	if 0xd4 <= lead <= 0xd8:
		return extended(held.body_fixed_extension, 1 << lead - 0xd4)
	if 0xc7 <= lead <= 0xc9:
		part = getattr(held, f"body_extension_{8 << lead - 0xc7}")
		return extended(part.of, part.length)
	run = {0xc4: "bytes_8", 0xc5: "bytes_16", 0xc6: "bytes_32",
	       0xd9: "text_8", 0xda: "text_16", 0xdb: "text_32"}.get(lead)
	if run is not None:
		return bytes(getattr(held, f"body_{run}").bytes)
	if lead in (0xdc, 0xdd):
		return items(reader, held.body_items_16 if lead == 0xdc
		             else held.body_items_32)
	if lead in (0xde, 0xdf):
		return pairs(reader, held.body_pairs_16 if lead == 0xde
		             else held.body_pairs_32)
	return getattr(held, "body_" + (
		"single", "double", "unsigned_8", "unsigned_16", "unsigned_32",
		"unsigned_64", "signed_8", "signed_16", "signed_32", "signed_64",
	)[lead - 0xca])


def items(reader: Any, held: Any) -> list[Any]:
	cursor = reader._situ_cursor()
	return [value(reader, held.items_next(cursor))
	        for _ in range(held.items_count)]


def pairs(reader: Any, held: Any) -> Pairs:
	cursor = reader._situ_cursor()
	found  = []
	for _ in range(held.pairs_count):
		one = held.pairs_next(cursor)
		found.append((value(reader, one.key), value(reader, one.value)))
	return Pairs(found)


def read(reader: Any, data: bytes) -> Any:
	assert reader.item.required(data) == len(data)
	held = reader.item.at(reader.Message(data), 0, len(data))
	held.validate()
	return value(reader, held)


def unpacked(data: bytes) -> Any:
	return msgpack.unpackb(data, raw=True, strict_map_key=False,
	                       object_pairs_hook=Pairs,
	                       ext_hook=lambda kind, held: (kind, bytes(held)))


def shown(held: Any) -> str:
	"""A value to compare: a number that is none is itself, and 1 is not
	1.0 nor true."""
	if isinstance(held, float) and math.isnan(held):
		return "nan"
	if isinstance(held, (list, Pairs)):
		return f"{type(held).__name__}({', '.join(map(shown, held))})"
	if isinstance(held, tuple):
		return f"({', '.join(map(shown, held))})"
	return repr(held)


NUMBERS = (0, 1, 127, 128, 255, 256, 65535, 65536, (1 << 32) - 1, 1 << 32,
           (1 << 64) - 1, -1, -32, -33, -128, -129, -32768, -32769,
           -(1 << 31), -(1 << 31) - 1, -(1 << 63))


def drawn(draw: random.Random, deep: int) -> Any:
	kind = draw.randrange(11 if deep else 8)
	if kind < 2:
		return draw.choice(NUMBERS)
	if kind == 2:
		return draw.choice((None, False, True))
	if kind == 3:
		return draw.choice((0.5, -1e300, math.inf, 3.25))
	if kind in (4, 5):
		size = draw.choice((0, 1, 5, 31, 32, 255, 256, 300))
		return b"abc" * size if kind == 4 else "x" * size
	if kind == 6:
		return msgpack.ExtType(draw.randrange(128), bytes(draw.choice(
			(0, 1, 2, 3, 4, 8, 12, 16, 17, 256))))
	if kind == 7:
		return msgpack.Timestamp(
			draw.choice((0, 1 << 31, (1 << 34) - 1, 1 << 34, -5)),
			draw.choice((0, 1, 999999999)))
	size = draw.choice((0, 1, 2, 3, 15, 16, 17))
	if kind < 10:
		return [drawn(draw, deep - 1) for _ in range(size)]
	return {n: drawn(draw, deep - 1) for n in range(size)}


def small() -> list[bytes]:
	draw = random.Random(2030)
	made = [msgpack.packb(one) for one in NUMBERS]
	made += [msgpack.packb(drawn(draw, 3), use_single_float=bool(n & 1))
	         for n in range(400)]
	return made


def large() -> list[bytes]:
	return [msgpack.packb([0] * 70000), msgpack.packb(dict.fromkeys(
		range(70000))), msgpack.packb(bytes(70000)),
	         msgpack.packb("x" * 70000),
	         msgpack.packb(msgpack.ExtType(5, bytes(70000)))]


def test_what_the_library_writes_is_read_as_it_was(reader: Any) -> None:
	sent = [*small(), *large()]
	for one in sent:
		assert shown(read(reader, one)) == shown(unpacked(one))
	assert {one[0] for one in sent} >= {
		*range(0xc0, 0xe0)} - {0xc1}, "a form nothing was written in"


def test_what_is_broken_is_broken_to_both(reader: Any) -> None:
	"""The library takes a value to be finite in depth too, and its limits
	are not these; nothing drawn here comes near either."""
	draw = random.Random(2031)
	made = [one for one in small() if 1 < len(one) < 400]
	both = [0, 0]
	for _ in range(1500):
		one = bytearray(draw.choice(made))
		one[draw.randrange(min(len(one), 12))] = draw.randrange(256)
		if draw.randrange(4) == 0:
			del one[draw.randrange(1, len(one)):]
		data = bytes(one)
		try:
			ours: str | None = shown(read(reader, data))
		except (reader.SituError, AssertionError):
			ours = None
		try:
			theirs: str | None = shown(unpacked(data))
		except (ValueError, msgpack.exceptions.UnpackException):
			theirs = None
		assert ours == theirs, data.hex(" ")
		both[ours is None] += 1
	assert min(both) > 150, both
