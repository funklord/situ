"""A Python scan reads as far as its delimiter, not the message (26.1231).

A member's view runs to the end of the message, and every scan in the
Python runtime began by copying all of it: an array of numbers was
quadratic, 28 seconds for 373 kB of JSON. `scan` and `scan_any` now search a
window that widens only while the answer could still change.

Held two ways: the bytes a scan copies are counted, by standing in for
`bytes` inside the runtime module, and stay near the delimiter's distance
however long the message; and the windowed search answers as the whole-
buffer search did, on random buffers whose alternatives -- some longer than
others, some sharing a prefix -- fall across the window's edges.
"""

from __future__ import annotations

import builtins
import importlib.util
import random
from collections.abc import Iterator
from types import ModuleType

import pytest

from every_schema import ROOT


def _load() -> ModuleType:
	"""This tree's runtime, by path and under a name of its own: another
	test may have put a `situ_runtime` from elsewhere in `sys.modules`."""
	spec = importlib.util.spec_from_file_location(
		"situ_runtime_1231", ROOT / "runtime" / "python" / "situ_runtime.py")
	assert spec is not None and spec.loader is not None
	module = importlib.util.module_from_spec(spec)
	spec.loader.exec_module(module)
	return module


situ_runtime = _load()


def _whole(data: bytes, limit: int,
		delims: tuple[bytes, ...]) -> tuple[int, int]:
	"""The search before 26.1231, over the whole buffer."""
	raw   = data[:limit]
	found = limit
	took  = 0
	for one in delims:
		if not one or len(one) > limit:
			continue
		at = raw.find(one)
		if at < 0 or at > found:
			continue
		if at < found or len(one) > took:
			found, took = at, len(one)
	return (found, took) if took else (limit, 0)


@pytest.fixture
def copied(monkeypatch: pytest.MonkeyPatch) -> Iterator[list[int]]:
	sizes: list[int] = []

	def counting(*args: object) -> bytes:
		made = builtins.bytes(*args)
		sizes.append(len(made))
		return made

	monkeypatch.setattr(situ_runtime, "bytes", counting, raising=False)
	yield sizes


def test_a_scan_copies_no_more_than_its_window(copied: list[int]) -> None:
	message = memoryview(bytearray(b"12," + b"7" * 1_000_000 + b"]"))
	assert situ_runtime.scan_any(message, len(message),
	                             (b",", b"]", b"}")) == (2, 1)
	assert situ_runtime.scan(message, len(message), b",") == 2
	assert copied and max(copied) <= 64
	# Nothing there: the search reads to the end, as it has to.
	copied.clear()
	assert situ_runtime.scan(message[3:], len(message) - 3, b",") \
		== len(message) - 3
	assert max(copied) == len(message) - 3


def _cases() -> Iterator[tuple[bytes, int, tuple[bytes, ...]]]:
	rng = random.Random(1231)
	alphabet = b"ab\r\n,"
	for _ in range(3000):
		size = rng.choice([rng.randrange(0, 20), rng.randrange(50, 80),
		                   rng.randrange(240, 280), rng.randrange(1000, 1100)])
		data = bytes(rng.choice(b"xxxxxxxxxxxxxxxxxxxx" + alphabet)
		             for _ in range(size))
		delims = tuple(rng.sample([b"\r", b"\r\n", b"\r\n\r\n", b",", b"ab",
		                           b"a", b"\n"], rng.randrange(1, 4)))
		yield data, rng.randrange(0, size + 1), delims


def test_the_window_answers_as_the_whole_buffer_did() -> None:
	edges = 0
	for data, limit, delims in _cases():
		got = situ_runtime.scan_any(memoryview(data), limit, delims)
		assert got == _whole(data, limit, delims), (data, limit, delims)
		if len(delims) == 1:
			assert situ_runtime.scan(memoryview(data), limit, delims[0]) \
				== got[0]
		edges += got[1] != 0 and got[0] + got[1] > 64
	# Matches that end past the first window, or the widening went unasked.
	assert edges > 100
