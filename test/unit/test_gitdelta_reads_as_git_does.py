"""`example/gitdelta`: every delta of a pack git wrote, applied.

git packs a repository made here; each delta is taken out of the pack with
`zlib`, read by the generated reader and applied to the object it is of. What
that makes is what `git cat-file` says the object is.
"""

from __future__ import annotations

import hashlib
import importlib.util
import random
import shutil
import struct
import subprocess
import sys
import zlib
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]

pytestmark = pytest.mark.skipif(shutil.which("git") is None, reason="needs git")


@pytest.fixture(scope="module")
def reader(tmp_path_factory: pytest.TempPathFactory) -> Any:
	where = tmp_path_factory.mktemp("gitdelta")
	subprocess.run([sys.executable, str(ROOT / "bin" / "situc"), "build",
	                "--target", "python",
	                str(ROOT / "example/gitdelta/gitdelta.situ"),
	                "--out", str(where)], check=True, capture_output=True)
	shutil.copy(ROOT / "runtime/python/situ_runtime.py", where)
	sys.path.insert(0, str(where))
	try:
		spec = importlib.util.spec_from_file_location(
			"gitdelta_read", where / "gitdelta.py")
		assert spec is not None and spec.loader is not None
		module = importlib.util.module_from_spec(spec)
		spec.loader.exec_module(module)
	finally:
		sys.path.remove(str(where))
	return module


def git(where: Path, *said: str, given: bytes = b"") -> bytes:
	return subprocess.run(
		["git", "-c", "user.name=a", "-c", "user.email=a@example.org",
		 "-c", "core.autocrlf=false", *said], cwd=where, input=given,
		check=True, capture_output=True, timeout=60).stdout


@pytest.fixture(scope="module")
def deltas(tmp_path_factory: pytest.TempPathFactory) -> list[
		tuple[bytes, bytes, bytes]]:
	"""(the object it is of, the delta, what it makes) for each in a pack."""
	where = tmp_path_factory.mktemp("repository")
	draw  = random.Random(3)
	lines = [f"line {n} {draw.randrange(1 << 60):x}\n" for n in range(9000)]
	git(where, "init", "-q")
	for step in range(12):
		for _ in range(1 + step * 3):
			at = draw.randrange(len(lines))
			lines[at] = f"line {at} at {step} {draw.randrange(1 << 60):x}\n"
		if step % 4 == 3:
			cut   = draw.randrange(len(lines))
			lines = lines[cut:] + lines[:cut]
		(where / "file").write_text("".join(lines))
		git(where, "hash-object", "-w", "file")
	git(where, "add", "file")
	kept = git(where, "cat-file", "--batch-all-objects", "--batch-check")
	names = b"".join(line.split()[0] + b"\n" for line in kept.splitlines())
	git(where, "pack-objects", "--delta-base-offset", "--window=20", "pack",
	    given=names)
	index = next(where.glob("pack-*.idx"))
	pack  = index.with_suffix(".pack").read_bytes()
	shown = git(where, "verify-pack", "-v", index.name).decode().splitlines()
	found = []
	for line in shown:
		said = line.split()
		if len(said) != 7:
			continue
		name, _, _, _, began, _, base = said
		# Its header: a size in sevens, and how far back the other one is.
		here = int(began)
		kind = pack[here] >> 4 & 7
		while pack[here] & 0x80:
			here += 1
		here += 1
		assert kind == 6, "pack-objects names a base by its distance"
		while pack[here] & 0x80:
			here += 1
		delta = zlib.decompressobj().decompress(pack[here + 1:])
		found.append((git(where, "cat-file", "blob", base), delta,
		              git(where, "cat-file", "blob", name)))
	return found


def applied(reader: Any, base: bytes, delta: bytes) -> bytes:
	held = reader.delta.at(reader.Message(delta), 0, len(delta))
	held.validate()
	out    = bytearray()
	cursor = reader._situ_cursor()
	for _ in range(held.each_count):
		one  = held.each_next(cursor)
		out += base[one.offset:one.ends] if one.copies else one.inserted
	assert held.base_size == len(base)
	assert held.made_size == len(out)
	return bytes(out)


def test_every_delta_of_a_pack_makes_its_object(reader: Any,
		deltas: list[tuple[bytes, bytes, bytes]]) -> None:
	assert len(deltas) >= 8
	for base, delta, made in deltas:
		assert applied(reader, base, delta) == made


def made_by_git(where: Path, base: bytes, delta: bytes) -> bytes | None:
	"""What git makes of a delta, handed over in a pack of the two; None
	where it says the pack is no good."""
	def entry(kind: int, size: int, body: bytes) -> bytes:
		head = [kind << 4 | size & 15]
		size >>= 4
		while size:
			head[-1] |= 0x80
			head.append(size & 0x7F)
			size >>= 7
		return bytes(head) + body

	name = hashlib.sha1(b"blob %d\0" % len(base) + base).digest()
	pack = (b"PACK" + struct.pack(">II", 2, 2)
	        + entry(3, len(base), zlib.compress(base))
	        + entry(7, len(delta), name + zlib.compress(delta)))
	where.mkdir()
	git(where, "init", "-q")
	done = subprocess.run(["git", "index-pack", "--stdin"], cwd=where,
	                      input=pack + hashlib.sha1(pack).digest(),
	                      capture_output=True, timeout=60)
	if done.returncode:
		return None
	kept = git(where, "cat-file", "--batch-all-objects", "--batch-check")
	for line in kept.decode().splitlines():
		if line.split()[0] != name.hex():
			return git(where, "cat-file", "blob", line.split()[0])
	return base


def test_git_refuses_what_it_refuses(reader: Any, tmp_path: Path) -> None:
	"""Deltas drawn whole, and then with a byte or the end of them changed:
	git makes an object of those the reader takes, the same one, and refuses
	the others."""
	draw  = random.Random(8)
	base  = draw.randbytes(300)
	asked = [bytes.fromhex("AC021290" "0E" "0474776F0A")]
	for _ in range(110):
		made, out = 0, bytearray()
		for _ in range(draw.randrange(1, 5)):
			if draw.random() < .5:
				body  = draw.randbytes(draw.randrange(1, 20))
				out  += bytes([len(body)]) + body
				made += len(body)
				continue
			at, size = draw.randrange(200), draw.randrange(1, 100)
			if draw.random() < .2:
				size = 300 - at + draw.randrange(2)
			flags, said = 0x80, b""
			for bit, byte in enumerate((at & 255, at >> 8, 0, 0,
			                            size & 255, size >> 8, 0)):
				if byte or draw.random() < .1:
					flags |= 1 << bit
					said  += bytes([byte])
			out  += bytes([flags]) + said
			made += size
		whole = bytes([0xAC, 2, made & 0x7F | 0x80, made >> 7]) + bytes(out)
		at    = draw.randrange(2, len(whole))
		asked.append(draw.choice((
			whole, whole, whole[:-1], whole + b"\0",
			whole[:at] + bytes([draw.randrange(256)]) + whole[at + 1:])))
	taken = 0
	for at, delta in enumerate(asked):
		try:
			mine: bytes | None = applied(reader, base, delta)
		except reader.SituError:
			mine = None
		assert made_by_git(tmp_path / str(at), base, delta) == mine, delta.hex()
		taken += mine is not None
	assert 20 <= taken <= len(asked) - 20


def test_a_copy_past_the_object_is_refused(reader: Any) -> None:
	"""patch_delta()'s own check: 16 bytes from 90 of an object of 100."""
	for at, fine in ((84, True), (85, False)):
		data = bytes((100, 16, 0x91, at, 16))
		held = reader.delta.at(reader.Message(data), 0, len(data))
		if fine:
			held.validate()
			continue
		with pytest.raises(reader.SituError, match="outside"):
			held.validate()


def test_what_goes_past_the_size_is_refused(reader: Any) -> None:
	for data in (bytes((9, 3, 4)) + b"abcd",	# four, of three
	             bytes((9, 3, 2)) + b"ab",		# two, of three
	             bytes((9, 1, 0, 1)) + b"a"):	# the reserved one
		held = reader.delta.at(reader.Message(data), 0, len(data))
		with pytest.raises(reader.SituError):
			held.validate()
