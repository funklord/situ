"""example/openpgp against `gpg --list-packets` (26.2104).

Every vector that is a message is handed to both, and what gpg says of each
packet -- where it is and how long, whose key, what a signature says of itself
-- is what the schema reads there.
"""

from __future__ import annotations

import importlib.util
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
GPG  = shutil.which("gpg")


@pytest.fixture(scope="module")
def openpgp(tmp_path_factory: pytest.TempPathFactory) -> Any:
	where = tmp_path_factory.mktemp("openpgp")
	subprocess.run([sys.executable, str(ROOT / "bin" / "situc"), "build",
	                str(ROOT / "example/openpgp/openpgp.situ"), "--target",
	                "python", "--out", str(where)], check=True,
	               capture_output=True, timeout=300)
	sys.path.insert(0, str(ROOT / "runtime" / "python"))
	spec = importlib.util.spec_from_file_location("openpgp_generated",
	                                              where / "openpgp.py")
	assert spec is not None and spec.loader is not None
	module = importlib.util.module_from_spec(spec)
	spec.loader.exec_module(module)
	return module


def _vectors() -> dict[str, bytes]:
	"""Those that hold, by name."""
	held: dict[str, bytes] = {}
	last = ""
	for line in (ROOT / "example/openpgp/openpgp.vectors").read_text(
			encoding="utf-8").splitlines():
		if line.startswith("\trefused"):
			held.pop(last)
		elif line and line[0] not in "#\t":
			_, last, data = line.split(" ", 2)
			held[last] = bytes.fromhex(data)
	return held


def _by_gpg(data: bytes, home: Path) -> list[str]:
	"""Each packet's lines, as gpg lists them."""
	assert GPG is not None
	home.mkdir(mode=0o700, exist_ok=True)
	said = subprocess.run(
		[GPG, "--homedir", str(home), "--batch", "--no-options",
		 "--list-packets"], input=data, capture_output=True,
		timeout=60).stdout.decode("utf-8", "replace")
	return re.split(r"^(?=# off=)", said, flags=re.M)[1:]


def _bits(numbers: Any) -> list[int]:
	return [numbers.each(at).bits for at in range(numbers.each_count)]


def _details(held: Any) -> list[tuple[int, int, bool]]:
	"""Each subpacket: its kind, how long its value is, and `critical`."""
	said = []
	for at in range(held.each_count):
		one = held.each(at)
		kind = one.body_view.is_
		said.append((kind.kind, one.size.value - 1, bool(kind.critical)))
	return said


def _said_by_gpg(text: str, hashed: str) -> list[tuple[int, int, bool]]:
	return [(int(kind), int(size), bool(critical))
	        for critical, kind, size in re.findall(
		rf"^\t(critical )?{hashed}subpkt (\d+) len (\d+)", text, re.M)]


@pytest.mark.skipif(GPG is None, reason="gpg is not installed")
def test_gpg_lists_what_the_schema_reads(openpgp: Any, tmp_path: Path) -> None:
	from situ_runtime import Message	# type: ignore[import-not-found]

	seen: set[str] = set()
	for name, data in _vectors().items():
		if name in ("unknown", "marker"):	# gpg names neither's contents
			continue
		message = openpgp.message.at(Message(bytearray(data)), 0, len(data))
		message.validate()
		listed = _by_gpg(data, tmp_path / "home")
		assert message.each_count == len(listed), name
		place = 0
		for at, text in enumerate(listed):
			one  = message.each(at)
			head = re.match(r"# off=(\d+) ctb=(\w+) tag=(\d+) hlen=(\d+) "
			                r"plen=(\d+)", text)
			assert head is not None, text
			begins, first, tag, before, length = head.groups()
			assert (int(begins), int(tag), int(length)) \
				== (place, one.kind, one.length), (name, text)
			assert int(first, 16) == data[place]
			place += int(before) + int(length)
			seen.add(openpgp.packet_kind(one.kind).name)

			if one.kind in (6, 14):
				key = one.body_public.of_four
				found = re.search(r"version 4, algo (\d+), created (\d+)", text)
				assert found is not None
				assert (str(int(key.by)), str(key.created)) == found.groups()
				sizes = [int(size) for size in re.findall(
					r"pkey\[\d\]: \[(\d+) bits\]", text)]
				if key.by == openpgp.algorithm.rsa:
					assert sizes == [key.material_rsa.modulus.bits,
					                 key.material_rsa.exponent.bits]
				else:
					on = key.material_signing
					assert sizes == [8 * (on.on.size + 1), on.point.bits]
			elif one.kind == 13:
				assert f'"{bytes(one.body_who.text).decode()}"' in text
			elif one.kind == 2:
				signed = one.body_signed.of_four
				found = re.search(
					r"algo (\d+), keyid (\w+)\n\tversion 4, created (\d+), "
					r"md5len 0, sigclass 0x(\w+)\n\tdigest algo (\d+), "
					r"begin of digest (\w+) (\w+)", text)
				assert found is not None, text
				by, keyid, created, purpose, digest, *begins_with = \
					found.groups()
				assert (int(by), int(purpose, 16), int(digest)) \
					== (signed.by, signed.of, signed.digest)
				assert bytes(signed.digest_begins) \
					== bytes.fromhex("".join(begins_with))
				inside  = signed.signed_details_view
				outside = signed.unsigned_details_view
				assert _details(inside) == _said_by_gpg(text, "hashed ")
				assert _details(outside) == _said_by_gpg(text, "")
				assert _bits(signed.value_each) == [int(size) for size in
					re.findall(r"^\tdata: \[(\d+) bits\]", text, re.M)]
				values = {held.body_view.is_.kind: held.body_view
				          for held in (inside.each(k) for k in
				                       range(inside.each_count))}
				assert values[2].value_created == int(created)
				assert bytes(values[33].value_by.bytes).hex().upper() \
					.endswith(keyid)
			elif one.kind == 4:
				to_come = one.body_to_come
				assert f"keyid {bytes(to_come.issuer).hex().upper()}" in text
				assert f"digest {int(to_come.digest)}, pubkey " \
					f"{int(to_come.by)}, last={to_come.last}" in text
			elif one.kind == 11:
				held = one.body_text
				assert f"created {held.written}, name=" \
					f'"{bytes(held.name).decode()}"' in text
				assert f"raw data: {len(held.data)} bytes" in text
		assert place == len(data), name
	assert seen == {"signature", "one_pass", "public_key", "literal", "user_id"}
