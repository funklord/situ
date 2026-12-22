"""TIFF's values, inline and at their offsets, against Pillow and libtiff.

An entry's value is in its last four bytes when its count of its type fits
there, and otherwise those bytes are where it is, counted from the TIFF
header (TIFF 6.0, section 2). `example/tiff`'s `far` reads them so, with
what 26.1601 built: an arm per type, handing on the byte count and whether
it exceeds four, and there the bytes `at offset from tiff_file`.

Every value of both of ImageMagick's TIFFs, one of each byte order, is held
to what Pillow's own TIFF parser reads, and to `tiffdump` where libtiff's
tools are installed. Then the same files carried 16 bytes into a message, as
EXIF is in a JPEG: counted from the message, every value elsewhere would be
read 16 bytes early (26.1605, 26.1606).
"""

from __future__ import annotations

import importlib.util
import re
import shutil
import struct
import subprocess
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "test" / "unit"))
sys.path.insert(0, str(ROOT / "runtime" / "python"))

import pytest						# noqa: E402

import oracles						# noqa: E402

PIL = pytest.importorskip("PIL.Image")

#: Each type's width in bytes (TIFF 6.0, section 2, "Types").
WIDTH = {1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 6: 1, 7: 1, 8: 2, 9: 4, 10: 8,
         11: 4, 12: 8}

#: And how `struct` reads one; a rational is two longs.
CODE = {1: "B", 2: "B", 3: "H", 4: "I", 5: "II", 6: "b", 7: "B", 8: "h",
        9: "i", 10: "ii", 11: "f", 12: "d"}

#: Each type's arm of `far`, by its name in the specification.
NAME = {1: "byte", 2: "ascii", 3: "short", 4: "long", 5: "rational",
        6: "sbyte", 7: "undefined", 8: "sshort", 9: "slong",
        10: "srational", 11: "float", 12: "double"}


@pytest.fixture(scope="module")
def reader(tmp_path_factory: pytest.TempPathFactory) -> Any:
	tmp    = tmp_path_factory.mktemp("tiff")
	schema = ROOT / "example" / "tiff" / "tiff.situ"
	subprocess.run([sys.executable, str(ROOT / "bin" / "situc"), "build",
	                "--target", "python", str(schema), "--out", str(tmp / "py")],
	               check=True, capture_output=True)
	spec = importlib.util.spec_from_file_location("tiff",
	                                              tmp / "py" / "tiff.py")
	assert spec is not None and spec.loader is not None
	module = importlib.util.module_from_spec(spec)
	spec.loader.exec_module(module)
	return module


@pytest.fixture(scope="module")
def images(tmp_path_factory: pytest.TempPathFactory) -> dict[str, bytes]:
	if shutil.which("convert") is None:
		pytest.skip("needs ImageMagick's convert")
	tmp = tmp_path_factory.mktemp("images")
	return {"little": oracles.tiff_corpus_little(tmp),
	        "big": oracles.tiff_corpus_big(tmp)}


def situ_reads(module: Any, image: bytes, before: int) -> dict[int, tuple[int, int, tuple[Any, ...], bool]]:
	"""tag: (type, count, values, elsewhere), the file `before` bytes in."""
	from situ_runtime import Message		# type: ignore[import-not-found]

	msg  = Message(bytearray(b"\xee" * before + image))
	view = module.tiff_file.at(msg, before)
	view.validate()
	order = "<" if view.byte_order_is_little else ">"
	directory = view.first_view
	read: dict[int, tuple[int, int, tuple[Any, ...], bool]] = {}
	for index in range(directory.count):
		entry = directory.entries(index)
		value = getattr(entry, f"far_as_{NAME[entry.type]}")
		far   = value.arg_far == 1
		# In place, the entry's last four bytes, which `value` reads one
		# way for a SHORT and another for the rest.
		raw   = bytes(value.where_out_view.data if far
		              else msg.buffer[entry._at + 8:entry._at + 12])
		read[entry.tag] = (entry.type, entry.count,
		                   struct.unpack_from(order + CODE[entry.type] * entry.count, raw),
		                   far)
	return read


def numbers(kind: int, values: tuple[Any, ...]) -> list[float]:
	if kind in (5, 10):
		return [top / bottom for top, bottom in zip(values[::2], values[1::2])]
	return [float(one) for one in values]


def pillow_reads(path: Path) -> dict[int, tuple[int, list[float] | str]]:
	from PIL import Image

	with Image.open(path) as image:
		tags = image.tag_v2
		read: dict[int, tuple[int, list[float] | str]] = {}
		for tag in tags:
			value = tags[tag]
			kind  = tags.tagtype[tag]
			if kind == 2:
				read[tag] = (kind, str(value))
			else:
				many = value if isinstance(value, tuple) else (value,)
				read[tag] = (kind, [float(one) for one in many])
		return read


def tiffdump_reads(path: Path) -> dict[int, tuple[int, int, list[float]]]:
	shown = subprocess.run(["tiffdump", str(path)], capture_output=True,
	                       text=True, check=True).stdout
	read: dict[int, tuple[int, int, list[float]]] = {}
	for line in shown.splitlines():
		found = re.match(r"\S.* \((\d+)\) \S+ \((\d+)\) (\d+)<(.*)>$", line)
		if found and int(found[2]) != 2:
			read[int(found[1])] = (int(found[2]), int(found[3]),
			                       [float(one) for one in found[4].split()])
	return read


def close(want: list[float], got: list[float]) -> bool:
	return len(want) == len(got) and all(
		abs(a - b) <= 1e-4 * max(1.0, abs(a)) for a, b in zip(want, got))


@pytest.mark.parametrize("before", [0, 16], ids=["alone", "carried"])
@pytest.mark.parametrize("order", ["little", "big"])
def test_every_value_reads_as_pillow_reads_it(reader: Any,
		images: dict[str, bytes], tmp_path: Path, order: str,
		before: int) -> None:
	path = tmp_path / "read.tif"
	path.write_bytes(images[order])
	ours   = situ_reads(reader, images[order], before)
	theirs = pillow_reads(path)
	assert set(ours) == set(theirs), set(ours) ^ set(theirs)
	elsewhere = 0
	for tag, (kind, said) in theirs.items():
		our_kind, count, values, far = ours[tag]
		elsewhere += far
		assert our_kind == kind, tag
		assert far == (count * WIDTH[kind] > 4), tag
		if isinstance(said, str):
			text = bytes(values).split(b"\0")[0].decode("latin-1")
			assert text == said, (tag, text, said)
		else:
			assert close(said, numbers(kind, values)), (tag, said, values)
	# Both of ImageMagick's carry BitsPerSample and two chromaticities
	# elsewhere: the comparison above reached the offsets.
	assert elsewhere >= 3, ours


@pytest.mark.skipif(shutil.which("tiffdump") is None,
                    reason="needs libtiff's tiffdump (libtiff-tools)")
@pytest.mark.parametrize("order", ["little", "big"])
def test_every_value_reads_as_libtiff_reads_it(reader: Any,
		images: dict[str, bytes], tmp_path: Path, order: str) -> None:
	path = tmp_path / "read.tif"
	path.write_bytes(images[order])
	ours = situ_reads(reader, images[order], 16)
	for tag, (kind, count, said) in tiffdump_reads(path).items():
		our_kind, our_count, values, _ = ours[tag]
		assert (our_kind, our_count) == (kind, count), tag
		assert close(said, numbers(kind, values)), (tag, said, values)


def dissector_reads(rows: list[tuple[str, str]], order: str) -> dict[int, tuple[int, list[float] | str]]:
	"""tag: (type, values) of each entry whose value the dissector showed
	elsewhere, from its rows in order: `(field, value)`, the value of
	`value_bytes.data` its bytes in hex."""
	read: dict[int, tuple[int, list[float] | str]] = {}
	tag = kind = count = 0
	for field, value in rows:
		if field == "ifd_entry.tag":
			tag = int(value)
		elif field == "ifd_entry.type":
			kind = int(value)
		elif field == "ifd_entry.count":
			count = int(value)
		elif field == "value_bytes.data":
			raw = bytes.fromhex(value)
			if kind == 2:
				read[tag] = (kind, raw.split(b"\0")[0].decode("latin-1"))
			else:
				values = struct.unpack_from(("<" if order == "little" else ">")
				                            + CODE[kind] * count, raw)
				read[tag] = (kind, numbers(kind, values))
	return read


def _held_to_pillow(read: dict[int, tuple[int, list[float] | str]],
		path: Path) -> None:
	theirs = pillow_reads(path)
	far = {tag for tag, (kind, said) in theirs.items()
	       if (len(said) + 1 if isinstance(said, str) else
	           len(said) * (2 if kind in (5, 10) else 1)) * WIDTH[kind] > 4}
	assert set(read) == far, set(read) ^ far
	for tag, (kind, said) in read.items():
		assert theirs[tag][0] == kind, tag
		want = theirs[tag][1]
		assert said == want if isinstance(want, str) \
			else close(want, said), (tag, said, want)		# type: ignore[arg-type]
	assert len(read) >= 3, read


@pytest.mark.parametrize("order", ["little", "big"])
def test_the_dissector_shows_every_value_elsewhere(images: dict[str, bytes],
		tmp_path: Path, order: str) -> None:
	"""The dissector stepped over `far`: `value_at` is a struct of no
	bytes, which an arm called only where it had some, and its arm is
	placed `at 8 from ifd_entry`, counted from a struct it is carried in
	(26.1610). Each value elsewhere is shown where its offset says."""
	from test_dissector import LUA, _read_all
	from situc.cli import analyse
	from situc.dissector import generate
	from situc.parser import parse
	if LUA is None:
		pytest.skip("no Lua interpreter")
	source, resolved, _ = analyse(ROOT / "example" / "tiff" / "tiff.situ")
	lua = tmp_path / "tiff.lua"
	lua.write_text(generate(parse(source), resolved, "tiff"), encoding="ascii")
	path = tmp_path / "read.tif"
	path.write_bytes(images[order])
	_, rows, _ = _read_all(lua, "tiff_file", images[order])
	_held_to_pillow(dissector_reads([(row[0], row[3]) for row in rows], order),
	                path)


@pytest.mark.skipif(shutil.which("tshark") is None
                    or shutil.which("text2pcap") is None,
                    reason="needs tshark and text2pcap")
@pytest.mark.parametrize("order", ["little", "big"])
def test_wireshark_shows_every_value_elsewhere(images: dict[str, bytes],
		tmp_path: Path, order: str) -> None:
	"""The same in Wireshark, the file carried in UDP, 42 bytes into the
	frame: a place counted from the frame would read 42 bytes early."""
	from situc.cli import analyse
	from situc.dissector import generate
	from situc.parser import parse
	source, resolved, _ = analyse(ROOT / "example" / "tiff" / "tiff.situ")
	script = tmp_path / "tiff.lua"
	script.write_text(generate(parse(source), resolved, "tiff")
	                  + 'DissectorTable.get("udp.port"):add(9999, tiff_file)\n',
	                  encoding="ascii")
	image = images[order]
	path  = tmp_path / "read.tif"
	path.write_bytes(image)
	dump  = tmp_path / "tiff.hex"
	dump.write_text("".join(f"{at:06x} {image[at:at + 16].hex(' ')}\n"
	                        for at in range(0, len(image), 16)),
	                encoding="ascii")
	capture = tmp_path / "tiff.pcap"
	subprocess.run(["text2pcap", "-q", "-u", "1000,9999", str(dump),
	                str(capture)], check=True, capture_output=True)
	shown = subprocess.run(["tshark", "-r", str(capture), "-X",
	                        f"lua_script:{script}", "-T", "pdml"],
	                       capture_output=True, text=True, timeout=120)
	assert "Lua: Error" not in shown.stderr, shown.stderr
	rows = [(found[1].removeprefix("situ."), found[2]) for found in re.finditer(
		r'<field name="(situ\.(?:ifd_entry\.(?:tag|type|count)'
		r'|value_bytes\.data))"[^>]*?show="([^"]*)"', shown.stdout)]
	# pdml shows bytes as `aa:bb:...`, the harness as `aabb...`.
	rows = [(field, value.replace(":", "")) for field, value in rows]
	_held_to_pillow(dissector_reads(rows, order), path)
