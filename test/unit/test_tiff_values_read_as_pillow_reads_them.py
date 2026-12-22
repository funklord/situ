"""TIFF's values, inline and at their offsets, against Pillow and libtiff.

An entry's value is in its last four bytes when its count of its type fits
there, and otherwise those bytes are where it is, counted from the TIFF
header (TIFF 6.0, section 2). `example/tiff` reads the four bytes and stops,
so this writes the rest with what 26.1601 built: an arm per type, handing
the entry's count and a flag saying whether the value is elsewhere, and
there the bytes `at offset from tiff_file`. Written over the example's text
rather than beside it, so the header, the directory and the byte order are
the example's own; the entry is replaced, which is why the example does not
carry it -- its `shorts` and `long` arms are what its builders write.

Every value of both of ImageMagick's TIFFs, one of each byte order, is held
to what Pillow's own TIFF parser reads, and to `tiffdump` where libtiff's
tools are installed. Then the same files carried 16 bytes into a message, as
EXIF is in a JPEG: counted from the message, every value elsewhere would be
read 16 bytes early (26.1605).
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

#: The entry as the example has it.
ENTRY = """	variant value switch (type) {
		case 3:  u16 shorts[2];
		default: u32 long;
	}
}"""

#: Each type's width in bytes (TIFF 6.0, section 2, "Types").
WIDTH = {1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 6: 1, 7: 1, 8: 2, 9: 4, 10: 8,
         11: 4, 12: 8}

#: And how `struct` reads one; a rational is two longs.
CODE = {1: "B", 2: "B", 3: "H", 4: "I", 5: "II", 6: "b", 7: "B", 8: "h",
        9: "i", 10: "ii", 11: "f", 12: "d"}

ARMS = "".join(f"\t\tcase {t}: value_of(order = order, n = count * {w}, "
               f"far = count * {w} > 4) v{t};\n" for t, w in WIDTH.items())

VALUES = f"""	variant value switch (type) {{
{ARMS}		default: nothing unknown;
	}}
}}

struct nothing {{ }}

struct value_of [endian = from(order)] {{
	parameter byte_order order [stream];
	parameter u64 n [stream];
	parameter u8 far [stream];
	variant where switch (far) {{
		case 1:  elsewhere(order = order, n = n) out;
		default: u8 inline[4];
	}}
}}

struct elsewhere [endian = from(order)] {{
	parameter byte_order order [stream];
	parameter u64 n [stream];
	u32 offset;
	u8 data[n] at offset from tiff_file;
}}"""


@pytest.fixture(scope="module")
def reader(tmp_path_factory: pytest.TempPathFactory) -> Any:
	tmp  = tmp_path_factory.mktemp("tiff")
	text = (ROOT / "example" / "tiff" / "tiff.situ").read_text(encoding="utf-8")
	assert text.count(ENTRY) == 1, "the example's entry moved"
	schema = tmp / "values.situ"
	schema.write_text(text.replace(ENTRY, VALUES), encoding="utf-8")
	subprocess.run([sys.executable, str(ROOT / "bin" / "situc"), "build",
	                "--target", "python", str(schema), "--out", str(tmp / "py")],
	               check=True, capture_output=True)
	spec = importlib.util.spec_from_file_location("values",
	                                              tmp / "py" / "values.py")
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
		value = getattr(entry, f"value_v{entry.type}")
		far   = value.arg_far == 1
		raw   = bytes(value.where_out.data if far else value.where_inline)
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
