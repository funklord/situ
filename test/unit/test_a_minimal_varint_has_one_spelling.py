"""`validate` refuses a `minimal` varint spelled longer than it need be
(26.1572).

Every getter did, and no `validate`: a message whose length had a second
spelling was as valid as the first, under a schema that says `minimal` and is
told it is `canonical` for it. Bitcoin Core calls such a count "non-canonical
ReadCompactSize()" and drops the message, DER has one length for one value, and
RFC 6455 says "the minimal number of bytes MUST be used". Six readers, over
spellings judged by hand.
"""
from __future__ import annotations

from pathlib import Path

import pytest

import fourway
from every_schema import ROOT, load_schema
from situc.layout import solve
from situc.resolve import resolve
from test_walker_c import COMPILER, VERDICT, _build_driver, c_verdict, image_for, python_verdict

SCHEMA = """target buffer;
endian little;
varint_type vi { encoding = leb128; max_bits = 28; minimal; }
varint_type vz { encoding = leb128; transform = zigzag; max_bits = 28; minimal; }
varint_type loose { encoding = leb128; max_bits = 28; }
struct file { vi n; vz s; loose l; u8 k; vz some[k]; vi rest[remaining]; }
"""

CASES = (
	("00 00 00 00", "0"), ("7f 01 00 00", "0"), ("8001 8001 00 00", "0"),
	("8000 00 00 00", "2"), ("ff00 00 00 00", "2"), ("808000 00 00 00", "2"),
	("00 8100 00 00", "2"),
	# One that is not `minimal` may be padded.
	("00 00 8000 00", "0"),
	("00 00 00 02 01 02", "0"), ("00 00 00 02 01 8200", "2"),
	("00 00 00 02 8100 02", "2"), ("00 00 00 00 01 8001 7f", "0"),
	("00 00 00 00 01 8000 7f", "2"), ("00 00 00 00 01 02 ff00", "2"),
	# The frame is asked first: a run cut short is short, whatever is in it.
	("00 00 00 02 8100", "1"), ("00 00 00 00 8000 80", "1"),
)


def _shape(path: Path, struct: str) -> int:
	parsed = load_schema(path)
	return list(resolve(parsed, solve(parsed)).structs).index(struct)


@pytest.mark.skipif(not fourway.COMPLETE or COMPILER is None,
                    reason="needs all four toolchains")
def test_six_readers_refuse_a_longer_spelling(tmp_path: Path) -> None:
	path = tmp_path / "unit.situ"
	path.write_text(SCHEMA, encoding="ascii")
	blob    = image_for(path)
	shape   = _shape(path, "file")
	drive   = _build_driver(tmp_path, blob, VERDICT)
	command = fourway.build(tmp_path, path)
	for text, want in CASES:
		data = bytes.fromhex(text)
		assert python_verdict(blob, data, shape) == want, text
		assert c_verdict(tmp_path, blob, data, shape, drive) == want, text
		for one, argv in command.items():
			said = fourway.answers(argv, data, tmp_path) \
				.split("-- file\n")[1].split("\n-- ")[0].splitlines()
			assert f"validate {want}" in said, (one, text)


#: A message of a real format, and the same with one length spelled longer.
FORMATS = {
	# A DER SEQUENCE of one INTEGER, its length 3: 03, or 81 03.
	"x509": ("certificate", "30 03 02 01 05", "30 81 03 02 01 05"),
	# A text frame of five bytes: 05, or 7e 00 05.
	# An INTEGER inside it, whose length a `tlv` region reads.
	"x509 item": ("items", "02 01 05 30 00", "02 81 01 05 30 00"),
	"websocket": ("frame", "81 05 68 65 6c 6c 6f", "81 7e 00 05 68 65 6c 6c 6f"),
}


@pytest.mark.parametrize("name", sorted(FORMATS))
def test_a_real_length_has_one_spelling(name: str) -> None:
	struct, good, longer = FORMATS[name]
	name  = name.split()[0]
	path  = ROOT / "example" / name / f"{name}.situ"
	blob  = image_for(path)
	shape = _shape(path, struct)
	assert python_verdict(blob, bytes.fromhex(good), shape) == "0"
	assert python_verdict(blob, bytes.fromhex(longer), shape) == "2"


TLV = """target buffer;
endian big;
varint_type dl { encoding = der; max_bits = 32; minimal; }
varint_type vt { encoding = leb128; max_bits = 28; minimal; }
struct lengths { tlv parts (
	tag_type = u8, tag_decode = { kind = tag }, tag_identity = kind,
	value_size = switch (kind) { default: prefixed(dl) },
	duplicate_tags = allowed,
); }
struct tags { tlv parts (
	tag_type = vt, tag_decode = { kind = tag }, tag_identity = kind,
	value_size = switch (kind) { case 1: self_delimiting, default: 1 },
	duplicate_tags = allowed,
); }
"""

TLV_CASES = (
	("lengths", "", "0"), ("lengths", "30 01 05", "0"),
	("lengths", "30 81 01 05", "2"), ("lengths", "30 82 0001 05", "2"),
	("lengths", "30 81 80" + "00" * 128, "0"),
	("lengths", "30 01 05 30 81 01 05", "2"),
	# Short is short, however it is spelled.
	("lengths", "30 81 02 05", "1"),
	("tags", "02 05", "0"), ("tags", "8200 05", "2"), ("tags", "8001 05", "0"),
	("tags", "01 05", "0"), ("tags", "01 8500", "2"), ("tags", "01 8501", "0"),
	("tags", "02 05 8200", "2"),
)


@pytest.mark.skipif(not fourway.COMPLETE or COMPILER is None,
                    reason="needs all four toolchains")
def test_a_regions_tags_and_lengths_have_one(tmp_path: Path) -> None:
	path = tmp_path / "unit.situ"
	path.write_text(TLV, encoding="ascii")
	blob    = image_for(path)
	drive   = _build_driver(tmp_path, blob, VERDICT)
	command = fourway.build(tmp_path, path)
	for struct, text, want in TLV_CASES:
		data  = bytes.fromhex(text)
		shape = _shape(path, struct)
		assert python_verdict(blob, data, shape) == want, (struct, text)
		assert c_verdict(tmp_path, blob, data, shape, drive) == want, \
			(struct, text)
		for one, argv in command.items():
			said = fourway.answers(argv, data, tmp_path) \
				.split(f"-- {struct}\n")[1].split("\n-- ")[0].splitlines()
			assert f"validate {want}" in said, (one, struct, text)
