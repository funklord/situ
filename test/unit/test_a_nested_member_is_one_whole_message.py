"""A nested member is handed over built, and the writer checks it.

The caller builds the inner struct and passes its bytes. Those bytes state
their own extent, so all four writers ask: too many shift every member after
it and too few leave the next member inside it, and neither is a message.
Where the inner struct's first byte is the outer's peeked discriminant, it
has also to be this arm's.
"""

from __future__ import annotations

import sys
import zlib
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "test" / "unit"))

import fourway						# noqa: E402
from every_schema import load_schema			# noqa: E402
from test_the_four_builders_agree import (Given, _combinations,	# noqa: E402
                                          _flat, _label, four_say)

from situc.codegen import plain_build			# noqa: E402
from situc.codegen.plain_build import Unit		# noqa: E402
from situc.codegen.c.build import RUN, TAG, WIDE, refusals	# noqa: E402
from situc.layout import solve				# noqa: E402
from situc.resolve import resolve			# noqa: E402

pytestmark = pytest.mark.skipif(not fourway.COMPLETE,
                                reason="needs gcc, g++ and rustc")

SCHEMA = """\
struct header { u8 n; u8 data[n]; }
struct outer  { u8 a; header header; u8 z; }
struct ping   { u8 kind; u8 v; }
struct pong   { u8 kind; u8 v; }
struct other  { u8 kind; }
struct either {
	peek u8 kind;
	variant body switch (kind) {
		case 1:  ping ping;
		case 2:  pong pong;
		default: other other;
	}
}
"""


def _units(schema: Path) -> dict[str, Unit]:
	parsed   = load_schema(schema)
	resolved = resolve(parsed, solve(parsed))
	found    = plain_build.units(resolved, plain_build.shape(parsed, resolved))
	return {f"{one.struct.name}.{one.suffix}": one for one in found}


def _with(unit: Unit, *values: int | bytes | list[int]) -> tuple[Unit, Given]:
	taken = [part for part in _flat(unit) if plain_build.takes_value(part)
	         or part.role == RUN or part.role in plain_build.MEASURED
	         or part.role == WIDE or (part.role == TAG and part.opens)]
	assert len(taken) == len(values), [part.role for part in taken]
	return unit, list(zip(taken, values))


def _extra(said: str, count: int) -> list[str]:
	return [line.split(" ")[1] for line in said.splitlines()[-count:]]


def test_the_bytes_have_to_be_exactly_one_inner_message(
		tmp_path: Path) -> None:
	schema = tmp_path / "nested.situ"
	schema.write_text(SCHEMA, encoding="ascii")
	units = _units(schema)
	outer = units["outer."]
	said  = four_say(schema, tmp_path, list(units.values()), [
		_with(outer, 7, b"\x02\xaa\xbb", 9),
		_with(outer, 7, b"\x02\xaa\xbb\xcc", 9),	# one too many
		_with(outer, 7, b"\x02\xaa", 9),		# one too few
		_with(outer, 7, b"", 9),			# none at all
	])
	assert _extra(said, 4) == ["0702aabb09", "refused", "refused", "refused"]


def test_the_bytes_have_to_be_this_arm(tmp_path: Path) -> None:
	schema = tmp_path / "nested.situ"
	schema.write_text(SCHEMA, encoding="ascii")
	units = _units(schema)
	said  = four_say(schema, tmp_path, list(units.values()), [
		_with(units["either.ping"], b"\x01\x55"),
		_with(units["either.ping"], b"\x02\x55"),	# a pong in ping's arm
		_with(units["either.pong"], b"\x02\x55"),
		_with(units["either.other"], b"\x07"),
		_with(units["either.other"], b"\x01"),	# ping's tag, default's arm
	])
	assert _extra(said, 5) == ["0155", "refused", "0255", "07", "refused"]


def _declined(schema: Path) -> str:
	parsed   = load_schema(schema)
	resolved = resolve(parsed, solve(parsed))
	shape    = plain_build.shape(parsed, resolved)
	return " ".join(why for _, why in refusals(resolved, shape))


def test_a_builder_chooses_an_arm_of_each_variant(tmp_path: Path) -> None:
	"""mqtt's CONNECT went out with `will_present` where its name belonged.

	One builder, each tag written from its own arm's value and each arm in
	its own place. `default: error` has no message, so it is no arm.
	"""
	schema = tmp_path / "two.situ"
	schema.write_text("""\
struct word { u8 n; u8 data[n]; }
struct nothing { }
struct two {
	u8 a;
	u8 b;
	variant first switch (a) {
		case 1:  word one;
		case 0:  nothing none;
		default: error;
	}
	variant second switch (b) {
		case 1:  word other;
		case 0:  nothing neither;
		default: error;
	}
}
""", encoding="ascii")
	units = _units(schema)
	assert [name for name in units if name.startswith("two.")] == ["two."]
	picks = {_label(one): one for one in _combinations([units["two."]])}
	assert set(picks) == {"two.one+other", "two.one+neither",
	                      "two.none+other", "two.none+neither"}
	said = four_say(schema, tmp_path, list(units.values()), [
		_with(picks["two.one+other"], b"\x01\xaa", b"\x02\xbb\xcc"),
		_with(picks["two.none+other"], b"\x01\xbb"),
		_with(picks["two.one+neither"], b"\x01\xaa"),
	])
	assert _extra(said, 3) == ["0101" "01aa" "02bbcc", "0001" "01bb",
	                           "0100" "01aa"]


def test_a_packed_tag_cannot_disagree_with_its_arm(tmp_path: Path) -> None:
	schema = tmp_path / "packed.situ"
	schema.write_text("""\
bit_order msb_first;            // 2.2.1: the type is the *high* nibble
struct word { u8 n; u8 data[n]; }
struct nothing { }
struct flagged {
	u1 present;
	u7 rest;
	variant body switch (present) {
		case 1:  word held;
		case 0:  nothing absent;
		default: error;
	}
}
struct kinded {
	u2 kind;
	u6 rest;
	variant body switch (kind) {
		case 1:  word held;
		default: nothing other;
	}
}
""", encoding="ascii")
	units = _units(schema)
	said  = four_say(schema, tmp_path, list(units.values()), [
		_with(units["flagged.held"], 5, b"\x01\xaa"),
		_with(units["flagged.absent"], 5, b""),
		# The default arm's tag is the caller's, short of one a named arm
		# claims.
		_with(units["kinded.other"], 2, 5, b""),
		_with(units["kinded.other"], 1, 5, b""),
	])
	assert _extra(said, 4) == ["85" "01aa", "05", "85", "refused"]


def test_a_version_too_old_for_what_is_written_is_refused(
		tmp_path: Path) -> None:
	"""It validates: the rules on a `[since]` member are gated with it."""
	schema = tmp_path / "versioned.situ"
	schema.write_text("""\
struct versioned [version = rev] {
	u8 rev;
	u8 later [since = 2];
}
""", encoding="ascii")
	units = _units(schema)
	said  = four_say(schema, tmp_path, list(units.values()), [
		_with(units["versioned."], 0, 7),
		_with(units["versioned."], 1, 7),
		_with(units["versioned."], 2, 7),
	])
	assert _extra(said, 3) == ["refused", "refused", "0207"]


def test_a_member_may_be_called_what_a_builder_calls_its_own(
		tmp_path: Path) -> None:
	"""`u8 tail;` was the walk's own flag, and `len(tail)` raised."""
	schema = tmp_path / "names.situ"
	schema.write_text("""\
struct word { u8 n; u8 data[n]; }
struct names {
	u8 out;
	u8 view;
	u8 need;
	u8 scan;
	u8 count;
	word element[3];
	u8 tail[2];
}
""", encoding="ascii")
	units = _units(schema)
	said  = four_say(schema, tmp_path, list(units.values()), [
		_with(units["names."], 1, 2, 3, 4, 5,
		      b"\x00\x00\x00", b"\x08\x09"),
	])
	assert _extra(said, 1) == ["0102030405000000" "0809"]


# -- a run of them (26.865) -------------------------------------------------

RUNS = """target buffer;
struct word { u8 n [max = 3]; u8 data[n]; }
struct counted { u8 n; word items[n]; u8 after; }
struct pair { word items[2]; }
struct ended { word items[] until ")"; u8 after; }
struct rest { u8 head; word items[remaining]; }
struct stopped { word items[] while (n != 0); }
"""

ONE = b"\x01\xaa"
TWO = b"\x02\xbb\xcc"
STOP = b"\x00"


def test_a_run_has_to_be_whole_elements_in_all_four(tmp_path: Path) -> None:
	schema = tmp_path / "runs.situ"
	schema.write_text(RUNS, encoding="ascii")
	units = _units(schema)
	cases = [
		# The count is what the walk finds, and never the caller's.
		(_with(units["counted."], ONE + TWO, 9), "02" "01aa" "02bbcc" "09"),
		(_with(units["counted."], b"", 9), "00" "09"),
		# An element cut short, and one its own rule refuses.
		(_with(units["counted."], ONE + b"\x02\xbb", 9), "refused"),
		(_with(units["counted."], b"\x09" + bytes(9), 9), "refused"),
		# A fixed count is exactly that many.
		(_with(units["pair."], ONE + TWO), "01aa02bbcc"),
		(_with(units["pair."], ONE), "refused"),
		(_with(units["pair."], ONE + TWO + ONE), "refused"),
		# The delimiter is written, and an element may not begin with it.
		(_with(units["ended."], ONE, 9), "01aa" "29" "09"),
		(_with(units["ended."], b")" + ONE, 9), "refused"),
		(_with(units["rest."], 7, ONE + TWO), "07" "01aa" "02bbcc"),
		# The reader stops at the first element the condition fails for,
		# and bytes past it are not the run the caller was told it wrote.
		(_with(units["stopped."], ONE + STOP), "01aa00"),
		(_with(units["stopped."], STOP + ONE), "refused"),
	]
	said = four_say(schema, tmp_path, list(units.values()),
	                [case for case, _ in cases])
	assert _extra(said, len(cases)) == [made for _, made in cases]


def test_a_run_of_nothing_cannot_spin(tmp_path: Path) -> None:
	"""A zero-byte element would never advance the walk."""
	schema = tmp_path / "empty.situ"
	schema.write_text("""\
struct none { }
struct holds { u8 n; none items[n]; }
""", encoding="ascii")
	units = _units(schema)
	said  = four_say(schema, tmp_path, list(units.values()), [
		_with(units["holds."], b"\x00"),
	])
	assert _extra(said, 1) == ["refused"]


# -- a run of bytes a delimiter ends (26.866) -------------------------------

ENDED_RUNS = r"""target buffer;
struct plain   { u8 name[] until ")"; u8 z; }
struct wide    { u8 name[] until "--"; u8 z; }
struct escaped { u8 name[] until ")" [escape = "\\"]; u8 z; }
"""


def test_a_delimiter_ends_a_run_in_all_four(tmp_path: Path) -> None:
	schema = tmp_path / "ended.situ"
	schema.write_text(ENDED_RUNS, encoding="ascii")
	units = _units(schema)
	cases = [
		(_with(units["plain."], b"ab", 9), "6162" "29" "09"),
		(_with(units["plain."], b"", 9), "29" "09"),
		# It would read back short, and no escape is stated.
		(_with(units["plain."], b"a)b", 9), "refused"),
		(_with(units["wide."], b"a-b", 9), "612d62" "2d2d" "09"),
		(_with(units["wide."], b"a--b", 9), "refused"),
		# The delimiter and the escape carry it, and nothing else does.
		(_with(units["escaped."], b"a)b", 9), "61" "5c29" "62" "29" "09"),
		(_with(units["escaped."], b"\\", 9), "5c5c" "29" "09"),
	]
	said = four_say(schema, tmp_path, list(units.values()),
	                [case for case, _ in cases])
	assert _extra(said, len(cases)) == [made for _, made in cases]


# -- a tag the schema computes (26.867) -------------------------------------

def test_a_tag_is_computed_once_the_message_is_whole(tmp_path: Path) -> None:
	"""A published value rather than four languages agreeing: every PNG
	ends with this chunk, and these are its bytes."""
	schema = ROOT / "example" / "png" / "png.situ"
	units  = _units(schema)
	said   = four_say(schema, tmp_path, list(units.values()), [
		# The default arm: IEND is no arm of its own (26.1468).
		_with(units["chunk.data"], b"IEND", b""),
		# And "IHDR" through it would read as the IHDR arm: refused, and
		# over a valid IHDR body, so the builder's own closing validation
		# cannot be what refuses it.
		_with(units["chunk.data"], b"IHDR",
		      bytes.fromhex("00000001000000010802000000")),
		# Through its own arm, one struct whose 13 bytes `length` states;
		# it was written 1, the count of one element (26.1479).
		_with(units["chunk.ihdr"],
		      bytes.fromhex("00000001000000010802000000")),
		# A body of another length than IHDR's is refused, not stretched.
		_with(units["chunk.ihdr"], bytes.fromhex("000000010000000108")),
		# An arm `remaining` ends, which its variant's size frames: the
		# bytes handed over are the arm (26.1491). Two palette entries; a
		# keyword and its text; and five bytes, no whole number of
		# entries, which the closing validation refuses.
		_with(units["chunk.plte"], bytes.fromhex("ff000000ff00")),
		_with(units["chunk.text"], b"Title\x00hi"),
		_with(units["chunk.plte"], bytes.fromhex("ff000000ff")),
	])
	body = bytes.fromhex("00000001000000010802000000")
	crc  = zlib.crc32(b"IHDR" + body)
	palette = bytes.fromhex("ff000000ff00")
	text = b"Title\x00hi"
	assert _extra(said, 7) == [
		"00000000" "49454e44" "ae426082", "refused",
		f"0000000d49484452{body.hex()}{crc:08x}", "refused",
		f"00000006504c5445{palette.hex()}"
		f"{zlib.crc32(b'PLTE' + palette):08x}",
		f"0000000874455874{text.hex()}{zlib.crc32(b'tEXt' + text):08x}",
		"refused"]


# -- a varint (26.869) ------------------------------------------------------

VARINTS = """\
varint_type plain   { encoding = leb128; max_bits = 64; }
varint_type narrow  { encoding = leb128; max_bits = 14; }
varint_type signed  { encoding = leb128; max_bits = 64; max_bytes = 10;
                      transform = zigzag; }
varint_type sqlite  { encoding = be128; max_bits = 64; max_bytes = 9; }
struct numbers { plain a; signed b; sqlite c; narrow d; }
struct sized   { plain n; u8 data[n]; }
"""


def test_a_varint_is_encoded_in_all_four(tmp_path: Path) -> None:
	"""The published vectors: 300 is protobuf's own, ZigZag's -1 is 1, and
	sqlite's varint puts the high bits first."""
	schema = tmp_path / "varints.situ"
	schema.write_text(VARINTS, encoding="ascii")
	units = _units(schema)
	cases = [
		(_with(units["numbers."], 300, -1, 300, 5), "ac02" "01" "822c" "05"),
		(_with(units["numbers."], 0, 1, 0, 0), "00" "02" "00" "00"),
		(_with(units["numbers."], 1, 1, 1, 1 << 14), "refused"),
		(_with(units["sized."], b"ab"), "02" "6162"),
		(_with(units["sized."], bytes(200)), "c801" + "00" * 200),
	]
	said = four_say(schema, tmp_path, list(units.values()),
	                [case for case, _ in cases])
	assert _extra(said, len(cases)) == [made for _, made in cases]


# -- a number written as text (26.870) --------------------------------------

TEXT = """endian big;
struct fixed   { decimal u32 a[4]; hex u16 b[4]; octal u16 c[6]; }
struct counted { decimal u8 n[2]; u8 data[n]; }
struct minimal { decimal u32 a until ":" max 8 [minimal]; u8 z; }
struct signed_ { decimal i32 a until ":" max 8 [minimal]; }
"""


def test_a_text_number_is_written_in_all_four(tmp_path: Path) -> None:
	schema = tmp_path / "text.situ"
	schema.write_text(TEXT, encoding="ascii")
	units = _units(schema)
	cases = [
		# Leading zeros, upper case, and octal's own digits.
		(_with(units["fixed."], 42, 0xAB, 0o644),
		 (b"0042" b"00AB" b"000644").hex()),
		# More than its digits can say.
		(_with(units["fixed."], 12345, 0, 0), "refused"),
		(_with(units["counted."], b"abc"), b"03abc".hex()),
		(_with(units["minimal."], 300, 9), b"300:".hex() + "09"),
		(_with(units["minimal."], 0, 9), b"0:".hex() + "09"),
		(_with(units["signed_."], -42), b"-42:".hex()),
	]
	said = four_say(schema, tmp_path, list(units.values()),
	                [case for case, _ in cases])
	assert _extra(said, len(cases)) == [made for _, made in cases]


def _internet_sum(data: bytes) -> int:
	"""RFC 1071, written from the RFC rather than from the codec."""
	if len(data) % 2:
		data += b"\x00"
	total = sum(int.from_bytes(data[at:at + 2], "big")
	            for at in range(0, len(data), 2))
	while total >> 16:
		total = (total & 0xFFFF) + (total >> 16)
	return total ^ 0xFFFF


def test_a_tag_sums_the_pseudo_header_it_is_handed(tmp_path: Path) -> None:
	"""UDP's sum is not over the message alone (RFC 768)."""
	schema  = ROOT / "example" / "udp" / "udp.situ"
	units   = _units(schema)
	pseudo  = bytes([10, 0, 0, 1, 10, 0, 0, 2, 0, 17, 0, 10])
	header  = bytes.fromhex("04d2" "0035" "000a" "0000") + b"hi"
	stated  = _internet_sum(pseudo + header)
	wanted  = header[:6] + stated.to_bytes(2, "big") + b"hi"
	unit    = units["udp_header."]
	said = four_say(schema, tmp_path, list(units.values()), [
		_with(unit, 1234, 53, pseudo, b"hi"),
		_with(unit, 1234, 53, pseudo[:-1], b"hi"),
	])
	assert _extra(said, 2) == [wanted.hex(), "refused"]


def test_a_pad_goes_to_the_next_boundary(tmp_path: Path) -> None:
	"""RIFF, TIFF and ELF end a record this way, and an aligned length
	takes no pad at all."""
	schema = ROOT / "test" / "schema" / "padded.situ"
	units  = _units(schema)
	unit   = units["trailing_pad."]
	said   = four_say(schema, tmp_path, list(units.values()), [
		_with(unit, b"a"),
		_with(unit, b"ab"),
		_with(unit, b"abcde"),
	])
	spelt = [(n.to_bytes(2, "big") + body).hex() + "00" * pad
	         for n, body, pad in ((1, b"a", 1), (2, b"ab", 0),
	                              (5, b"abcde", 1))]
	assert _extra(said, 3) == spelt


def test_wide_elements_take_the_schema_s_order(tmp_path: Path) -> None:
	"""The caller passes values, and a count field states how many."""
	schema = tmp_path / "wide.situ"
	schema.write_text("""\
struct big    [endian = big]    { u8 n; u16 v[n]; }
struct little [endian = little] { u8 n; u16 v[n]; u32 w[1]; }
""", encoding="ascii")
	units = _units(schema)
	said  = four_say(schema, tmp_path, list(units.values()), [
		_with(units["big."], [0x12, 0x34]),
		_with(units["little."], [0x12], [0x56]),
	])
	assert _extra(said, 2) == ["02" "0012" "0034", "01" "1200" "56000000"]
