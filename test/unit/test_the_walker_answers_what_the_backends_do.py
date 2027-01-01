"""What every backend prints, the walker prints (26.1373).

The sweep in `test_walker` compares the lines both sides have, so a member
only one side answers is compared by nobody, and nothing says so. Asked over
the corpus, seventeen members in twelve schemas were answered by four
backends and by no walker, most of them payloads:

- a run behind a `while` run, or behind anything else a helper in the
  listing guessed the walk could not place. The walk had learned all of
  them, and refuses for itself where it cannot;
- a run in a marker's order, skipped since before the marker was read;
- a byte run inside a `sealed` region, and any member of one whose offset
  the message decides, which neither walker could place.
"""
from __future__ import annotations

import random
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "test" / "unit"))

import pytest							# noqa: E402

import fourway							# noqa: E402
from every_schema import load_schema				# noqa: E402
from situc import pack as packer				# noqa: E402
from situc.codegen.differ import argued				# noqa: E402
from situc.layout import solve					# noqa: E402
from situc.parser import parse_text				# noqa: E402
from situc.resolve import resolve				# noqa: E402
from test_walker_c import COMPILER, c_gates, python_gates	# noqa: E402
from walker import report					# noqa: E402
from walker.image import load					# noqa: E402

#: Each held a member no walker line answered.
SCHEMAS = ("dtls", "gzip", "hpack", "ipv6ext", "keystore", "mqtt", "pcap",
           "pcapng", "pes", "rtp", "websocket")


def _answered(said: str) -> set[tuple[str, str]]:
	"""(struct, member) for each line, with neither the write replay, which
	is a section of its own, nor `required()`, which no walker answers, nor
	`messages`, which is no member: `test_drawn_rules_are_judged_alike` asks
	the walkers for what those are."""
	found, where = set(), ""
	for line in re.split(r"(?m)^-- write ", said)[0].splitlines():
		if line.startswith("-- "):
			where = line[3:]
		elif " " in line and not line.startswith(
				("required()", "messages ")):
			found.add((where, line.split(" ", 1)[0]))
	return found


def _vectors(schema: Path) -> list[bytes]:
	lines = schema.with_suffix(".vectors").read_text(encoding="utf-8")
	found = [match.group(1).replace(" ", "") for match in re.finditer(
		r"(?m)^\S+\s+\S+\s+([0-9a-fA-F ]+)$", lines)]
	return [bytes.fromhex(one) for one in found if len(one) % 2 == 0]


@pytest.mark.skipif(not fourway.COMPLETE, reason="a backend is missing")
@pytest.mark.parametrize("name", SCHEMAS)
def test_no_member_is_answered_by_the_backends_alone(
		tmp_path: Path, name: str) -> None:
	path     = ROOT / "example" / name / f"{name}.situ"
	command  = fourway.build(tmp_path, path)["c"]
	parsed   = load_schema(path)
	resolved = resolve(parsed, solve(parsed))
	image    = load(packer.pack(parsed, resolved, metadata=True)[0])
	handed   = {one: [value for _, value in argued(struct)]
	            for one, struct in resolved.structs.items() if argued(struct)}
	compiled: set[tuple[str, str]] = set()
	walked:   set[tuple[str, str]] = set()
	messages = _vectors(path)
	assert messages, "the corpus schema lost its vectors"
	for raw in messages:
		compiled |= _answered(fourway.answers(command, raw, tmp_path))
		walked   |= {(f"argued {where}" if where in handed else where, member)
		             for where, member in _answered(
			             report.listing(image, raw, argued=handed))}
	assert len(compiled) > 3, compiled
	assert compiled <= walked, sorted(compiled - walked)


SEALED = """target buffer;
endian big;
codec gcm {
	tag_bytes   = 16;
	nonce_bytes = 12;
	granularity = byte;
	length_preserving;
	seekable;
	authenticated;
	invertible;
	deterministic;
}
impl gcm extern "some_gcm";
struct s {
	u8  n;
	u8  nonce[12];
	u8  lead[n];
	sealed(gcm, nonce = nonce) {
		u8   size;
		u8   key[2]  [secret];
		u8   body[size];
		u16  after;
		u16  pin     [secret];
	}
	tag u8[16];
}
"""

#: Three bytes of `lead`, then size 2, the key, the body, `after`, the pin.
MESSAGE = (bytes([3]) + bytes(12) + b"abc" + bytes([2]) + b"KK" + b"xy"
           + bytes([0x12, 0x34]) + bytes([0x56, 0x78]) + bytes(16))


def test_a_sealed_members_offset_counts_from_its_region() -> None:
	"""By hand: `after` is the two bytes after the body, and no line shows
	what `[secret]` holds, to whoever opened the gate."""
	parsed   = parse_text(SEALED)
	resolved = resolve(parsed, solve(parsed))
	image    = load(packer.pack(parsed, resolved, metadata=True)[0])
	said     = report.listing(image, MESSAGE).splitlines()
	assert "size 2" in said and "after 4660" in said, said
	assert "body len=2 last=121" in said, said
	assert not [line for line in said
	            if line.split()[0] in ("key", "pin")], said


@pytest.mark.skipif(COMPILER is None, reason="no C compiler")
def test_the_c_walker_places_them_too(tmp_path: Path) -> None:
	parsed = parse_text(SEALED)
	blob   = packer.pack(parsed, resolve(parsed, solve(parsed)))[0]
	for cut in (len(MESSAGE), 20, 17, 5):
		raw = MESSAGE[:cut]
		assert c_gates(tmp_path, blob, raw) == python_gates(blob, raw), cut
	assert "4660" in " ".join(c_gates(tmp_path, blob, MESSAGE))


#: The argument is four bytes wide and occupies none of them.
ARGUED = """target buffer;
endian little;
struct none { }
struct block {
	parameter u32 kind [stream];
	variant v switch (kind) { case 1: u8 five[5]; default: none n; }
}
struct s { u8 kind; block(kind = kind) held; }
"""


@pytest.mark.skipif(not fourway.COMPLETE, reason="a backend is missing")
def test_an_argument_is_readable_in_an_empty_frame(tmp_path: Path) -> None:
	"""A discriminant the frame does not reach reads as zero, and the walker
	asked that of a `parameter`, which is in no frame: HTTP/2's padded
	headers, cut after the pad length, held a whole block by the walker
	and not by the four (26.1375)."""
	schema = tmp_path / "argued.situ"
	schema.write_text(ARGUED, encoding="ascii")
	command = fourway.build(tmp_path, schema)
	parsed  = parse_text(ARGUED)
	image   = load(packer.pack(parsed, resolve(parsed, solve(parsed)),
	                           metadata=True)[0])
	for text, want in (("01", "held ok=0 extent=0"),
	                   ("01aabbcc", "held ok=0 extent=0"),
	                   ("01aabbccddee", "held ok=1 extent=5"),
	                   ("02", "held ok=1 extent=0")):
		raw = bytes.fromhex(text)
		for name, argv in command.items():
			assert want in fourway.answers(argv, raw, tmp_path), (name, text)
		assert want in report.listing(image, raw), ("walker", text)


EDGES = ROOT / "test" / "schema" / "edges.situ"

#: What the edge schema's four backends answer and the walker does not, each
#: for a reason its record gives. A member missing here that the walker stops
#: answering is compared by nobody from then on.
UNLISTED = {
	# An arm of reserved bytes, which no list asks for.
	("arm_holder", "body_reserved0"),
	# Behind two delimiters and digits, which no random message here has:
	# the walker gives it wherever `dated` is whole.
	("dated_in", "after"),
	# Behind runs a table of random lengths says the lengths of, which no
	# random message holds: the walker gives it wherever `laced_page` is
	# whole, `0005` the shortest.
	("laced_page", "after_laced"),
	# A field behind a table of lengths, whose sum the image has no form for.
	("length_table", "after_chunks"),
	# A five-byte span of bits, counted in bytes here and not there.
	("mmc_command", "crc.covered"),
	# A sealed region with a run inside: its open asks the interior's own
	# `validate`, which the image does not carry (26.1524).
	("sealed_self_sized", "body"),
	# The image cannot say what `validate` asks of it, and says so.
	("stuffed_opaque_tail", "validate"),
	# The identity probe's own spelling (26.1373).
	("tagged_options", "options:number"),
	# Inside a region whose gate the schema waived.
	("unverified", "body_seq"),
}


@pytest.mark.skipif(not fourway.COMPLETE, reason="a backend is missing")
def test_the_edge_schema_hides_no_more_than_it_says(tmp_path: Path) -> None:
	"""A default arm, a `[since]` member and the bytes of a `coded` region
	were answered by four backends and listed by no walker: seventeen of
	the members this schema exists to have compared (26.1386)."""
	command  = fourway.build(tmp_path, EDGES)["c"]
	parsed   = load_schema(EDGES)
	resolved = resolve(parsed, solve(parsed))
	image    = load(packer.pack(parsed, resolved, metadata=True)[0])
	handed   = {one: [value for _, value in argued(struct)]
	            for one, struct in resolved.structs.items() if argued(struct)}
	rng = random.Random(20261210)
	compiled: set[tuple[str, str]] = set()
	walked:   set[tuple[str, str]] = set()
	for length in (16, 24, 64, 200, 400) * 4:
		raw = bytes(rng.randrange(256) for _ in range(length))
		compiled |= _answered(fourway.answers(command, raw, tmp_path))
		walked   |= {(f"argued {where}" if where in handed else where, member)
		             for where, member in _answered(
			             report.listing(image, raw, argued=handed))}
	assert len(compiled) > 700, len(compiled)
	assert compiled - walked <= UNLISTED, sorted(compiled - walked - UNLISTED)
