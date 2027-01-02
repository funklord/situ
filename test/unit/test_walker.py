"""The walker: an image, walked over bytes (26.33, decision 0026 amended).

The walker is the fifth column. Its value is entirely in disagreeing with the
four compiled backends when one of them is wrong, so a test that compared it
against itself -- or against `traverse.py`, which is what the four are five
spellings of -- would be worth nothing. What it is held to here is the C
backend's own answer about the same buffer, compiled and run.

What it renders is a subset, and `report.SUPPORTED` names it. That subset is
asserted to be non-empty and every line in it is required to appear in the
compiled backend's output, so the way this passes while checking nothing --
rendering no lines at all -- is closed.
"""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path
from typing import Callable

import pytest

import struct

from situc import pack as packer
from situc.layout import solve
from situc.parser import parse_text
from situc.resolve import ResolvedSchema, resolve

from every_schema import ROOT, SCHEMAS, ids, load_schema
from fourway import COMPLETE, answers, build, cut_vectors, draw, planted

sys.path.insert(0, str(ROOT))
from walker import report, vm                      # noqa: E402
from walker.image import NONE, Image, load                 # noqa: E402
from situc.codegen.differ import writes as differ_writes  # noqa: E402
from situc.codegen.differ import schema_prefix     # noqa: E402
from situc.codegen.differ import Ask, Probe        # noqa: E402
from walker import walk as walk_module             # noqa: E402
from walker.walk import (BITS_PER_BYTE, Refused, View,  # noqa: E402
                         acquire, offset_bits, parameters_of, read_scalar,
                         write_scalar)


def packed(text: str) -> bytes:
	schema   = parse_text(text)
	resolved = resolve(schema, solve(schema))
	blob, _  = packer.pack(schema, resolved, metadata=True)
	return blob


# ---------------------------------------------------------------------------
# The image round-trips into a walk
# ---------------------------------------------------------------------------

def test_every_check_kind_the_image_declares_has_a_name() -> None:
	"""`std/image.situ`'s `image_check` is the contract; `CHECK_NAMES` is how
	a reader renders it. A kind in one and not the other is silent both ways.

	An UNNAMED kind renders as `bounds`, which is also what a refusal with no
	identity at all renders as -- so a check added without a name reports the
	same word as a check that recorded nothing, and neither is true. Four
	kinds were in that state when this was written: `encoded_from`,
	`encoding_arm` and the two pad lengths, each added as a kind by whoever
	built the construct and each rendering as `bounds` until the editor
	showed one.

	Read from the schema rather than from a list here, so a kind added to
	`image_check` joins this test without anybody remembering.
	"""
	text = (ROOT / "std" / "image.situ").read_text(encoding="ascii")
	body = text[text.index("enum image_check"):]
	body = body[:body.index("}")]
	declared = {int(value) for _, value in
	            re.findall(r"^\t([a-z_]+)\s*=\s*(\d+),", body, re.M)}

	assert len(declared) >= 15, (
		f"only {len(declared)} check kinds parsed out of `image_check`; the "
		"enum's shape has probably moved")
	assert declared == report.ALL_CHECKS, (
		"`image_check` and `report.ALL_CHECKS` disagree -- "
		f"image only: {sorted(declared - report.ALL_CHECKS)}, "
		f"report only: {sorted(report.ALL_CHECKS - declared)}")
	unnamed = sorted(report.ALL_CHECKS - set(report.CHECK_NAMES))
	assert not unnamed, (
		f"check kinds with no name, which render as `bounds`: {unnamed}")


def test_a_scalar_is_read_at_the_offset_the_image_gives() -> None:
	"""The smallest whole claim: a big-endian u16 at a constant offset."""
	image = load(packed("target buffer;\nendian big;\n"
	                    "struct s { u8 tag; u16 value; }\n"))
	view  = acquire(image, bytes([0x01, 0xAA, 0xBB]), 0)

	assert read_scalar(view, 0) == 0x01
	assert read_scalar(view, 1) == 0xAABB


def test_byte_order_comes_from_the_image() -> None:
	"""Little-endian is the schema's word, not the host's."""
	image = load(packed("target buffer;\nendian little;\n"
	                    "struct s { u16 value; }\n"))
	view  = acquire(image, bytes([0xAA, 0xBB]), 0)
	assert read_scalar(view, 0) == 0xBBAA


LEB128 = ("target buffer;\nendian big;\n"
          "varint_type small { encoding = leb128; max_bits = 32;"
          " max_bytes = 5; }\n"
          "struct s { u8 lead; small n; u8 after; }\n")

BE128 = ("target buffer;\nendian big;\n"
         "varint_type wide { encoding = be128; max_bits = 64; max_bytes = 9; }\n"
         "struct s { u8 lead; wide n; u8 after; }\n")


def test_a_varint_answers_its_value_and_not_its_bytes() -> None:
	"""The scalar read decodes one, because a varint has a value.

	`ac 02` is 300 in leb128 and 44034 read as two big-endian bytes, and the
	walk answered the second. This is the byte-run question with the opposite
	answer: a run has no single value and `read_scalar` refuses one, a varint
	has one and every compiled backend's `_get` decodes it.

	The bytes are chosen so the two answers differ in every reading. `96 01`
	-- the pair this was first seen with -- is 150 decoded and 0x96 is 150
	raw, so a walker reading one byte agrees with a walker decoding two by
	coincidence, which is how the C side survived a differential.
	"""
	view = acquire(load(packed(LEB128)), bytes.fromhex("11ac0222"), 0)

	assert read_scalar(view, 1) == 300
	assert read_scalar(view, 2) == 0x22	# and `after` is still placed at 3


def test_the_high_group_first_encoding_decodes_too() -> None:
	"""`be128` is ASN.1's identifier octets and SQLite's record varints, and
	it is the other byte order rather than the same one. `81 00` holds 128
	there and 33024 read as raw bytes."""
	view = acquire(load(packed(BE128)), bytes.fromhex("11810022"), 0)

	assert read_scalar(view, 1) == 128
	assert read_scalar(view, 2) == 0x22


def test_a_truncated_varint_is_refused_by_the_value_read() -> None:
	"""Two readers, as for a text number: the width answers zero and lets the
	offset chain carry on, and the *value* refuses. That is what every
	backend's `_get` does where the frame ends mid-value."""
	view = acquire(load(packed(LEB128)), bytes.fromhex("11ac"), 0)

	with pytest.raises(Refused):
		read_scalar(view, 1)
	assert read_scalar(view, 2) == 0xAC	# and `after` is placed at 1, not lost


def test_a_bit_packed_field_is_read_from_the_bytes_it_straddles() -> None:
	"""`u4` twice in one byte, most significant first."""
	image = load(packed("target buffer;\nendian big;\nbit_order msb_first;\n"
	                    "struct s { u4 high; u4 low; }\n"))
	view  = acquire(image, bytes([0xAB]), 0)
	assert read_scalar(view, 0) == 0xA
	assert read_scalar(view, 1) == 0xB


def test_a_short_frame_is_refused_rather_than_read() -> None:
	"""The one bounds check, which everything after it trusts (20.2)."""
	image = load(packed("target buffer;\nendian big;\n"
	                    "struct s { u32 a; u32 b; }\n"))
	with pytest.raises(Refused):
		acquire(image, bytes([0x00]), 0)


def test_a_computed_size_runs_the_bytecode() -> None:
	"""`u8 data[n * 2]` is a program, and the walk runs it over the buffer."""
	image = load(packed("target buffer;\nendian big;\n"
	                    "struct s { u8 n; u8 data[n * 2]; }\n"))
	view  = acquire(image, bytes([0x03] + [0xFF] * 6), 0)
	from walker.walk import size_bits
	assert size_bits(view, 1) == 6 * 8


# ---------------------------------------------------------------------------
# The bytecode
# ---------------------------------------------------------------------------

def _run(code: bytes, remaining: int = 0) -> int:
	return vm.run(code, 0, lambda i: 0, lambda i: 0, lambda i: 0,
	              lambda i: 0, remaining)


def test_the_evaluator_divides_by_zero_to_zero() -> None:
	"""As the four readers divide (26.1581): this raised, so that a length
	from an unchecked division could not overrun what read it next, and
	ended the whole listing instead, over ext4's `blocks_per_group` of 0.
	Every read here is bounds-checked, and a length of 0 reads nothing
	(26.1675)."""
	import struct as _s
	for op in (vm.DIV, vm.MOD):
		code = (bytes([vm.PUSH]) + _s.pack("<q", 8)
		        + bytes([vm.PUSH]) + _s.pack("<q", 0)
		        + bytes([op, vm.END]))
		assert _run(code) == 0


def test_the_evaluator_refuses_a_program_without_end() -> None:
	"""The program counter only advances, so running off the end is the only
	way not to terminate -- and it is an error, not a value."""
	import struct as _s
	with pytest.raises(vm.VmError):
		_run(bytes([vm.PUSH]) + _s.pack("<q", 1))


def test_the_opcodes_match_the_packer() -> None:
	"""Two copies of one table, kept honest by reading both.

	The walker must not import `situc` and `situc` must not import the
	walker (0026), so the opcode numbers are written twice on purpose. This
	is what stops that being a licence to drift.
	"""
	shared = [name for name in vars(vm)
	          if name.isupper() and not name.startswith("_")
	          and isinstance(getattr(vm, name), int)
	          and hasattr(packer.Op, name)]

	for name in shared:
		assert getattr(vm, name) == getattr(packer.Op, name), name

	# Derived rather than listed, after `TAG` was added to both files and
	# the hand-written list did not mention it -- so the test passed while
	# saying nothing about the opcode that had just arrived. A quantifier
	# is what this is for, and a list is not one.
	for name in ("END", "PUSH", "FIELD", "REMAINING", "TAG", "FIELD_IN",
	             "ADD", "ALIGN_UP"):
		assert name in shared, f"{name} is not in both tables"
	assert len(shared) >= 31, f"only {len(shared)} opcodes are shared"


def test_the_tlv_rule_kinds_match_the_packer() -> None:
	"""One more table written twice, and the same reason as the opcodes.

	`image_tlv_rule.rule_kind` is a small integer and the walker must not
	import `situc` (0026), so 9.5's five ways for a value to say where it
	ends are numbered in both files. This reads both.
	"""
	from walker import walk as walking

	assert packer.TLV_RULE_KIND == {
		"fixed":            walking.TLV_FIXED,
		"prefixed":         walking.TLV_PREFIXED,
		"self_delimiting":  walking.TLV_SELF_DELIMITING,
		"error":            walking.TLV_ERROR,
		"computed":         walking.TLV_COMPUTED,
	}


def test_the_compiler_does_not_import_the_walker() -> None:
	"""0026's amendment made the boundary a build fact, and a build fact
	that nothing checks is a directory layout with an opinion."""
	import re
	imports = re.compile(r"^\s*(?:from|import)\s+walker\b", re.MULTILINE)
	offenders = [path.relative_to(ROOT)
	             for path in (ROOT / "situc").rglob("*.py")
	             if imports.search(path.read_text(encoding="ascii"))]
	assert not offenders, f"situc imports the walker: {offenders}"


# ---------------------------------------------------------------------------
# The fifth column
# ---------------------------------------------------------------------------

def test_the_walker_renders_something_to_compare() -> None:
	"""The failure this whole file exists to make impossible: a fifth column
	that agrees with everybody by saying nothing."""
	assert report.SUPPORTED
	image = load(packed("target buffer;\nendian big;\n"
	                    "struct s { u8 tag; u16 value; }\n"))
	text = report.listing(image, bytes([1, 2, 3]))
	assert "-- s" in text
	assert any(line.startswith("tag ") for line in text.split("\n"))



@pytest.mark.skipif(not COMPLETE, reason="needs all four toolchains")
@pytest.mark.parametrize("schema", SCHEMAS, ids=ids(SCHEMAS))
def test_the_walker_agrees_with_the_compiled_backends(
		schema: Path, tmp_path: Path) -> None:
	"""Every line the walker renders must appear in C's answer, byte for
	byte, for the same buffer.

	Held to the compiled backend rather than to `traverse.py`: the four are
	five spellings of that module, so comparing against it would be asking
	one implementation whether it agrees with itself.
	"""
	command = build(tmp_path, schema)
	if not command:
		pytest.skip("no struct a driver can acquire")

	parsed   = load_schema(schema)
	resolved = resolve(parsed, solve(parsed))
	blob, _  = packer.pack(parsed, resolved, metadata=True)
	image    = load(blob)

	import random
	rng     = random.Random(20260807)
	checked = 0
	written = 0
	compared: set[tuple[str, str]] = set()

	# Random bytes reach a version field's low values about once in 256, so
	# the `[since]` gate -- whose whole behaviour is "is this member even
	# here" -- was answered for v1 twice in four hundred draws and never
	# deliberately. These six open with 1, 2 and 3 so a schema carrying
	# `[version = ...]` is asked each of its versions, and they cost six
	# driver runs rather than a hand-written expectation: C is still the
	# thing being compared against, at the moment of comparison.
	versioned = [bytes([which]) + draw(rng)
	             for which in (1, 2, 3) for _ in range(2)]

	# And six with every magic the schema states written in (26.576). A
	# drawn buffer essentially never carries one -- measured, zero of 2400
	# over 200 seeds carry a TIFF byte-order marker -- so the branch behind
	# a magic was compared by nobody, and the walker read every field of a
	# little-endian TIFF byte-swapped while this test passed. `planted`
	# draws a marker between its two literals, so both branches are reached.
	#
	# ADDITIONAL rather than instead: the twelve above are untouched and keep
	# every verdict they had, so this can only reach what nothing reached.
	stamped = [planted(rng, parsed, resolved, draw(rng)) for _ in range(6)]

	# The pseudo-header C's driver hands a `prefix(...)` sum (26.1066):
	# without the same bytes here, the walker prints no such line and the
	# key-intersection below would skip TCP's and UDP's sums in silence.
	ahead = schema_prefix(resolved)

	# And the arguments each argued struct's driver is handed (26.1051): a
	# walk handed none said `needs-arguments` and the intersection below
	# dropped every such struct (26.1103).
	from situc.codegen.differ import argued as argued_values
	argued = {name: [value for _, value in argued_values(struct)]
	          for name, struct in resolved.structs.items()
	          if argued_values(struct)}

	# The numbers that are as many bytes as the message says (26.1983).
	empty = {(name, entry.placement.name)
	         for name, struct in resolved.structs.items()
	         for entry in struct.entries if entry.placement.is_bytes}

	# And the buffers the overlap below counts with, so that what it counts
	# is what is compared here (26.1730): each struct's fills at its own
	# minimum where that passes 128 bytes, and every vector whole. A draw
	# is shorter than 1200 bytes and `cut_vectors` takes the corpus's three
	# shortest, so ext4's superblock and FAT's boot sector were compared
	# only when a draw happened to be long enough. The 128-byte fills as
	# well, which the overlap counts and this asked nobody until 26.1736:
	# what a fill reached and no draw did was counted compared and was not.
	sized = list(dict.fromkeys(
		[probe for index in range(len(image.structs))
		 for probe in probes_for(image, index)]
		+ [vector for held in vectors_by_struct(schema).values()
		   for vector in held if vector]))

	for packet in ([draw(rng) for _ in range(12)] + versioned + stamped
	               + cut_vectors(schema) + sized):
		answer   = answers(command["c"], packet, tmp_path, quieted=False)
		compiled = _by_member(answer)
		walked   = _by_member(report.listing(image, packet, prefix=ahead,
		                                     argued=argued))
		# Under the section name the drivers print for one: `-- argued x`.
		walked   = {((f"argued {where}" if where in argued else where),
		             member): line
		            for (where, member), line in walked.items()}

		# AND THE WRITES, which no differential compared (26.589). This
		# walker was the fifth READER and the four backends compared their
		# setters only against each other; its own store was held by a
		# handful of hand-written byte expectations whose values came from
		# reasoning about what C's setters leave behind rather than from
		# running one -- and `situ-edit` writes through it.
		#
		# C's own write LOG is replayed rather than the enumeration
		# recomputed. The first attempt walked `differ.writes()` itself and
		# disagreed on eight schemas, every one because it reproduced
		# neither the driver's order nor which of its views had succeeded:
		# a differential whose two sides are not asked the same question
		# reports disagreements that are not there.
		written += _writes_agree(schema, image, resolved, packet,
		                         answer)

		# Where both speak about a member, they must say the same thing.
		# Not every rendered line: the differ probes a subset of its own and
		# does not ask about every scalar, so a member the walker answers and
		# C never mentions is a difference in *what was asked*, not in the
		# answer. Comparing those would report disagreements that are not
		# there -- the failure the differ's own docstring warns about.
		for key in walked.keys() & compiled.keys():
			if key in empty and _length_is_absent(key, walked, compiled):
				continue
			assert _alike(walked[key], compiled[key]), (
				f"{schema.name}: the walker and C disagree about {key}:\n"
				f"  walker: {walked[key]!r}\n  C:      {compiled[key]!r}\n"
				f"  buffer: {packet.hex()}")
			checked += 1
			compared.add((key[0].removeprefix("argued "), key[1]))

		# Except a sum. The differ asks one only where every reader computes
		# it, so a sum C answers and this walker does not -- a value or
		# `refused` -- is a sum the walker declined, and the intersection
		# above dropped it in silence. TCP's and UDP's were dropped that way
		# until 26.1066, and the dissector's refused ones until 26.1067.
		unanswered = sorted(f"{where}.{member}"
		                    for where, member in compiled
		                    if member.endswith(".sum")
		                    and (where, member) not in walked)
		assert not unanswered, (
			f"{schema.name}: C answers sums the walker does not: "
			f"{unanswered}\n  buffer: {packet.hex()}")

	# Not asserted per schema: `http` and `smtp` are delimited throughout and
	# have no member this subset renders, which is a true answer rather than
	# a silent one. The corpus-wide floor below is what keeps the whole thing
	# from passing while rendering nothing.
	#
	# Recorded only once every buffer is through, so a schema that failed
	# part of the way does not read as one that compared too little.
	MEMBERS_COMPARED[str(schema)] = compared
	if not checked:
		pytest.skip(f"{schema.name}: no member both this walker and C probe")

	WRITES_COMPARED[schema.name] = written


#: How many write comparisons each schema contributed (26.589). Module
#: level, so the floor below can refuse a sweep that compared none.
WRITES_COMPARED: dict[str, int] = {}

#: Which `(struct, member)` keys each schema's value comparison compared,
#: so the overlap below can see that what it counts was compared (26.1736).
MEMBERS_COMPARED: dict[str, set[tuple[str, str]]] = {}

#: C's own write log: `-- write <struct>` then a line per member it stored.
_WRITE_HEAD  = re.compile(r"^-- write (\S+)$")
_WROTE_LINE  = re.compile(r"^(\S+) <- (-?\d+)")


def _resolve(image: Image, held: bytearray, which: int,
		local: str) -> tuple[View, int] | None:
	"""C's flattened member name, as a view and a placement to write to.

	A flat member resolves in one step. A NESTED one does not: C reaches
	`covered_tail.head_seq` and `icmp_message.body_echo_identifier` through
	an accessor it generates on the parent, and this image has no placement
	for either path -- `head` and `body.echo` are placements and their
	interiors belong to other structs. So the name is walked: the longest
	flattened prefix that names a placement here, then into its struct at
	its offset, and again (26.591).

	`acquire`'s `at` is what makes the descent possible, and it exists
	because a document had to be able to start part-way into a file
	(26.581) -- the same mechanism, two uses apart.

	BY NAME AND NOT BY `chosen_arm`, because the driver writes through
	EVERY arm's setter whatever the discriminant says: all five of icmp's
	appeared in one log. An arm's setter writes at the variant's offset
	under that arm's layout, which is what the caller asked for, so the
	resolution has to follow the name it was given.

	`None` where the walk cannot get there, and the caller then voids the
	whole replay: a partial one compares an end state nobody asked for.
	"""
	view = acquire(image, held, which)
	name = local

	for _ in range(8):		# a bound, since the descent reads the data
		here = {}
		for index in range(len(image.placements)):
			whole = image.name_of(index)
			head  = image.struct_name(view.struct) + "."
			if not whole.startswith(head):
				continue
			here[whole[len(head):].replace(".", "_")] = index

		if name in here:
			return view, here[name]

		# The longest prefix that names something, so `body_echo` wins over
		# `body` for `body_echo_identifier` and the descent lands on the arm
		# rather than on the variant.
		prefix = max((one for one in here
		              if name.startswith(one + "_")), key=len, default=None)
		if prefix is None:
			return None

		inner = image.placements[here[prefix]].type_struct
		if inner == NONE:
			return None
		try:
			at = view.at + offset_bits(view, here[prefix]) // BITS_PER_BYTE
			view = acquire(image, held, inner, at=at)
		except Refused:
			return None
		name = name[len(prefix) + 1:]

	return None


def _length_is_absent(key: tuple[str, str],
		walked: dict[tuple[str, str], str],
		compiled: dict[tuple[str, str], str]) -> bool:
	"""A number whose own length lies past the frame, in a message both
	refuse: no bytes to the four, whose read of an absent field is 0 until
	`validate` is asked, and so 0; no number to the walkers (26.1983)."""
	said = (walked[key].split(" ", 1)[1], compiled[key].split(" ", 1)[1])
	return said == ("ok=0 value=0", "ok=1 value=0") and all(
		read[(key[0], "validate")] != "validate 0"
		for read in (walked, compiled))


#: A count the backends hold at one of two places and the walkers at the same
#: two by another rule (26.1927). From 2^31 - 1 on it is past every message.
PAST = 2**31 - 1


def _alike(walked: str, compiled: str) -> bool:
	"""Whether two lines about a member say the same.

	Two counts past every message do, whatever each reader held its own to.
	And C is asked how many an arm has of an enum's numbers and not the
	first of them (26.1790); the image does not say that an open enum is one,
	so the walker shows it."""
	if walked == compiled:
		return True
	if " [0]=" not in compiled and " count=" in compiled \
			and walked.partition(" [0]=")[0] == compiled:
		return True
	said = [one.rpartition(" count=") for one in (walked, compiled)]
	return said[0][0] == said[1][0] \
		and all(colon and count.isdecimal() and int(count) >= PAST
		        for _, colon, count in said)


def _writes_agree(schema: Path, image: Image, resolved: ResolvedSchema,
		packet: bytes, answer: str) -> int:
	"""Replay C's writes through the walker and compare the buffers.

	Returns how many writes were replayed. The comparison is the whole
	buffer rather than per member, which is what catches a store that
	lands in the right place with the wrong bytes AND one that clobbers a
	neighbour -- a bit-packed field written with a read-modify-write is
	the second, and no per-member read would see it.

	A FLAT member only. C reaches a nested one -- `covered_tail.head_seq`,
	`icmp_message.body_echo_identifier` -- through an accessor it generates
	on the parent, and the image has no placement for that path: the arm or
	the nested member is a placement and its interior belongs to another
	struct. Replaying those needs a sub-view per path, which is its own
	piece of work; they are counted and skipped here rather than guessed
	at, and the pair are counted so a flat write arriving among them is
	visible.
	"""
	lines  = answer.splitlines()
	buffer = [one for one in lines if one.startswith("buffer ")]
	if not buffer:
		return 0
	parts  = buffer[0].split()
	theirs = parts[1] if len(parts) > 1 else ""

	# THE LOG GIVES THE ORDER AND THE MEMBERS; THE VALUE COMES FROM THE
	# SAME `_pattern` THE DRIVER USED. The driver prints `_get` AFTER
	# `_set`, so its number is what C read BACK and not what it stored --
	# measured on json, whose `member.colon` is a delimiter: C stores
	# 0xEF, the read-back scans for a delimiter and answers 0, and
	# replaying the 0 wrote a byte C never wrote. A log line is evidence
	# about which member in which order, which is exactly the half this
	# needs from C and the half it cannot compute without reproducing the
	# driver's control flow.
	wanted = {(name, ask.local): ask.count
	          for name, struct in resolved.structs.items()
	          for ask in differ_writes(struct, dict(resolved.structs))}

	plan: list[tuple[str, str, int]] = []
	struct_now = None
	for line in lines:
		head = _WRITE_HEAD.match(line)
		if head:
			struct_now = head.group(1)
			continue
		wrote = _WROTE_LINE.match(line)
		if wrote and struct_now:
			value = wanted.get((struct_now, wrote.group(1)))
			if value is None:
				return 0	# a write this cannot value: see below
			plan.append((struct_now, wrote.group(1), value))
	if not plan:
		return 0

	held     = bytearray(packet)
	replayed = 0
	for name, local, value in plan:
		which = next((i for i in range(len(image.structs))
		              if image.struct_name(i) == name), None)
		if which is None:
			break
		found = _resolve(image, held, which, local)
		if found is None:
			break			# unresolvable: the whole replay is void
		view, index = found
		try:
			write_scalar(view, index, value)
		except Refused:
			break
		replayed += 1

	# EVERY WRITE OR NONE, because this compares the bytes a SEQUENCE of
	# writes leaves behind. Replaying eight of nine and comparing the
	# buffer reports a disagreement about the one that was skipped --
	# measured: icmp's arm interiors are written by C and have no
	# placement here, and the comparison blamed the walker for bytes it
	# was never asked to store. A partial replay is not a weaker
	# comparison, it is a wrong one.
	#
	# Two reasons a replay stops. A nested path, which C reaches through
	# an accessor it generates on the parent and this image has no
	# placement for -- the arm or the nested member is the placement and
	# its interior belongs to another struct. And a refusal: C's setters
	# are bounds-checked and return void, so out of bounds they store
	# nothing and say nothing where this walker refuses. Only a MALFORMED
	# message reaches the second -- ble's `rssi` follows
	# `data[data_length]` and `[max = 31]` bounds a valid one.
	if replayed != len(plan):
		return 0

	assert bytes(held).hex() == theirs, (
		f"{schema.name}: the walker and C disagree about the bytes "
		f"{len(plan)} write(s) leave behind:\n"
		f"  walker: {bytes(held).hex()}\n  C:      {theirs}\n"
		f"  buffer: {packet.hex()}")
	return replayed


def _by_member(text: str) -> dict[tuple[str, str], str]:
	"""One backend's listing as (struct, member) -> line.

	Keyed by the section too, because a member name repeats across structs
	and comparing `count` from one against `count` from another would be a
	disagreement invented by the comparison.
	"""
	found: dict[tuple[str, str], str] = {}
	where = ""
	for line in text.split("\n"):
		if line.startswith("-- "):
			where = line[3:]
			continue
		if not line or " " not in line:
			continue
		name, rest = line.split(" ", 1)
		found[(where, member_key(name))] = f"{member_key(name)} {rest}"
	return found


def member_key(printed: str) -> str:
	"""A member's name as the drivers print it, whoever printed it.

	The walker names a reserved member `body_<reserved0>`, the compiler's own
	label, and the drivers `body_reserved0`, as `c_name` strips the brackets
	off an identifier: the same member under two names, so the comparison
	intersected it away and nobody compared `edges`' reserved arm (26.1736).
	The line is held under the same spelling, its name being part of what
	is compared.
	"""
	return printed.replace("<", "").replace(">", "")


#: The header of the first entry in `example/cpio/cpio.vectors`, which GNU
#: cpio wrote: `magic` and thirteen ASCII hex numbers, 110 bytes.
CPIO_HEADER = bytes.fromhex(
	"303730373031303031423131323930303030383142343030303030334538303030"
	"303033453830303030303030313641373042414242303030303030303630303030"
	"303030303030303030303242303030303030303030303030303030303030303030"
	"3030443030303030303030"
)


@pytest.mark.skipif(not COMPLETE, reason="a backend is missing")
def test_a_text_number_is_validated_in_all_five(tmp_path: Path) -> None:
	"""cpio's header, and the constraint its own comment defends.

	`decimal u32 magic[6] [min = 70701, max = 70702]` says in the schema why
	it is written that way: "the alternative is six bytes nothing
	constrains". Nothing constrained them. `traverse.classify_check` had no
	branch for a text number, so its digit count read as an array and it was
	checked as one -- an encoding and a terminator it has neither of -- while
	the accessor classifier one function up has had that branch since three
	backends misread the same bracket. `validate` returned OK for `07070x`
	in every backend and in the walk.

	Three mutations of bytes GNU cpio wrote, because a check that only ever
	sees good input is not being asked anything: a magic outside its declared
	range, a magic that is not a number, and a hex field of `z`. All five
	must agree, and the good header must still pass -- Rust's validator read
	a member's raw bytes, so the first version of this fix compared
	0x303730373031 against 70701 and refused the real archive.
	"""
	schema  = ROOT / "example" / "cpio" / "cpio.situ"
	command = build(tmp_path, schema)
	if not command:
		pytest.skip("no struct a driver can acquire")

	parsed   = load_schema(schema)
	resolved = resolve(parsed, solve(parsed))
	blob, _  = packer.pack(parsed, resolved, metadata=True)
	image    = load(blob)

	cases = {
		"the header cpio wrote":  (CPIO_HEADER,                        report.OK),
		"a magic out of range":   (b"999999" + CPIO_HEADER[6:],        report.ERR_CONSTRAINT),
		"a magic that is not a number":
		                          (b"07070x" + CPIO_HEADER[6:],        report.ERR_CONSTRAINT),
		"a hex field of z":       (CPIO_HEADER[:6] + b"zzzzzzzz"
		                           + CPIO_HEADER[14:],                 report.ERR_CONSTRAINT),
	}

	for label, (packet, expected) in cases.items():
		walked = _by_member(report.listing(image, packet))
		assert walked.get(("cpio_header", "validate")) \
			== f"validate {expected}", f"the walk, on {label}"

		for backend, argv in command.items():
			found = _by_member(answers(argv, packet, tmp_path))
			assert found.get(("cpio_header", "validate")) \
				== f"validate {expected}", f"{backend}, on {label}"


@pytest.mark.skipif(not COMPLETE, reason="a backend is missing")
def test_a_delimited_text_number_keeps_its_range(tmp_path: Path) -> None:
	"""The other form of the same construct, and the other half of the gap.

	A delimited text number had its digits parsed and its declared range
	dropped: the branch that handles a delimited member returns before the
	one that emits `[min]` and `[max]`, in all four backends and in the
	packer. So `999` passed `[min = 200, max = 599]` in all five while `12x`
	was correctly refused -- the parse enforced, the bound not.

	`edges.ranged_code` is the schema, added for this: nothing in the tree
	wrote a delimited text number with a range, which is exactly how the
	fixed-width form's missing checks stayed hidden. The corpus differential
	covers it from here, but random bytes reach a valid three-digit code
	followed by a space about never, so the cases are written out.
	"""
	schema  = ROOT / "test" / "schema" / "edges.situ"
	command = build(tmp_path, schema)
	if not command:
		pytest.skip("no struct a driver can acquire")

	parsed   = load_schema(schema)
	resolved = resolve(parsed, solve(parsed))
	blob, _  = packer.pack(parsed, resolved, metadata=True)
	image    = load(blob)

	cases = {
		"a code in range":       (b"250 ok", report.OK),
		"a code above max":      (b"999 ok", report.ERR_CONSTRAINT),
		"a code below min":      (b"199 ok", report.ERR_CONSTRAINT),
		"digits that are not":   (b"12x ok", report.ERR_CONSTRAINT),
	}

	for label, (packet, expected) in cases.items():
		walked = _by_member(report.listing(image, packet))
		assert walked.get(("ranged_code", "validate")) \
			== f"validate {expected}", f"the walk, on {label}"

		for backend, argv in command.items():
			found = _by_member(answers(argv, packet, tmp_path))
			assert found.get(("ranged_code", "validate")) \
				== f"validate {expected}", f"{backend}, on {label}"


def test_a_prefixed_length_is_read_at_its_declared_width(
	tmp_path: Path,
) -> None:
	"""A `prefixed(u16)` length is two fixed bytes, not a varint.

	`decode_number` reads a varint unless told the number is a fixed-width
	scalar, and `situc/pack.py` flags both a tag and a length so the walkers
	do not take either for one -- the fallback having consumed the byte
	after every `u8` tag at or above 0x80 (26.664). `walker/image.py` read
	that bit for the tag row and not for the length row, so a
	`prefixed(u16)` length decoded as a varint: `20 f1` read as 32 rather
	than 8433, because 0x20 has its top bit clear and the varint stops
	there. 32 bytes fit a 38-byte frame, so the walker counted an item that
	every accessor and the C walker refused (26.836).

	Written out rather than left to the corpus differential, which is what
	found it: that draw is seeded, so the buffer reaching this is a property
	of one seed and one corpus, and both move. The surrounding test says the
	same about a delimited text number for the same reason.

	**Both arms, because a bound needs an input with an edge.** A length
	that overruns must refuse and one that fits must not, or a walker that
	refused everything would pass the first arm alone.
	"""
	schema  = ROOT / "test" / "schema" / "edges.situ"
	command = build(tmp_path, schema)
	if not command:
		pytest.skip("no struct a driver can acquire")

	parsed   = load_schema(schema)
	resolved = resolve(parsed, solve(parsed))
	blob, _  = packer.pack(parsed, resolved, metadata=True)
	image    = load(blob)

	# `MM` marks big-endian, then a u16 tag, then the u16 length. As a varint
	# the first length byte alone decides, which is the whole difference.
	# The first frame is 38 bytes because that is what makes the two
	# readings differ: as a varint the length is 32, and 6 + 32 is exactly
	# 38, so the old code accepted the item; read at its declared width it
	# is 8433 and runs past. A shorter frame refuses either way and would
	# not tell them apart.
	#
	# The second ends at the value, since `marked_prefix` admits a zero tag
	# with a zero length -- so trailing padding parses as further empty
	# items and a longer frame counts eight of them rather than one.
	cases = {
		"a length past the frame": (b"MM" + b"\xf9\x0a" + b"\x20\xf1"
		                            + bytes(32), 0),
		"a length that fits":      (b"MM" + b"\xf9\x0a" + b"\x00\x04"
		                            + bytes(4), 1),
	}

	shape = image.struct_names.index("marked_prefix")
	for label, (packet, expected) in cases.items():
		view  = walk_module.acquire(image, packet, shape)
		index = image.members(image.structs[view.struct])[-1]
		assert walk_module.tlv_count(view, index) == expected, (
			f"the walk, on {label}")


def test_every_refusal_in_validate_names_the_check_that_made_it() -> None:
	"""The completeness of 0051's identity, checked rather than hoped for.

	`_validate` refuses in twenty-five places and each one knows which check
	answered. Routing them through `fail()` is mechanical, and *missing one*
	is silent: that check would simply report no identity, which is the
	shape invariant 154 is about -- a failure with no name and a failure
	nobody recorded render alike.

	So the rule is asserted over the syntax rather than over behaviour. A
	bare `return ERR_BOUNDS` or `return ERR_CONSTRAINT` anywhere in
	`_validate` fails here, which is what makes a *new* check added later
	carry its identity or say so out loud (26.231).
	"""
	import ast as _ast

	source = (ROOT / "walker" / "report.py").read_text(encoding="utf-8")
	tree   = _ast.parse(source)
	fn     = next(node for node in _ast.walk(tree)
	              if isinstance(node, _ast.FunctionDef)
	              and node.name == "_validate_here")

	bare = []
	for node in _ast.walk(fn):
		if not isinstance(node, _ast.Return) or node.value is None:
			continue
		if isinstance(node.value, _ast.Name) and node.value.id in (
				"ERR_BOUNDS", "ERR_CONSTRAINT"):
			bare.append(node.lineno)

	assert not bare, (
		"these refusals do not record which check made them, so "
		f"`failed_check` cannot name them: lines {bare}")

	# And the sink is actually reached: a body of `fail(...)` calls that
	# nothing appends to would pass the check above and answer nothing.
	calls = sum(1 for node in _ast.walk(fn)
	            if isinstance(node, _ast.Call)
	            and isinstance(node.func, _ast.Name) and node.func.id == "fail")
	assert calls >= 25, f"only {calls} refusals route through `fail`"


def test_the_walker_names_the_check_that_refused(tmp_path: Path) -> None:
	"""`udp_header` states two checks of different kinds, and they are told
	apart by member *and* by kind.

	`[min = 8]` on the length is a constraint; the payload fitting the frame
	is a bounds question, and 26.201's reason for keeping those apart is why
	the pair is worth one test: the two answer with different codes and a
	caller that only had the code could not say which member either was
	about.

	The verdict is asserted beside the identity on every case. `validate`
	short-circuits and this reports the failure that decided it, so a change
	that made them disagree about *which* is the failure worth catching.
	"""
	schema   = ROOT / "example" / "udp" / "udp.situ"
	parsed   = load_schema(schema)
	resolved = resolve(parsed, solve(parsed))
	blob, _  = packer.pack(parsed, resolved, metadata=True)
	image    = load(blob)

	si = next(i for i in range(len(image.structs))
	          if image.struct_name(i) == "udp_header")

	cases = {
		"a real datagram":  (bytes([0, 53, 0, 53, 0, 12, 0, 0, 1, 2, 3, 4]),
		                     report.OK, report.CLEAN),
		"length below min": (bytes([0, 53, 0, 53, 0, 4, 0, 0, 1, 2, 3, 4]),
		                     report.ERR_CONSTRAINT, ("length", "min")),
		"length past the frame":
		                    (bytes([0, 53, 0, 53, 0, 99, 0, 0, 1, 2, 3, 4]),
		                     report.ERR_BOUNDS, ("payload", "fits_frame")),
	}
	for label, (packet, verdict, which) in cases.items():
		view = acquire(image, packet, si)
		assert report._validate(image, view, si) == verdict, label
		assert report.failed_check(image, view, si) == which, label


#: A located member inside a *nested* struct, which the corpus cannot provide:
#: `bmp`'s `pixels at file.pixel_offset` is the tree's one `at expr`, and
#: `bitmap_file` is top level, so the message base and the view base are the
#: same byte in the only case anything walks (26.228).
LOCATED_SCHEMA = """target buffer;
endian big;
bit_order msb_first;

struct head {
	u16  where;
	u16  count;
}

struct inner {
	head  h;
	u8    blob[h.count] at h.where;
}

struct outer {
	u16    lead;
	inner  body;
}
"""


def test_a_located_member_is_measured_from_the_message(tmp_path: Path) -> None:
	"""9.8, held to: "`at expr` places a member where a field says, measured
	from the start of the *message*".

	The generated C says it in one line -- `out->base = msg->base + at` --
	and this walker said `view.at + at`, which is the same byte only where
	the view starts at zero. With `inner` at offset 2 and `where = 8`, C read
	from 8 and the walker read from 10: `aabbcc` against `ccddee`, two bytes
	off, which is the interoperability break 0043 opens by describing for the
	other base question.

	Held against the compiled backend rather than a number written here, and
	the buffer is chosen so the two answers cannot coincide: the bytes at 8
	and at 10 differ.
	"""
	schema = tmp_path / "loc.situ"
	schema.write_text(LOCATED_SCHEMA, encoding="ascii")

	command = build(tmp_path, schema)
	if not command:
		pytest.skip("no struct a driver can acquire")

	parsed   = parse_text(LOCATED_SCHEMA)
	resolved = resolve(parsed, solve(parsed))
	blob, _  = packer.pack(parsed, resolved, metadata=True)
	image    = load(blob)

	packet = bytes([0, 0, 0, 8, 0, 3, 0, 0,
	                0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0x00])

	si = next(i for i in range(len(image.structs))
	          if image.struct_name(i) == "inner")
	shape = image.structs[si]
	blob_index = shape.first_placement + shape.placement_count - 1

	# `inner` where it actually sits inside `outer`, built the way
	# `report._validate` builds a nested view.
	inner = walk_module.View(image, packet, si, 2, len(packet))
	assert walk_module.read_bytes(inner, blob_index) == bytes(
		[0xAA, 0xBB, 0xCC])

	# And the corpus case still agrees, where the two bases coincide.
	for backend, argv in sorted(command.items()):
		found = _by_member(answers(argv, packet, tmp_path))
		walked = _by_member(report.listing(image, packet))
		for key in walked.keys() & found.keys():
			assert walked[key] == found[key], (
				f"{backend} and the walker disagree about {key}")


#: `bit_order lsb_first` with a bit-packed member, which the corpus cannot
#: provide: the one schema declaring it is `example/register`, and a register
#: is a bus transaction rather than bytes off a wire, so no walk acquires one
#: and neither differential sees it (26.224).
LSB_FIRST_SCHEMA = """target buffer;
endian big;
bit_order lsb_first;

struct packed {
	u3   low;
	u5   high;
	u16  tail;
}
"""


def test_the_walker_reads_bits_from_the_end_the_schema_says(
		tmp_path: Path) -> None:
	"""`bit_order` was carried by the image and consulted by nothing here.

	C picks between `situ_bits_get_msb` and `situ_bits_get_lsb` on the very
	same field. This walker did the msb arithmetic whatever the image said,
	so over `0xAB` it answered `low 5, high 11` where C answered `3` and
	`21` -- two descriptions of one byte, differing on every field of it.

	Held against the compiled backend rather than against a number written
	here, for the reason the corpus differential gives: the four are five
	spellings of `traverse.py`, and a hand-written expectation would be
	asking this module whether it agrees with itself.
	"""
	schema = tmp_path / "lsb.situ"
	schema.write_text(LSB_FIRST_SCHEMA, encoding="ascii")

	command = build(tmp_path, schema)
	if not command:
		pytest.skip("no struct a driver can acquire")

	parsed   = parse_text(LSB_FIRST_SCHEMA)
	resolved = resolve(parsed, solve(parsed))
	blob, _  = packer.pack(parsed, resolved, metadata=True)
	image    = load(blob)

	for packet in (bytes([0xAB, 0x00, 0x00, 0x00]),
	               bytes([0xFF, 0xFF, 0xFF, 0xFF]),
	               bytes([0x01, 0x80, 0x00, 0x00])):
		walked = _by_member(report.listing(image, packet))
		for backend, argv in sorted(command.items()):
			found = _by_member(answers(argv, packet, tmp_path))
			for key in walked.keys() & found.keys():
				assert walked[key] == found[key], (
					f"{backend} and the walker disagree about {key} on "
					f"{packet.hex()}: {found[key]!r} against {walked[key]!r}")


def test_an_lsb_first_write_lands_where_the_backends_put_it(
		tmp_path: Path) -> None:
	"""The mirror, kept beside the read for 26.223's reason.

	`situ_bits_set_lsb` clears and sets from the other end too, so a walker
	that read one way and wrote the other would round-trip within itself and
	still disagree with every backend about the bytes.
	"""
	schema = tmp_path / "lsb.situ"
	schema.write_text(LSB_FIRST_SCHEMA, encoding="ascii")

	parsed   = parse_text(LSB_FIRST_SCHEMA)
	resolved = resolve(parsed, solve(parsed))
	blob, _  = packer.pack(parsed, resolved, metadata=True)
	image    = load(blob)

	buffer = bytearray(4)
	view   = acquire(image, buffer, 0)
	walk_module.write_scalar(view, 0, 3)
	walk_module.write_scalar(view, 1, 21)

	# What `situ_packed_low_set(v, 3)` and `situ_packed_high_set(v, 21)`
	# leave behind, which is the byte the read case starts from.
	assert buffer[0] == 0xAB
	assert read_scalar(view, 0) == 3
	assert read_scalar(view, 1) == 21


def test_packed_decimal_survives_a_write_and_reads_back(tmp_path: Path) -> None:
	"""The write path, which nothing had executed.

	26.222 taught the walker to *decode* packed decimal and left the store
	raw, which is worse than either half alone: before it, read and write
	were both raw and agreed with each other while both disagreed with C;
	after it, storing 45 wrote 0x2D and reading answered 33. A round trip
	that was consistent became one that was not, in a path the suite never
	ran -- `walk.py`'s bit-packed store is one of the lines the coverage
	sweep reported unreached (26.223).

	**The boundary is the interesting assertion.** `bcd2 seconds
	[bits = 7]` stops at 79, not at 99 and not at 127: 80 encodes to 0x80
	and seven bits cannot hold it. The schema comment says exactly that --
	"the *field* stops at 79 whatever `bcd2` would allow" -- and C emits it
	as a `_MAX` macro. Here it falls out of encoding and then measuring, so
	the rule is stated once rather than twice.
	"""
	schema   = ROOT / "example" / "rtc" / "rtc.situ"
	parsed   = load_schema(schema)
	resolved = resolve(parsed, solve(parsed))
	blob, _  = packer.pack(parsed, resolved, metadata=True)
	image    = load(blob)

	buffer = bytearray(8)
	view   = acquire(image, buffer, 0)

	# `wall_clock.seconds`: seven bits under the halt bit, two BCD digits.
	seconds = next(i for i, place in enumerate(image.placements)
	               if place.text_flags & walk_module.BCD)

	for value in (0, 9, 45, 59, 79):
		walk_module.write_scalar(view, seconds, value)
		assert read_scalar(view, seconds) == value, f"round trip of {value}"

	# Stored as the digits spell it, which is what makes C's setter and this
	# one the same store rather than two that happen to agree on readback.
	walk_module.write_scalar(view, seconds, 45)
	assert buffer[0] == 0x45

	for refused in (80, 99):
		with pytest.raises(Refused, match="packed decimal"):
			walk_module.write_scalar(view, seconds, refused)


def test_a_minimal_text_number_is_refused_in_all_five(tmp_path: Path) -> None:
	"""`[minimal]` on HTTP's status code, made to fail for the first time.

	The two tests above mutate bytes because "a check that only ever sees
	good input is not being asked anything". This is the check they left:
	`example/http` declares `decimal u16 code until " " max 4 [minimal]`, so
	the constraint is in the corpus and a real response satisfies it -- and
	`walker/report`'s leading-zero and upper-case-hex branches had never been
	taken by anything. A schema uses it, every test feeds it a valid code,
	and the rejection was untried in all five descriptions.

	Found by tracing the walker and asking which statements the suite never
	reaches (26.216's instrument, pointed at the fifth description).

	`0` on its own is the case that separates the rule from a paraphrase of
	it: a single zero *is* the minimal spelling of zero, so the branch is
	`len(digits) > 1 and digits[0] == "0"` rather than "starts with a zero".
	A check that refused it would pass a test that only tried a padded code.

	**And the padded code is `020`, not `0200`, because the first version of
	this test proved nothing.** `max 4` caps the whole member, delimiter
	included, so `0200 ` is five bytes and was refused for its length --
	the same verdict by another route. Deleting the walker's leading-zero
	branch left the test green. Three digits fit the cap, so `020` and `00`
	can only be refused by the rule this is about, and deleting that branch
	now fails.
	"""
	schema  = ROOT / "example" / "http" / "http.situ"
	command = build(tmp_path, schema)
	if not command:
		pytest.skip("no struct a driver can acquire")

	parsed   = load_schema(schema)
	resolved = resolve(parsed, solve(parsed))
	blob, _  = packer.pack(parsed, resolved, metadata=True)
	image    = load(blob)

	cases = {
		"the status line a server writes":
			(b"HTTP/1.1 200 OK\r\n", report.OK),
		"a code padded with a leading zero":
			(b"HTTP/1.1 020 OK\r\n", report.ERR_CONSTRAINT),
		"two zeros, where only the first is spare":
			(b"HTTP/1.1 00 OK\r\n", report.ERR_CONSTRAINT),
		"a lone zero, which is minimal":
			(b"HTTP/1.1 0 OK\r\n", report.OK),
		"digits that are not":
			(b"HTTP/1.1 2x0 OK\r\n", report.ERR_CONSTRAINT),
	}

	for label, (packet, expected) in cases.items():
		walked = _by_member(report.listing(image, packet))
		assert walked.get(("status_line", "validate")) \
			== f"validate {expected}", f"the walk, on {label}"

		for backend, argv in command.items():
			found = _by_member(answers(argv, packet, tmp_path))
			assert found.get(("status_line", "validate")) \
				== f"validate {expected}", f"{backend}, on {label}"


def test_a_struct_the_image_cannot_answer_for_says_so() -> None:
	"""The other half of the `validate` bit, which the corpus stopped
	exercising the moment it stopped needing to.

	Every struct in the tree answers now, which is the good outcome and a
	hole: the bit's false path is the one that keeps a *partial* `validate`
	from reporting OK where the schema refuses, and nothing was left to
	check that it still worked. A schema is written here rather than found,
	because the point is a construct the image genuinely cannot carry.

	A bounded ratio is that construct. The region's extent is data-dependent
	-- worst case known, actual not -- so nothing after it can be placed
	without decoding, no backend emits an offset for `trailer`, and a walk
	that answered anyway would be the only implementation with an opinion.
	"""
	source = (
		"endian big;\n"
		"\n"
		"codec squishy {\n"
		"\texpansion = ratio_bounded(3, 1);\n"
		"\tgranularity = byte;\n"
		"\tinvertible;\n"
		"\tdeterministic;\n"
		"}\n"
		"\n"
		"impl squishy extern \"my_squishy\";\n"
		"\n"
		"struct undecidable {\n"
		"\tu8  n;\n"
		"\tcoded body(squishy) {\n"
		"\t\tu8 content[n];\n"
		"\t}\n"
		"\tu8  trailer;\n"
		"}\n")
	parsed   = parse_text(source)
	resolved = resolve(parsed, solve(parsed))
	blob, _  = packer.pack(parsed, resolved, metadata=True)
	image    = load(blob)

	assert len(image.structs) == 1
	assert not image.structs[0].validatable, \
		"a region with no closed-form extent must not claim `validate`"

	# And the walk declines rather than guessing, which is what the bit is
	# for: `None` is "this image cannot say", not `OK`.
	view = View(image, bytes(16), 0, 0, 16)
	assert report._validate(image, view, 0) is None


def test_the_subset_reaches_most_of_the_corpus() -> None:
	"""The fifth column's coverage, stated as a number rather than implied.

	26.76's rule: a check that examined nothing must not read as clean. The
	per-schema comparison skips where the subset is empty, so this is what
	stops every schema skipping and the suite reporting green.
	"""
	reached, scalars, answerable = 0, 0, 0
	for path in SCHEMAS:
		parsed   = load_schema(path)
		resolved = resolve(parsed, solve(parsed))
		blob, _  = packer.pack(parsed, resolved, metadata=True)
		image    = load(blob)
		found = sum(len(report._scalars(image, i))
		            + len(report._runs(image, i))
		            + len(report._arm_values(image, i))
		            + len(report._gates(image, i))
		            + len(report._delimited(image, i))
		            + len(report._varints(image, i))
		            + len(report._while_runs(image, i))
		            + len(report._nested(image, i))
		            + len(report._tags(image, i))
		            for i in range(len(image.structs)))
		scalars += found
		reached += 1 if found else 0
		answerable += sum(1 for i in range(len(image.structs))
		                  if image.structs[i].validatable)

	assert reached >= 20, f"the walker renders for only {reached} schemas"
	assert scalars >= 520, f"only {scalars} members in the rendered subset"
	# `validate` is one line per struct rather than one per member, so the
	# member floor above says nothing about it: a change that made every
	# struct unvalidatable would leave that number untouched and the whole
	# probe would go quiet. Every struct in the corpus carries it now --
	# 141 of 141 -- so this is a floor against losing them rather than a
	# record of how far the work got. `[since]` gates, coded regions, text
	# numbers, reserved runs and unstated variant defaults were all on the
	# deferred list and none of them is.
	#
	# The bit's *false* path has no corpus schema left to exercise it, which
	# is what `test_a_struct_the_image_cannot_answer_for_says_so` is for.
	assert answerable >= 141, \
		f"only {answerable} structs the walker can answer `validate` for"


def test_the_walker_knows_the_same_axes_as_the_compiler() -> None:
	"""`walker/image.py` carries a second copy of the capability vocabulary,
	and it has to: this walker imports nothing from the compiler but the
	image format, which is what lets a device carry it.

	A copy is allowed to exist here only because this compares it. The
	packer writes an index into `DOMAINS[axis]` and the walker reads one out
	of its own table, so a value appended to an axis in one place and not the
	other silently renames every value after it -- which is the worst shape a
	drift can take, because every byte still decodes to something.
	"""
	from situc.capability import DOMAINS as COMPILER_DOMAINS
	from situc.capability import Axis
	from walker.image import AXES, DOMAINS as WALKER_DOMAINS

	assert AXES == tuple(axis.value for axis in Axis), \
		"the walker's axis order is not the order the packer writes"

	for axis in Axis:
		assert WALKER_DOMAINS[axis.value] == \
			tuple(str(value) for value in COMPILER_DOMAINS[axis]), \
			f"the walker's `{axis.value}` domain differs from the compiler's"


# -- a nested field's base (26.184) -----------------------------------------


def based_probe(schema: str, struct: str, member: str,
                message: bytes) -> int:
	"""Evaluate one member's size program over `message`."""
	from situc.layout import solve as _solve
	from situc.pack import pack as _pack
	from situc.parser import parse_text as _parse
	from situc.resolve import resolve as _resolve
	from walker.image import load as _load
	from walker import walk as _walk

	parsed = _parse(Path(schema).read_text(encoding="ascii"), path=schema)
	image  = _load(_pack(parsed, _resolve(parsed, _solve(parsed)),
	                     metadata=True)[0])
	names  = {image.name_of(i): i for i in range(len(image.placements))}
	root   = next(i for i, n in enumerate(image.struct_names) if n == struct)
	held   = image.placements[names[member]]
	return walk_module._evaluate(_walk.acquire(image, message, root),
	                             held.size_code)


def test_a_sealed_extent_comes_from_the_nested_field_not_its_twin() -> None:
	"""`example/packet` takes its sealed region's extent from `hdr.length`.

	`header.length` is at 2 in its own struct and `packet.hdr` sits at 4, so
	the field is at 6. The program read 2 -- a placement's offset is within
	its own struct, and `FIELD` carried no base, so the read landed at the
	right offset of the wrong struct. Right only where the nested struct is
	at 0, and this one is not (26.184).

	The compiled C reads it at `view.base + 6u`, so four backends and the
	layout agreed and the image was the one that did not.
	"""
	def probe(at2: int, at6: int) -> int:
		message = bytearray(96)
		message[2:4] = struct.pack(">H", at2)
		message[6:8] = struct.pack(">H", at6)
		return based_probe("example/packet/packet.situ", "packet",
		                   "packet.sealed.body", bytes(message))

	assert probe(111, 222) == 222, "the extent came from the wrong offset"
	assert probe(999, 222) == 222, "offset 2 still reaches the program"


def test_a_located_run_is_sized_from_the_nested_field() -> None:
	"""`example/bmp` sizes its pixels by `info.image_size`, at 20 in its own
	struct and 34 in the frame, because `bitmap_file.info` sits at 14."""
	message = bytearray(62)
	message[0:2]   = b"BM"
	message[2:6]   = struct.pack("<I", 62)
	message[10:14] = struct.pack("<I", 58)
	message[14:18] = struct.pack("<I", 40)
	message[20:24] = struct.pack("<I", 999)		# the decoy, at its own offset
	message[34:38] = struct.pack("<I", 4)		# the real image_size

	assert based_probe("example/bmp/bmp.situ", "bitmap_file",
	                   "bitmap_file.pixels", bytes(message)) == 4


#: Lines the walker's listing carries that are not members: a validation
#: verdict, and the note for a struct no view can be taken of.
NOT_A_MEMBER = frozenset({"validate", "no-view"})


#: The buffers the walker is asked to render over, and the overlap below is
#: their union.
#:
#: More than one because the number moves with the probe's CONTENT and not
#: only with its length (26.252). A buffer with no zero byte in it cannot
#: terminate a delimited scan, so at 128 bytes `dnsname`'s name eats the
#: whole probe and its `question` fields fall off the end that `cpio`
#: needed the length for. One buffer answers for one shape of input.
#:
#: Non-repeating within a 251 cycle so a field read at the wrong offset is
#: unlikely to find the value it should have.
#:
#: And one falling from 0xFF, because the rising two reach 0x80 at their
#: 128th byte: no byte above it was in any probe, so a delimiter up there
#: never ended a scan and nothing after one was rendered. `edges`'
#: `stuffed_then_field` ends its coded body at 0xC0 and its `after` was
#: rendered over none of the three (26.1736).
FILLS: tuple[Callable[[int], int], ...] = (
	lambda index: (index % 251) + 1,
	lambda index: ((index % 251) + 1) if index % 16 else 0,
	lambda index: 0,
	lambda index: 0xFF - index % 251,
)

#: The length every struct is asked at, whatever its own extent.
PROBE_LENGTH = 128


def probes_for(image: Image, struct_index: int) -> list[bytes]:
	"""Each fill at 128 bytes, and again at the struct's own minimum where
	that is longer (26.1730).

	The length is load-bearing -- a struct longer than the probe cannot be
	acquired, so the walker renders nothing for it and the overlap falls
	with nothing wrong on either side. One length for the whole corpus
	could not reach ext4's superblock, 1024 bytes after a 1024-byte boot
	block, or FAT's 512-byte boot sector, so the length is the struct's.
	128 stays for every struct, so a struct that was reached is asked the
	same buffers it was.
	"""
	minimum = image.structs[struct_index].size_min_bits
	lengths = [PROBE_LENGTH]
	if minimum != NONE and (minimum + BITS_PER_BYTE - 1) // BITS_PER_BYTE \
			> PROBE_LENGTH:
		lengths.append((minimum + BITS_PER_BYTE - 1) // BITS_PER_BYTE)
	return [bytes(fill(index) for index in range(length))
	        for length in lengths for fill in FILLS]


def vectors_by_struct(path: Path) -> dict[str, list[bytes]]:
	"""The schema's own vectors, by the struct each names.

	A fill reaches a struct's fixed part and stops there: a member placed
	at a length or an offset the data carries is where a pattern says, and
	ext4's descriptor table sits a block past its superblock. A vector is a
	real message, so what it places is where the format puts it.
	"""
	from situc.cli import read_source
	from situc.codegen.c.vectors import parse_vectors

	beside = path.with_suffix(".vectors")
	found: dict[str, list[bytes]] = {}
	if beside.exists():
		for case in parse_vectors(read_source(beside)):
			found.setdefault(case.struct, []).append(case.data)
	return found


def walked_members(path: Path, image: Image) -> set[tuple[str, str]]:
	"""Every `(struct, member)` the walker renders over the probes."""
	vectors = vectors_by_struct(path)
	walked  = set()
	for struct_index, _ in enumerate(image.structs):
		name = image.struct_name(struct_index)
		for probe in probes_for(image, struct_index) + vectors.get(name, []):
			for line in report.listing_of(image, probe, struct_index):
				if line.strip() and line.split()[0] not in NOT_A_MEMBER:
					walked.add((name, member_key(line.split()[0])))
	return walked


def printed_key(ask: Ask) -> str:
	"""The key an ask's line is printed under, which is what the value
	differential intersects.

	An element of a fixed run is printed `name[0]`, by the drivers and by the
	walker alike, and this counted it as `name`: ten members the comparison
	asks about -- FAT's and GPT's UTF-16 names, gitidx's fan-out, radiotap's
	HE data and five of `edges` -- read as never compared (26.1736). The last
	record of a fixed run is printed `name[1]`, and counted as `name` it was
	matched with the walker's own `name count=2`, which no driver prints
	(26.1927).
	"""
	if ask.probe is Probe.RECORD:
		return f"{ask.local}[{(ask.count or 1) - 1}]"
	return ask.local + {Probe.ELEMENT: "[0]", Probe.LAST: "[last]"}.get(
		ask.probe, "")


def compared_by_schema() -> list[tuple[Path, set[tuple[str, str]],
                                       set[tuple[str, str]]]]:
	"""What C is asked and what the walker renders, one schema at a time.

	Both sides statically: `differ.asks` is what the generated probe asks
	about, and `report.listing` is what the walker answers. No compilation,
	so this runs everywhere rather than only where four toolchains do.
	"""
	from situc.codegen import differ

	found = []
	for path in SCHEMAS:
		parsed   = load_schema(path)
		resolved = resolve(parsed, solve(parsed))
		names    = {held.name for held in resolved.structs.values()}
		asked    = {(held.name, printed_key(ask))
		            for held in differ.structs_of(resolved)
		            for ask in differ.asks(held, names, resolved.structs)}

		blob, _ = packer.pack(parsed, resolved, metadata=True)
		found.append((path, asked, walked_members(path, load(blob))))
	return found


def test_the_writes_are_compared_at_all() -> None:
	"""The population behind the write replay, because nothing else counts it.

	The comparison above is a gate over "every logged write replayed", and
	it contributes NOTHING when a replay stops -- which is correct, since a
	partial replay compares an end state the walker was not asked to
	produce, but it means the whole thing could go quiet without failing.
	Measured here so it cannot.

	**AND THE CEILING IS MEASURED, so that raising it is a decision rather
	than a guess** (26.590). Of 132 declined replays:

		 28 draws, 344 writes   a nested path, which has no placement
		104 draws, 2750 writes  "the frame does not reach this member"

	The second looks like the prize and is not. All six members behind it
	give that one refusal, so none is a defect -- C's setters are
	bounds-checked and void, discarding the write where this walker
	refuses, and only a malformed message reaches either. But only ONE of
	the six sits after a plain `data[length]`: the rest are a delimiter, a
	pad, and members inside payload runs, and `sized_by` names none of
	those. Planting a short length was built and measured at **+16 writes,
	0.3%**, and reverted: the draws that decline are mostly not the shape a
	length can fix, and planting reaches 6 of the 24 draws in any case.

	So the honest ceiling is the DRAW's validity rather than the replay's
	resolution, and the 344 nested writes are the larger of the two
	tractable prizes at 6%. Both were left: neither earns its complexity
	at those numbers, and recording them is what stops the next reader
	rebuilding the measurement to find out.
	"""
	assert WRITES_COMPARED, "the parametrised cases did not run"

	total = sum(WRITES_COMPARED.values())
	live  = [name for name, held in WRITES_COMPARED.items() if held]

	# Measured 2026-10-08: 5787 writes over 30 of the 42 schemas that
	# reach this comparison at all. Two floors, for 26.588's reason --
	# either alone can be met while the other rots -- and the second is
	# this floor's own denominator rather than the corpus size, because a
	# schema that writes nothing cannot move the first.
	#
	# A new WRITING schema raises both, and failing here is the point: a
	# floor left at an older total goes slack by exactly what the new
	# schemas contribute, which is how three of them came to permit a 40%
	# loss (26.588).
	assert total >= 5960, (
		f"{total} writes replayed and compared, down from 6022, across "
		f"{len(live)} of {len(WRITES_COMPARED)} schemas reached")
	assert len(live) >= 31, (
		f"only {len(live)} schemas contribute a write comparison, down "
		f"from 31; the total above can be met by one schema writing more")


def test_the_two_descriptions_overlap_enough_to_be_a_differential() -> None:
	"""The fifth column is worth having only where both columns speak.

	`test_the_walker_agrees_with_the_compiled_backends` compares a member
	only where C and the walker both answer, which is right -- a member one
	side never mentions is a difference in what was asked. It also means the
	overlap *is* the coverage, and nothing counted it. The floor beside this
	one counts what the walker's subset reaches, which is one side.

	26.184 lived in the gap. `packet.sealed.body` is not rendered by the
	walker, because a sealed interior sits behind a gate it does not render;
	`bmp.pixels` is rendered and never asked of C, because a located member
	gets a view accessor and the probe asks about scalars. Both were wrong
	for a year and both were outside the comparison -- and that is not a
	coincidence, since a construct is unusual enough to be got wrong for the
	same reason it is unusual enough to be missing from a probe.

	Two floors, because either alone can be met while the other rots: a
	count, so the overlap cannot shrink, and a share of what C asks, so
	adding schemas that only one side speaks about cannot dilute it.
	"""
	asked = walked = both = 0
	uncompared: list[str] = []
	for path, asking, walking in compared_by_schema():
		asked  += len(asking)
		walked += len(walking)
		both   += len(asking & walking)
		# Where the value comparison ran in this session, what is counted
		# here has to be what it compared: the count is static and the
		# comparison runs C, and 26.1730 had them asked different buffers.
		if str(path) in MEMBERS_COMPARED:
			uncompared += [f"{path.stem}: {where}.{member}"
			               for where, member in sorted(asking & walking)
			               if (where, member)
			               not in MEMBERS_COMPARED[str(path)]]
	assert not uncompared, (
		f"{len(uncompared)} members counted as compared were compared by "
		f"no run of the value differential: {uncompared[:20]}")

	# RE-PINNED 2026-10-08, and the reason is the finding rather than the
	# numbers. This was measured at 617 and floored at 610 -- about 1% of
	# slack. Eight schemas joined the corpus since and nobody re-measured,
	# because nothing failed: the true figure reached 760 while the floor
	# stayed at 610, so a guard against the overlap shrinking permitted a
	# loss of 150 members. A floor decays by exactly as much as the corpus
	# grows (26.588).
	#
	# The schema count is asserted with it, so that a new schema fails here
	# and the failure says to re-measure. That is the only moment anybody
	# does -- and it worked: `example/coap` arriving is what moved these
	# from 45 and 760 to 46 and 776, `example/pes` to 47 and 867,
	# `example/radiotap` to 48 and 950, `example/tls` to 49 and 987, and
	# `example/rtp` to 50 and 1008, and `example/quic`, `example/x509` and
	# `example/bitcoin` to 53 and 1070, `example/cbor` and `example/hpack`
	# to 55 and 1107, the five of 26.925 and 26.928 to 60 and 1209, and
	# `example/ustar` (26.948) to 61 and 1218, of 1319 asked, and
	# `example/pcap` (26.961) to 62 and 1220, of 1321 asked, and
	# `example/gitidx` (26.985) and `std/image.situ`'s ordering row
	# (26.988) to 63 and 1244, of 1351 asked; measured again on 2026-11-26
	# with `example/elf` and `example/zip` (26.1177) at 65 and 1507, of 1564
	# asked. Without those two it measured 1438 of 1495: the schemas had
	# grown past both pins without a new file, so the floor had been ~200
	# members loose. `example/isobmff` (26.1180) made 66 and 1514, of 1571;
	# `example/websocket` (26.1181) 67 and 1520, of 1578; `example/http2`
	# (26.1182) 68 and 1538, of 1596; `example/gzip` (26.1183) 69 and 1555,
	# of 1614; `example/pcapng` (26.1184) 70 and 1563, of 1622;
	# `example/mpegts` (26.1186) 71 and 1576, of 1637; `example/ogg`
	# (26.1187) 72 and 1587, of 1648; `std/grammars.situ` (26.1474) 73,
	# measured 2026-12-14 with PNG's typed bodies (26.1468), 1758 of 1790;
	# `example/pe` (26.1516) 74, measured 2026-12-16 with PNG's ICC tags
	# and TLS's suite list typed since, 1950 of 1986; `example/ssh` and
	# `example/mqtt5` 76, measured 2026-12-17, 2211 of 2258; `example/dhcp`,
	# `example/gpt` and `example/gif` (26.1575-26.1577) 79, measured
	# 2026-12-20, 2357 of 2416; `example/icmpv6` (26.1578) 80, 2404 of 2463;
	# `example/jpeg` (26.1580) 81, 2439 of 2498; `example/ext4` (26.1582)
	# 82, 2439 of 2549, 95%; `example/fat` (26.1703) 83, 2465 of 2623,
	# 93%. Those two came down for want of a probe rather than a walker:
	# every probe was 128 bytes long, so ext4's superblock, 1024 bytes at
	# byte 1024, and FAT's 512-byte boot sector were never reached. Each
	# struct is asked at its own minimum too now, and over its own vectors
	# (26.1730): measured 2026-12-25 over 83, 2607 of 2623, 99% -- ext4 51
	# of 51, FAT 72 of 74, and gitidx, gpt, ustar, dhcp, mpegts and png a
	# member or more each that their fixed parts had held past 128 bytes.
	# Of the 16 that left, ten were compared all along and counted under
	# another name: a fixed run's first element is printed `name[0]` and
	# was counted as `name` -- FAT's and GPT's UTF-16 names, gitidx's
	# fan-out, radiotap's HE data, five of `edges`. One more was spelled
	# two ways, the walker's `body_<reserved0>` against C's
	# `body_reserved0`; and `edges`' `after`, behind a body ending at 0xC0,
	# was rendered over no fill, none reaching a byte above 0x80 (26.1736).
	# Measured 2026-12-25, 2619 of 2623. The four left are the walker's:
	# PNG's default arm under a four-byte enum, two sealed gates whose
	# interior declares checks the image does not carry, and a member of
	# a sealed region waived `[allow_unverified_read]`. `example/bgp`
	# (26.1772) 84, measured 2026-12-27, 2669 of 2671; `example/zstd`
	# (26.1773) 85, the same day, 2748 of 2750; `bit_runs` (26.1837) 86,
	# measured 2026-12-28, 2804 of 2806, 27 of them its own; OpenType,
	# TZif and gettext (26.1923) 89, measured 2026-12-30, 3179 of 3181;
	# `example/classfile` (26.1979) 90, measured 2026-12-31, 3259 of 3261;
	# `example/cff` (26.1984) 91, measured 2026-12-31, 3314 of 3316;
	# `example/xz` (26.1994) 92, measured 2027-01-01, 3353 of 3355;
	# `example/dex` (26.2000) 93, the same day, 3444 of 3446;
	# `example/kafka` (26.2007) 94, the same day, 3479 of 3481;
	# `example/stun` (26.2021) 95, the same day, 3506 of 3508;
	# `example/squashfs` (26.2022) 96, the same day, 3593 of 3595;
	# `example/tga` (26.2026) 97, the same day, 3642 of 3644;
	# `example/gitdelta` (26.2028) 98, the same day, 3655 of 3657;
	# `example/msgpack` (26.2031) 99, the same day, 3701 of 3703;
	# `example/mpa` (26.2042) 100, the same day, 3747 of 3749;
	# `example/pci` (26.2060) 101, the same day, 3872 of 3874;
	# `example/sctp` (26.2062) 102, the same day, 3932 of 3934;
	# `example/ubx` (26.2067) 103, the same day, 4136 of 4144;
	# `example/smbios` (26.2071) 104, the same day, 4194 of 4196;
	# `example/postgres` (26.2094) 105, 2027-01-02, 4267 of 4269;
	# `example/openpgp` (26.2104) 106, the same day, 4344 of 4346;
	# `example/h264` (26.2117) 107, the same day, 4368 of 4370;
	# `example/lz4` (26.2118) and `example/dbus` (26.2119) 109, the same day,
	# 4407 of 4409.
	assert len(SCHEMAS) == 109, (
		f"the corpus holds {len(SCHEMAS)} schemas and the floors below were "
		f"measured over 109; re-measure and re-pin both")

	assert both >= 4401, (
		f"the differential compares {both} members, down from 4407; "
		f"C asks about {asked} and the walker renders {walked}")
	assert both * 1000 >= asked * 998, (
		f"only {1000 * both // asked / 10}% of what C asks is compared, "
		f"down from 99.8%")


def test_the_walk_checks_a_pinned_byte_run() -> None:
	"""The fifth description agrees with the four (0052).

	Worth the test for what it replaced. Before the image carried these
	bytes, the walk answered `clean` for a run that does not match -- not
	`cannot-say`, the safe-looking answer, which is the one failure a
	differential structurally cannot catch: it compares what both sides
	speak about, and cannot see a disagreement nobody expresses.

	The bytes travel by row rather than by value, because `image_constraint`
	holds an `i64` and a byte run packed into one would have an endianness
	the literal does not -- the same confusion the construct itself refuses
	at the front end.
	"""
	source   = 'struct S { u8 sig[4] [must_eq = "WOZ2"]; u32 n; }'
	parsed   = parse_text("target buffer;\nendian big;\n"
	                      "bit_order msb_first;\n" + source)
	resolved = resolve(parsed, solve(parsed))
	blob, _  = packer.pack(parsed, resolved, metadata=True)
	image    = load(blob)

	si = next(i for i in range(len(image.structs))
	          if image.struct_name(i) == "S")

	view = acquire(image, b"WOZ2\x00\x00\x00\x01", si)
	assert report.failed_check(image, view, si) == report.CLEAN

	view = acquire(image, b"WOZ1\x00\x00\x00\x01", si)
	assert report.failed_check(image, view, si) == ("sig", "must_eq")

	# One byte, at the end, so a comparison that stopped early passes.
	view = acquire(image, b"WOZ3\x00\x00\x00\x01", si)
	assert report.failed_check(image, view, si) == ("sig", "must_eq")


def test_a_pinned_run_too_long_for_the_record_is_disowned() -> None:
	"""The cap is the image record's, not the language's, so the packer
	declines rather than truncating.

	A truncated compare would pass a prefix and report a whole match, which
	is precisely the failure this construct exists to make impossible -- so
	the walk has to say `cannot-say` rather than carry 27 of 40 bytes.
	"""
	long = "A" * 40
	source   = f'struct S {{ u8 sig[40] [must_eq = "{long}"]; }}'
	parsed   = parse_text("target buffer;\nendian big;\n"
	                      "bit_order msb_first;\n" + source)
	resolved = resolve(parsed, solve(parsed))
	blob, _  = packer.pack(parsed, resolved, metadata=True)
	image    = load(blob)

	si = next(i for i in range(len(image.structs))
	          if image.struct_name(i) == "S")
	view = acquire(image, ("B" * 40).encode("ascii"), si)
	assert report.failed_check(image, view, si) == report.CANNOT_SAY


def test_the_walk_checks_a_byte_run_enum() -> None:
	"""Membership over a set of spans, agreed by the fifth description.

	The same construct as a pinned run asked of a set rather than a value,
	which is why the image carries one `image_pinned` row per arm keyed by
	the placement rather than an index per member. The constraint carries
	how many, so a walk that gathers a different number knows it misread the
	section rather than reporting the message wrong.
	"""
	source   = ('enum m : u8[2] { bmp = "BM", pe = "MZ" }\n'
	            "struct S { m t; u32 n; }")
	parsed   = parse_text("target buffer;\nendian big;\n"
	                      "bit_order msb_first;\n" + source)
	resolved = resolve(parsed, solve(parsed))
	blob, _  = packer.pack(parsed, resolved, metadata=True)
	image    = load(blob)

	si = next(i for i in range(len(image.structs))
	          if image.struct_name(i) == "S")

	for arm in (b"BM", b"MZ"):
		view = acquire(image, arm + b"\x00\x00\x00\x01", si)
		assert report.failed_check(image, view, si) == report.CLEAN, arm

	view = acquire(image, b"ZZ\x00\x00\x00\x01", si)
	assert report.failed_check(image, view, si) == ("t", "must_eq")


def test_a_variant_arms_own_constraints_are_checked_under_the_discriminant(
		) -> None:
	"""An arm's `[min]`/`[max]` and a byte-run arm's membership (26.418).

	**The two cross-arm cells are the point of this test, not the four
	ordinary ones.** Every arm of a variant sits at the SAME offset, so the
	readers answer for an unselected arm exactly as readily as for a
	selected one -- and answer nonsense. With `kind = 1` the one-byte `flag`
	reads `marker`'s first byte, which for `"BM"` is 66 and which
	`[max = 7]` refuses; with `kind = 2` the two-byte `marker` span reads
	the flag and the trailer. So `01 42 4D 09` and `02 02 09` are not merely
	messages that ought to pass: **a walk that has lost the discriminant
	gate REFUSES them**, naming an arm the message never selected.

	The differential is what caught the original gap and is what guards the
	general case, but it draws at random -- so it is unlikely to produce
	either boundary of `[min = 2, max = 7]` or a cross-arm collision on
	purpose. These eight cells are chosen for the disagreement rather than
	for the answer.
	"""
	source = ('enum signature : u8[2] { bmp = "BM", pe = "MZ" }\n'
	          "struct S {\n"
	          "\tu8 kind;\n"
	          "\tvariant held switch (kind) {\n"
	          "\t\tcase 1: signature marker;\n"
	          "\t\tcase 2: u8 flag [min = 2, max = 7];\n"
	          "\t\tdefault: error;\n"
	          "\t}\n"
	          "\tu8 trailer;\n"
	          "}")
	parsed   = parse_text("target buffer;\nendian big;\n"
	                      "bit_order msb_first;\n" + source)
	resolved = resolve(parsed, solve(parsed))
	blob, _  = packer.pack(parsed, resolved, metadata=True)
	image    = load(blob)

	si = next(i for i in range(len(image.structs))
	          if image.struct_name(i) == "S")

	for frame in (b"\x01BM\x09", b"\x01MZ\x09",	# the arm the case selects
	              b"\x02\x02\x09", b"\x02\x07\x09"):	# the inclusive bounds
		view = acquire(image, frame, si)
		assert report._validate(image, view, si) == report.OK, frame

	for frame in (b"\x01XY\x09",		# in neither arm of the byte-run enum
	              b"\x02\x01\x09", b"\x02\x08\x09"):	# outside the bounds
		view = acquire(image, frame, si)
		assert report._validate(image, view, si) == report.ERR_CONSTRAINT, \
			frame

	# The discriminant naming no arm is VERSION and not CONSTRAINT: a
	# message this build cannot read rather than one that breaks a rule.
	view = acquire(image, b"\x09\x05\x09", si)
	assert report._validate(image, view, si) == report.ERR_VERSION


def test_a_pass_default_enum_carries_no_membership_check() -> None:
	"""`default = pass` says unknown values are accepted, so there is
	nothing to check -- and a check emitted anyway would refuse messages the
	schema admits."""
	source   = ('enum m : u8[2] { bmp = "BM", default = pass }\n'
	            "struct S { m t; u32 n; }")
	parsed   = parse_text("target buffer;\nendian big;\n"
	                      "bit_order msb_first;\n" + source)
	resolved = resolve(parsed, solve(parsed))
	blob, _  = packer.pack(parsed, resolved, metadata=True)
	image    = load(blob)

	si = next(i for i in range(len(image.structs))
	          if image.struct_name(i) == "S")
	view = acquire(image, b"ZZ\x00\x00\x00\x01", si)
	assert report.failed_check(image, view, si) == report.CLEAN


# ---------------------------------------------------------------------------
# The messages a schema carries (0051)
# ---------------------------------------------------------------------------

MESSAGES = """
target buffer;
endian big;
bit_order msb_first;

struct S {
	u8  ver;
	u16 length;
}

when S.ver == 0
	refuse zero_version
	"version 0 was never shipped";

when S.length > 4096
	warn oversized
	"longer than any early reader was written to hold";

when S.ver == 1
	note legacy_framing
	"v1 counts the header in `length`";
"""


def _messages_image() -> tuple[Image, int]:
	parsed   = parse_text(MESSAGES)
	resolved = resolve(parsed, solve(parsed))
	blob, _  = packer.pack(parsed, resolved, metadata=True)
	image    = load(blob)
	return image, next(i for i in range(len(image.structs))
	                   if image.struct_name(i) == "S")


def test_the_walk_reports_one_message_per_predicate_that_holds() -> None:
	"""Each severity, and the bytes that separate them.

	Every case here is chosen so that a wrong answer is a DIFFERENT answer
	rather than a missing one: ver 2 with a short length satisfies none of
	the three, so a `messages` that reported everything it carried would
	fail on the last row rather than passing three times.
	"""
	image, si = _messages_image()

	for ver, length, expected in ((0, 10, [("refuse", "zero_version")]),
	                              (1, 10, [("note", "legacy_framing")]),
	                              (2, 9000, [("warn", "oversized")]),
	                              (2, 10, [])):
		view = acquire(image, struct.pack(">BH", ver, length), si)
		said = [(severity, name)
		        for severity, name, _ in report.messages(image, view, si)]
		assert said == expected, (ver, length)


def test_a_message_carries_the_text_the_schema_wrote() -> None:
	"""The name is the contract and the text is a default rendering, and a
	consumer with no catalogue has only the second -- so an image that
	interned the name and dropped the text would leave that consumer with an
	identifier to show a person."""
	image, si = _messages_image()
	view = acquire(image, struct.pack(">BH", 1, 10), si)
	assert report.messages(image, view, si) == [
		("note", "legacy_framing", "v1 counts the header in `length`")]


def test_the_messages_sibling_does_not_short_circuit() -> None:
	"""0051's reason for putting this beside `validate` rather than inside
	it: `validate` stops at the first failure because the first failure is
	the answer, and a caller asking what a message SAYS wants all of it.

	ver 0 with a long length holds the `refuse` and the `warn` at once, so a
	reader that stopped at the refusal -- which is what reusing `validate`'s
	loop would do -- returns one row where two are true.
	"""
	image, si = _messages_image()
	view = acquire(image, struct.pack(">BH", 0, 9000), si)
	assert [name for _, name, _ in report.messages(image, view, si)] == [
		"zero_version", "oversized"]


def test_a_refuse_changes_the_verdict_and_names_no_member() -> None:
	"""0051's other half: a `refuse` makes a message illegal, so `validate`
	says so -- and `warn` and `note` do not.

	The identity is a third answer rather than a shade of the other two.
	`CANNOT_SAY` means the image was packed without every check a struct
	states; this walk HAS the refusal and ran it, and there is no member to
	name because a `when` is a predicate over the whole struct. `messages`
	is what names one of these.
	"""
	image, si = _messages_image()

	refused = acquire(image, struct.pack(">BH", 0, 10), si)
	assert report._validate(image, refused, si) == report.ERR_CONSTRAINT
	assert report.failed_check(image, refused, si) == report.BY_MESSAGE

	# A `warn` holds here and a `note` on the row below; neither is a
	# verdict, and a walk that read severity as "is a message" would refuse
	# both.
	for ver, length in ((2, 9000), (1, 10)):
		fine = acquire(image, struct.pack(">BH", ver, length), si)
		assert report._validate(image, fine, si) == report.OK, (ver, length)
		assert report.failed_check(image, fine, si) == report.CLEAN


PERMISSIVE_VARIANT = """
target buffer;
endian big;

struct known   { u8  word[3]  [must_eq = "abc"]; }
struct other   { u8  rest[remaining]; }

struct tagged {
	u8  kind;
	variant body switch (kind) {
		case 'k':  known  as_known;
		default:   other  as_other;
	}
}
"""


def test_the_walk_validates_the_arm_a_permissive_default_leaves_open() -> None:
	"""It did not, and json had the shape since it was written.

	`classify_check` answers the REFUSAL question -- does an unknown
	discriminant reject -- and returns NOTHING where the schema wrote
	`default: <member>`, which is right about that and was read as "no
	check at all". So no `ARM_SELECTED` was packed and nothing descended
	into the selected arm: json's `yes` carries a `[must_eq]` and the walk
	accepted `txyz`.

	Two questions behind one answer. The check carries an operand now
	saying which is live, and the arm validates either way.
	"""
	image = load(packed(PERMISSIVE_VARIANT))

	def verdict(packet: bytes) -> str:
		block = [part for part in report.listing(image, packet).split("-- ")
		         if part.startswith("tagged")][0]
		return next(line.strip() for line in block.splitlines()
		            if line.startswith("validate") or line == "no-view")

	# The matched arm's own constraint is checked...
	assert verdict(b"kabc") == "validate 0"
	assert verdict(b"kxyz") == "validate 2"
	# ...and an unknown discriminant is still no refusal, because the
	# schema said so.
	assert verdict(b"zzzz") == "validate 0"


def test_every_count_the_differ_asks_is_one_the_walk_answers() -> None:
	"""The population, because the intersection cannot see this.

	`_by_member` keys both listings by `(struct, member)` and compares only
	the keys BOTH sides have, so a line the walk never emits is skipped and
	the differential passes. That is `_local`'s own documented failure --
	"two lines that never meet, so the comparison skips them and passes" --
	and it had happened to five of the thirteen: three record runs, one
	`tlv` region and one `indexed` region, all of which C answers for.

	Thirteen is `differ.asks`'s number and not a re-derivation of it.
	Counting resolved entries through `traverse.classify` gives sixteen and
	includes three flattened paths no driver asks under those names, which
	is how the first version of this test reported three false findings.

	So this asserts over the SCHEMA rather than over a run: every member the
	differ would ask `count=` is one the walk has a list for. A green
	differential is not evidence here and never was.

	`tlv` is excused by name rather than by silence. Counting its items
	needs value rules the image does not carry -- `image_tlv` holds the tag
	varint and two policies -- so the honest state is a named exception that
	fails the moment somebody adds a second one, not a quiet skip.
	"""
	from situc.codegen import differ

	# Empty since 26.343, and asserted empty below rather than deleted: an
	# empty waiver list that cannot grow unnoticed is a guarantee where one
	# nobody checks is a claim.
	excused: set[tuple[str, str, str]] = set()
	asked   = 0
	missing = []

	for schema in SCHEMAS:
		parsed   = load_schema(schema)
		resolved = resolve(parsed, solve(parsed))
		blob, _  = packer.pack(parsed, resolved, metadata=True)
		image    = load(blob)
		names    = [image.struct_name(i) for i in range(len(image.structs))]
		# Bytes enough for every struct's minimum, so a member that goes
		# unrendered goes unrendered for the reason under test rather than
		# because the frame was short. Text-shaped, so a delimited schema
		# parses rather than refusing at its first member.
		# And zeros, where text read as a length puts what follows it past
		# the frame: BGP's routes stand behind two such lengths.
		probes   = (b"a: b\r\n" * 256, bytes(1536))

		# Asked of `differ` rather than re-derived from `traverse`, because
		# what matters is the question the DRIVER prints -- per struct, and
		# under the local name it prints. Re-deriving it produced three
		# false findings: `question.qname.labels` is a flattened path that
		# no driver asks under that name.
		for struct in resolved.structs.values():
			wanted = {one.local for one in
			          differ.asks(struct, set(resolved.structs), resolved.structs)
			          if one.probe is differ.Probe.COUNT}
			if not wanted or struct.name not in names:
				continue
			# The RENDERED listing and not the helper lists, because a
			# helper that returns the right members and a `_members` that
			# never calls it are indistinguishable from the lists. Written
			# the other way first, and deleting either call site left this
			# green -- "a correct function is not a working feature".
			which   = names.index(struct.name)
			# One argument per `parameter` the struct declares, because
			# `acquire` refuses a guess in either direction (0050). The
			# value is 1 for each: the smallest that makes a member sized
			# by one non-empty, so the question under test is whether the
			# walk EMITS a `count=` line and not whether the probe was
			# long enough.
			#
			# Needed as of `relays_on_runs` (26.815). The corpus has had
			# an argued struct since `relays_on`, and this test skips any
			# struct the differ asks no `count=` of -- a single nested
			# member is not a run, so nothing reached `acquire` with a
			# parameter until a COUNTED run of argued elements existed.
			handed  = [1] * len(parameters_of(image, which))
			answers = {line.split(" ", 1)[0] for probe in probes
			           for line in report._members(
			               image, acquire(image, probe, which, handed), which)
			           if " count=" in line}
			for local in sorted(wanted):
				asked += 1
				if (schema.name, struct.name, local) in excused:
					continue
				if local not in answers:
					missing.append(f"{schema.name}:{struct.name}.{local}")

	assert not excused, "nothing is waived now; say why before adding one"
	assert asked >= 13, f"only {asked} count probes were examined"
	assert not missing, f"the differ asks these `count=` and the walk is " \
		f"silent: {missing}"


def _leb128(value: int) -> bytes:
	"""One protobuf varint, so the vectors below are readable as tags."""
	out = bytearray()
	while True:
		group = value & 0x7F
		value >>= 7
		out.append(group | (0x80 if value else 0))
		if not value:
			return bytes(out)


@pytest.mark.skipif(not COMPLETE, reason="a backend is missing")
def test_a_tlv_region_is_counted_the_same_in_all_five(tmp_path: Path) -> None:
	"""Every one of section 9.5's four ways a value says where it ends.

	A `tlv` region records no count, so counting is a walk: read an item's
	tag, decode the selector out of it -- protobuf's is `tag & 0x7` -- take
	the rule that selector names, and let that rule say how far the value
	reaches. Neither walker could do any of it until 26.343, because the
	image described none of it: `image_tlv` carried the tag varint and two
	policies, so a reader could find an item's TAG and nothing about its
	VALUE.

	The random draws the differential makes reach counts of 0 and 1, which
	exercise the loop and none of the rules. These are hand-built so that
	each rule is the one deciding the answer, the last two by REFUSING:

	    wire 0   self_delimiting   the value is itself a varint
	    wire 2   prefixed          a length varint, then that many bytes
	    wire 5   fixed 4
	    wire 1   fixed 8
	    wire 3   default: error    where the value ends is not knowable
	    -        a length past the frame

	`three, all kinds` is the one that separates a correct walk from one
	that miscounts a prefixed value: dropping the `at += used` that consumes
	the length varint leaves it reading 2 where every backend reads 3, and
	leaves every other case here right.
	"""
	schema  = ROOT / "example" / "protobuf" / "protobuf.situ"
	command = build(tmp_path, schema)
	if not command:
		pytest.skip("no struct a driver can acquire")

	parsed   = load_schema(schema)
	resolved = resolve(parsed, solve(parsed))
	blob, _  = packer.pack(parsed, resolved, metadata=True)
	image    = load(blob)

	varint    = _leb128(1 << 3 | 0) + _leb128(150)
	prefixed  = _leb128(2 << 3 | 2) + _leb128(3) + b"abc"
	fixed_four = _leb128(3 << 3 | 5) + b"\x01\x02\x03\x04"

	cases = {
		"nothing at all":    (b"",                              0),
		"one varint":        (varint,                           1),
		"varint, prefixed":  (varint + prefixed,                2),
		"three, all kinds":  (varint + prefixed + fixed_four,   3),
		"wire 1, fixed 8":   (_leb128(4 << 3 | 1) + bytes(8),   1),
		"wire 3 is error":   (_leb128(1 << 3 | 3) + bytes(1),   0),
		"a length past the frame":
		                     (_leb128(2 << 3 | 2) + _leb128(9)
		                      + b"ab",                          0),
		# The one case only the SECOND bound catches. A `prefixed` value is
		# refused by the length check above before this is reached, so
		# without a fixed-size value the frame cannot hold, removing
		# `size > view.limit - at` leaves every other case here right.
		"a fixed 4 in two bytes":
		                     (_leb128(3 << 3 | 5) + b"ab",       0),
	}

	for label, (packet, expected) in cases.items():
		walked = _by_member(report.listing(image, packet))
		assert walked.get(("proto_message", "fields")) \
			== f"fields count={expected}", f"the walk, on {label}"

		for backend, argv in command.items():
			found = _by_member(answers(argv, packet, tmp_path))
			assert found.get(("proto_message", "fields")) \
				== f"fields count={expected}", f"{backend}, on {label}"


#: A length packed into the tag beside the type, which is CoAP's option
#: header and the shape none of the other four value rules can size: the
#: count is in the second nibble of the byte just read.
TAG_SIZED = (
	"target buffer;\n"
	"endian big;\n"
	"bit_order msb_first;\n"
	"struct tagged {\n"
	# Named `length` ON PURPOSE, the same as the tag part below. The parts
	# are the only names in scope in a value size, so this member is
	# unreachable there -- and every packet below sets it to 0xAA, which as
	# a byte count is past the frame. A column that resolved the name to
	# the member rather than to the part counts zero for every case.
	"\tu8 length;\n"
	"\ttlv options (\n"
	"\t\ttag_type = u8,\n"
	"\t\ttag_decode = { delta = tag >> 4, length = tag & 0x0F },\n"
	"\t\ttag_identity = delta,\n"
	"\t\tvalue_size = switch (delta) { default: length },\n"
	"\t);\n"
	"}\n")


@pytest.mark.skipif(not COMPLETE, reason="a backend is missing")
def test_a_tag_sized_value_is_counted_the_same_in_all_five(
		tmp_path: Path) -> None:
	"""The fifth way a value says where it ends, across all five columns.

	Hand-built rather than drawn, for the reason the protobuf case above
	is: a random buffer reaches counts of 0 and 1 and exercises the loop
	rather than the rule. Here the length nibble is what decides each
	answer, so a column that ignored it would count differently.

	The struct's first member is named `length` too, which is the control
	for whose name wins: the part's. As a byte count 0xAA is past every
	frame here, so a column reading the member would answer zero
	throughout.

	`0x30` is the case worth naming: a length of zero, which is an item
	that occupies only its tag. It is legal here although `wellformed`
	refuses a literal `0` -- that refusal is about a schema sizing EVERY
	item of a wire type at nothing, and this is one message saying its
	option carries no value. The walk still advances, because the tag
	moved `at` before the size was added.
	"""
	path = tmp_path / "tagged.situ"
	path.write_text(TAG_SIZED, encoding="ascii")

	command = build(tmp_path, path)
	if not command:
		pytest.skip("no struct a driver can acquire")

	image = load(packed(TAG_SIZED))

	cases = {
		"nothing but the head":  (b"\xAA",                           0),
		"one option, one byte":  (b"\xAA\x31\x77",                   1),
		"two options":           (b"\xAA\x31\x77\x52\x01\x02",       2),
		"an empty value":        (b"\xAA\x30",                       1),
		"an empty value, then one":
		                         (b"\xAA\x30\x31\x77",               2),
		# A tag with its high bit set. Every vector here kept below 0x80
		# while a `u8` tag was read as a leb128 (26.664), which is exactly
		# the range where a one-byte varint and a one-byte scalar agree --
		# so the five columns agreed about a tag none of them read.
		"a delta above seven":   (b"\xAA\x82\x01\x02",               1),
		"and one after it":      (b"\xAA\x82\x01\x02\x30",           2),
		# 15 bytes declared and one present: the bound every column
		# applies after the size is computed.
		"a length past the frame":
		                         (b"\xAA\x3F\x01",                   0),
	}

	for label, (packet, expected) in cases.items():
		walked = _by_member(report.listing(image, packet))
		assert walked.get(("tagged", "options")) \
			== f"options count={expected}", f"the walk, on {label}"

		for backend, argv in command.items():
			found = _by_member(answers(argv, packet, tmp_path))
			assert found.get(("tagged", "options")) \
				== f"options count={expected}", f"{backend}, on {label}"


# ---------------------------------------------------------------------------
# `parameter`: an argument the caller supplies (decision 0050)
# ---------------------------------------------------------------------------

#: The schema 0050's decision section describes, at its smallest: one
#: argument, one run sized by it, and one member AFTER the run whose offset
#: is therefore a function of the argument.
#:
#: `tail` is what makes this a test rather than a demonstration. Every
#: quantity before it can be right while the offset chain is wrong -- the
#: argument reads back, `body` has the right length, and only the member
#: past the run lands somewhere nothing means.
PARAMETERISED = (
	"target buffer;\n"
	"endian big;\n"
	"bit_order msb_first;\n"
	"struct frame {\n"
	"\tparameter u8 n [stream];\n"
	"\tu8        body[n];\n"
	"\tu8        tail;\n"
	"}\n")

#: Five bytes with five distinct values, so a member read one byte early or
#: one byte late is a different number rather than the same one twice.
FIVE = bytes.fromhex("1122334455")

#: What the schema says about those five bytes at each argument, written out
#: rather than computed: a table derived from the walk would agree with
#: whatever the walk did.
#:
#: 0, 2 and 4 rather than one value, because a wrong offset chain is right
#: at some arguments by coincidence -- at `n = 1` a parameter spending its
#: own byte puts `tail` at 2, which holds 0x33, and nothing about 0x33 looks
#: wrong. Three values with no two consecutive is what removes the
#: coincidence (26.393 met the same thing from the generated side).
PARAMETER_CASES = (
	(0, b"",                 0x11),
	(2, bytes.fromhex("1122"),     0x33),
	(4, bytes.fromhex("11223344"), 0x55),
)


def test_an_argument_places_the_members_after_a_parameter() -> None:
	"""A `parameter` occupies nothing, so the member after it begins where
	it began (decision 0050).

	This is the offset chain and not the read. A parameter's row still
	carries `size_bits` -- the width of the ARGUMENT, which is a real fact
	the image has to state -- and a walk that spends it puts every member
	after the parameter one byte late. That is a wrong value with no symptom:
	`tail` still reads, still returns a byte of this message, and is simply
	the wrong one.

	The control is `tail` at all three arguments. `n` and `body` are right
	whether or not the parameter is spent, because both begin at the start of
	the frame; only the member past the run can tell the two walks apart.
	"""
	image = load(packed(PARAMETERISED))
	held  = list(image.members(image.structs[0]))
	assert len(held) == 3

	for count, body, tail in PARAMETER_CASES:
		view = acquire(image, FIVE, 0, (count,))

		assert walk_module.size_bits(view, held[0]) == 0, (
			f"the parameter's span at n={count}; a parameter is not in the "
			"message, so it occupies nothing")
		assert walk_module.read_bytes(view, held[1]) == body, \
			f"`body` at n={count}"
		assert walk_module.offset_bits(view, held[2]) == count * 8, \
			f"`tail` begins at {count} when n={count}"
		assert read_scalar(view, held[2]) == tail, \
			f"`tail` at n={count}"


def test_a_parameter_reads_its_argument_and_not_the_buffer() -> None:
	"""The value of a `parameter` is what the caller supplied.

	The trap this closes is that a parameter has an offset -- the one the
	member after it begins at -- so the obvious read succeeds and returns
	that member's first byte. Over `11 22 33 44 55` that is 0x11 whatever
	the argument was, which is why every argument here is chosen NOT to be
	17: a walk that read the buffer would answer 17 three times, and a walk
	that answered the argument answers three different numbers.

	`read_bytes` is asked too, because it is where a caller goes when the
	value refuses, and it would hand back `body`'s bytes under `n`'s name.
	"""
	image = load(packed(PARAMETERISED))
	held  = list(image.members(image.structs[0]))

	assert image.placements[held[0]].parameter, \
		"the image does not record that the member is a parameter"
	assert not image.placements[held[1]].parameter
	assert FIVE[0] == 0x11, "the control: what the buffer holds at offset 0"

	for count, _, _ in PARAMETER_CASES:
		view = acquire(image, FIVE, 0, (count,))
		assert read_scalar(view, held[0]) == count, \
			f"the argument at n={count}"

		with pytest.raises(Refused):
			walk_module.read_bytes(view, held[0])


def test_a_walk_with_no_argument_is_refused_rather_than_defaulted() -> None:
	"""situ does not know the caller's block size (decision 0050).

	A default here would be a guess, and a view built on a guessed argument
	reads the wrong bytes with nothing to say it did -- which is the same
	reason `situ verify` exits 2 for a missing `--arg` rather than reporting
	the bytes as non-conforming (26.394).

	Refused twice on purpose: at `acquire`, which is the door, and again at
	the point of use, so that a `View` assembled by hand cannot get a
	defaulted answer through the window. The second is the one that matters,
	because this module's own sub-view paths and its tests both build views
	directly.
	"""
	image = load(packed(PARAMETERISED))
	held  = list(image.members(image.structs[0]))

	with pytest.raises(walk_module.Unsupplied):
		acquire(image, FIVE, 0)
	with pytest.raises(walk_module.Unsupplied):
		acquire(image, FIVE, 0, (1, 2))

	# And by hand, past the door. `tail` as well as `n`: the refusal has to
	# reach the offset chain, or a member placed by an argument nobody gave
	# would be placed at whatever a missing one meant.
	bare = View(image, FIVE, 0, 0, len(FIVE))
	with pytest.raises(walk_module.Unsupplied):
		read_scalar(bare, held[0])
	with pytest.raises(walk_module.Unsupplied):
		walk_module.offset_bits(bare, held[2])

	# The control: with the argument supplied, the same two calls answer.
	view = acquire(image, FIVE, 0, (2,))
	assert read_scalar(view, held[0]) == 2
	assert walk_module.offset_bits(view, held[2]) == 16


# ---------------------------------------------------------------------------
# A variant's arm that is a run
# ---------------------------------------------------------------------------

BYTE_RUN_ARM = """target buffer;
endian big;

enum sig : u8[2] {
	bmp = "BM",
	pe  = "MZ",
}

struct m {
	u8   kind;
	variant body switch (kind) {
		case 1: sig  marker;
		case 2: u16  number;
		default: error;
	}
	u16  tail;
}
"""


def test_a_byte_run_enum_arm_is_rendered() -> None:
	"""26.413's reproduction, which printed nothing for `marker`.

	`enum sig : u8[2]` widens to a two-byte span, so the arm is a run and
	not a scalar: `_arm_values` declined it by name and `_runs` never sees
	an arm, which left the one arm in this schema answered by four backends
	and by nothing here.

	Both cases are asserted, and the unselected one is the half that
	matters. The bytes at an unselected arm's offset are the OTHER arm's,
	and `_run_bytes` hands them over without complaint -- so a walker that
	read first and checked reachability afterwards would print `len=2` for
	an arm that is not there, which is a wrong answer where there had been
	an honest silence.
	"""
	image = load(packed(BYTE_RUN_ARM))

	selected   = report.listing(image, b"\x01BM\xbe\xef").splitlines()
	unselected = report.listing(image, b"\x02\x12\x34\xbe\xef").splitlines()

	assert "body_marker ok=1 len=2" in selected
	assert "body_number ok=0 value=0" in selected
	assert "body_marker ok=0 len=0" in unselected
	assert "body_number ok=1 value=4660" in unselected

	# `tail` is 48879 either way, which says the widening 26.413 fixed still
	# holds: the member after a two-byte arm is placed two bytes along.
	assert "tail 48879" in selected
	assert "tail 48879" in unselected


def test_the_walker_names_every_run_shaped_arm_the_differ_asks_about() -> None:
	"""The quantifier, derived rather than enumerated.

	A test naming icmp's three arms would pass while a fourth schema's arm
	went unrendered -- and the population is not this walker's to invent,
	because it is the differ that decides which members four backends are
	asked about. So the list comes from `differ.asks`, and what is asserted
	is that `_arm_runs` names the same set.

	The delimited arms are the one difference, and they are asserted as a
	POPULATION rather than filtered away: every arm the differ asks about
	and this walker declines must be delimited. An arm arriving in that
	cell for any other reason fails here, addressed to whoever added it,
	instead of being absorbed by a filter that would have excused it.
	"""
	from situc.codegen.differ import Probe, asks

	asked = set()
	named = set()
	declined: list[tuple[str, str, str, bool]] = []

	for schema in SCHEMAS:
		parsed   = load_schema(schema)
		resolved = resolve(parsed, solve(parsed))
		names    = set(resolved.structs)

		by_struct: dict[str, set[str]] = {}
		for struct_name, struct in resolved.structs.items():
			for ask in asks(struct, names, dict(resolved.structs)):
				if ask.probe in (Probe.ARM_BYTES, Probe.ARM_ELEMENT):
					by_struct.setdefault(struct_name, set()).add(ask.local)
		if not by_struct:
			continue

		image = load(packer.pack(parsed, resolved, metadata=True)[0])
		for index in range(len(image.structs)):
			struct_name = image.struct_name(index)
			wanted = by_struct.get(struct_name, set())
			asked |= {(schema.name, struct_name, one) for one in wanted}

			# Every arm placement in this struct, by the name the differ
			# calls it, so a declined one can be asked what it IS rather
			# than what it is called.
			arms_here = {}
			for member in image.members(image.structs[index]):
				if member not in image.arms:
					continue
				for _, chosen, flags in image.arms[member][1]:
					if not flags and chosen != NONE:
						arms_here[report._local(image, chosen)] = chosen

			here = set()
			for arm, _, _, _ in report._arm_runs(image, index):
				local = report._local(image, arm)
				here.add(local)
				named.add((schema.name, struct_name, local))

			for one in wanted - here:
				placement = arms_here.get(one)
				declined.append((schema.name, struct_name, one,
				                 placement in image.delimiters))

	# The declined cell is EMPTY now, and is asserted empty rather than
	# walked. It used to hold the three delimited arms and this was a loop
	# checking each was delimited -- which, the moment the cell emptied,
	# became a loop over nothing that passes however broken `_arm_runs`
	# gets. An empty cell is asserted as a cell; a loop over it is not a
	# check at all.
	assert not declined, (
		"asked of four backends and declined here:\n  "
		+ "\n  ".join(f"{one[0]}: {one[1]}.{one[2]}"
		              f"{' (delimited)' if one[3] else ''}"
		              for one in sorted(declined)))

	# The partition, which the line above reduces to an equality: every arm
	# the differ asks about is named here, and this is what fails by NAME
	# when a shape is dropped.
	assert named >= asked, f"never named {sorted(asked - named)}"

	# Not vacuous: the corpus really does carry these, and a helper that
	# returned nothing would fail the line above -- this one is the floor
	# for the case where `differ.asks` and `_arm_runs` go quiet together.
	assert len(named) >= 19, f"only {len(named)} run-shaped arms named"


#: Messages that reach a delimited arm, which random draws do not. `pick` is
#: the first byte, so a buffer selects arm 1 about once in 256 -- the
#: corpus-wide comparison draws eighteen and has never reached one of these.
#: Each is chosen so the three structs disagree with each other about where
#: the arm ends, which is what makes the comparison say anything.
DELIMITED_ARM_MESSAGES = [
	b"\x01AB\nX",		# `until "\n"` terminates; `before ","` does not
	b"\x01AB,X",		# `before ","` terminates; `until "\n"` does not
	b"\x01404 X",		# `until " " max 4` terminates the text number
	b"\x01ABCD",		# nothing terminates anything: truncated, not empty
	b"\x02abcX",		# the other arm, so every delimited one reads ok=0
	b"\x01\n",			# the delimiter first: an empty content run
	b"\x01",			# the arm has no bytes at all
]


@pytest.mark.skipif(not COMPLETE, reason="needs all four toolchains")
def test_a_delimited_arm_agrees_with_the_compiled_backend(
		tmp_path: Path) -> None:
	"""The three delimited arms, on messages that actually select them.

	`edges` holds `u8 line[] until "\\n"`, `u8 line[] before ","` and
	`decimal u32 code[] until " " max 4` as arms, and the differ asks all
	four backends about each -- `ok= len=`, the span-shaped question, for
	the text number too, because what a scan finds is bytes either way.

	The length is the CONTENT and not the span: `until` puts the delimiter
	inside the member and `before` leaves it out, and both hand back the
	bytes before it. So `AB,X` is len=2 to `before ","` and len=4 to
	`until "\\n"`, which never finds its delimiter -- and a walker that
	returned the span would agree with C on one of those and not the other.

	Held to the compiled backend rather than to a hand-written expectation,
	for the reason the corpus comparison gives: the four are five spellings
	of `traverse.py`, and a number written here would be a sixth.
	"""
	schema  = ROOT / "test" / "schema" / "edges.situ"
	command = build(tmp_path, schema)
	if not command:
		pytest.skip("no struct a driver can acquire")

	parsed   = load_schema(schema)
	resolved = resolve(parsed, solve(parsed))
	image    = load(packer.pack(parsed, resolved, metadata=True)[0])

	wanted = {("delimited_arm", "held_line"),
	          ("separated_arm", "held_line"),
	          ("wide_delim_arm", "held_code")}
	seen: set[tuple[str, str]] = set()
	selected: set[tuple[str, str]] = set()
	lengths: set[str] = set()

	for message in DELIMITED_ARM_MESSAGES:
		walked   = _by_member(report.listing(image, message))
		compiled = _by_member(answers(command["c"], message, tmp_path))

		for key in wanted:
			if key not in walked or key not in compiled:
				continue
			seen.add(key)
			assert walked[key] == compiled[key], (
				f"the walker and C disagree about {key} for "
				f"{message.hex()}:\n  walker: {walked[key]!r}\n"
				f"  C:      {compiled[key]!r}")
			if " ok=1 " in walked[key]:
				selected.add(key)
				lengths.add(walked[key].rsplit(" ", 1)[-1])

	# Every one of the three, not merely some line somewhere: a fixture that
	# reached two of them would pass while the third went uncompared, which
	# is the failure this whole entry is about.
	assert seen == wanted, f"never compared {sorted(wanted - seen)}"

	# And each was actually SELECTED. Both sides print `ok=0 len=0` for an
	# arm nothing chose, so a fixture that never picked arm 1 would agree
	# seven times over and say nothing at all about the scan.
	assert selected == wanted, f"never selected {sorted(wanted - selected)}"

	# More than one length, or the agreement is about a constant. `AB,X` is
	# len=2 to `before ","` and len=4 to `until "\n"` in the same message,
	# which is the disagreement between the two constructs that a walker
	# returning the span would get half right.
	assert len(lengths) > 1, f"every selected arm answered {lengths}"


def test_a_run_the_message_sizes_is_counted_from_its_extent() -> None:
	"""The fifth count, and why it is taken from the extent (26.642).

	Four lists answered `count=` -- a `while` run, a terminated run, a
	`tlv` region, an `indexed` one -- and a run the MESSAGE sizes
	matched none of them, which is what 26.639's probe found when it
	asked five such members and got silence.

	**`size_code` is the wrong field to build it on**, and that took
	three readings. For a counted run it holds a number of ELEMENTS; for
	a `[remaining]` one it holds BYTES -- measured at 12 for the mqtt
	case below, where the truth is two six-byte subscriptions -- and
	nothing in the image says which. A count built on it answers 12
	where the answer is 2.

	`size_bits` resolves both forms to one number, because the extent
	path walks the elements for the variable case and multiplies for the
	fixed one. So the count is the extent divided by the element's size
	where it has one, and a walk inside the extent where it does not.
	Both are asserted here, because they are different code.
	"""
	# Two six-byte subscriptions: a u16 length, three bytes, one option
	# byte each, after the two-byte packet id.
	one  = bytes([0x00, 0x03]) + b"a/b" + bytes([0x01])
	mqtt = _count_lines("example/mqtt/mqtt.situ", "subscribe_body",
	                    bytes([0x12, 0x34]) + one * 2)
	assert mqtt == ["filters count=2"], mqtt

	# Three eight-byte records, with the header's `rec_count` saying so:
	# version, type, flags, length, rec_count, seq.
	head = (bytes([1, 2, 0]) + bytes([0, 8]) + bytes([0, 3])
	        + bytes([0, 0, 0, 0]))
	msg  = _count_lines("example/message/message.situ", "message",
	                    head + bytes(8 * 3))
	assert msg == ["recs count=3"], msg


def _count_lines(schema: str, struct: str, buffer: bytes) -> list[str]:
	"""The `count=` lines this walk renders for one struct.

	Through `report._members` rather than the counter directly, for the
	reason `test_every_count_the_differ_asks_is_one_the_walk_answers`
	gives: a helper that returns the right number and a renderer that
	never calls it are indistinguishable from the lists.
	"""
	parsed   = load_schema(ROOT / schema)
	resolved = resolve(parsed, solve(parsed))
	blob, _  = packer.pack(parsed, resolved, metadata=True)
	image    = load(blob)
	names    = [image.struct_name(i) for i in range(len(image.structs))]
	which    = names.index(struct)
	view     = acquire(image, buffer, which)
	return [line for line in report._members(image, view, which)
	        if " count=" in line]
