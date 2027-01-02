"""The packed layout image `situc pack` emits (26.33, decision 0026).

One responsibility: turn a resolved schema into the byte image described by
`std/image.situ`, so that a walker can read a format it was not compiled
against.

Nothing here walks an image. That boundary is decision 0026's and it is what
keeps `situc`'s own promises true: an offset is a constant, an operation is
absent rather than refused, generated code never allocates. An interpreter
can make none of those three claims, so it is a separate binary -- in this
repository since 0026's amendment, so that it can join the differential
check, but never linked into `situc`. This module only ever writes.

The expression bytecode is section 10's language and nothing more. That
language is total -- no calls, no recursion, no iteration, no floating point
-- so the encoding is a postfix stack machine with a fixed operand width and
no jumps. A walker's evaluator is a loop over a switch with no way to not
terminate, which is the property that makes shipping one to a radio
defensible.

Expressions are compiled from the AST rather than from `Placement.size_expr`,
which holds *source text* for consumers that render it. Reading that back
would be re-parsing our own output, which section 25 forbids and which would
put a second parser in the one component decision 0026 wants checked.
"""

from __future__ import annotations

import functools
import logging
import re
import struct as _struct
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from dataclasses import replace as dc_replace

from situc import ast, chars, interior, tally as tallies, traverse
from situc.grammar import Flat as GrammarFlat, flat as grammar_flat, of as grammar_of
from situc.capability import DOMAINS, Axis
from situc.diagnostics import SituError
from situc.expr import evaluate, looked_up, ordered_unsigned
from situc.invariant import paths_in
from situc.layout import (BITS_PER_BYTE, Placement, TlvGrammar, ValueRule,
                          expansion_is_closed_form)
from situc.types import lookup
from situc.relation import Refused as RelationRefused
from situc.relation import plan as plan_relation
from situc.names import parsed
from situc.resolve import ResolvedSchema, ResolvedStruct
from situc.wellformed import _encoding_source

MAGIC		= b"SITU"
FORMAT_VERSION	= 10

#: An arm row's `selects` where no field selects the arm: `switch
#: (remaining)`, whose value is the bytes from the variant to the frame's
#: end (26.1125). Beside `NONE`, which is 0xFFFFFFFF.
REMAINING_SELECTS = 0xFFFFFFFE
#: And where a field does and no placement of this struct's names it -- one a
#: nested struct places -- the program that reads it, by its offset in the
#: code under this bit (26.1393).
PROGRAM_SELECTS = 0x80000000

#: A directory entry's kind is a `u16` tag and a `u16` of flags, in that
#: order -- one little-endian `u32`, so a tag below 65536 reads the same
#: either way. Bit 0 of the flags marks a section ANCILLARY: a walker that
#: does not know its tag skips it. Every other section is CRITICAL, and a
#: walker that does not know a critical tag refuses the image, as a PNG
#: decoder refuses an unknown chunk whose name says it is critical (26.991).
#: Version 10 is the version that says this: a version-9 walker skipped
#: every kind it did not know, so a section that carries a check --
#: `image_ordering` -- passed its refusals as clean in an older walker.
SECTION_ANCILLARY = 1 << 16

#: `image_check.enum_each` (26.1013): every element of an enum run is one
#: of its members.
ENUM_EACH = 23

#: The check a bound over a field makes: its row holds a program (26.902).
BOUND_BY = {"must_eq": 19, "min": 20, "max": 21}
NONE		= 0xFFFFFFFF
HEADER_BYTES	= 20
SECTION_BYTES	= 16
STRUCT_BYTES	= 24
PLACEMENT_BYTES	= 50
ARM_BYTES	= 24
DELIMITER_BYTES	= 36
SKIP_BYTES	= 8
WHITESPACE_BYTES = 8
REGION_BYTES	= 16
CODEC_BYTES	= 32
TAG_BYTES	= 28
KERNEL_TABLE_BYTES	= 1024
VARINT_BYTES	= 12
#: `image_tlv`. 20 since a region's identity program joined it, which a
#: walker needs to hold `known` tags to their policies (26.738, 26.740,
#: 26.741); a reader taking sixteen declines those as before. 28 since the
#: tag that ends a region did (26.1261), bit 4 of the flags saying there
#: is one; a reader taking twenty walks such a region to the frame's end.
TLV_BYTES	= 28
#: `image_run_rule`, one row per rule over a run's elements (26.1170).
RUN_RULE_BYTES	= 20
#: `image_tlv_known`, one row per tag a region's `known` names, with what
#: its value is held to (26.1167).
TLV_KNOWN_BYTES	= 20
#: `image_tlv_rule`. 28 rather than 24 since a value size could be an
#: expression over the tag's own parts: the row gained the offset of
#: that arm's program. The reader takes the row by stride, so a
#: shorter one still reads.
TLV_RULE_BYTES	= 28
INDEX_BYTES	= 20
ARGUMENT_BYTES	= 16
HOLDS_BYTES	= 8
#: `<IIIIBBxx`: placement, stride, key offset, key bytes, key kind, little.
ORDERING_BYTES	= 20
#: `image_ordering.kind`: the key compared as bytes, unsigned or signed.
ORDER_BYTES, ORDER_UNSIGNED, ORDER_SIGNED = 0, 1, 2
MARKER_BYTES	= 16
CONSTRAINT_BYTES = 16
ENUM_VALUE_BYTES = 16
#: `image_pinned`: a placement, a length, and the bytes it pins. The cap is
#: the record's rather than the language's, so a longer run is disowned
#: instead of truncated -- a truncated compare would pass a prefix and
#: report a whole match.
PINNED_BYTES	= 32
PINNED_OCTETS	= 27

#: The image carries a constraint's value in a SIGNED 64-bit slot -- the
#: `q` of every `_struct.pack` below. A schema may legitimately name a
#: value outside it: `u64 v [must_eq = 18446744073709551615]`, a `u64`
#: enum's all-ones sentinel, a `u64` variant case, and the ceiling a wide
#: text number derives from its own width. Packing one raised
#: `struct.error` out of `cmd_pack`, and only there: `map`, `wire`, `doc`
#: and all four backends accept those schemas and emit code, so the walker
#: image was the one description that died (26.442).
#:
#: The established answer in this file is `whole = False; continue` -- the
#: image cannot carry this check, so the struct is not fully validatable
#: and says so. The `must_be_one` guard above has done that since it was
#: written; these sites never got it.
Q_MIN, Q_MAX = -(1 << 63), (1 << 63) - 1


def digits_ceiling(placement: "Placement") -> int | None:
	"""A text number's `radix_max` as its row holds it, or None where no
	row can. An unsigned ceiling past `q` -- `decimal u64`'s 2**64 - 1 --
	is its two's complement, which both walkers read unsigned for an
	unsigned member (26.1083). One answer for the four places a row is
	packed: the member's, the delimited one's and two arms'. The
	delimited one packed the raw number, and `situc pack` died on
	fuzznet's `permit` (26.1439); the arms deferred the struct."""
	ceiling = placement.radix_max
	if ceiling is not None and not fits_q(ceiling) \
			and not (placement.scalar is not None
			         and placement.scalar.signed) \
			and ceiling < 1 << 64:
		ceiling -= 1 << 64
	return ceiling if ceiling is not None and fits_q(ceiling) else None


def fits_q(value: int) -> bool:
	"""Whether a constraint value fits the image's signed 64-bit slot."""
	return Q_MIN <= value <= Q_MAX

#: The `against` value an ENCODED_AS (kind 12) constraint carries per encoding
#: name -- the image's contract with both walkers, which read the same codes
#: (walker/report.py and walker/c/situ_walk.c). ascii and utf8 predate 0044
#: and keep 0 and 1; utf16le and utf16be name their byte order and are 2 and 3.
ENCODING_CODE: dict[str, int] = {
	"ascii": 0, "utf8": 1, "utf16le": 2, "utf16be": 3,
}
VERSION_BYTES		= 8
DEPTH_BYTES		= 12
RELATION_BYTES		= 24
RELATION_MUST_BYTES	= 8
MESSAGE_BYTES		= 20
LET_BYTES		= 16
#: `image_registry_entry` and `image_registry_word` (0070).
REGISTRY_BYTES		= 60
REGISTRY_WORD_BYTES	= 12

FLAG_METADATA	= 1 << 0	# header.flags

#: `image_section_tag` in std/image.situ. A walker keeps what it knows and
#: skips the rest, which is what lets a section be added without a version.
SECTION_STRUCTS		= 1
SECTION_PLACEMENTS	= 2
SECTION_CODE		= 3
SECTION_STRINGS		= 4
SECTION_ARMS		= 5
SECTION_DELIMITERS	= 6
SECTION_SKIPS		= 22
SECTION_WHITESPACE	= 23
SECTION_REGIONS		= 7
SECTION_CODECS		= 8
SECTION_VARINTS		= 9
SECTION_TLVS		= 10
SECTION_TLV_RULES	= 24
SECTION_MESSAGES	= 25
SECTION_INDEXES		= 11
SECTION_MARKERS		= 14
SECTION_CONSTRAINTS	= 15
SECTION_ENUM_VALUES	= 16
SECTION_VERSIONS	= 17
SECTION_DEPTHS		= 21
SECTION_RELATIONS	= 18
SECTION_RELATION_MUSTS	= 19
SECTION_PINNED_RUNS	= 20

#: `image_check`'s first of four `[chars]` rows (26.1099): kind 24 holds bytes
#: 0-63 of the class, 25 bytes 64-127, 26 and 27 the rest.
CHECK_CHARS		= 24
#: `[matches]` (26.1473): the value is the grammar's offset in its section.
CHECK_MATCHES		= 28
#: `[remaining] max N` where no number of bytes is N elements, or in an arm
#: (26.1802): the value is N. Its own kind, so that a walker from before it
#: cannot say of such a struct, where a run it takes for uncapped is clean.
CHECK_ELEMENTS_MAX	= 30

#: The rows after this one compare a double (26.1843). No check of its own:
#: the bounds are, and a placement says how wide its value is and not that
#: the bits are an IEEE float's.
CHECK_IS_FLOAT		= 31
SECTION_NAMES		= 12
SECTION_VECTORS		= 13
#: A value a struct's fields assemble (26.1059): `image_let`, one row per
#: `let`. Ancillary: a walker that does not know it reads every member
#: exactly as before, a named value occupying no bytes.
SECTION_LETS		= 31
#: A registry's cells and the policy words they name (0070). Ancillary: a
#: walker that does not know them walks every message as before.
SECTION_REGISTRY	= 32
SECTION_REGISTRY_WORDS	= 33
#: The members an enum-typed field may hold, by name (26.1114):
#: `image_choice`, one row per (placement, member). Tail: an editor offers
#: them as choices; a walk never needs them.
SECTION_CHOICES		= 34
#: The tags a `tlv` region knows and what its policies say of each:
#: `image_tlv_known`. Ancillary, below.
SECTION_TLV_KNOWN	= 35
#: The rules over a run's elements a `when` asks (26.1170):
#: `image_run_rule`. Ancillary: a walker without it meets `RULE` in a
#: refusal's program and declines, as for any instruction it lacks.
SECTION_RUN_RULES	= 36
#: A `tlv` region's decoded parts, one program each over the tag, and the
#: parts read on from after it (26.1262): `image_tlv_part` and
#: `image_tlv_extend`. Ancillary: a walker without them meets `PART` in
#: the region's selector and declines the region, as before they existed.
SECTION_TLV_PARTS	= 37
SECTION_TLV_EXTENDS	= 38
#: `[matches]` (26.1473): each grammar's DFA as one record in a byte blob,
#: which an `image_check` row of kind `CHECK_MATCHES` names by offset. A
#: record is `u16 states, u16 classes, i32 dead (-1: none)`, the 256-byte
#: class map, the accepting states one bit each (low bit first) padded to
#: two bytes, and the table, `u16` little-endian, row-major. Critical: a
#: walker without it cannot hold a run to its grammar.
SECTION_GRAMMARS	= 39
#: `follow` (26.1475): one row per followed run -- the owner struct, the
#: run, the condition's and the offset's programs over the element, and
#: the two bounds. Critical: a walker without it cannot walk the chain.
SECTION_FOLLOWS		= 40
FOLLOW_BYTES		= 24
#: What a rule's body reads of the struct its run is in (26.1487): one row
#: per read, `u32 rule row, u32 slot, u32 program, u32 run, u32 index,
#: u32 variant, u32 arm` -- the program over the enclosing struct, its
#: value what `arg_field 1, slot` loads in the body. One element's member
#: by position (26.1488) names the run and the index, the program reading
#: over that element, and the arm it reads through with its variant, or
#: NONE; absent, the body is false for every element. Ancillary: a walker
#: without it meets `arg_field` outside a relation in the body and
#: declines the rule, as for any instruction it lacks.
SECTION_RULE_OUTERS	= 41
RULE_OUTER_BYTES	= 28
#: A row's run where it reads the element the rule is asking, through one of
#: that element's arms (26.1548); its index is then 0 for the value and 1 for
#: whether the arm is there.
THIS_ELEMENT		= 0xFFFFFFFE
#: The same through a run of bytes of the element that `[holds]` a struct
#: (26.2009), which is both the row's variant and its arm: a number of its
#: own, for a walker from before it asks the variant and finds none.
ELEMENT_HOLDS		= 0xFFFFFFFC
#: `image_rule_outer.run`: a member of the element before it, kept (26.1571).
ELEMENT_BEFORE		= 0xFFFFFFFD
TLV_PART_BYTES		= 12
TLV_EXTEND_BYTES	= 24
CHOICE_BYTES		= 24
#: What `--metadata` adds and a bare image lacks: the tail, named once so a
#: test holding the core to "unchanged by the tail" cannot list it short.
TAIL_SECTIONS = frozenset({SECTION_NAMES, SECTION_VECTORS, SECTION_CHOICES})
#: Read only to print -- names and capability vectors, under `--metadata`.
#: A walker that cannot print them walks the same.
#: And the tags a `tlv` region knows: a walker that cannot read them
#: declines those regions' policies by the row's flags, as it did before
#: the section existed, so it walks the same and answers no less soundly.
ANCILLARY_SECTIONS = frozenset({SECTION_NAMES, SECTION_VECTORS, SECTION_LETS,
                                SECTION_REGISTRY, SECTION_REGISTRY_WORDS,
                                SECTION_CHOICES, SECTION_TLV_KNOWN,
                                SECTION_RUN_RULES, SECTION_TLV_PARTS,
                                SECTION_TLV_EXTENDS, SECTION_RULE_OUTERS})
#: A tag and what computes it (26.579), and the kernel tables a polynomial
#: codec needs. Both are additive: a reader that does not know them reads
#: every other section exactly as before.
SECTION_TAGS		= 26
SECTION_KERNEL_TABLES	= 27
#: What a parent hands a child (0068): `image_argument`, one row per
#: (member, child parameter).
SECTION_ARGUMENTS	= 28
#: The last word of its row (26.1897): see `walker/image.py`.
ARGUMENT_BY_INDEX, ARGUMENT_PASSES = 1, 2
#: The struct a run of bytes holds (26.898): `image_holds`, one row per run.
SECTION_HOLDS		= 29
#: A run whose keys ascend (26.985): `image_ordering`, one row per run.
SECTION_ORDERINGS	= 30

#: `image_placement.flags`
OFFSET_KNOWN		= 1 << 0
FRAME_RELATIVE		= 1 << 1
SIZE_FIXED		= 1 << 2
FRAME_BASE_DYNAMIC	= 1 << 3
#: Whether the value is signed. Absent from the first version of the format,
#: and the walker found it the first time it read a BMP: `i32 width` came
#: back as 3136328947 where C said -1158638349, the same bits under two
#: readings. An image that cannot say which is not a description of a
#: layout (26.81).
SIGNED			= 1 << 4
#: The byte order is an endian marker's, read from the message. netlink is
#: the format whose byte order is the sending machine's, and a walker reading
#: this record's static endian disagreed with C about `nlmsg_seq` (26.81).
MARKER_GOVERNED		= 1 << 5
#: A `tag` or `checksum`. The differ asks it `present=<0|1>` rather than for
#: bytes or a value, and a walker with no way to tell rendered keystore's
#: `tag` as a sixteen-byte run (26.82).
IS_TAG			= 1 << 6
#: The member's footprint is pinned by `[size = N]` (0039), so `size_max_bits`
#: is that pin rather than an extent the expression could reach. A walker
#: clamps a declared length to it, which is what the four backends do in their
#: accessors; without the flag it cannot tell a pin from an ordinary bound, and
#: clamping to every bound made it disagree with C about `arp`.
PINNED			= 1 << 7

# `image_placement.text_flags` began as a text number's own flags and has
# been the placement's SECOND FLAG BYTE since `peek` took bit 5: `flags` is
# full, and a fact about a member's span has to be carried where a walker
# reads it rather than not at all. The rest of that byte is written inline
# below, this being the one bit a name is worth.

#: A `parameter` (0050): the caller supplies its value and the message does
#: not carry it, so the member occupies no bytes and a walker must not read
#: one at its offset. The row still says `offset_bits` and `size_bits`,
#: those being where the member AFTER it begins and how wide the argument
#: is -- which is exactly why the flag cannot be inferred from the row.
#: Without it a walker reads the next member's first byte and calls it the
#: argument, confidently.
TEXT_PARAMETER		= 1 << 6

#: A `[remaining]` run whose cap the schema WROTE DOWN (0059). The row's
#: `size_max_bits` already holds the bound; this says it was declared
#: rather than computed, which is the whole of what licenses refusing a
#: longer frame. Every bounded struct has a maximum and is read out of a
#: longer buffer quite legitimately, so the number alone cannot be the
#: condition -- the same reason `parameter` above cannot be inferred from
#: the row it sits in.
TEXT_FRAME_CAP		= 1 << 7

#: `image_kind`, matching the enum in std/image.situ. A kind the walker does
#: not know is an error there rather than a guess, which is why the schema
#: declares `default = error`.
KIND = {
	"field": 0, "reserved": 1, "marker": 2, "region": 3,
	"variant": 4, "tlv": 5, "indexed": 6, "opaque": 7,
}

#: The three `Placement.kind` values that ARE a region declaration, as
#: `layout` writes them -- `sealed` and `coded` from one branch, and
#: `authenticated` from the other. None of them is in `KIND`, which is why
#: a region has to be recognised before the table is consulted.
#:
#: This is the kind, never the path. Asking whether a path ENDS with the
#: region's name answers yes for `body.somebody` inside `body`, and that
#: member was written into the image as a region for no reason but its
#: spelling (26.523).
REGION_KINDS = ("sealed", "coded", "authenticated")

ENDIAN = {None: 0, ast.Endian.BIG: 1, ast.Endian.LITTLE: 2, ast.Endian.NATIVE: 3}
BIT_ORDER = {None: 0, ast.BitOrder.MSB_FIRST: 1, ast.BitOrder.LSB_FIRST: 2}


class PackError(Exception):
	"""An expression or placement the image cannot represent yet.

	Raised rather than encoded as a sentinel: a walker that reads a zero
	where a size expression should be computes the wrong length silently,
	and the whole point of the image is that the solving already happened.
	"""


# ---------------------------------------------------------------------------
# The expression bytecode
# ---------------------------------------------------------------------------

#: One byte each, operands little-endian and fixed width. No jumps: section
#: 10 has no control flow, so a program is a straight line and its length is
#: its own bound.
def _token_test(expr: ast.Binary,
		spellings: "dict[str, tuple[str, dict[str, bytes], bool]]"
		) -> "tuple[str, bytes, bool] | None":
	"""`member == set.arm` either way round: the member, the arm's bytes,
	and whether the set folds case (26.1082)."""
	for side, other in ((expr.left, expr.right), (expr.right, expr.left)):
		if isinstance(side, ast.NameRef) and side.name in spellings \
				and isinstance(other, ast.Access) \
				and isinstance(other.base, ast.NameRef):
			set_name, arms, fold = spellings[side.name]
			if other.base.name == set_name and other.name in arms:
				return side.name, arms[other.name], fold
	return None


class Op:
	END		= 0x00
	PUSH		= 0x01		# + i64
	FIELD		= 0x02		# + u32 placement index
	REMAINING	= 0x03
	SIZE		= 0x04		# + u32 placement index
	OFFSET		= 0x05		# + u32 placement index
	COUNT		= 0x06		# + u32 placement index
	# `sum(lens)`: a run's elements added (26.896).
	SUM		= 0x0A		# + u32 placement index
	# `offset(s)` of a `when`'s own struct: where the frame being walked
	# starts in the message (26.1045). Ambient like `REMAINING`, and for
	# the same reason: it is a fact about this walk, not about a placement.
	HERE		= 0x0B
	# A relation's two parameters are usually the same struct, so a
	# placement index alone does not say which message to read it out
	# of. Only relation programs emit this (26.95).
	ARG_FIELD	= 0x07		# + u8 parameter, u32 placement index
	# A field of a *nested* struct: the placement index, plus the byte offset
	# that struct sits at in the frame being walked. `FIELD` alone reads a
	# placement at its offset within its *own* struct, which is right only
	# where the nested struct is at offset 0 -- and silently wrong by the
	# nesting offset everywhere else (26.184). Emitted only where the
	# nesting offset is static; where it is not, the expression is refused
	# and reported in `Coverage.unencodable` rather than encoded wrongly.
	FIELD_IN	= 0x08		# + u32 placement index, i32 byte base
	# A field of a nested struct whose OWN offset is dynamic -- an end
	# record after a run of unknown length, ZIP's -- which `FIELD_IN`
	# cannot carry, its base being a constant: the member holding the
	# struct, then `FIELD_IN`'s two operands. A walker adds the member's
	# offset to the base and reads as `FIELD_IN` does (26.1178).
	FIELD_AT	= 0x1C		# + u32 member, u32 placement, i32 base
	# And where more than one struct on the way is the message's to place: a
	# base, popped, becomes where a member of the struct there sits, and a
	# base becomes the field at it, read as `FIELD_IN` reads (26.1393).
	OFFSET_IN	= 0x1E		# + u32 member
	FIELD_FROM	= 0x1F		# + u32 placement
	# The raw tag of the `tlv` item being measured (9.5). Ambient like
	# `REMAINING`: a selector is arithmetic over the tag and the tag is not
	# a field anything can be addressed by, so there is no index to load it
	# through. Only a selector program carries it.
	TAG		= 0x09
	#: A decoded tag part, by its place in `tag_decode` (+ u8): what a
	#: region whose parts are read on from after the tag compiles its
	#: selector, sizes and identity over, the parts being no function of
	#: the tag there (26.1262). Ambient, as TAG is.
	PART		= 0x1D
	ADD		= 0x10
	SUB		= 0x11
	MUL		= 0x12
	DIV		= 0x13
	MOD		= 0x14
	AND		= 0x15
	OR		= 0x16
	XOR		= 0x17
	SHL		= 0x18
	SHR		= 0x19
	NEG		= 0x1A
	NOT		= 0x1B
	EQ		= 0x20
	NE		= 0x21
	LT		= 0x22
	LE		= 0x23
	GT		= 0x24
	GE		= 0x25
	LAND		= 0x26
	LOR		= 0x27
	MATCHES		= 0x28		# + u32 placement, u32 grammar offset
	# One element of a run, its index popped (26.1895): 0 where the run has
	# no such element or the frame does not hold it whole, which none of the
	# above can say, a read past the frame ending the program. Then the
	# field read, as `FIELD_IN` has it, with the element's start added to
	# the base; `none` for a run of numbers.
	ELEMENT		= 0x29		# + u32 run, u32 field, u32 byte base
	# Which element of a run is being handed its arguments, counted from
	# zero (26.1897): in an argument's program and in no other.
	INDEX		= 0x2A
	# `ELEMENT` of a run a nested struct holds, `h.table[k].len`: its base,
	# popped, then the index, which is this struct's to read (26.1939).
	ELEMENT_IN	= 0x2B		# + u32 run, u32 field, u32 byte base
	# How many elements of a run add up to the number popped (26.1979): the
	# second operand is where the program saying what each adds starts, over
	# the element. One more than the frame holds where it ends first.
	TALLY		= 0x2C		# + u32 run, u32 code
	MIN		= 0x30
	MAX		= 0x31
	ALIGN_UP	= 0x32
	POPCOUNT	= 0x33
	#: One number of a table, its index popped, and 0 where there is none
	#: (26.2038). The numbers follow, each of so many bytes, little-endian.
	LOOKUP		= 0x34		# + u8 bytes each, u16 how many, those
	#: The rest of the program computes as a named value does (26.1056):
	#: modulo 2^64 on the bits, unsigned `/` `%` `>>`, and `/` and `%` by
	#: zero 0 -- the four backends' `traverse.LetSpelling`, not the
	#: section 10 arithmetic a length is computed in (26.1059).
	WRAP		= 0x0C
	#: Whether a token member spells one arm (26.1082): `member == set.arm`
	#: in a named value. The arm's bytes are the operand, so no table is
	#: needed and a `default = pass` set reads like any other; the flags
	#: byte says to fold ASCII case.
	SPELLS		= 0x0D		# + u32 placement, u8 flags, u8 len, bytes
	#: A struct's `let` in a `when` (26.1102), by its row in the lets section:
	#: the walker runs that row's program and holds it to the let's width.
	LET		= 0x0E		# + u32 let row
	# A rule over a run's elements (26.1170): its value, which the walker
	# computes by walking the run and asking the row's body of each.
	RULE		= 0x0F		# + u32 rule row


BINARY = {
	"+": Op.ADD, "-": Op.SUB, "*": Op.MUL, "/": Op.DIV, "%": Op.MOD,
	"&": Op.AND, "|": Op.OR, "^": Op.XOR, "<<": Op.SHL, ">>": Op.SHR,
	"==": Op.EQ, "!=": Op.NE, "<": Op.LT, "<=": Op.LE, ">": Op.GT,
	">=": Op.GE, "&&": Op.LAND, "||": Op.LOR,
}

UNARY = {"-": Op.NEG, "~": Op.NOT, "+": None}

#: `size`, `offset` and `count` take a path; `min`, `max` and `align_up` take
#: values and are ordinary operators with a name.
PATH_CALLS  = {"size": Op.SIZE, "offset": Op.OFFSET, "count": Op.COUNT,
               "sum": Op.SUM}
VALUE_CALLS = {"min": Op.MIN, "max": Op.MAX, "align_up": Op.ALIGN_UP}


def _path_of(expr: ast.Expr) -> str | None:
	"""The dotted path an expression names, or None if it is not one."""
	if isinstance(expr, ast.NameRef):
		return expr.name
	if isinstance(expr, ast.Access):
		base = _path_of(expr.base)
		return None if base is None else f"{base}.{expr.name}"
	if isinstance(expr, ast.Index):
		return _path_of(expr.base)
	return None


#: A path to a placement index, or None where the image does not name it.
#: A path to (placement index, base). The base is the byte offset the
#: field's struct sits at in the frame being walked, and is zero for a
#: field of the struct itself (26.184).
#: With a third, the member at a dynamic offset that holds the struct; with
#: four, each such step on the way, as (bytes ahead of it, member), and the
#: base counts from the last (26.1393).
Found = (tuple[int, int] | tuple[int, int, int]
         | tuple[int, int, tuple[tuple[int, int], ...], int])
Resolver = Callable[[str | None], Found | None]
#: A relation path resolves to the parameter it names and the placement
#: within that parameter's struct.
RelationResolver = Callable[[str], "tuple[int, int] | None"]


class Program:
	"""A growing bytecode buffer, so a caller can emit several and share one."""

	def __init__(self) -> None:
		self.code = bytearray()
		#: Whether the program being written computes modulo 2^64.
		self.wrapping = False
		#: `owner.let` paths to their rows in the lets section, which a
		#: `when` program reads with `LET`. Filled once the lets are packed.
		self.lets: dict[str, int] = {}
		#: The struct whose own names an expression is written in, where that
		#: is not the one it stands in: a run's element.
		self.within = ""
		#: The slot a rule's reads through its element's arm begin at.
		self.inner_from = 0
		self.prior_from = 0
		#: A lifted rule's name -> its row in `image_run_rule`.
		self.rules: dict[str, int] = {}
		#: Each struct with one size, which `size(name)` is (26.1317).
		self.struct_sizes: dict[str, int] = {}
		#: And a placement's, in bytes, where it has one (26.2050).
		self.one_size: "Callable[[int], int | None]" = lambda index: None
		#: Each byte-run enum's arms: `s.kind == chunk_type.ihdr` is the
		#: run spelled against the arm's bytes (26.1471).
		self.fourccs: dict[str, dict[str, bytes]] = {}
		#: A grammar's offset in its section, by name, for `matches(s.f, g)`
		#: in a `when` (26.1493); None where the image carries none.
		self.grammar_at: "Callable[[str], int] | None" = None
		#: Where the program starts that says what each element adds, by the
		#: run that ends at their sum (26.1979).
		self.tallies: dict[int, int] = {}
		#: A member of a run's element by its path there, as the placement
		#: and how far into the element the struct holding it is (26.1895).
		self.element_field: "Callable[[int, str], tuple[int, int] | None]" \
			= lambda run, path: None
		#: The member of a variant's arm, by the variant and what it is
		#: called (26.1896).
		self.arm_row: "Callable[[int, str], int | None]" \
			= lambda variant, member: None

	def character(self, expr: "ast.CharLiteral") -> int:
		"""A character literal, as the number the parser resolved it to.

		Read rather than recomputed, and `expr.py` says why in the same
		words one layer over: resolved at the literal, where the encodings
		that disagreed can be named, and by the time an expression is
		folded there is nothing left to decide.

		This used to re-derive it from a second copy of the encodings,
		looked up as the FIRST `encoding` directive in the schema -- which
		is one file's, and after an `import` not the file the literal was
		written in. Measured: a root declaring `iso8859_1` importing one
		that declares `iso8859_5` compiled `sep == '\xa7'` to 0xA7 in all
		four backends and wrote 0xFD into the image, so the walker compared
		against a different byte from every compiled reader -- a
		disagreement in the input to the tool that exists to find
		disagreements.

		One fact, one place: the compiler and the image cannot part
		company about a character now, because only one of them decides.
		"""
		return expr.code

	def emit(self, op: int, operand: int | None = None,
	         width: str = "<I") -> None:
		self.code.append(op)
		if op in (Op.WRAP, Op.END):
			self.wrapping = op == Op.WRAP
		if operand is not None:
			self.code += _struct.pack(width, operand)

	def number(self, value: int) -> None:
		"""A constant, whose operand is signed. One of 2^63 or more is its
		two's complement where a named value wraps, the same bits (26.1059).
		In a rule, which is exact, that is a negative number -- `s.n <
		0xFFFFFFFFFFFFFFFF` held for no `n` -- so it is computed (26.1490)."""
		if value < 1 << 63:
			self.emit(Op.PUSH, value, "<q")
		elif self.wrapping:
			self.emit(Op.PUSH, value - (1 << 64), "<q")
		else:
			self.emit(Op.PUSH, value >> 1, "<q")
			self.emit(Op.PUSH, 2, "<q")
			self.emit(Op.MUL)
			self.emit(Op.PUSH, value & 1, "<q")
			self.emit(Op.ADD)

	def compile(self, expr: ast.Expr, resolve_path: Resolver,
	            consts: dict[str, int] | None = None,
	            enum_members: dict[str, int] | None = None,
	            spellings: "dict[str, tuple[str, dict[str, bytes], bool]] | None"
	            = None) -> None:
		"""Append a postfix program computing `expr`.

		`resolve_path` maps a dotted path to a placement index, and returns
		None where the path is not one this image names. `consts` maps a
		`const` name to its value: a const is a compile-time constant, so it
		becomes a literal here rather than a load a walker would have to
		resolve against a table it does not carry.

		`enum_members` is the same thing for `kv.alpha`, and it is a SECOND
		table rather than more entries in the first because of where it is
		consulted. `consts` is asked before `resolve_path`, so adding names
		to it can change which value an existing schema reads: `local_name`
		is a dotted path and `hdr.len` may name a nested field and an enum
		member at once. This is asked only where `resolve_path` has already
		failed -- the position that currently raises -- so a name that
		resolves today resolves the same way and only a name that resolved
		to nothing gains a value. The renderers reached the same guarantee
		by filtering their merged table against the field table (26.506);
		here the ORDER gives it, and there is nothing to filter.
		"""
		known: dict[str, int] = consts or {}
		folded: dict[str, int] = enum_members or {}
		spelled = spellings or {}
		if isinstance(expr, ast.Binary) and expr.op in ("==", "!=") \
				and self.fourccs:
			# A byte-run enum's field against a member of its enum, which
			# `wellformed.check_when_fourccs` admits: the token test's op,
			# the run against the arm's bytes, compared whole (26.1471). A
			# walker's stack holds no run, and its byte test is this.
			for side, other in ((expr.left, expr.right),
			                    (expr.right, expr.left)):
				if not isinstance(other, ast.Access) \
						or not isinstance(other.base, ast.NameRef):
					continue
				arms = self.fourccs.get(other.base.name)
				if arms is None or other.name not in arms:
					continue
				path = _path_of(side)
				spot = resolve_path(path) if path else None
				if spot is None:
					raise PackError(f"no placement to spell `{path}` from")
				run = arms[other.name]
				if (len(spot) != 2 or spot[1]) and len(run) <= 8:
					# In a struct that starts elsewhere: as the word it is.
					self.compile(side, resolve_path, known, folded, spelled)
					self.number(int.from_bytes(run, "big"))
					self.emit(Op.EQ if expr.op == "==" else Op.NE)
					return
				if len(spot) != 2 or spot[1]:
					raise PackError(f"no placement to spell `{path}` from")
				self.emit(Op.SPELLS, spot[0])
				self.code.append(0)
				self.code.append(len(run))
				self.code += run
				if expr.op == "!=":
					self.emit(Op.PUSH, 1, "<q")
					self.emit(Op.XOR)
				return
		if isinstance(expr, ast.Binary) and expr.op in ("==", "!=") \
				and spelled:
			pair = _token_test(expr, spelled)
			if pair is not None:
				member, run, fold = pair
				found = resolve_path(member)
				if found is None or found[1] or len(run) > 255:
					raise PackError(f"no placement to spell `{member}` from")
				self.emit(Op.SPELLS, found[0])
				self.code.append(1 if fold else 0)
				self.code.append(len(run))
				self.code += run
				if expr.op == "!=":
					self.emit(Op.PUSH, 1, "<q")
					self.emit(Op.XOR)
				return
		if isinstance(expr, ast.IntLiteral):
			self.number(expr.value)
			return
		if isinstance(expr, ast.CharLiteral):
			# A character is a compile-time constant like any other, and the
			# image carries the NUMBER: by the time a walker reads it the
			# encoding question has been asked and answered, so nothing
			# downstream needs a codec. Which is the same argument the
			# comment above makes for a `const`.
			self.emit(Op.PUSH, expr.code, "<q")
			return
		if isinstance(expr, ast.Remaining):
			self.emit(Op.REMAINING)
			return
		if isinstance(expr, (ast.NameRef, ast.Access, ast.Index)):
			path = _path_of(expr)
			if path is not None and path in known:
				self.number(known[path])
				return
			# A rule body's read of its enclosing struct (26.1487): the
			# walker hands it in as the second argument, by slot.
			outer = re.fullmatch(rf"{traverse.OUTER}(\d+)", path or "")
			if outer is not None:
				self.code.append(Op.ARG_FIELD)
				self.code.append(1)
				self.code += _struct.pack("<I", int(outer.group(1)))
				return
			# And of the element before (26.1571), in the slots after both.
			prior = re.fullmatch(rf"{traverse.PRIOR}(\d+)", path or "")
			if prior is not None:
				self.code.append(Op.ARG_FIELD)
				self.code.append(1)
				self.code += _struct.pack(
					"<I", self.prior_from + int(prior.group(1)))
				return
			# And of the element's own arm (26.1548), in the slots after
			# those: its value, then whether it is there.
			inner = re.fullmatch(rf"({traverse.INNER}|{traverse.THERE})(\d+)",
			                     path or "")
			if inner is not None:
				self.code.append(Op.ARG_FIELD)
				self.code.append(1)
				self.code += _struct.pack(
					"<I", self.inner_from + 2 * int(inner.group(2))
					+ (inner.group(1) == traverse.THERE))
				return
			found = resolve_path(path) if path else None
			if found is None:
				# An enum member, which is a compile-time constant that
				# section 10 admits and `expr._access` has always folded.
				# The packer looked for a placement and there is none:
				# `s.a: no placement for `kv.alpha`` was its own coverage
				# report saying so (26.484, 26.517).
				if path is not None and path in folded:
					self.number(folded[path])
					return
				# A struct's own, or the element's a rule is asked of
				# (26.2027).
				held = next((self.lets[one] for one in (
					path, f"{self.within}.{path}") if one in self.lets), None) \
					if path is not None else None
				if held is not None:
					self.emit(Op.LET, held)
					return
				if path is not None and path in self.rules:
					self.emit(Op.RULE, self.rules[path])
					return
				raise PackError(f"no placement for `{path or expr}`")
			if len(found) == 4:
				self._base_of(found)
				self.emit(Op.FIELD_FROM, found[0])
				return
			if len(found) == 3:
				field, start, holder = found
				self.emit(Op.FIELD_AT, holder)
				self.code += _struct.pack("<Ii", field, start)
				return
			index, base = found
			if base:
				self.emit(Op.FIELD_IN, index)
				self.code += _struct.pack("<i", base)
			else:
				self.emit(Op.FIELD, index)
			return
		if isinstance(expr, ast.Unary):
			self.compile(expr.operand, resolve_path, known, folded, spelled)
			# A logical `!` is a comparison with zero, which every walker
			# already evaluates: `!unique(...)` is how a rule is refused
			# (26.1170), and it was a `when` no image could carry.
			if expr.op == "!":
				self.emit(Op.PUSH, 0, "<q")
				self.emit(Op.EQ)
				return
			op = UNARY.get(expr.op, ...)
			if op is ...:
				raise PackError(f"unary `{expr.op}`")
			if op is not None:		# unary `+` is the identity
				self.emit(op)
			return
		if isinstance(expr, ast.Binary):
			op = BINARY.get(expr.op)
			if op is None:
				raise PackError(f"binary `{expr.op}`")
			self.compile(expr.left, resolve_path, known, folded, spelled)
			self.compile(expr.right, resolve_path, known, folded, spelled)
			self.emit(op)
			return
		if isinstance(expr, ast.Call) and expr.name == traverse.HERE:
			self.emit(Op.HERE)
			return
		if isinstance(expr, ast.Call) and expr.name == ast.EACH:
			self.emit(Op.INDEX)
			return
		if isinstance(expr, ast.Call):
			self._call(expr, resolve_path, known, folded)
			return
		raise PackError(f"{type(expr).__name__} is not in section 10")

	def compile_relation(self, expr: ast.Expr,
	                     resolve_arg: "RelationResolver") -> None:
		"""Append a program for one `must`, over two parameters (26.95).

		Separate from `compile` rather than a flag on it, because the two
		resolve a path differently and share only the operator table. Here a
		path names a parameter and a member of it, so `resolve_arg` answers
		with both and the program says which message each load reads.

		`situc.relation` has already refused everything this cannot emit --
		calls, unknown operators, a bare parameter -- so a node reaching the
		fallthrough is a compiler bug rather than a schema error.
		"""
		if isinstance(expr, ast.IntLiteral):
			self.number(expr.value)
			return
		if isinstance(expr, ast.CharLiteral):
			self.emit(Op.PUSH, expr.code, "<q")
			return
		if isinstance(expr, (ast.NameRef, ast.Access)):
			path = _path_of(expr)
			found = resolve_arg(path) if path else None
			if found is None:
				raise PackError(f"no placement for `{path or expr}`")
			arg, index = found
			self.code.append(Op.ARG_FIELD)
			self.code.append(arg)
			self.code += _struct.pack("<I", index)
			return
		if isinstance(expr, ast.Unary):
			self.compile_relation(expr.operand, resolve_arg)
			op = UNARY.get(expr.op, ...)
			if op is ...:
				raise PackError(f"unary `{expr.op}` in a relation")
			if op is not None:
				self.emit(op)
			return
		if isinstance(expr, ast.Binary):
			op = BINARY.get(expr.op)
			if op is None:
				raise PackError(f"`{expr.op}` in a relation")
			self.compile_relation(expr.left, resolve_arg)
			self.compile_relation(expr.right, resolve_arg)
			self.emit(op)
			return
		raise PackError(f"a relation cannot hold {type(expr).__name__}")

	def _base_of(self, found: Found) -> None:
		"""Leave on the stack where the struct a path ends in starts, in bytes
		from this one's frame."""
		steps = (((0, found[2]),) if len(found) == 3 else
		         found[2] if len(found) == 4 else ())
		self.emit(Op.PUSH, 0 if steps else found[1], "<q")
		for ahead, step in steps:
			if ahead:
				self.emit(Op.PUSH, ahead, "<q")
				self.emit(Op.ADD)
			self.emit(Op.OFFSET_IN, step)
		if steps and found[1]:
			self.emit(Op.PUSH, found[1], "<q")
			self.emit(Op.ADD)

	def _call(self, expr: ast.Call, resolve_path: Resolver,
	          consts: dict[str, int],
	          enum_members: dict[str, int] | None = None) -> None:
		# A run of bytes against a grammar (26.1493): 1 or 0, as the
		# four backends' helpers answer it.
		if expr.name == "matches":
			path = _path_of(expr.args[0]) if len(expr.args) == 2 else None
			named = expr.args[1] if len(expr.args) == 2 else None
			found = resolve_path(path) if path else None
			if found is None or len(found) != 2 or found[1] \
					or not isinstance(named, ast.NameRef) \
					or self.grammar_at is None:
				raise PackError(f"`matches` over `{path}` has no operand form")
			self.code.append(Op.MATCHES)
			self.code += _struct.pack("<II", found[0],
			                          self.grammar_at(named.name))
			return
		if tallies.is_tally(expr):
			found = resolve_path(expr.name[len(tallies.TERM):])
			body  = self.tallies.get(found[0]) if found is not None else None
			if found is None or body is None:
				raise PackError(f"no program for what `{expr.name}` adds up")
			self.compile(expr.args[0], resolve_path, consts, enum_members)
			self.emit(Op.TALLY, found[0])
			self.code += _struct.pack("<I", body)
			return
		if expr.name == ast.ELEMENT:
			target, index_of, below = ast.element_parts(expr)
			name = _path_of(target)
			run  = resolve_path(name) if name else None
			if isinstance(index_of, ast.OnlyOne) and run is not None:
				# A variant's run is named by its arm's member, which says
				# which arm has to be chosen (26.1896).
				member, _, below = below.partition(".")
				at  = self.arm_row(run[0], member)
				run = None if at is None else (at, *run[1:])
			if run is None:
				raise PackError(f"no placement for the run `{name}`")
			held = self.element_field(run[0], below) if below else (NONE, 0)
			if held is None:
				raise PackError(f"no placement for `{name}[].{below}`")
			self.compile(index_of, resolve_path, consts, enum_members)
			if name is not None and "." in name:
				self._base_of(run)
			self.emit(Op.ELEMENT if name is None or "." not in name
			          else Op.ELEMENT_IN, run[0])
			self.code += _struct.pack("<II", *held)
			return
		if expr.name in PATH_CALLS:
			if len(expr.args) != 1:
				raise PackError(f"`{expr.name}` takes one path")
			path  = _path_of(expr.args[0])
			if expr.name == "size" and path in self.struct_sizes:
				# A struct's size, read as the solver and
				# `traverse.size_term` read `size(X)` -- a struct's name
				# first, a member of that name second: a constant (26.1317).
				self.emit(Op.PUSH, self.struct_sizes[path], "<q")
				return
			found = resolve_path(path) if path else None
			if found is not None and any(found[1:]) and expr.name == "size":
				# Of one size in every message, wherever it stands.
				size = self.one_size(found[0])
				if size is not None:
					self.emit(Op.PUSH, size, "<q")
					return
			if found is None or len(found) > 2:
				# `size(end.x)` through a dynamic step has no operand form.
				raise PackError(f"no placement for `{path}` in `{expr.name}`")
			index, base = found
			if base:
				# `SIZE`, `OFFSET` and `COUNT` carry an index and no base, so
				# a nested target has nowhere to put one. Refused rather than
				# encoded at the wrong base, which is 26.184's whole lesson;
				# the caller records it in `Coverage.unencodable`.
				raise PackError(
					f"`{expr.name}({path})` names a field of a nested struct, "
					f"and this opcode carries no base")
			self.emit(PATH_CALLS[expr.name], index)
			return
		if expr.name == ast.LOOKUP:
			values = looked_up(expr)
			each   = next(size for size in (1, 2, 4)
			              if max(values) < 1 << size * 8)
			self.compile(expr.args[0], resolve_path, consts, enum_members)
			self.emit(Op.LOOKUP)
			self.code += _struct.pack("<BH", each, len(values))
			self.code += b"".join(one.to_bytes(each, "little")
			                      for one in values)
			return
		if expr.name == "popcount" and len(expr.args) == 1:
			self.compile(expr.args[0], resolve_path, consts, enum_members)
			self.emit(Op.POPCOUNT)
			return
		if expr.name in VALUE_CALLS:
			if len(expr.args) != 2:
				raise PackError(f"`{expr.name}` takes two values")
			for arg in expr.args:
				self.compile(arg, resolve_path, consts, enum_members)
			self.emit(VALUE_CALLS[expr.name])
			return
		raise PackError(f"`{expr.name}` is not a section 10 builtin")


# ---------------------------------------------------------------------------
# The image
# ---------------------------------------------------------------------------

#: Every construct a placement can carry that a walk needs, and how to see
#: it. One table, read by the encoders below and by the coverage report, so
#: that a family cannot be encoded without being counted or counted without
#: being encoded.
#:
#: The first version of this file reported only expressions, and said
#: "nothing dropped" over an image that carried no delimiter, no variant arm
#: and no index table. That is the vacuous pass this project keeps finding,
#: written into the instrument meant to prevent it: a count is only evidence
#: once you know what it counted.
CONSTRUCTS: tuple[tuple[str, Callable[[Placement], bool]], ...] = (
	("region",     lambda p: bool(p.regions)),
	("delimiter",  lambda p: bool(p.delimiters)),
	("skip",       lambda p: bool(p.skip)),
	("radix",      lambda p: p.radix is not None),
	("variant",    lambda p: bool(p.arm_cases)),
	("codec",      lambda p: p.codec is not None),
	("repeat",     lambda p: p.repeat_while is not None),
	("located",    lambda p: p.located is not None),
	("varint",     lambda p: p.varint is not None),
	("tlv",        lambda p: p.tlv_grammar is not None),
	("indexed",    lambda p: p.index_table is not None),
)

#: Which of those the image actually encodes. Everything not named here is
#: reported as missing rather than passed over, and moving a family into the
#: image means moving its name in here -- which is what makes the report
#: retire itself as the format grows.
ENCODED: frozenset[str] = frozenset({
	"region", "delimiter", "skip", "radix", "variant", "codec",
	"repeat", "located", "varint", "tlv", "indexed",
})


_log = logging.getLogger("situc.pack")


class _Declines(dict[str, str]):
	"""What the image does not carry, by member or `when`, and why: each
	recorded as it is decided, logged where it is written, since a decline
	is the walkers' later "cannot say" and the reason is here."""

	def __setitem__(self, key: str, value: str) -> None:
		if __debug__:
			_log.info("the image does not carry %s: %s; a walker will not "
			          "say about it", key, value)
		super().__setitem__(key, value)


@dataclass
class Coverage:
	"""What the image carries, said positively.

	26.76's lesson, applied here before it can go wrong: a packer that
	silently emits `none` for every construct it could not encode produces an
	image that loads, walks, and is wrong. So the counts are reported and the
	tests assert them rather than asserting that nothing raised.
	"""

	structs: int			= 0
	placements: int			= 0
	expressions: int		= 0
	relations: int			= 0
	messages: int			= 0
	#: path -> why, for every expression that could not be encoded.
	unencodable: dict[str, str]	= field(default_factory=_Declines)
	#: family -> how many placements carry it. Reported whether or not the
	#: image encodes it, so the two numbers can be compared.
	carried: dict[str, int]		= field(default_factory=dict)
	#: family -> how many placements carry it and the image drops it.
	unencoded: dict[str, int]	= field(default_factory=dict)


def _ast_members(
		schema: ast.Schema
		) -> dict[str, ast.Field | ast.Opaque | ast.Reserved | ast.Variant]:
	"""`struct.member` -> the AST field, for the expressions it carries.

	Nested as well as top level. A variant's arm and a region's interior hold
	fields with size expressions of their own, and reading only one level
	deep left them without one: `label.body.text` is `u8 text[rest]`, and
	packing it with no size program made a dnsname label one byte long and
	a walk of them run off the end of the buffer (26.84).
	"""
	found: dict[str, ast.Field | ast.Opaque | ast.Reserved | ast.Variant] = {}

	# A reserved member is named by the compiler rather than by the schema,
	# and `layout.reserved_count` numbers them per *struct* in declaration
	# order -- flattened, so one inside a region is still the struct's Nth.
	# Reconstructing the name is what lets a reserved run be looked up at
	# all: every one of the 24 in this tree is `struct.<reservedN>`, checked
	# rather than assumed.
	def walk(prefix: str, members: Sequence[object], owner: str,
			counter: list[int]) -> None:
		for member in members:
			name = getattr(member, "name", None)
			path = f"{prefix}.{name}" if name else prefix
			# `default: opaque rest[nlmsg_len - 16]` is an `Opaque`, not a
			# `Field`, and carries its size expression directly rather than
			# through an array. Recording only fields left netlink's default
			# arm with no size program, so a message whose type names no arm
			# measured the variant as zero and put the attributes on top of
			# the body -- one attribute where C, placing them past a
			# 900-megabyte `rest`, counted none.
			# A reserved run is named by the compiler rather than by the
			# schema -- `<reserved0>`, `<reserved1>` -- and carries its
			# length the same way a field does. Missing it left cpio's
			# padding measuring zero, so the two runs it pads with were
			# never checked for being zero and `cpio_entry` said OK where
			# every backend said CONSTRAINT.
			if isinstance(member, ast.Reserved):
				path = f"{owner}.<reserved{counter[0]}>"
				counter[0] += 1
			if isinstance(member, (ast.Field, ast.Opaque, ast.Reserved)) \
					or (isinstance(member, ast.Variant)
					    and member.size is not None):
				found[path] = member
			# A variant holds its arms; a region and a positional block hold
			# their members. Both are reached by the same walk rather than
			# by naming every construct that can contain a field.
			for arm in getattr(member, "arms", ()):
				held = getattr(arm, "member", None)
				if held is not None:
					walk(path, (held,), owner, counter)

			# An `authenticated` region does not extend the path, because
			# `layout.place_authenticated` does not either: its members sit
			# at the offsets they would have had without it and keep the
			# enclosing struct's namespace, which is why 5.3 addresses
			# `Packet.hdr.seq` and not `Packet.authenticated.hdr.seq`. A
			# `coded` or `sealed` region *is* a namespace and does extend it.
			#
			# Extending it here recorded `u.s.payload` for a placement whose
			# path is `u.payload`, so the lookup below missed and the member
			# got no size program. A counted run with no program measures
			# zero, so a walk of `u8 payload[length - 8]` inside a covered
			# region reported a malformed message as valid where every
			# backend answered BOUNDS -- the walker's worst failure shape,
			# and invisible until a covered region held a member whose
			# bounds C would reject.
			inner = prefix if isinstance(member, ast.Authenticated) else path
			walk(inner, getattr(member, "members", ()), owner, counter)


	for decl in schema.decls:
		if isinstance(decl, ast.StructDecl):
			walk(decl.name, decl.members, decl.name, [0])
	return found


def _kind_of(placement: Placement) -> int:
	"""Which `image_kind` a placement is.

	`Placement.kind` distinguishes field, reserved and marker; the region
	shapes are told apart by what the placement carries, the same way
	`traverse.classify` tells them apart for a backend.
	"""
	if placement.index_table is not None:
		return KIND["indexed"]
	if placement.tlv_grammar is not None or placement.tlv_unknown is not None:
		return KIND["tlv"]
	if placement.arm_cases:
		return KIND["variant"]
	if placement.kind in REGION_KINDS:
		return KIND["region"]
	return KIND.get(placement.kind, KIND["field"])


def _region_scope(placement: Placement) -> str:
	"""The path prefix under which one region's members live.

	Not the same as the region's own path, and the difference is the
	whole of why this is a function. A `sealed` or `coded` region opens a
	namespace, so its members are `<region>.<member>` and its scope is
	its own path. An `authenticated` region opens none -- its members
	"accumulate into the enclosing struct ... and keep the struct's
	namespace" -- so `a.body` governs `a.x`, and its scope is its owner.

	One relation over two shapes, which is what lets the search below ask
	a single question. Asking `regions[-1]` instead does not work: a
	`coded` region stamps neither itself nor its interior with its name,
	so inside `sealed body { coded inner(...) { ... } }` every member
	says `body` and nothing says `inner`.
	"""
	if placement.kind == "authenticated":
		return placement.path.rpartition(".")[0]
	return placement.path


def _region_owners(rows: list[tuple[str, Placement]]) -> dict[int, int]:
	"""For each placement inside a region, the row that IS that region.

	A region encloses a member when the member is that region or sits
	under its scope. Among the regions that do, the innermost wins, and
	it is found on two keys in order:

	  * the LONGEST scope, which settles every nesting that opens a
	    namespace -- `nest.body.inner` beats `nest.body` for
	    `nest.body.inner.deep`, because the inner region's scope is a
	    longer prefix of it;
	  * then the LATEST name in the member's own `regions`, which is
	    stamped outermost-first. This settles the nestings the first key
	    cannot see, and they are exactly the ones an `authenticated`
	    region takes part in: two of them nested share one scope, and so
	    do a sealed region and an authenticated region inside it.

	Neither key alone is the answer, and the two wrong answers are this
	function's own history. 26.523 was the NAME alone: `next()` over
	every row in the image for one whose path ended with `regions[-1]`
	found the first such row anywhere, so two structs each declaring
	`sealed body` collapsed into one -- `one`'s gate was reported as
	protecting `two`'s secret bytes while `two`'s protected nothing,
	which is the worst direction this table can be wrong in, since 14.3
	hands a region's interior out on its tag. 26.524 was CONTAINMENT
	alone -- correct for the two kinds that open a namespace, and unable
	to reach an authenticated region at all, whose members are not under
	its path.
	"""
	regions = [(i, _region_scope(held), held.path)
	           for i, (_, held) in enumerate(rows)
	           if held.kind in REGION_KINDS]
	owners: dict[int, int] = {}
	for at, (_, placement) in enumerate(rows):
		if not placement.regions:
			continue
		best, best_key = -1, (0, -2)
		for i, scope, path in regions:
			if placement.path != path \
					and not placement.path.startswith(scope + "."):
				continue
			name = path.rpartition(".")[2]
			key  = (len(scope),
			        placement.regions.index(name)
			        if name in placement.regions else -1)
			if best < 0 or key > best_key:
				best, best_key = i, key
		if best >= 0:
			owners[at] = best
	return owners


def _u32(value: int | None) -> int:
	return NONE if value is None else min(value, NONE - 1)


#: The largest prefix size the tag row's flag word can carry (bits 8-31).
PREFIX_SIZE_MAX = (1 << 24) - 1


def _prefix_size_bits(resolved: ResolvedSchema, placement: Placement) -> int:
	"""Bit 2 and the size in bits 8-31, for a fixed-size `prefix(...)`.

	Zero for no prefix and for one whose struct has no constant size, which
	a reader then declines to sum (26.1066): the backends check a handed
	prefix's length only where the size is fixed, and a walker that summed
	whatever it was handed would answer where they have nothing to hold
	the length to."""
	held = resolved.structs.get(placement.tag_prefix or "")
	if held is None or not held.layout.is_fixed_size:
		return 0
	size = held.layout.size_bytes
	if size is None or size > PREFIX_SIZE_MAX:
		return 0
	return 4 | size << 8


class _Pool:
	"""The image's one string pool, in the order the strings were needed.

	The core comes first: codec and varint encoding names, and a relation's,
	because a walker cannot dispatch a transform it cannot identify. The
	tail's names -- struct and placement paths, wanted only to print --
	intern into the same pool under `--metadata`, after the core has, so the
	core's offsets are the same either way.

	One pool rather than two because the image has one `strings = 4` section
	and a walker keeps the last entry under a tag: a second pool did not sit
	beside this one, it replaced it.
	"""

	def __init__(self) -> None:
		self.data: bytearray = bytearray()
		self._at: dict[str, int] = {}

	def intern(self, text: str) -> int:
		if text not in self._at:
			self._at[text] = len(self.data)
			self.data.extend(text.encode("ascii", "replace") + b"\0")
		return self._at[text]


def _arm_fields(arm: object) -> tuple[int, str | None, int]:
	"""One variant arm as (case value, selected path, kind bits).

	`default:` carries no value, and `default: error` selects nothing. Both
	are bits rather than sentinels so a walker never has to know which
	integer means "no case".
	"""
	value    = getattr(arm, "value", None)
	selected = getattr(arm, "path", None) or getattr(arm, "member", None)
	kind     = 0
	if value is None:
		kind |= 1				# the default arm
	# `default: error` -- and NOT `default: opaque`, which selects no member
	# either and takes whatever is left. Both carried the bit, so the C walk
	# refused a discriminant the opaque arm exists to take (26.1100).
	if selected is None and not getattr(arm, "opaque", False):
		kind |= 2				# `default: error`
	return (int(value) if value is not None else 0,
	        selected if isinstance(selected, str) else None, kind)


def _value_rules(grammar: TlvGrammar) -> tuple[ValueRule, ...]:
	"""A region's value rules, the simple form's one length as its default
	rule: `length_type = u8` is `value_size = prefixed(u8)` for every tag."""
	if not grammar.rules and grammar.length_type is not None:
		return (ValueRule(label=None, kind="prefixed",
		                  length_type=grammar.length_type),)
	return grammar.rules


def _policy(name: str | None) -> int:
	"""A tlv policy as a small integer, 0 meaning unstated."""
	return {None: 0, "error": 1, "skip": 2, "keep": 3,
	        "first": 4, "last": 5}.get(name, 0)


#: `image_tlv_rule.rule_kind`: section 9.5's five ways for a value to say
#: where it ends, the last of them by refusing.
TLV_RULE_KIND = {"fixed": 0, "prefixed": 1, "self_delimiting": 2, "error": 3,
                 "computed": 4}


#: `tag_flags` and `len_flags` bit 0: the number is a FIXED-WIDTH scalar of
#: `bytes` bytes rather than a varint, read in the order bit 1 gives.
#:
#: Added because the fallback was silent in both directions (26.664): a
#: name that is not a declared varint got `(10, 7, 0)` here, so the walkers
#: read a `u8` tag as a ten-byte leb128 and a tag byte at or above 0x80
#: consumed the one after it. `prefixed(u8)` had it too.
TLV_FIXED_WIDTH = 1
#: Bit 1: most significant byte first.
TLV_BIG = 2
#: Bit 2: the reading host's order. An image is one file for every host, so
#: the packer cannot settle `native` by choosing bit 1 (26.863).
TLV_NATIVE = 4
#: Bit 3: the message's own endian marker decides (26.864).
TLV_MARKER = 8
#: Bit 4: the varint is `minimal`, one spelling to a number (26.1572).
TLV_MINIMAL = 16


def _varint_params(decl: "ast.VarintDecl | None") -> tuple[int, int, int]:
	"""A varint's decoder parameters: max bytes, terminal bits, flags.

	Carried into the `tlv` records by value. The varint TABLE is keyed by
	placement and a `tlv` region's tag varint belongs to no placement, so
	the index field beside them is `none` in every image this tree writes
	-- three bytes of parameters against an indirection that resolves to
	nothing.
	"""
	if decl is None:
		return 10, 7, 0
	big = decl.encoding is not ast.VarintEncoding.LEB128
	return (min(decl.max_bytes, 255), min(decl.terminal_bits, 255),
	        (2 if big else 0) | (TLV_MINIMAL if decl.minimal else 0))


def _tlv_tag_name(placement: "Placement") -> str | None:
	"""What the region said its tag is read as.

	The placement records a varint's NAME and a scalar's WIDTH, so the
	scalar's own spelling has to come back from the width -- which is
	enough, because every scalar of a width reads the same way.
	"""
	if placement.tlv_tag_bits is None:
		return placement.tlv_tag_varint
	return f"u{placement.tlv_tag_bits}"


def _number_params(decl: "ast.VarintDecl | None", name: str | None,
		endian: "ast.Endian | None",
		governed: bool = False) -> tuple[int, int, int]:
	"""The parameters for a tag or a length: a varint's, or a scalar's.

	A declared varint goes to `_varint_params`. Anything else that NAMES a
	scalar is a fixed-width read of that many bytes, flagged so the walkers
	do not take it for a varint -- which is what they did, for every `u8`
	tag and every `prefixed(u8)` length in the tree.
	"""
	if decl is not None:
		return _varint_params(decl)

	scalar = lookup(name) if name else None
	if scalar is None:
		return _varint_params(None)

	if governed:
		order = TLV_MARKER
	elif endian is ast.Endian.NATIVE:
		order = TLV_NATIVE
	else:
		order = 0 if endian is ast.Endian.LITTLE else TLV_BIG
	return (scalar.bits + 7) // BITS_PER_BYTE, 0, TLV_FIXED_WIDTH | order


def _compile_over_tag(program: "Program", expr: ast.Expr,
		consts: dict[str, int],
		parts: dict[str, ast.Expr] | None = None,
		slots: dict[str, int] | None = None, bounded: bool = False) -> None:
	"""Compile a `tlv` selector or value size over `tag` (9.5).

	`Program.compile` resolves a bare name through a path resolver, and a
	selector's `tag` is not a path -- it is the item being measured. So the
	name is rewritten to `Op.TAG` here and everything else is the ordinary
	compiler, which is what keeps the arithmetic one implementation.

	`parts` names the tag's decoded parts, which a computed value size
	reads. Each is itself an expression over `tag` and nothing else --
	`wellformed` holds them to that -- so a part compiles by compiling what
	it was declared as, and the image needs no part slots and no new
	opcode. `length + 13` becomes `(tag & 0x0F) + 13`, which this compiler
	already knew how to emit.

	`bounded` holds each part and slot read to 14.2b's largest leaf, as the
	backends hold a carried value's, so that no sum of them wraps.
	"""
	def held() -> None:
		"""The leaf just compiled, held to what a leaf may be."""
		if bounded:
			program.emit(Op.PUSH, 0x7FFFFFFF, "<q")
			program.emit(Op.MIN)

	if isinstance(expr, ast.NameRef) and expr.name == "tag":
		program.emit(Op.TAG)
		return
	# A part by its slot where the region reads parts on from after the tag
	# (26.1262): its value is then not its expression over the tag.
	if slots is not None and isinstance(expr, ast.NameRef) \
			and expr.name in slots:
		program.emit(Op.PART, slots[expr.name], "<B")
		held()
		return
	if parts is not None and isinstance(expr, ast.NameRef) \
			and expr.name in parts:
		_compile_over_tag(program, parts[expr.name], consts, parts, slots)
		held()
		return
	if isinstance(expr, ast.Binary):
		op = BINARY.get(expr.op)
		if op is None:
			raise PackError(f"binary `{expr.op}` in a tlv selector")
		_compile_over_tag(program, expr.left, consts, parts, slots,
		                  bounded)
		_compile_over_tag(program, expr.right, consts, parts, slots,
		                  bounded)
		program.emit(op)
		return
	if isinstance(expr, ast.Unary):
		_compile_over_tag(program, expr.operand, consts, parts, slots,
		                  bounded)
		found = UNARY.get(expr.op, ...)
		if found is ...:
			raise PackError(f"unary `{expr.op}` in a tlv selector")
		if found is not None:
			program.emit(found)
		return
	# Anything left is tag-free -- a literal, a `const` -- so the ordinary
	# compiler takes it, with a resolver that refuses every path: a selector
	# reading a FIELD would be reading one of a message it is inside.
	program.compile(expr, lambda path: None, consts)


def _index_base(placement: Placement) -> int:
	"""Where an `indexed` region's offsets are measured from (decision 0024)."""
	table = placement.index_table
	base  = getattr(table, "base", None)
	return {"region": 0, "message": 1}.get(str(base), 2)


def _measurable(resolved: ResolvedSchema, struct: ResolvedStruct) -> bool:
	"""Whether a sub-view over one instance of `struct` exists.

	The same question `situ_packet_body_connect_view` answers. Recorded in
	the image rather than re-derived by each reader, because a walker
	deciding this for itself would be deciding it differently -- which is
	what made every `publish` packet BOUNDS where C said OK.
	"""
	return struct.layout.is_fixed_size \
		or traverse.has_computable_extent(resolved.structs, struct)


def _encoding_arms(resolved: ResolvedSchema, struct: ResolvedStruct,
		source: str | None) -> tuple[int, ...] | None:
	"""The encoding each arm of `source`'s token set names, in order.

	A token set is the mapping (0058): its arms are text keywords with names,
	and the arm names ARE the encodings, so nothing else declares the
	correspondence. `check_encoding_from` has already refused a set whose arms
	do not all name an encoding situ validates -- this returns None rather
	than trusting that, because the packer's job is to disown a check it
	cannot write rather than to write a wrong one.
	"""
	if source is None:
		return None
	holder = next((one for one in struct.entries
	               if one.placement.path.split(".")[-1] == source), None)
	if holder is None:
		return None
	arms = resolved.layout.env.token_sets.get(holder.placement.type_name or "")
	if not arms:
		return None
	codes = tuple(ENCODING_CODE.get(arm) for arm in arms)
	if any(code is None for code in codes):
		return None
	return tuple(code for code in codes if code is not None)


def _assemble(sections: list[tuple[int, bytes, int]], metadata: bool) -> bytes:
	"""Header, directory, then the section bodies in directory order.

	Two passes: the directory's size is known from the section count, so the
	bodies' offsets are known before anything is written. Nothing is patched
	afterwards except the total length, which cannot be known earlier.
	"""
	live = [(kind, blob, stride) for kind, blob, stride in sections]

	# One entry per tag. `std/image.situ` declares each `image_section_tag`
	# once, and every walker reads the directory into a table keyed by kind
	# -- `found[kind] = ...` in walker/image.py, a field per tag in
	# walker/c/situ_walk.c. A second entry under a tag therefore does not add
	# to the first, it silently replaces it, and the section that was written
	# first is unreachable. That is how the metadata string pool came to
	# shadow the core one, so the invariant is checked here rather than left
	# to whoever notices the wrong string.
	seen: set[int] = set()
	for kind, _blob, _stride in live:
		if kind in seen:
			raise PackError(
				f"two sections carry tag {kind}; a walker keeps the last "
				f"and the first is unreachable")
		seen.add(kind)

	body_at = HEADER_BYTES + len(live) * SECTION_BYTES

	directory, bodies, at = bytearray(), bytearray(), body_at
	for kind, blob, stride in live:
		count = len(blob) // stride if stride else 0
		flagged    = kind | (SECTION_ANCILLARY if kind in ANCILLARY_SECTIONS
		                     else 0)
		directory += _struct.pack("<IIII", flagged, at, count, stride)
		bodies    += blob
		at        += len(blob)

	out = bytearray()
	out += MAGIC
	out += _struct.pack("<HH", FORMAT_VERSION, FLAG_METADATA if metadata else 0)
	out += _struct.pack("<I", body_at + len(bodies))
	out += _struct.pack("<II", len(live), HEADER_BYTES)
	assert len(out) == HEADER_BYTES, len(out)
	out += directory
	out += bodies
	return bytes(out)


#: What a reader needs to compute a derived checksum, and nothing about how.
#:
#: `kernel_math` is the one derivation every backend already shares, so the
#: table is computed here rather than carried from a schema or re-derived by
#: a reader: a second implementation of a polynomial is a second answer to
#: what a message's checksum is, and the walker is meant to be an
#: independent reader of situ's own description rather than of its
#: arithmetic (26.579).
KERNEL_NONE, KERNEL_POLYNOMIAL, KERNEL_ONES_COMPLEMENT = 0, 1, 2
KERNEL_BYTE_SUM = 3
KERNEL_FLETCHER = 4


def _kernel_row(schema: "ast.Schema", named: str,
		tables: list[list[int]]) -> bytes:
	"""`(family, width, start, xorout, shift, table_at)` for one codec.

	`table_at` indexes the kernel-table section, which holds 256 `u32`
	entries per polynomial codec. A family with no table -- the ones'
	complement sum -- carries `NONE` there and the reader loops without one.

	Everything else answers `KERNEL_NONE`: an `extern` codec is somebody's
	C function and a kernel this does not know is not one to guess at. A
	reader seeing `KERNEL_NONE` is told situ cannot compute that checksum,
	which is the honest half `situ-edit` was already saying -- it was just
	saying it about every tag.
	"""
	from situc.codegen.kernel_math import (crc_init, crc_shift, crc_start, crc_table,
	                                       crc_width, number)

	decl = next((one for one in schema.codecs() if one.name == named), None)
	kernel = getattr(decl, "kernel", None) if decl is not None else None
	if decl is None or kernel is None:
		return _struct.pack("<IIIII", KERNEL_NONE, 0, 0, 0, _u32(None)) \
			+ _struct.pack("<ii", 0, 0)

	family = kernel.family.name
	if family == "POLYNOMIAL":
		width = crc_width(decl)
		poly = number(decl, "poly")
		if width is None or not poly:
			return _struct.pack(
				"<IIIII", KERNEL_NONE, 0, 0, 0, _u32(None)) \
				+ _struct.pack("<ii", 0, 0)
		reflect = bool(kernel.flag("reflect"))
		table = crc_table(width, poly, reflect)
		at = len(tables)
		tables.append(table)
		return _struct.pack(
			"<IIIII", KERNEL_POLYNOMIAL, width,
			crc_start(crc_init(decl), width, reflect),
			number(decl, "xorout"), at) \
			+ _struct.pack("<ii", crc_shift(width, reflect),
			               1 if reflect else 0)
	if family == "ONES_COMPLEMENT":
		# The two flags the generated kernels read, in the two fields this
		# family has no other use for (26.754). `xorout` is the final XOR,
		# which for a 16-bit sum is exactly what `complement` does; the
		# last word is `zero_means_none`. Both were dropped, and the
		# walker complemented every sum -- wrong for `edges.summing`, which
		# is uncomplemented, and silent about UDP's zero.
		width = crc_width(decl) or 16
		kernel = decl.kernel
		assert kernel is not None
		xorout = (1 << width) - 1 if kernel.flag("complement") else 0
		return _struct.pack("<IIIII", KERNEL_ONES_COMPLEMENT, width,
		                    0, xorout, _u32(None)) \
			+ _struct.pack("<ii", 0,
			               1 if kernel.flag("zero_means_none") else 0)
	if family == "BYTE_SUM":
		# `negate` in the word `zero_means_none` has in the row above.
		kernel = decl.kernel
		assert kernel is not None
		return _struct.pack("<IIIII", KERNEL_BYTE_SUM, number(decl, "width"),
		                    0, 0, _u32(None)) \
			+ _struct.pack("<ii", 0, 1 if kernel.flag("negate") else 0)
	if family == "FLETCHER":
		# What the first sum starts at, and the modulus in `xorout`.
		return _struct.pack("<IIIII", KERNEL_FLETCHER, number(decl, "width"),
		                    number(decl, "init"), number(decl, "modulus"),
		                    _u32(None)) + _struct.pack("<ii", 0, 0)
	return _struct.pack("<IIIII", KERNEL_NONE, 0, 0, 0, _u32(None)) \
		+ _struct.pack("<ii", 0, 0)


def _unlifted(expr: ast.Expr, calls: dict[str, ast.Expr]) -> ast.Expr:
	"""`expr` with each lifted name in `calls` put back as its call."""
	if not calls:
		return expr
	if isinstance(expr, ast.NameRef) and expr.name in calls:
		return calls[expr.name]
	if isinstance(expr, ast.Binary):
		return dc_replace(expr, left = _unlifted(expr.left, calls),
		                           right = _unlifted(expr.right, calls))
	if isinstance(expr, ast.Unary):
		return dc_replace(expr,
		                           operand = _unlifted(expr.operand, calls))
	return expr


def _measured(expr: ast.Expr, struct: ResolvedStruct,
		resolved: ResolvedSchema) -> ast.Expr:
	"""`expr` with `size(s)` of its own struct spelled as its parts (26.981).

	The struct has no placement for `SIZE` to carry, and its members do: a
	constant and each variable member's `size`, as every backend renders it,
	so the image needs no opcode for it.
	"""
	if isinstance(expr, ast.Call):
		# `offset(s)`: where this frame starts, which the walker holds as it
		# holds `remaining` (26.1045).
		if expr.name == "offset" and len(expr.args) == 1 \
				and isinstance(expr.args[0], ast.NameRef) \
				and expr.args[0].name == struct.name:
			return ast.Call(expr.span, traverse.HERE, ())
		asked = _path_of(expr.args[0]) \
			if expr.name == "size" and len(expr.args) == 1 else None
		found = None if asked is None else resolved.find(
			f"{struct.name}.{asked.removeprefix(struct.name + '.')}")
		region = None if found is None or asked == struct.name \
			or found.placement.kind != "authenticated" \
			or found.placement.is_fixed_size else found.placement
		if asked == struct.name or region is not None:
			held = traverse.measured_extent(resolved.structs, struct) \
				if region is None else traverse.region_extent_parts(
					resolved.structs, struct, region)
			if held is None:
				raise PackError(f"`size({asked})` cannot be measured")
			constant, variable = held
			whole: ast.Expr = ast.IntLiteral(expr.span, constant, str(constant))
			for one in variable:
				member = one.path.removeprefix(struct.name + ".")
				whole = ast.Binary(expr.span, "+", whole, ast.Call(
					expr.span, "size", (ast.Access(
						expr.span, ast.NameRef(expr.span, struct.name),
						member),)))
			return whole
		return dc_replace(expr, args=tuple(_measured(arg, struct, resolved)
		                                   for arg in expr.args))
	if isinstance(expr, ast.Binary):
		return dc_replace(expr, left=_measured(expr.left, struct, resolved),
		                  right=_measured(expr.right, struct, resolved))
	if isinstance(expr, ast.Unary):
		return dc_replace(expr, operand=_measured(expr.operand, struct,
		                                          resolved))
	return expr


def _radix(placement: Placement) -> int:
	"""A number's radix as a row holds it, in one byte. 1 is a `number`'s
	base 256, high byte first, and 17 the same low byte first (26.1983):
	no digits have either, so a reader from before them refuses the image's
	member and does not read it wrong."""
	radix = placement.radix or 0
	return {ast.BYTES: 1, ast.BYTES_LOW: 17}.get(radix, radix)


def _spelled(placement: Placement) -> int:
	"""A text number's spelling row (26.1166): its radix, and above the low
	byte the rules `digits_spelled` takes -- none for `[minimal]`'s, so an
	image packed before the rules came apart reads the same."""
	check = traverse.spelling_check(placement)
	assert placement.radix is not None and check is not None
	return _radix(placement) if check[1] is None \
		else _radix(placement) | (check[1] << 8)


def pack(schema: ast.Schema, resolved: ResolvedSchema,
         metadata: bool = False) -> tuple[bytes, Coverage]:
	"""Emit the image for one resolved schema.

	Returns the bytes and what went into them. The coverage is returned
	rather than logged because a caller that cannot say how much of the
	schema it encoded has not checked anything.
	"""
	coverage = Coverage()
	members  = _ast_members(schema)
	# 0055's arms, keyed by the set's name. Only where unknown spellings are
	# an error: `pass` says the protocol has an extension point, and a walker
	# that refused one would disagree with all four backends about a message
	# they accept.
	tokens   = {decl.name: decl for decl in schema.token_sets()
	            if decl.effective_default is ast.EnumDefault.ERROR}

	# A stable index for every placement, and for every struct. Declaration
	# order, so that two runs over one schema produce one image -- the
	# property `situc wire --check` and a committed image both rest on.
	order:  list[tuple[str, ResolvedStruct]] = list(resolved.structs.items())
	struct_index = {name: i for i, (name, _) in enumerate(order)}

	rows: list[tuple[str, Placement]] = []
	spans: list[tuple[int, int]] = []
	for name, rstruct in order:
		first = len(rows)
		for entry in traverse.own_entries(rstruct):
			rows.append((name, entry.placement))
		spans.append((first, len(rows) - first))

	# A variant's arms name members that are *not* the struct's own entries --
	# `label.body.text` sits under the variant, not beside it -- so they have
	# no index until they are put in the table. They go after every struct's
	# own members and are not counted in any struct's span, so a walker
	# iterating members sees exactly what it did before and an arm record has
	# something to point at. Found by rendering arms: the table simply did
	# not contain them (26.82).
	own_count = len(rows)
	for name, rstruct in order:
		for entry in rstruct.entries:
			placement = entry.placement
			if any(placement.path == held.path for _, held in rows):
				continue
			wanted = any(arm.member == placement.path
			             for _, other in rows for arm in other.arm_cases)
			# A sealed region's interior is nested under the region for the
			# same reason an arm's member is nested under the variant, and
			# needs the same treatment: the gate exists to hand out those
			# members, so an image that cannot name them describes a gate
			# with nothing behind it.
			wanted = wanted or placement.sealed_by is not None
			# A *coded* region's interior needs it for a different reason.
			# Nothing hands those members out -- they are the transform's
			# input, not bytes on the wire -- but the region's extent is
			# their extent through the expansion, and a size expression can
			# only name a member the table contains. Without them the region
			# measured zero and everything after it was placed on top of it.
			wanted = wanted or any(
				placement.path.startswith(held.path + ".")
				and held.codec is not None
				for _, held in rows)
			# An `authenticated` region is deliberately NOT a member --
			# it names bytes its members already own and consumes none
			# itself, so a walk that counted it would place everything
			# after it one region too far along, which is why
			# `traverse.NOT_A_MEMBER` holds it. That is right for a walk
			# and wrong for this table: its members still say they are
			# inside `body`, and without a row for the region there is
			# nothing for them to point AT.
			#
			# So it comes in here, where an arm's member and a sealed
			# interior come in -- after every struct's span, counted in
			# nobody's `placement_count`. A walker iterating members sees
			# exactly what it did before, and `region_owner` gains the
			# one row it was missing. Before this, such a member pointed
			# at nothing wherever no other region in the image shared
			# the name, and at that other region where one did -- which
			# in `edges.situ` was a sealed region in another struct
			# (26.523, 26.525).
			wanted = wanted or placement.kind == "authenticated"
			# A discriminant inside a nested struct, as the owner's own
			# flattened placement: its offset is the owner's, so the arms
			# table -- an index and no base -- can name it (26.1097).
			# Where the message places that struct the offset is the
			# struct's and not the owner's, so a program reads it (26.1393).
			wanted = wanted or (placement.offset_bits is not None
			                    and not traverse.measured_from_a_moving_base(
			                        placement) and any(
				owner == name and other.kind == "variant"
				and other.discriminant
				and f"{name}.{other.discriminant}" == placement.path
				for owner, other in rows))
			if wanted:
				rows.append((name, placement))

	placement_index = {p.path: i for i, (_, p) in enumerate(rows)}

	# `member.field` inside a struct means the `field` of whatever struct
	# `member` is typed as -- `image.structs[header.struct_count]` reaches
	# `image_header.struct_count`. Walking the type chain is how a walker
	# will do it too; matching the text against placement paths is not, and
	# that was the first version, which resolved nothing for ten schemas.
	#
	# The struct's own members come first in `rows` and are what a name means:
	# a region of a struct it holds, brought in behind them, took the name of
	# a field here that shared it (26.1859).
	own_of: dict[str, dict[str, Placement]] = {name: {} for name, _ in order}
	for owner_name, named_row in rows:
		if owner_name in own_of:
			own_of[owner_name].setdefault(
				named_row.path.split(".")[-1], named_row)

	def resolve_in(owner: str, parts: list[str]) -> tuple[int, int] | None:
		"""The placement a dotted path names, and the byte offset of the
		struct it lives in relative to `owner`.

		The second half used to be computed and thrown away. A placement's
		own offset is within its own struct, so `hdr.length` resolved to
		`header.length` at offset 2 and the walker read offset 2 of the
		*frame* -- correct only because `packet.hdr` might have been at 0,
		and wrong by 4 because it is not (26.184).
		"""
		here = own_of.get(owner, {}).get(parts[0])
		if here is None:
			return None
		if len(parts) == 1:
			index = placement_index.get(here.path)
			return None if index is None else (index, 0)

		# Stepping into a nested struct: its offset joins the base. A
		# dynamic one cannot, and saying so is what keeps a wrong program
		# from being written -- the caller records it as unencodable.
		if here.offset_bits is None or here.offset_bits % BITS_PER_BYTE:
			return None
		deeper = resolve_in(here.type_name, parts[1:])
		if deeper is None:
			return None
		index, base = deeper
		# A member found by those in front of it, inside a struct: summed
		# over this struct where nothing rebases the read, which at a base
		# of zero nothing did (26.920, 26.1393). `resolve_through` has it.
		if rows[index][1].offset_bits is None:
			return None
		return index, base + here.offset_bits // BITS_PER_BYTE

	def resolve_through(owner: str, parts: list[str]) -> Found | None:
		"""A field of a nested struct the message places, on the way to it or
		inside it: `FIELD_AT`'s operands where one member at a dynamic offset
		holds it (26.1178), and otherwise each such step in turn, for
		`OFFSET_IN` and `FIELD_FROM` (26.1393).

		A plain nested struct only: a run, an arm or a located member has no
		one place to read from. One handed arguments is read where it is this
		struct's own member, whose arguments a walker finds by where it sits
		(26.1874), and not where a struct between hands them -- but for what
		stands at a fixed place in it, which no argument moves (26.2035).
		"""
		steps: list[tuple[int, int]] = []
		ahead = 0
		first = own_of.get(owner, {}).get(parts[0])
		for part, below in zip(parts, parts[1:]):
			here = own_of.get(owner, {}).get(part)
			inner = own_of.get(here.type_name or "", {}).get(below) \
				if here is not None else None
			if here is None or here.type_name not in own_of \
					or here.array_count is not None or here.sized_by \
					or here.size_expr is not None or here.repeat_while \
					or here.delimiters or here.located is not None \
					or (here.arguments and len(parts) > 2 and (
						inner is None or inner.offset_bits is None
						or inner.located is not None)) \
					or here.since is not None:
				return None
			if here.offset_bits is None:
				steps.append((ahead, placement_index[here.path]))
				ahead = 0
			elif here.offset_bits % BITS_PER_BYTE:
				return None
			else:
				ahead += here.offset_bits // BITS_PER_BYTE
			owner = here.type_name
		held  = own_of.get(owner, {}).get(parts[-1])
		index = placement_index.get(held.path) if held is not None else None
		if index is None:
			return None
		if not steps and (ahead or rows[index][1].offset_bits is not None):
			return index, ahead
		if len(steps) == 1 and first is not None and first.offset_bits is None:
			return index, ahead, steps[0][1]		# this struct's own member
		return index, ahead, tuple(steps), 0

	def resolve_path(path: str | None,
			owner: str | None = None
			) -> Found | None:
		if path is None:
			return None
		parts = path.split(".")
		# A member named as its own type is, `legacy legacy`, makes
		# `legacy.place` a path from this struct and from the root: the
		# struct's own is meant, and the other reads as far into the message
		# as the field is into its struct (26.2070).
		rooted = owner is None or parts[0] not in own_of.get(owner, {})
		if rooted and path in placement_index:
			return placement_index[path], 0
		# The owner's own flattened placement, where it has one: its offset
		# is already the owner's, so the base is 0 and a table that carries
		# no base -- the arms' -- can name it. Stepping through `resolve_in`
		# gave `inner.kind` one byte into `off_switch` a base of 1, which
		# the arms table drops: the C walker said cannot-say and the Python
		# walker BOUNDS, over bytes all four backends accept (26.1097).
		if owner is not None:
			flat = placement_index.get(f"{owner}.{path}")
			if flat is not None and rows[flat][1].offset_bits is not None \
					and not traverse.measured_from_a_moving_base(rows[flat][1]):
				return flat, 0
		if owner is not None:
			found = resolve_in(owner, parts)
			if found is not None:
				return found
		for name, _ in order:			# a path written from the root
			if rooted and parts[0] == name and len(parts) > 1:
				found = resolve_in(name, parts[1:])
				if found is not None:
					return found
		# Last: a struct at a dynamic offset, which only a program's own
		# field read can carry (`FIELD_AT`); every other caller takes a
		# pair, and a triple there is one it cannot encode.
		if owner is not None:
			return resolve_through(owner, parts)
		for name, _ in order:
			if parts[0] == name and len(parts) > 2:
				through = resolve_through(name, parts[1:])
				if through is not None:
					return through
		return None

	# A `const` is a compile-time constant, so it becomes a literal in the
	# bytecode. A walker carries no constant table and should not need one.
	schema_enums = {decl.name: decl for decl in schema.enums()}

	varint_decls = {decl.name: decl for decl in schema.decls
	                if isinstance(decl, ast.VarintDecl)}

	codec_decls = {decl.name: decl for decl in schema.decls
	               if isinstance(decl, ast.CodecDecl)}

	consts = {decl.name: decl.value.value
	          for decl in schema.decls
	          if isinstance(decl, ast.ConstDecl)
	          and isinstance(decl.value, ast.IntLiteral)}

	# The enum members, as the fallback `Program.compile` consults where a
	# path resolves to no placement. Taken from the shared environment
	# rather than rebuilt from `schema.decls` beside `consts` above: this
	# was the THIRD copy of "which names are compile-time constants", after
	# the evaluator's and the four renderers', and 26.506 had already
	# joined the first two into `Env.named_constants`. Reading it here
	# makes five callers of one answer instead of a fourth spelling.
	#
	# `consts` stays as it is: a `const` is asked BEFORE the resolver and
	# an enum member after it, which is what keeps this additive.
	enum_members = {name: value
	                for name, value
	                in resolved.layout.env.named_constants.items()
	                if name not in consts}

	# `[matches]` (26.1473): each grammar written once, where a row first
	# names it, and named by its offset.
	grammars_blob = bytearray()
	grammar_offsets: dict[str, int] = {}

	def grammar_at(matched: "tuple[str, GrammarFlat]") -> int:
		name, dfa = matched
		if name not in grammar_offsets:
			grammar_offsets[name] = len(grammars_blob)
			bits = dfa.accepting + bytes(len(dfa.accepting) % 2)
			grammars_blob.extend(
				_struct.pack("<HHi", dfa.states, dfa.class_count, dfa.dead)
				+ dfa.classes + bits
				+ _struct.pack(f"<{len(dfa.table)}H", *dfa.table))
		return grammar_offsets[name]

	# -- the bytecode, first, because a placement record points into it --
	program = Program()
	program.fourccs = {name: dict(arms) for name, arms
	                   in resolved.layout.env.byte_enums.items()}
	program.grammar_at = lambda name: grammar_at(
		(name, grammar_flat(resolved.layout.env.grammars[name])))
	program.element_field = lambda run, path: resolve_in(
		rows[run][1].type_name, path.split("."))
	program.arm_row = lambda variant, member: placement_index.get(
		f"{rows[variant][1].path}.{member}")
	program.struct_sizes = {
		name: struct.layout.size_bytes
		for name, struct in resolved.structs.items()
		if struct.layout.is_fixed_size and struct.layout.is_byte_sized}
	program.one_size = lambda index: (
		rows[index][1].size_bits // BITS_PER_BYTE
		if rows[index][1].is_fixed_size
		and rows[index][1].size_bits % BITS_PER_BYTE == 0 else None)
	shape_of = {name: index for index, (name, _) in enumerate(order)}
	strings = _Pool()
	# What a struct's `let`s assemble (26.1059), so both walkers read the
	# value the four backends' getters return. `WRAP` first: the program
	# computes in the backends' arithmetic rather than a length's. Ahead of
	# every other program, as a run's own end may name one (26.2027).
	lets_blob = bytearray()
	let_row: dict[tuple[str, str], int] = {}
	for let_owner in schema.structs():
		if not let_owner.lets or shape_of.get(let_owner.name) is None:
			continue
		owner_name = let_owner.name

		def in_owner(path: str | None, owner: str = owner_name
				) -> Found | None:
			return resolve_path(path, owner)

		for let in let_owner.lets:
			scalar = let.type_ref.scalar
			assert scalar is not None
			start = len(program.code)
			program.emit(Op.WRAP)
			sets = {one.name: one for one in schema.token_sets()}
			spellings = {
				member: (set_name,
				         dict(resolved.layout.env.token_sets[set_name]),
				         sets[set_name].case_insensitive)
				for member, (set_name, _) in
				traverse.let_tokens(schema, let_owner).items()}
			try:
				program.compile(
					ordered_unsigned(let.expr,
					                 traverse.let_ranges(
						                 resolved.structs[let_owner.name],
						                 let_owner),
					                 consts),
					in_owner,
					consts, enum_members, spellings)
			except PackError as why:
				del program.code[start:]
				program.wrapping = False
				coverage.unencodable[f"let {let_owner.name}.{let.name}"] = str(why)
				continue
			program.emit(Op.END)
			let_row[(let_owner.name, let.name)] = len(lets_blob) // LET_BYTES
			program.lets[f"{let_owner.name}.{let.name}"] = \
				let_row[(let_owner.name, let.name)]
			lets_blob += _struct.pack(
				"<IIIBBxx", strings.intern(let.name), shape_of[let_owner.name] or 0,
				start, scalar.bits, 1 if scalar.signed else 0)

	for _, placement in rows:
		if placement.tally_ast is None:
			continue
		start = len(program.code)
		try:
			program.within = placement.type_name or ""
			program.compile(placement.tally_ast,
			                lambda p: resolve_path(p, placement.type_name),
			                consts, enum_members)
		except PackError:
			del program.code[start:]	# its size says so, below
			continue
		finally:
			program.within = ""
		program.emit(Op.END)
		program.tallies[placement_index[placement.path]] = start
	code_at: dict[str, int] = {}
	for owner, placement in rows:
		# A reserved one is under its struct's name wherever it stands: the
		# layout puts an arm's under its variant, so `reserved u8[n]` in an
		# arm had no size and what follows began on it (26.1843).
		field = members.get(
			f"{owner}.{placement.path.rpartition('.')[2]}"
			if placement.kind == "reserved" else placement.path)
		expr: ast.Expr | None
		if isinstance(field, ast.Variant) and field.size is not None:
			expr = field.size		# `variant body[length]` (26.1040)
		elif traverse.stated_region(placement) is not None \
				and traverse.stated_size(placement) is not None:
			# `coded body(deflate) [size = n]` (26.1498): the bytes the
			# message states, which is no field's, opaque's or variant's,
			# so this table gave it no program and both walkers measured
			# the region as nothing -- a wrong length, not a declined one,
			# found when ZIP's entries reached the differential (26.1500).
			expr = traverse.stated_size(placement)
		elif placement.kind == "tlv":
			# A `tlv` region reaches to the end of its frame, as every
			# backend's extent has it -- `extent + view.limit` -- and with
			# no program the walkers took the layout's minimum, nothing:
			# a struct ending in one measured 0 bytes one member down, its
			# items never walked, and both walkers answered OK where the
			# four refuse an item inside it.
			expr = ast.Remaining(placement.span)
		elif isinstance(field, ast.Opaque) or isinstance(
				field, (ast.Field, ast.Reserved)) and field.array:
			if isinstance(field, ast.Opaque):
				expr = field.size
			elif field.array:
				expr = field.array.size
			# What a run leaves the members after it (26.894), as the
			# arithmetic both walkers already run: `max` first, so a frame
			# too short for the tail is an empty run and not a negative one.
			if (placement.tail_bytes or placement.tail_ast is not None) \
					and isinstance(expr, ast.Remaining):
				left: ast.Expr = ast.IntLiteral(expr.span, placement.tail_bytes,
				                                str(placement.tail_bytes))
				if placement.tail_ast is not None:
					left = ast.Binary(expr.span, "+", left, placement.tail_ast)
				expr = ast.Binary(expr.span, "-", ast.Call(
					expr.span, "max", (expr, left)), left)
		else:
			expr = None
		if expr is None:
			continue
		start = len(program.code)
		try:
			program.compile(expr, lambda p: resolve_path(p, owner), consts,
			                enum_members)
		except PackError as why:
			del program.code[start:]
			coverage.unencodable[placement.path] = str(why)
			# A program no walker can answer, and not none: with none, both
			# took the run for its least and listed what follows it there
			# (26.1943). `index` is a run element's, and this is asked of none.
			program.emit(Op.INDEX)
			program.emit(Op.END)
			code_at[placement.path] = start
			continue
		program.emit(Op.END)
		code_at[placement.path] = start
		coverage.expressions += 1

	# A bound written over a field, `u8 pad [max = len - 1]`: not a number the
	# row can hold, so the row holds where its program starts (26.902).
	bound_at: dict[tuple[str, str], int] = {}
	for owner, placement in rows:
		for attr in placement.attrs:
			if attr.name not in BOUND_BY or attr.value is None:
				continue
			try:
				evaluate(attr.value, resolved.layout.env)
				continue
			except SituError:
				pass
			start = len(program.code)
			try:
				program.compile(attr.value, lambda p: resolve_path(p, owner),
				                consts, enum_members)
			except PackError:
				del program.code[start:]
				continue
			program.emit(Op.END)
			bound_at[placement.path, attr.name] = start

	# A coded or sealed region's extent is its interior's extent put through
	# the codec's expansion (13.5), and nothing in the region's own bytes can
	# say how many there are -- they are the transform's output. The rule is
	# `traverse.region_extent`, which the C backend already asks, so this
	# renders the same arithmetic into bytecode rather than forming a second
	# opinion about `ratio_padded`'s rounding.
	#
	# Without it a walk gave the region a length of zero and placed
	# everything after it on top of it: `coded_run.trailer` came out at byte
	# 1 where C puts it at byte 7, and the struct had to defer `validate`
	# entirely rather than answer wrongly.
	#
	# None where the expansion has no closed form -- a bounded ratio, an
	# unbounded one, or a run inside the region, whose elements would have to
	# be read out of ciphertext to be measured. Those still defer, and so
	# does every backend.
	for owner, placement in rows:
		# The region itself, not its interior. A member inside one carries
		# the same `codec`, so asking that alone measured `content`'s own
		# (empty) interior through the expansion and recorded the answer
		# under the interior's name -- a program that returned zero for a
		# member whose length is `n`.
		if placement.kind not in ("coded", "sealed"):
			continue
		# A region that ends at a delimiter is measured by the scan, not by
		# the expansion, and the delimiter table already carries it. smtp's
		# DATA body is both at once -- stuffed *and* terminated -- and the
		# scan runs on the encoded bytes precisely because the stuffing is
		# what protects the terminator. Asking the expansion there reported
		# an expression the image had failed to carry, when the length was
		# never going to come from arithmetic.
		if placement.delimiters:
			continue
		# A size the message states (26.1498) is the region's size program
		# as it is any sized member's, compiled with theirs below.
		if traverse.stated_region(placement) is not None:
			continue
		rule = traverse.region_extent(resolved.structs[owner], placement,
		                              codec_decls.get(placement.codec or ""),
		                              resolved.structs)
		outermost = [held.path for name, held in rows
		             if name == owner and held.path.count(".") == 1]
		interior_of = [held for name, held in rows if name == owner
		               and held.path.rpartition(".")[0] == placement.path]
		if (rule is None or any(map(traverse.length_is_transform_output,
		                            interior_of))) \
				and placement.kind == "sealed" \
				and outermost[-1] == placement.path \
				and expansion_is_closed_form(
					codec_decls.get(placement.codec or "")):
			# It goes on to the end of the frame, as every backend has it:
			# its run does (26.1823), or its length is in bytes the codec
			# made -- a nested struct's (26.1831), a count's or its own
			# (26.1833). Only of the last member: what follows such a
			# region is placed by nothing (26.1737).
			# With no program a tag over it covered what the ciphertext
			# said to both walkers.
			code_at[placement.path] = len(program.code)
			program.emit(Op.REMAINING)
			program.emit(Op.END)
			coverage.expressions += 1
			continue
		if rule is None:
			# Said for the reason it is: a closed-form codec over an
			# interior whose length is read from inside it, or walked,
			# is the other way to have no rule (26.759).
			coverage.unencodable[placement.path] = (
				"the codec's expansion has no closed form"
				if not expansion_is_closed_form(
					codec_decls.get(placement.codec or ""))
				else "the interior's length is read from inside the region")
			continue
		start = len(program.code)
		program.emit(Op.PUSH, rule.constant, "<q")
		missing = next((inside.path for inside in rule.variable
		                if inside.path not in placement_index), None)
		if missing is not None:
			# Said out loud rather than skipped. The first version of this
			# dropped the program and recorded nothing, so the region kept
			# measuring zero and the coverage report called it encoded.
			del program.code[start:]
			coverage.unencodable[placement.path] = \
				f"the interior member `{missing}` is not in the table"
			continue
		for inside in rule.variable:
			program.emit(Op.SIZE, placement_index[inside.path])
			program.emit(Op.ADD)
		# The `[since]` tail the message's version carries (26.774):
		# `(version >= since) * bytes`, a comparison being 0 or 1.
		if rule.version is not None:
			if rule.version.path not in placement_index:
				del program.code[start:]
				coverage.unencodable[placement.path] = \
					f"the version field `{rule.version.path}` is not in the table"
				continue
			for since, added in rule.steps:
				program.emit(Op.FIELD, placement_index[rule.version.path])
				program.emit(Op.PUSH, since, "<q")
				program.emit(Op.GE)
				program.emit(Op.PUSH, added, "<q")
				program.emit(Op.MUL)
				program.emit(Op.ADD)
		if True:
			if rule.kind == "add":
				program.emit(Op.PUSH, rule.add, "<q")
				program.emit(Op.ADD)
			elif rule.kind == "ratio":
				program.emit(Op.PUSH, rule.out, "<q")
				program.emit(Op.MUL)
				program.emit(Op.PUSH, rule.into, "<q")
				program.emit(Op.DIV)
			elif rule.kind == "padded":
				# A partial group still costs a whole one, so this is a
				# ceiling division and not a division: `(x + g - 1) / g * go`.
				program.emit(Op.PUSH, rule.group_in - 1, "<q")
				program.emit(Op.ADD)
				program.emit(Op.PUSH, rule.group_in, "<q")
				program.emit(Op.DIV)
				program.emit(Op.PUSH, rule.group_out, "<q")
				program.emit(Op.MUL)
			program.emit(Op.END)
			code_at[placement.path] = start
			coverage.expressions += 1

	# `at expr` and `while (cond)` are expressions too, and a walker needs
	# both: one says where a member is, the other when a run stops.
	located_at: dict[str, int] = {}
	repeat_at:  dict[str, int] = {}
	# A `while` predicate is asked about the element just parsed, so its
	# names resolve in the *element's* struct rather than in the struct that
	# holds the run: `while (nla_len >= 4)` is netlink's `nla_ok`, and
	# `nla_len` is a field of the attribute, not of the message.
	picker: tuple[tuple[dict[str, int],
	                    Callable[[ast.Field | ast.Opaque | ast.Reserved | ast.Variant],
	                             ast.Expr | None],
	                    bool], ...] = (
		# Both are `Field` properties; an `Opaque` has neither, so it is
		# asked for neither.
		(located_at, lambda f: getattr(f, "located", None), False),
		(repeat_at, lambda f: (f.repeat.predicate
		                       if isinstance(f, ast.Field) and f.repeat
		                       else None), True),
	)
	for target, pick, scope in picker:
		for owner, placement in rows:
			field = members.get(placement.path)
			expr  = pick(field) if field is not None else None
			if expr is None:
				continue
			where = placement.type_name if scope else owner
			# `at E from s`: where this frame starts, which the walker
			# holds, and then E (26.1600).
			if target is located_at and placement.located_from_self:
				expr = ast.Binary(expr.span, "+",
				                  ast.Call(expr.span, traverse.HERE, ()), expr)
			start = len(program.code)
			try:
				program.within = where or "" if scope else ""
				program.compile(expr, lambda p: resolve_path(p, where),
				                consts, enum_members)
			except PackError as why:
				del program.code[start:]
				coverage.unencodable[placement.path] = str(why)
				if target is located_at:
					# Placed elsewhere all the same: without a program it was
					# taken for a member in the run of its siblings, and
					# counted in the struct's extent. This one reads what
					# nobody hands it, so no walker answers (26.1863).
					program.code += _struct.pack("<BBI", Op.ARG_FIELD, 0, 0)
					program.emit(Op.END)
					target[placement.path] = start
				continue
			finally:
				program.within = ""
			program.emit(Op.END)
			target[placement.path] = start
			coverage.expressions += 1

	# What a parent hands a nested member (0068). Compiled against the
	# OWNER, which is the struct the expression was written in; the row
	# names the child's parameter by its placement, which is what a walker
	# keys a view's arguments on.
	arguments_blob = bytearray()
	for owner, placement in rows:
		for name, expr in placement.arguments_ast:
			# A struct handing down where it begins (26.1601): the walker's
			# own frame start, as a rule's `offset(s)` is.
			if isinstance(expr, ast.Call) and expr.name == "offset" \
					and len(expr.args) == 1 \
					and isinstance(expr.args[0], ast.NameRef) \
					and expr.args[0].name == owner:
				expr = ast.Call(expr.span, traverse.HERE, ())
			parameter = placement_index.get(
				f"{placement.type_name}.{name}")
			if parameter is None:
				coverage.unencodable[placement.path] = (
					f"argument `{name}` names no placement")
				continue
			start = len(program.code)
			try:
				program.compile(expr, lambda p: resolve_path(p, owner),
				                consts, enum_members)
			except PackError as why:
				del program.code[start:]
				coverage.unencodable[placement.path] = str(why)
				continue
			program.emit(Op.END)
			arguments_blob += _struct.pack(
				"<IIII", placement_index[placement.path], parameter, start,
				ARGUMENT_BY_INDEX * traverse.hands_its_index(placement)
				| ARGUMENT_PASSES * traverse.passes_empty(
					resolved.structs, placement))
			coverage.expressions += 1

	# How many entries an `indexed` region's offset table holds (section
	# 9.3). The record has carried a `count_code` field since the section
	# existed and the packer wrote `none` into it, so an image stated the
	# geometry of the table without stating its size -- which is the one
	# number a bounds check needs.
	#
	# Without it the walk could not ask whether `count * entry_bytes` fits
	# the frame, so it deferred `validate` on any struct holding an indexed
	# region. That is honest and it is not an answer: a sqlite page
	# declaring 2644 cells in a 46-byte frame is refused by all four
	# backends and was clean to the walk.
	#
	# A literal count compiles to a PUSH and a member count to a FIELD, so
	# nothing new is needed in the interpreter -- this is the expression the
	# count already is, written down where a walker can read it.
	index_count_at: dict[str, int] = {}
	for owner, placement in rows:
		table = placement.index_table
		if table is None:
			continue
		start = len(program.code)
		if table.count_fixed is not None:
			program.emit(Op.PUSH, table.count_fixed, "<q")
		else:
			assert table.count_ast is not None
			try:
				program.compile(table.count_ast,
				                lambda p: resolve_path(p, owner), consts,
				                enum_members)
			except PackError as why:
				# Named rather than dropped, for the reason the region loop
				# above gives: a silently absent program is a check that
				# reports clean.
				del program.code[start:]
				coverage.unencodable[placement.path] = str(why)
				continue
		program.emit(Op.END)
		index_count_at[placement.path] = start
		coverage.expressions += 1

	# Which of a `tlv` region's value rules applies, as arithmetic over the
	# raw tag (9.5). `TagPart.source` is schema source rather than a node --
	# deliberately, so that every backend renders the arithmetic in its own
	# language -- so it is parsed here and compiled against `Op.TAG`, which
	# is the ambient tag the way `Op.REMAINING` is the ambient room.
	#
	# Without it the image said how to read an item's TAG and nothing about
	# how far its VALUE reached, so no walker could count items in one. The
	# record carried the tag varint and two policies and stopped there.
	tlv_selector_at: dict[str, int] = {}
	#: placement path -> where the region's identity program starts: what
	#: a `known` key is matched against (decision 0023), over the raw tag.
	tlv_identity_at: dict[str, int] = {}
	#: (placement path, rule label) -> where that rule's size program starts.
	#: Keyed by the label as well, because each arm sizes its own way and
	#: `default` is `None`.
	tlv_size_at: dict[tuple[str, int | None], int] = {}
	#: placement path -> each decoded part's program over the tag, in
	#: `tag_decode` order, for a region whose parts are read on from after
	#: the tag (26.1262): there a selector, a size and an identity read the
	#: part's SLOT, filled by the walker, rather than its expression.
	tlv_parts_at: dict[str, list[int]] = {}
	for owner, placement in rows:
		grammar = placement.tlv_grammar
		if grammar is None:
			continue
		slots: dict[str, int] | None = None
		if grammar.extend:
			slots = {decoded.name: slot for slot, decoded
			         in enumerate(grammar.tag_decode)}
			starts: list[int] = []
			for decoded in grammar.tag_decode:
				if decoded.value is None:
					break
				start = len(program.code)
				try:
					_compile_over_tag(program, decoded.value, consts)
				except PackError:
					del program.code[start:]
					break
				program.emit(Op.END)
				starts.append(start)
				coverage.expressions += 1
			if len(starts) != len(grammar.tag_decode):
				coverage.unencodable[placement.path] = (
					"a tag part has no expression this image can carry")
				continue
			tlv_parts_at[placement.path] = starts
		# The identity first, for every form: the part the region names,
		# or the raw tag. A running part -- CoAP's `number = previous +
		# delta` -- reads the item before's as one slot past the parts,
		# which a walker of 1.24 or older has no part for and declines
		# (26.1955).
		wide_parts = traverse.tlv_wide_parts(
			grammar, varint_decls.get(placement.tlv_tag_varint or ""),
			placement.tlv_tag_bits)
		identity_part = next((one for one in grammar.tag_decode
		                      if one.name == grammar.identity), None)
		identity_expr = (identity_part.value if identity_part is not None
		                 else None)
		if grammar.identity is None or identity_expr is not None:
			start = len(program.code)
			try:
				if identity_expr is None:
					program.emit(Op.TAG)
				elif slots is not None and grammar.identity in slots:
					program.emit(Op.PART, slots[grammar.identity], "<B")
				else:
					_compile_over_tag(program, identity_expr, consts)
				# The 32 bits an item has for a part (26.1955). Asked of a
				# wide tag alone, so every other image is as it was.
				if grammar.identity in wide_parts:
					program.emit(Op.PUSH, 0xFFFFFFFF, "<q")
					program.emit(Op.MIN)
				program.emit(Op.END)
				tlv_identity_at[placement.path] = start
				coverage.expressions += 1
			except PackError:
				del program.code[start:]
		carried = next((one for one in grammar.tag_running
		                if one.name == grammar.identity), None)
		if carried is not None and carried.value is not None:
			start = len(program.code)
			try:
				_compile_over_tag(
					program, carried.value, consts,
					{one.name: one.value for one in grammar.tag_decode
					 if one.value is not None},
					{**(slots or {}), "previous": len(slots or {})},
					bounded = True)
				# 32 bits and no less than zero, as every backend carries it.
				program.emit(Op.PUSH, 0, "<q")
				program.emit(Op.MAX)
				program.emit(Op.PUSH, 0xFFFFFFFF, "<q")
				program.emit(Op.MIN)
				program.emit(Op.END)
				tlv_identity_at[placement.path] = start
				coverage.expressions += 1
			except PackError:
				del program.code[start:]
		# The simple form, `tag_type = u8, length_type = u8`: one length
		# before every value, so there is nothing to select on and a
		# selector of 0 picks its one rule (`_value_rules`). It was
		# refused as having no selector, and every region openmlx4 writes
		# is this form, so no walker could measure one.
		if not grammar.rules and grammar.length_type is not None:
			start = len(program.code)
			program.emit(Op.PUSH, 0, "<q")
			program.emit(Op.END)
			tlv_selector_at[placement.path] = start
			coverage.expressions += 1
			continue
		part = next((one for one in grammar.tag_decode
		             if one.name == grammar.selector), None)
		if part is None:
			coverage.unencodable[placement.path] = (
				f"the tlv selector `{grammar.selector}` is not a part the "
				f"tag decodes to")
			continue
		if part.value is None:
			coverage.unencodable[placement.path] = (
				"the tlv selector has no expression this image can carry")
			continue
		start = len(program.code)
		try:
			# `tag` is the one name a selector may read and it is NOT a
			# field, so the resolver answers None for everything and the
			# name is turned into `Op.TAG` on the way past. Resolving it
			# like a path would bind it to whatever member happens to be
			# called `tag`.
			if slots is not None:
				program.emit(Op.PART, slots[part.name], "<B")
			else:
				_compile_over_tag(program, part.value, consts)
		except PackError as why:
			del program.code[start:]
			coverage.unencodable[placement.path] = str(why)
			continue
		program.emit(Op.END)
		tlv_selector_at[placement.path] = start
		coverage.expressions += 1

		# And one program per computed value size, which the rule row
		# points at. Compiled over `tag` with the parts inlined, so the
		# walker needs no part slots: see `_compile_over_tag`.
		parts = {one.name: one.value for one in grammar.tag_decode
		         if one.value is not None}
		# `size_rule` rather than `rule`, which this scope already binds to
		# a `RegionExtent`: the note further down names that shadowing as
		# what once made a loop here a type error rather than a wrong
		# image, and this loop walked into it.
		for size_rule in grammar.rules:
			if size_rule.kind != "computed" or size_rule.value is None:
				continue
			start = len(program.code)
			try:
				_compile_over_tag(program, size_rule.value, consts, parts,
				                  slots)
			except PackError as why:
				del program.code[start:]
				coverage.unencodable[placement.path] = str(why)
				continue
			program.emit(Op.END)
			tlv_size_at[(placement.path, size_rule.label)] = start
			coverage.expressions += 1

	# -- the side tables, and the core strings a walk needs to function --
	sections: list[tuple[int, bytes, int]] = []

	# `validate` is the one probe that cannot be rendered by halves: a
	# partial one answers OK where the schema says no. So the constraints go
	# in, and a struct is flagged only where *every* check `traverse` says
	# it makes is one this image carries -- the same taxonomy the C backend
	# emits from, rather than a second opinion about what a check is.
	# An arm's rows, held back rather than appended (26.418). Both tables
	# are BINARY-SEARCHED by the C walk -- `table_row` then walks outward --
	# so each must ascend by placement and keep one placement's rows
	# together. Arm placements are not numbered after their struct's
	# members: measured over the corpus, `keystore` and `edges` interleave
	# them, so appending an arm's rows where the arm is met puts a high
	# index before a lower one and the C walk stops finding either. These
	# are merged in placement order once every struct has been walked.
	arm_checks: list[tuple[int, bytes]] = []
	arm_pinned: list[tuple[int, bytes]] = []
	constraints_blob = bytearray()
	enum_blob        = bytearray()
	enum_ids: dict[str, int] = {}
	#: `image_pinned` rows, keyed by placement. A member with several
	#: alternatives -- a byte-run enum -- writes one row per arm, and the
	#: constraint carries how many rather than an index, so a walk that
	#: gathers a different number knows it misread the section.
	pinned_blob = bytearray()
	# A nested member is `validate` called through, so the parent can answer
	# exactly when the child can. That is a fixed point rather than one
	# pass: a struct three deep settles only after the one below it does, so
	# iterate until nothing changes. Bounded by the number of structs, since
	# each round can only ever turn a flag off.
	# Which member names each struct's version, by struct *name*, so the
	# loop below can ask before the version table is built by index.
	version_of: dict[str, int | None] = {}
	for name, rstruct in order:
		version_member = next((entry.placement.version_field
		                       for entry in traverse.own_entries(rstruct)
		                       if entry.placement.version_field), None)
		version_of[name] = (
			None if version_member is None
			else placement_index.get(f"{name}.{version_member}"))

	# -- what the schema says about a message (0051) --
	#
	# One program per `when`, over ONE view -- so `field` rather than
	# `arg_field`, which is the whole difference from a relation and the
	# reason this needed no opcode. The predicate's owner is the struct
	# every path in it names, which `wellformed.check_whens` has already
	# held to one.
	# A run whose keys ascend (26.985): where each key sits, so both walkers
	# compare the bytes the four backends compare -- `traverse.run_ordering`
	# answers for all six.
	orderings_blob = bytearray()
	for _owner, placement in rows:
		ordered = traverse.run_ordering(resolved.structs, placement)
		if not isinstance(ordered, traverse.RunOrdering):
			continue
		ordered_key = ordered.key
		compared = (ORDER_BYTES if ordered_key is None
		            else ORDER_SIGNED if ordered_key.scalar is not None
		            and ordered_key.scalar.signed else ORDER_UNSIGNED)
		key_little = (ordered_key is not None
		              and ordered_key.endian is ast.Endian.LITTLE)
		orderings_blob += _struct.pack(
			"<IIIIBBxx", placement_index[placement.path], ordered.stride,
			ordered.key_at, ordered.key_bytes, compared, 1 if key_little else 0)

	# The struct a run of bytes holds (26.898).
	holds_blob = bytearray()
	for _owner, placement in rows:
		child = traverse.holds_of(placement)
		if child is not None:
			holds_blob += _struct.pack(
				"<II", placement_index[placement.path], struct_index[child])

	# Ahead of `validatable` below, and that is the whole reason it sits
	# here rather than beside the relations it resembles. A `refuse` is part
	# of the verdict (0051), so a struct carrying one this image cannot
	# evaluate cannot answer `validate` either -- and the flag that says so
	# is decided a few lines down.
	messages_blob = bytearray()
	# Each `follow` (26.1475): its condition and offset compiled over the
	# element, as a rule over a run compiles its body.
	follows_blob = bytearray()
	followed: set[str] = set()
	for follow_owner, _ in order:
		held_follow = traverse.follow_of(schema, resolved.structs,
		                                 resolved.structs[follow_owner])
		if held_follow is None:
			continue
		assert held_follow.condition_expr is not None \
			and held_follow.offset_expr is not None
		element_name = held_follow.element.name

		def in_follow(path: str | None, element: str = element_name
				) -> Found | None:
			return resolve_path(path, element)
		start = len(program.code)
		try:
			program.compile(held_follow.condition_expr,
			                in_follow, consts, enum_members)
			program.emit(Op.END)
			offset_at = len(program.code)
			program.compile(held_follow.offset_expr,
			                in_follow, consts, enum_members)
			program.emit(Op.END)
		except PackError as why:
			del program.code[start:]
			coverage.unencodable[f"follow {follow_owner}"] = str(why)
			continue
		follows_blob += _struct.pack(
			"<IIIIII", struct_index[follow_owner],
			placement_index[held_follow.run.path], start, offset_at,
			held_follow.hops, held_follow.total)
		followed.add(follow_owner)

	# The `when`s after the `let`s, so a predicate reading one has a row
	# to name with `LET` (26.1102).
	severities = {ast.Severity.REFUSE: 0, ast.Severity.WARN: 1,
	              ast.Severity.NOTE: 2}
	#: Structs with a `refuse` this image could not encode.
	refusal_lost: set[str] = set()
	run_rules_blob = bytearray()
	rule_outers_blob = bytearray()
	for when in schema.whens():
		owners = [path.partition(".")[0] for path in paths_in(when.expr)
		          if path.partition(".")[0] in shape_of]
		owner  = owners[0] if owners else ""
		if not owner or shape_of.get(owner) is None:
			coverage.unencodable[f"when {when.name}"] = \
				"names no struct in this image"
			continue

		# Rules over a run's elements (26.1170): each body a program over
		# the element, a row naming the run, and `RULE` where the rule
		# stood. Any rule whose body cannot be carried loses the `when`.
		lifted, lifted_held = traverse.run_equalities(
			when.expr, resolved.structs[owner], resolved.structs, when.name)
		rules_ok = True
		for lifted_name, run_rule in lifted_held.items():
			if isinstance(run_rule, traverse.ArmRead):
				# A row whose run is the variant and whose element the arm
				# (26.1551), its body over the arm's struct: a walker without
				# it meets a run it does not walk, and declines.
				through_it = run_rule.found
				assert through_it.arm is not None
				arm_start = len(program.code)
				try:
					program.compile(ast.NameRef(when.span, (
						f"{through_it.holder.name}.{through_it.member.name}")),
						resolve_path, consts, enum_members)
				except PackError as why:
					del program.code[arm_start:]
					coverage.unencodable[f"when {when.name}"] = str(why)
					rules_ok = False
					break
				program.emit(Op.END)
				program.rules[lifted_name] = \
					len(run_rules_blob) // RUN_RULE_BYTES
				run_rules_blob += _struct.pack(
					"<IIBxxxII",
					placement_index[through_it.arm.path
					                if through_it.framed else
					                through_it.arm.path.rsplit(".", 1)[0]],
					placement_index[through_it.arm.path],
					(10 if through_it.framed else 6) + run_rule.there,
					arm_start, NONE)
				continue
			if not isinstance(run_rule, traverse.RunRule):
				continue
			body_start = len(program.code)
			element_name = run_rule.element.name

			def in_element(path: str | None, element: str = element_name
					) -> Found | None:
				return resolve_path(path, element)
			program.inner_from = len(run_rule.outer)
			program.prior_from = len(run_rule.outer) + 2 * len(run_rule.inner)
			# `after` (26.1569): its stages in one program, a bit each with the
			# earliest lowest, since a row names one.
			asked = run_rule.body
			if run_rule.parts > 1:
				held_bits = [ast.Binary(
					one.span, "*",
					ast.Binary(one.span, "!=", one,
					           ast.IntLiteral(one.span, 0, "0")),
					ast.IntLiteral(one.span, 1 << bit, str(1 << bit)))
					for bit, one in enumerate(run_rule.stages())]
				asked = functools.reduce(
					lambda left, right: ast.Binary(left.span, "+", left, right),
					held_bits)
			try:
				program.within = element_name
				program.compile(asked, in_element, consts, enum_members)
			except PackError as why:
				del program.code[body_start:]
				coverage.unencodable[f"when {when.name}"] = str(why)
				rules_ok = False
				break
			finally:
				program.within = ""
			program.emit(Op.END)
			row = len(run_rules_blob) // RUN_RULE_BYTES
			# Each outer read, a program over the enclosing struct (26.1487).
			for slot, read in enumerate(run_rule.outer):
				read_start = len(program.code)
				positioned = traverse.positional(
					read, resolved.structs[owner], resolved.structs)
				outer_row: tuple[int, int, int, int] = (NONE, NONE, NONE,
				                                        NONE)
				if positioned is not None:
					# Over the struct holding the member: the arm's own,
					# where it is read through one, which a walker views at
					# the arm (26.1488).
					read = ast.NameRef(
						read.span,
						f"{positioned.holder.name}.{positioned.member.name}")
					arm_path = positioned.arm.path \
						if positioned.arm is not None else None
					outer_row = (
						placement_index[positioned.run.path], positioned.index,
						placement_index[arm_path.rsplit(".", 1)[0]]
						if arm_path is not None else NONE,
						placement_index[arm_path]
						if arm_path is not None else NONE)
				try:
					program.compile(read, resolve_path, consts,
					                enum_members)
				except PackError as why:
					del program.code[read_start:]
					coverage.unencodable[f"when {when.name}"] = str(why)
					rules_ok = False
					break
				program.emit(Op.END)
				rule_outers_blob += _struct.pack("<IIIIIII", row, slot,
				                                 read_start, *outer_row)
			for slot, through in enumerate(run_rule.inner):
				assert rules_ok and through.arm is not None
				read_start = len(program.code)
				try:
					program.compile(ast.NameRef(
						when.span, f"{through.holder.name}.{through.member.name}"),
						resolve_path, consts, enum_members)
				except PackError as why:
					del program.code[read_start:]
					coverage.unencodable[f"when {when.name}"] = str(why)
					rules_ok = False
					break
				program.emit(Op.END)
				for there in (0, 1):
					rule_outers_blob += _struct.pack(
						"<IIIIIII", row,
						len(run_rule.outer) + 2 * slot + there, read_start,
						ELEMENT_HOLDS if through.framed else THIS_ELEMENT,
						there,
						placement_index[through.arm.path if through.framed
						                else through.arm.path.rsplit(".", 1)[0]],
						placement_index[through.arm.path])
			# What it keeps of the element before, a program over the element.
			for slot, kept in enumerate(run_rule.prior):
				read_start = len(program.code)
				program.compile(ast.NameRef(when.span, kept.path), resolve_path,
				                consts, enum_members)
				program.emit(Op.END)
				rule_outers_blob += _struct.pack(
					"<IIIIIII", row, program.prior_from + slot, read_start,
					ELEMENT_BEFORE, NONE, NONE, NONE)
			if not rules_ok:
				break
			program.rules[lifted_name] = row
			if run_rule.parts > 1 or run_rule.kind == "sum":
				# The run where the element goes, which the run's placement
				# names: a walker without these meets no run and declines,
				# where it would have answered 1.
				run_rules_blob += _struct.pack(
					"<IIBxxxII", NONE, placement_index[run_rule.run.path],
					9 if run_rule.kind == "sum" else 8, body_start,
					run_rule.parts)
				continue
			run_rules_blob += _struct.pack(
				"<IIBxxxII", placement_index[run_rule.run.path],
				struct_index[run_rule.element.name],
				{"any": 0, "all": 1, "count": 2, "unique": 3,
				 "at": 4}[run_rule.kind],
				body_start,
				# `at`'s element index where `unique`'s key goes (26.1484).
				run_rule.index if run_rule.kind == "at" and run_rule.index
				is not None else
				_u32(placement_index.get(run_rule.key.path)
				     if run_rule.key is not None else None))
		if not rules_ok:
			if when.severity is ast.Severity.REFUSE:
				refusal_lost.add(owner)
			continue

		# Two byte runs compared (26.1128): the image has a stack of numbers
		# and no instruction comparing bytes, and loading a run as a number
		# reads at most a word of it. Recorded as any expression the image
		# cannot carry is, rather than answered from a word of a key.
		if any(isinstance(one, traverse.RunEquality)
		       for one in lifted_held.values()):
			coverage.unencodable[f"when {when.name}"] = \
				"compares two byte runs, and an image compares numbers"
			if when.severity is ast.Severity.REFUSE:
				refusal_lost.add(owner)
			continue

		# A run's bytes counted (26.1171) is the image's own `COUNT`, which
		# both walkers answer from the run's scan: the call goes back in.
		# And a run against a grammar, the image's own `MATCHES` (26.1493).
		lifted = _unlifted(lifted, {
			name: held.call for name, held in lifted_held.items()
			if isinstance(held, (traverse.RunLength, traverse.RunMatches))})

		start = len(program.code)
		try:
			program.compile(_measured(lifted, resolved.structs[owner],
			                          resolved),
			                resolve_path, consts, enum_members)
		except PackError as why:
			# Recorded rather than dropped: an image that carried a message
			# it cannot evaluate would answer about a schema nobody wrote,
			# and `Coverage` exists because an image is opaque (26.76).
			del program.code[start:]
			coverage.unencodable[f"when {when.name}"] = str(why)
			if when.severity is ast.Severity.REFUSE:
				refusal_lost.add(owner)
			continue
		program.emit(Op.END)

		messages_blob += _struct.pack(
			"<IIIIBxxx", strings.intern(when.name), strings.intern(when.text),
			shape_of[owner] or 0, start, severities[when.severity])
		coverage.messages += 1

	validatable: dict[str, bool] = {name: True for name, _ in order}
	checked_regions: set[str] = set()
	nests: dict[str, set[str]] = {}
	for name, rstruct in order:
		whole = True
		# A `follow` whose programs the image could not carry: the struct
		# is not wholly checked, so a walker abstains on it rather than
		# answering from the rest (26.1475).
		if traverse.follow_of(schema, resolved.structs, rstruct) is not None \
				and name not in followed:
			whole = False
		# Which placements another member reads its encoding from, and what
		# each of their arms names. Gathered before the loop because the
		# source is placed BEFORE the member that reads it -- it has to be,
		# or the encoding could not be known when the body is scanned -- and
		# a placement's rows have to be written contiguously.
		encoding_arms: dict[int, tuple[int, ...]] = {}
		for entry in traverse.own_entries(rstruct):
			spoken = next((a for a in entry.placement.attrs
			               if a.name == "encoding"), None)
			source = _encoding_source(spoken) if spoken else None
			held_at = (placement_index.get(f"{name}.{source}")
			           if source else None)
			codes = _encoding_arms(resolved, rstruct, source)
			if held_at is not None and codes is not None:
				encoding_arms[held_at] = codes
		for entry in traverse.own_entries(rstruct):
			placement = entry.placement
			at = placement_index.get(placement.path)
			kind = traverse.classify_check(rstruct, placement, set(resolved.structs))
			# A coded region's extent is its interior through the codec's
			# expansion. The image carries that now, as a size program on
			# the region -- but only where the expansion has a closed form.
			# A bounded ratio, an unbounded one, or a run inside the region
			# leaves the length genuinely unknowable without decoding, so a
			# walk would place what follows optimistically where C's
			# accessor refuses. Those still defer, and so does every
			# backend.
			if placement.kind in ("coded", "sealed") \
					and placement.path not in code_at \
					and not placement.delimiters:
				whole = False
				continue
			# A `[since]` member is checked only where the message's own
			# version admits it, and the image now names the member that
			# says so. Without one there is nothing to ask -- checking
			# unconditionally said CONSTRAINT for a v1 message carrying
			# none of the fields a v3 one would -- so a `[since]` member
			# in a struct with no version field still defers.
			if placement.since is not None \
					and version_of.get(name) is None:
				whole = False
				continue
			# An `indexed` region's offset table is `count` entries of
			# `offset_type`, and whether those fit the frame is the check
			# every backend makes about one. This deferred until 26.341,
			# because the image wrote an INDEXES section that nothing in
			# `walker/` loaded -- and wrote `none` into its `count_code`,
			# so loading it alone would not have been enough.
			#
			# The deferral was found when a differential alphabet change
			# drew a sqlite page declaring 2644 cells in a 46-byte frame:
			# C said BOUNDS, the walk said clean, and it had been saying so
			# since indexed regions arrived -- invisible because no draw
			# had reached it.
			#
			# It still defers where the count could not be encoded, which
			# is the honest case rather than the unbuilt one: a table whose
			# size nothing states is one nobody can bounds-check.
			if placement.kind == "indexed" \
					and placement.path not in index_count_at:
				whole = False
				continue
			# A variant is let past, because `classify_check` answers the
			# REFUSAL question -- does an unknown discriminant reject --
			# and a permissive one still needs the arm it selects
			# validated. Those are two jobs behind one answer, and taking
			# NOTHING for both is what left json's `yes` arm, carrying a
			# `[must_eq]`, checked by nobody for as long as that file has
			# existed.
			if at is None:
				continue
			# A run of records has no check of its own but the walk, and a
			# frame that stops before its terminator cut it short (26.926).
			# A `| end` run's row carries 1: reaching the frame's end ends
			# it too, and stopping short of it at an element the walk
			# cannot read does not.
			if (placement.delimiters or placement.repeat_while is not None) \
					and placement.type_name in resolved.structs \
					and traverse.asks_its_end(placement) \
					and "." not in placement.path[len(rstruct.name) + 1:]:
				constraints_blob += _struct.pack(
					"<IqBxxx", at,
					1 if placement.repeat_while is not None
					and placement.repeat_or_end else 0, 7)
			# A SIZED token member (0070) is the delimited one's question of
			# a span its length sized: membership, the same row. Written
			# ahead of the kinds because a sized run classifies as a plain
			# run, or as nothing for `[remaining]`, and the fit check below
			# still applies to it. A member another reads its encoding from
			# is not mapped for a sized token yet, so it defers.
			if placement.type_name in tokens and not placement.delimiters \
					and "." not in placement.path[len(rstruct.name) + 1:]:
				arms = tuple(resolved.layout.env
				             .token_sets[placement.type_name].values())
				if encoding_arms.get(at) \
						or any(len(run) > PINNED_OCTETS for run in arms):
					whole = False
					continue
				for run in arms:
					pinned_blob += _struct.pack(
						f"<IB{PINNED_OCTETS}s", at, len(run), run)
				constraints_blob += _struct.pack(
					"<IqBxxx", at, len(arms), 14)
			# `[chars]` (26.1099): the class's 256-bit table as four rows,
			# one 64-bit quarter each, so a row's `value` says which bytes it
			# admits and no section is needed. Ahead of the kinds for the
			# sized token's reason: a `[remaining]` run classifies as nothing.
			# `admitted`, not `held`: this function binds `held` to an
			# integer further down, and mypy reads the rebinding as an error.
			admitted = chars.of(placement.attrs)
			if admitted is not None \
					and "." not in placement.path[len(rstruct.name) + 1:]:
				bits = chars.table(admitted)
				for quarter in range(4):
					constraints_blob += _struct.pack(
						"<IqBxxx", at, int.from_bytes(
							bits[quarter * 8:quarter * 8 + 8], "little",
							signed=True), CHECK_CHARS + quarter)
			matched = grammar_of(placement.attrs,
			                     resolved.layout.env.grammars)
			if matched is not None \
					and "." not in placement.path[len(rstruct.name) + 1:]:
				constraints_blob += _struct.pack(
					"<IqBxxx", at, grammar_at(matched), CHECK_MATCHES)
			most = traverse.cap_count(resolved.structs, placement)
			if most is not None \
					and "." not in placement.path[len(rstruct.name) + 1:]:
				constraints_blob += _struct.pack(
					"<IqBxxx", at, most, CHECK_ELEMENTS_MAX)
			# An `opaque` run fits the frame as any other does: the four
			# asked it and the image did not say so, and both walkers took
			# a message cut short in one (26.1835).
			if placement.kind == "opaque" and placement.sized_by != "remaining":
				constraints_blob += _struct.pack("<IqBxxx", at, 0, 6)
			if kind is traverse.Check.NOTHING and placement.kind != "variant":
				continue
			# A marker states one of its two literals (26.964): membership
			# in a set of two, which is the row an enum that rejects an
			# unknown value already writes, so neither walker learns
			# anything new. Keyed apart from the enums, whose names a
			# marker's may share.
			if kind is traverse.Check.MARKER:
				marker_decl = next((decl for decl in schema.decls
				                    if isinstance(decl, ast.EndianMarkerDecl)
				                    and decl.name == placement.type_name), None)
				literals = [getattr(one, "value", None)
				            for side in ("little", "big")
				            for one in (marker_decl.literals(side)
				                        if marker_decl is not None else ())]
				if any(one is None or not fits_q(int(one))
				       for one in literals):
					whole = False
					continue
				key = f"\0marker {placement.type_name}"
				if key not in enum_ids:
					enum_ids[key] = len(enum_ids)
					for one in literals:
						enum_blob += _struct.pack(
							"<IqI", enum_ids[key], int(one or 0), 0)
				constraints_blob += _struct.pack(
					"<IqBxxx", at, enum_ids[key], 5)
				continue
			if kind is traverse.Check.RESERVED:
				# Four policies (8.8), and only two are checks.
				# `preserve` says copy the bits, `unknown` says they mean
				# nothing this schema knows -- so nothing is checked and
				# nothing is promised. Emitting `must_be_zero` for those
				# said CONSTRAINT where every backend said OK.
				policies = {a.name for a in placement.attrs}
				if policies & {"preserve", "unknown"}:
					continue
				# `must_be_one` means every bit, not the number one: C
				# compares a reserved `u4` against 0xF. The width is the
				# packer's to know, so the expected value is carried rather
				# than derived -- a walk that read the check kind and
				# assumed 1 passed exactly the messages the schema refuses,
				# and only for a field narrower than eight bits.
				if "must_be_one" in policies:
					if placement.size_bits is None \
							or not 0 < placement.size_bits <= 63:
						whole = False
						continue
					constraints_blob += _struct.pack(
						"<IqBxxx", at, (1 << placement.size_bits) - 1, 4)
					continue
				# A pad is a reserved *run* -- 0..n-1 bytes the message
				# sizes -- not a scalar. The scalar `must_be_zero` reads a
				# fixed byte and would check one the empty pad does not own;
				# the run form (13) scans exactly the aligned span both
				# walkers already compute from `size_bits`.
				if placement.pad_to is not None:
					constraints_blob += _struct.pack("<IqBxxx", at, 0, 13)
					continue
				constraints_blob += _struct.pack("<IqBxxx", at, 0, 3)
				continue
			# A fixed-width text number, whose digits are a check of their
			# own and whose spelling is another. Then whatever `CONSTRAINED`
			# would have asked of it, which is the half both forms of the
			# construct were losing: `classify_check` called this an array,
			# so cpio's `[min = 70701, max = 70702]` reached no backend and
			# no image. The two records are packed in C's order -- the
			# spelling, then the number -- because the order is the answer
			# and not just the verdict.
			if kind is traverse.Check.TEXT_NUMBER:
				if placement.scalar is None or placement.radix is None:
					whole = False
					continue
				# 26.1166: a `+` or a `-0` admitted is a parse the walkers
				# do not have, so they decline rather than refuse it.
				if placement.radix_signs:
					whole = False
					continue
				if traverse.spelling_check(placement):
					constraints_blob += _struct.pack(
						"<IqBxxx", at, _spelled(placement), 10)
				# `radix_max` and not the type's maximum, which is what the
				# four backends have always checked here: `decimal u16
				# code[3]` holds 0..999, and an image carrying 65535 made
				# the walker accept a value C refuses.
				# A wide text number's ceiling is derived from its own
				# width, so `hex u64 v[16]` reaches this with no attribute
				# written anywhere and 2**64-1 to carry (26.442).
				# An UNSIGNED ceiling past `q`, which `decimal u64` over an
				# unbounded span reaches -- 2**64 - 1 -- is held as its two's
				# complement, and both walkers read the row unsigned for an
				# unsigned member. It deferred every such struct, and a
				# registry's plainest count is one (26.1083).
				ceiling = digits_ceiling(placement)
				if ceiling is None:
					whole = False
					continue
				constraints_blob += _struct.pack(
					"<IqBxxx", at, ceiling, 9)

			if kind in (traverse.Check.CONSTRAINED,
			            traverse.Check.TEXT_NUMBER):
				if traverse.is_float(placement):
					constraints_blob += _struct.pack(
						"<IqBxxx", at, 0, CHECK_IS_FLOAT)
				for attr in placement.attrs:
					code = {"must_eq": 0, "min": 1, "max": 2}.get(attr.name)
					if code is None or attr.value is None:
						continue
					# Folded rather than read off the literal.
					# `[must_eq = hardware_type.ethernet]` and
					# `[must_eq = PROTOCOL_VERSION]` are an enum member and
					# a const, and reading `.value` off either gives None --
					# so arp and telemetry deferred `validate` over a bound
					# the compiler had already resolved. `situc.expr` is
					# what the C backend folds it with, and
					# `resolved.layout.env` is the environment it uses, so
					# this is the same answer rather than a second one.
					try:
						held = evaluate(attr.value, resolved.layout.env)
					except SituError:
						written = bound_at.get((placement.path, attr.name))
						if written is None or kind is not \
								traverse.Check.CONSTRAINED:
							whole = False
							continue
						constraints_blob += _struct.pack(
							"<IqBxxx", at, written, BOUND_BY[attr.name])
						continue
					if not fits_q(int(held)):
						whole = False
						continue
					constraints_blob += _struct.pack(
						"<IqBxxx", at, int(held), code)
				held_enum = schema_enums.get(placement.type_name or "")
				# Only where the enum *rejects* an unknown value.
				# `default = pass` admits one by design (section 8.7), so
				# `validate` emits no membership check and a walker that
				# made one said CONSTRAINT where every backend said OK --
				# `image_section_tag` is exactly that, and it is `pass` so
				# that a walker can read an image from a later situc.
				# An unstated default *is* `error`: section 8.7 makes
				# rejecting an unknown value "the default default, and
				# deliberately so". Reading `None` as `pass` emitted no
				# membership check for every enum in the tree that does not
				# spell one out -- which is most of them -- and answered OK
				# where four backends answered CONSTRAINT.
				if held_enum is not None \
						and held_enum.default is ast.EnumDefault.PASS:
					held_enum = None
				if held_enum is not None:
					if held_enum.name not in enum_ids:
						enum_ids[held_enum.name] = len(enum_ids)
						for member in held_enum.members:
							named_value = _member_value(resolved, held_enum, member)
							if named_value is None:
								whole = False
								continue
							if not fits_q(int(named_value)):
								whole = False
								continue
							enum_blob += _struct.pack(
								"<IqI", enum_ids[held_enum.name],
								int(named_value), 0)
					constraints_blob += _struct.pack(
						"<IqBxxx", at, enum_ids[held_enum.name], 5)
				continue
			if kind is traverse.Check.REPEATED:
				# A run of an enum that rejects unknown values: every
				# element against its members (26.1013). Its own kind, so a
				# walker from before it answers UNSUPPORTED for the struct
				# rather than reading `enum_known` as one scalar.
				run_enum = schema_enums.get(placement.type_name or "")
				if run_enum is not None and placement.scalar is not None \
						and run_enum.width is None \
						and run_enum.default is not ast.EnumDefault.PASS:
					if run_enum.name not in enum_ids:
						enum_ids[run_enum.name] = len(enum_ids)
						for member in run_enum.members:
							named_value = _member_value(resolved, run_enum, member)
							if named_value is None \
									or not fits_q(int(named_value)):
								whole = False
								continue
							enum_blob += _struct.pack(
								"<IqI", enum_ids[run_enum.name],
								int(named_value), 0)
					constraints_blob += _struct.pack(
						"<IqBxxx", at, enum_ids[run_enum.name], ENUM_EACH)
				# A run is only a *check* where it carries one. 87 of the
				# 106 in this tree carry none -- `ipv4_address`'s octets
				# validate to `return SITU_OK;` and nothing else -- so
				# deferring every struct holding an array gave up sixty of
				# them for a check that mostly is not there. What does
				# check is an encoding, a nul terminator, or digits.
				# A run the *message* sizes carries one check -- that the
				# declared length fits the frame -- and the walk derives
				# that from the layout it already has. What it cannot
				# derive is an encoding, a nul terminator, or digits.
				# A fixed-width text number carries no check at all, which
				# is worth stating because it looks like it should carry
				# the same two a delimited one does. cpio's whole header is
				# ASCII octal with `[min]` and `[max]` on two of its
				# fields, and `situ_cpio_header_validate` is `return
				# SITU_OK;` -- the digits are parsed where they are read and
				# nowhere else. Deferring over the radix gave up cpio
				# entirely for a check no backend makes.
				#
				# `nul_terminated` and `encoding` do carry one, but only
				# where the member has a static offset and a declared
				# count: the check names the bytes it scans, and a run the
				# message sizes has neither. That is C's own condition, so
				# cpio's `name[header.namesize] [nul_terminated]` is
				# unchecked and `edges`' `name[16]` is not.
				# A reserved *run*: every byte zero, over a length the
				# message computes. The scalar form is `must_be_zero` and
				# is a value comparison; this one cannot be, which is why
				# it is a kind of its own. `preserve` and `unknown` say
				# nothing is checked, as they do for a scalar.
				# 0052's pinned run. The four code backends compare the
				# span; this image has no record that can carry the
				# expected bytes -- `image_constraint` holds an `i64`, and
				# encoding a byte run into one is the endianness confusion
				# 0024 is about. So the honest answer is that this walk
				# cannot speak for the struct, not that it passed.
				#
				# Without this the walker reported `clean` for bytes all
				# four backends refuse, which is worse than saying nothing:
				# a fifth description agreeing wrongly is what the
				# differential exists to catch, and it cannot catch a
				# disagreement nobody expresses (154).
				pinned = traverse.pinned_runs(placement)
				if pinned is not None:
					# Longer than the record holds: disown rather than
					# truncate. A truncated compare passes a prefix and
					# reports a whole match, which is the failure this
					# construct exists to make impossible.
					if any(len(run) > PINNED_OCTETS for run in pinned):
						whole = False
						continue
					# One row per alternative, all keyed by this placement:
					# a `[must_eq]` or a `preamble` writes one and a
					# byte-run enum writes one per arm, so the walk gathers
					# a group rather than following an index. The
					# constraint's `value` is the count, which is a
					# self-check -- a walk that finds a different number of
					# rows has read the section wrongly.
					for run in pinned:
						pinned_blob += _struct.pack(
							f"<IB{PINNED_OCTETS}s", at, len(run), run)
					constraints_blob += _struct.pack(
						"<IqBxxx", at, len(pinned), 14)
					continue

				if placement.kind == "reserved":
					# `pad_random(min, max)`: the pad's length against its
					# bounds (0045). Written before the content policy
					# because a pad the wrong length is the wrong length
					# whatever its bytes are -- and `[unknown]` returns
					# below, which would have dropped the bounds with the
					# content check.
					#
					# Two rows because a constraint carries one value, and
					# a fixed count needs neither: the layout has already
					# refused a run whose width cannot satisfy the bounds,
					# so a check would be comparing two constants.
					if placement.pad_bounds is not None \
							and placement.array_count is None:
						low, high = placement.pad_bounds
						constraints_blob += _struct.pack(
							"<IqBxxx", at, low, 17)
						constraints_blob += _struct.pack(
							"<IqBxxx", at, high, 18)
					policies = {a.name for a in placement.attrs}
					if policies & {"preserve", "unknown"}:
						continue
					# What each byte is, 0xff in a run of ones (26.1845).
					constraints_blob += _struct.pack(
						"<IqBxxx", at,
						0xFF if "must_be_one" in policies else 0, 13)
					continue

				# `nul_terminated` and `encoding` carry a check only where
				# the member has a declared count: the check names the bytes
				# it scans, and a run the message sizes has none. cpio's
				# `name[header.namesize] [nul_terminated]` is unchecked for
				# that reason and `edges`' `name[16]` is not.
				#
				# Wherever it starts: the offset accessor answers, and
				# `validate` has already refused a frame that does not hold
				# the run. C asked for a static offset for each of the two
				# until 26.1540 and 26.1843, and this with it.
				text_attrs = {a.name for a in placement.attrs}
				if text_attrs & {"encoding", "nul_terminated"} \
						and placement.array_count:
					if "nul_terminated" in text_attrs:
						constraints_blob += _struct.pack(
							"<IqBxxx", at, 0, 11)
					encoding = next(
						(a for a in placement.attrs
						 if a.name == "encoding"), None)
					if encoding is not None:
						spelling = getattr(encoding.value, "name", None)
						code = (ENCODING_CODE.get(spelling)
						        if spelling is not None else None)
						source = _encoding_source(encoding)
						if code is not None:
							constraints_blob += _struct.pack(
								"<IqBxxx", at, code, 12)
						elif source is not None:
							# The same two rows the delimited form writes.
							# The mapping itself goes on the SOURCE and is
							# written while the source is the member being
							# processed, because a placement's rows have to
							# be contiguous (26.351).
							held_at = placement_index.get(
								f"{name}.{source}")
							mapping = _encoding_arms(resolved, rstruct,
							                         source)
							if held_at is None or mapping is None:
								whole = False
								continue
							constraints_blob += _struct.pack(
								"<IqBxxx", at, held_at, 15)
						else:
							whole = False
							continue
					continue
				# A data-sized run still carries its
				# encoding (0044): a `u16 data[length]` states that `length`
				# counts code units, and the walker sizes the run from the
				# image and scans it. Unlike the fixed-count branch above,
				# this does not `continue` -- the fits-frame check below still
				# applies to a length the message chose.
				encoding = next(
					(a for a in placement.attrs
					 if a.name == "encoding"), None)
				# Wherever it starts (26.1540).
				if encoding is not None \
						and traverse.data_sized(placement):
					spelling = getattr(encoding.value, "name", None)
					code = (ENCODING_CODE.get(spelling)
					        if spelling is not None else None)
					if code is None:
						whole = False
						continue
					constraints_blob += _struct.pack(
						"<IqBxxx", at, code, 12)
				# A length the message declares has to fit the frame, and
				# that is the only check a plain run carries. `remaining`
				# is what is left by definition and a `while` run stops at
				# the frame, so neither is checked -- asking anyway said
				# BOUNDS for netlink and ipv6ext where C said OK.
				#
				# Asked of the AST rather than of `sized_by`, which holds a
				# path and holds nothing for `payload[length - 8]`: that is
				# a length the message declares whatever arithmetic is
				# wrapped round it, and reading `sized_by` missed it.
				field = members.get(placement.path)
				sized = (field.array.size
				         if isinstance(field, ast.Field) and field.array
				         else None)
				# NOT for a LOCATED member, which "reaches past the frame
				# by construction" (9.8): `at off` puts its bytes where the
				# message says, so whether this frame holds them is the
				# wrong question, and its accessor asks the right one
				# against the message on every call. All four backends
				# exclude it -- `declares_its_own_length` carries
				# `placement.located is None` -- and the packer did not, so
				# the walk refused frames every backend accepts (26.446).
				if sized is not None and isinstance(field, ast.Field) \
						and not isinstance(sized, ast.Remaining) \
						and placement.located is None \
						and field.repeat is None:
					constraints_blob += _struct.pack("<IqBxxx", at, 0, 6)
				continue
			if kind is traverse.Check.DELIMITED:
				# A token set asks the same question a pinned run does --
				# is this span one of these byte runs -- of a member whose
				# extent came from a delimiter rather than from a declared
				# width (0055). One section serves both, because the CHECK
				# is membership either way and the only difference is who
				# sized the span, which the walker has done before it
				# looks. Written here rather than beside `pinned_runs`
				# because a token member is DELIMITED and never REPEATED,
				# and putting it there is how it silently packed nothing.
				if placement.type_name in tokens:
					arms = tuple(resolved.layout.env
					             .token_sets[placement.type_name].values())
					if any(len(run) > PINNED_OCTETS for run in arms):
						whole = False
					else:
						for run in arms:
							pinned_blob += _struct.pack(
								f"<IB{PINNED_OCTETS}s", at, len(run), run)
						constraints_blob += _struct.pack(
							"<IqBxxx", at, len(arms), 14)
						# And, where another member reads its encoding from
						# this one, what each arm means: one row per arm in
						# declaration order, beside the runs a walk matches
						# them against. The two tables are read by position
						# and neither was written for the other -- the runs
						# are the set's own membership check -- so the
						# mapping needs no third table and no name.
						for arm_code in encoding_arms.get(at, ()):
							constraints_blob += _struct.pack(
								"<IqBxxx", at, arm_code, 16)

				# The delimiter has to be there, and for a plain delimited
				# member that is the whole of it.
				#
				# A text number carries two more. Its bytes have to parse
				# in its radix and fit the scalar's domain -- C calls the
				# getter and returns whatever it returns, which for a byte
				# that is not a digit, or a value too large, is
				# CONSTRAINT -- and `[minimal]` forbids a second spelling
				# of a number that already has one.
				if placement.radix is not None and placement.scalar is None:
					whole = False
					continue

				# 8.6.3 again: a run of records ends where the terminator
				# stands in for a record, and is not a member that ends at
				# a delimiter. Asking a run whether it was terminated said
				# CONSTRAINT for `kv_block` where C said OK.
				if placement.type_name in resolved.structs:
					continue
				# And `before` requires nothing: the delimiter belongs to
				# what follows, so its absence means there is nothing after
				# this member rather than that the frame stopped early
				# (`traverse.must_be_terminated`).
				if traverse.must_be_terminated(placement):
					constraints_blob += _struct.pack("<IqBxxx", at, 0, 7)

				# The encoding, over the content the scan found. All four
				# backends check this now; until they did, `[encoding =
				# ascii]` on a delimited member was a claim the schema made
				# and nothing tested.
				spelled = next((a for a in placement.attrs
				                if a.name == "encoding"), None)
				if spelled is not None:
					how = getattr(spelled.value, "name", None)
					code = ENCODING_CODE.get(how) if how is not None else None
					source = _encoding_source(spelled)
					if code is not None:
						constraints_blob += _struct.pack(
							"<IqBxxx", at, code, 12)
					elif source is not None:
						# `[encoding = from(f)]`: the arm `f` holds says
						# which check this is (0058). Two rows carry it,
						# because the question splits in two -- where to
						# look, and what each arm means. This is the first,
						# on the governed member, and its value is where
						# the answer lives rather than what it is. The
						# second is written above, on the SOURCE, because
						# both walkers find a placement's rows by looking
						# for a CONTIGUOUS run of them -- `check_rows` in
						# the C walk searches and then walks outward from
						# what it found. Writing the source's row from here
						# put it after the governed member's and the search
						# could not see it: the C walk answered OK for a
						# body that is not in the encoding its own message
						# named, which is the one wrong answer that reads
						# like a right one.
						# The guard is the mapping's existence rather than
						# its contents: the rows themselves are written
						# above, beside the source's own pinned runs.
						held_at = placement_index.get(f"{name}.{source}")
						mapping = _encoding_arms(resolved, rstruct, source)
						if held_at is None or mapping is None:
							whole = False
							continue
						constraints_blob += _struct.pack(
							"<IqBxxx", at, held_at, 15)
					else:
						whole = False
						continue

				# In C's order, which is the answer and not just the
				# verdict: the terminator first, then the spelling, then
				# the parse. A field of non-digits that also runs off the
				# end is CONSTRAINT for the terminator, and reordering
				# these would answer for a different reason.
				if placement.radix is not None \
						and placement.scalar is not None:
					# 26.1166: a `+` or a `-0` admitted is a parse the walkers
					# do not have, so they decline rather than refuse it.
					if placement.radix_signs:
						whole = False
						continue
					if traverse.spelling_check(placement):
						constraints_blob += _struct.pack(
							"<IqBxxx", at, _spelled(placement), 10)
					# The same, and the signed form's ceiling too. Both
					# walkers derive the floor from this where the placement
					# says signed, which is exact in two's complement and
					# costs the row no second field.
					ceiling = digits_ceiling(placement)
					if ceiling is None:
						whole = False
						continue
					constraints_blob += _struct.pack(
						"<IqBxxx", at, ceiling, 9)
					# ...and then whatever the schema declared about the
					# number. Every backend emits these after the parse now,
					# and none of them did before: a delimited text number's
					# `[min]` and `[max]` were dropped by the same early
					# return in four backends, so `999` passed `[min = 200,
					# max = 599]` everywhere including here.
					for attr in placement.attrs:
						code = {"must_eq": 0, "min": 1,
						        "max": 2}.get(attr.name)
						if code is None or attr.value is None:
							continue
						try:
							held = evaluate(attr.value, resolved.layout.env)
						except SituError:
							whole = False
							continue
						constraints_blob += _struct.pack(
							"<IqBxxx", at, int(held), code)
				continue
			if placement.kind == "variant":
				# The only permissive shape is a `default:` arm that
				# *selects a member*: netlink's `default: opaque rest[...]`
				# takes any discriminant and hands back the bytes, so there
				# is nothing to refuse.
				#
				# Everything else refuses, including a variant that writes
				# no default clause at all. 14.5 makes `error` the default
				# default, so its absence is a rejection rather than a
				# permission -- and reading the absence the other way
				# deferred `validate` for every variant in the tree that
				# simply listed its cases. `edges`' `equalized` and
				# `arm_run` and icmp's `icmp_message` are all that shape,
				# and all three of C's validators emit the check.
				#
				# This is the same mistake 26.89 records for an *enum*
				# whose default is unstated, one construct along, and it
				# was found the same way: by asking what the four backends
				# emit rather than what the AST happens to contain.
				# The operand says which of the two jobs is live: 1 where
				# an unknown discriminant is permitted and only the arm
				# has to validate, 0 where it is a refusal as well.
				permissive = traverse.unmatched_values_pass(placement)
				# A size the variant states is held to the frame before an
				# arm is asked for, as the readers hold it: a value naming
				# no arm in a frame too short is short (26.1591).
				stated = members.get(placement.path)
				if isinstance(stated, ast.Variant) \
						and stated.size is not None \
						and not isinstance(stated.size, ast.Remaining) \
						and placement.located is None:
					constraints_blob += _struct.pack("<IqBxxx", at, 0, 6)
				constraints_blob += _struct.pack(
					"<IqBxxx", at, 1 if permissive else 0, 8)
				# A struct-typed arm runs its own `validate` when it is
				# the one selected, so this struct can answer only when
				# each of those can. They join the fixed point below.
				for arm in placement.arm_cases:
					held_at = placement_index.get(arm.member or "")
					if held_at is None:
						continue
					typed = rows[held_at][1].type_name
					if typed and typed in resolved.structs \
							and _measurable(resolved,
							                resolved.structs[typed]):
						nests.setdefault(name, set()).add(typed)
				continue
			if kind is traverse.Check.NESTED and placement.type_name:
				nests.setdefault(name, set()).add(placement.type_name)
				continue
			whole = False		# a check this image does not carry yet

		# A VARIANT ARM's own constraints (26.418). The loop above walks
		# `own_entries`, which drops a dotted path -- so an arm's checks
		# were never written, and a walk reported `clean` for bytes the
		# four backends refuse.
		#
		# A SECOND, NARROW PASS rather than widening that loop, and the
		# difference was measured. Iterating every entry runs the whole
		# body for an arm and writes rows that belong to a member: a
		# `fits_frame` appeared on nine arm runs across five schemas --
		# `label.body.text`, `record.sealed.fragment`, three of icmp's --
		# which is a claim no backend makes about an arm and which
		# `_arm_selects` already answers from the variant member's own
		# span. So this writes the two families the four backends check on
		# an arm and nothing else.
		#
		# Every arm is placed at the same offset, so these rows describe
		# bytes that belong to whichever arm the discriminant selected.
		# THE GATE IS THE READER'S, and both walkers apply it: with
		# `signed_kind`'s `kind = 2` the two-byte `marker` spans the flag
		# and the trailer, and checking it there would refuse a frame all
		# four backends accept.
		for entry in rstruct.entries:
			placement = entry.placement
			if traverse.is_own_member(rstruct, placement):
				continue	# the loop above already wrote this one
			at = placement_index.get(placement.path)
			if at is None:
				continue
			kind = traverse.classify_check(rstruct, placement,
			                               set(resolved.structs))

			# An arm's `[chars]`, as its four rows, keyed by the arm's own
			# placement and checked only where the arm is selected, as every
			# backend's arm accessor gates it (26.1105).
			held_class = chars.of(placement.attrs)
			if held_class is not None \
					and traverse.arm_of(rstruct, placement) is not None:
				bits = chars.table(held_class)
				for quarter in range(4):
					arm_checks.append((at, _struct.pack(
						"<IqBxxx", at, int.from_bytes(
							bits[quarter * 8:quarter * 8 + 8], "little",
							signed=True), CHECK_CHARS + quarter)))

			# And its `[matches]`, by the same gate (26.1473).
			matched = grammar_of(placement.attrs,
			                     resolved.layout.env.grammars)
			if matched is not None \
					and traverse.arm_of(rstruct, placement) is not None:
				arm_checks.append((at, _struct.pack(
					"<IqBxxx", at, grammar_at(matched), CHECK_MATCHES)))

			# And its `[remaining] max N`, whatever its elements: nothing
			# before asked it of an arm (26.1803).
			if placement.remaining_cap is not None \
					and placement.sized_by == "remaining" \
					and traverse.arm_of(rstruct, placement) is not None:
				arm_checks.append((at, _struct.pack(
					"<IqBxxx", at, placement.remaining_cap,
					CHECK_ELEMENTS_MAX)))

			# A run a terminator ends, as for one outside an arm (26.926),
			# and a `| end` run's row carrying 1, as there (26.927).
			if (placement.delimiters or placement.repeat_while is not None) \
					and placement.type_name in resolved.structs \
					and traverse.asks_its_end(placement):
				arm_checks.append((at, _struct.pack(
					"<IqBxxx", at,
					1 if placement.repeat_while is not None
					and placement.repeat_or_end else 0, 7)))

			# A byte-run enum arm: one row per alternative, keyed by the
			# arm's placement, exactly as a member's pinned run is written.
			pinned = traverse.pinned_runs(placement)
			if pinned is not None:
				if any(len(run) > PINNED_OCTETS for run in pinned):
					whole = False
					continue
				for run in pinned:
					arm_pinned.append((at, _struct.pack(
						f"<IB{PINNED_OCTETS}s", at, len(run), run)))
				arm_checks.append((at, _struct.pack(
					"<IqBxxx", at, len(pinned), 14)))
				continue

			# A token arm (0055) is one of its set's spellings, as a token
			# member is above, and in the same rows: the four backends ask
			# it behind the discriminant, and with no row both walkers
			# passed fuzznet's `rule` over a word no rule spells (26.1676).
			if placement.type_name in tokens and placement.delimiters \
					and traverse.arm_of(rstruct, placement) is not None:
				token_runs = tuple(resolved.layout.env
				                   .token_sets[placement.type_name].values())
				if any(len(run) > PINNED_OCTETS for run in token_runs):
					whole = False
					continue
				for run in token_runs:
					arm_pinned.append((at, _struct.pack(
						f"<IB{PINNED_OCTETS}s", at, len(run), run)))
				arm_checks.append((at, _struct.pack(
					"<IqBxxx", at, len(token_runs), 14)))

			# A RUN arm's span constraints -- a terminator, a declared
			# encoding (26.425). The four backends check these behind the
			# discriminant since 26.422, and the packer wrote no row, so
			# the differential caught `spanned_arm` the moment the corpus
			# carried one: `walker: 0  C: 2` over a `label[4]` holding no
			# terminator. The member path's own two rows, keyed by the
			# arm's placement.
			#
			# `array_count` and a static offset are the member path's
			# conditions too: the check names the bytes it scans, and a
			# run the message sizes has neither a capacity nor a constant
			# to scan from.
			# A DELIMITED arm: the delimiter is there, and the content is
			# in the encoding it claims (26.423). The member path writes
			# exactly these two rows a few hundred lines above; the four
			# backends check both behind the discriminant now, and the
			# packer wrote neither, so the walk reported the FOLLOWING
			# member out of bounds where C reported this one's missing
			# delimiter -- `walker: 1  C: 2`, the same shape `spanned_arm`
			# produced when its rows were missing.
			#
			# No `array_count` condition here, and that is the point: a
			# delimited member has no count, which is why the clause below
			# could never reach it. The scan is what bounds the read, and
			# both walkers already have it.
			# A DELIMITED TEXT NUMBER arm's spelling and digits, before
			# the delimiter row below, because that is the order every
			# reader asks them in and the first failure is the answer
			# (26.852). The member path writes these two a few hundred
			# lines above; this pass wrote neither, so a delimited arm's
			# `decimal`, `[min]` and `[max]` reached none of the six
			# readers -- 26.423's decline, which all four honoured
			# together until its named obstacle was answered.
			if placement.delimiters and placement.radix is not None \
					and placement.type_name not in resolved.structs:
				# 26.1166: a `+` or a `-0` admitted is a parse the walkers
				# do not have, so they decline rather than refuse it.
				if placement.radix_signs:
					whole = False
					continue
				if traverse.spelling_check(placement):
					arm_checks.append((at, _struct.pack(
						"<IqBxxx", at, _spelled(placement), 10)))
				ceiling = digits_ceiling(placement)
				if ceiling is None:
					whole = False
					continue
				arm_checks.append((at, _struct.pack(
					"<IqBxxx", at, ceiling, 9)))

			if placement.delimiters and placement.scalar is not None \
					and placement.type_name not in resolved.structs:
				if traverse.must_be_terminated(placement):
					arm_checks.append((at, _struct.pack(
						"<IqBxxx", at, 0, 7)))
				spelled = next((a for a in placement.attrs
				                if a.name == "encoding"), None)
				if spelled is not None:
					how = getattr(spelled.value, "name", None)
					code = ENCODING_CODE.get(how) if how is not None else None
					if code is not None:
						arm_checks.append((at, _struct.pack(
							"<IqBxxx", at, code, 12)))
					else:
						# `[encoding = from(f)]` needs a row on the SOURCE
						# too, which is a member whose run was closed in
						# the loop above. Disowned rather than half-written,
						# exactly as the counted form below disowns it.
						whole = False
						continue

			text_attrs = {a.name for a in placement.attrs}
			# A run the message sizes carries its encoding too (26.1540).
			if text_attrs & {"encoding", "nul_terminated"} \
					and (placement.array_count
					     or traverse.data_sized(placement)
					     and traverse.arm_of(rstruct, placement) is not None):
				if "nul_terminated" in text_attrs and placement.array_count:
					arm_checks.append((at, _struct.pack(
						"<IqBxxx", at, 0, 11)))
				spoken = next((a for a in placement.attrs
				               if a.name == "encoding"), None)
				if spoken is not None:
					spelling = getattr(spoken.value, "name", None)
					code = (ENCODING_CODE.get(spelling)
					        if spelling is not None else None)
					if code is not None:
						arm_checks.append((at, _struct.pack(
							"<IqBxxx", at, code, 12)))
					else:
						# `[encoding = from(f)]` on an ARM writes rows on
						# the SOURCE as well, and the source is a member
						# whose rows were written in the loop above -- so
						# this one cannot be added here without reopening
						# that placement's run. Disowned rather than
						# half-written.
						whole = False
						continue

			# A RESERVED arm (26.848). The member path writes kind 3 or
			# 4 a few hundred lines above and this pass wrote neither, so
			# a reserved field an arm selects was free in all SIX readers
			# -- the four backends and both walkers -- where one inside a
			# struct arm was always checked, through that struct's own
			# validate. Section 8.8 calls those bits malleability
			# control.
			#
			# The same three-way split the member path makes: `preserve`
			# and `unknown` state no policy and are checked by nobody, and
			# `must_be_one` carries its WIDTH because it means every bit
			# -- a reserved `u4` is compared against 0xF, and a walk that
			# read the kind and assumed 1 would admit exactly the
			# messages the schema refuses.
			#
			# A pad is excluded rather than deferred, and that is a
			# measurement rather than an assumption -- the first version
			# of this comment asserted "no backend checks one" while the
			# emitter clause beside it had just taught all four to. What
			# they emitted was worse than silence: `pad_to(4)` after one
			# byte spans three and the arm's accessor reads ONE of them,
			# so the comparison caught a nonzero first byte and missed
			# the other two, and `01000001` was accepted by all four.
			# `reserved_want` declines a pad for that reason now, so the
			# six readers agree in saying nothing, and the run form that
			# WOULD answer is kind 13 a few hundred lines above -- whose
			# port to an arm is its own piece of work (26.848).
			# The gate is the reader's, as the rows above are.
			#
			# A run of an enum that rejects unknown values: the member
			# path's row, which no arm had (26.1790).
			if traverse.arm_elements(schema_enums, placement) == "enum" \
					and traverse.arm_of(rstruct, placement) is not None:
				each = schema_enums[placement.type_name or ""]
				if each.name not in enum_ids:
					enum_ids[each.name] = len(enum_ids)
					for member in each.members:
						named_value = _member_value(resolved, each, member)
						if named_value is None \
								or not fits_q(int(named_value)):
							whole = False
							continue
						enum_blob += _struct.pack(
							"<IqI", enum_ids[each.name],
							int(named_value), 0)
				arm_checks.append((at, _struct.pack(
					"<IqBxxx", at, enum_ids[each.name], ENUM_EACH)))
				continue

			if placement.kind == "reserved":
				policies = {a.name for a in placement.attrs}
				if policies & {"preserve", "unknown"}:
					continue
				# A PAD is the RUN form (26.848's other half): kind 13
				# scans the aligned span, which is what the member path
				# writes for one a few hundred lines above and what both
				# walkers already read there. The scalar form is wrong for
				# it in a way the accessor made concrete -- `pad_to(4)`
				# after one byte spans three and a scalar read takes one
				# (26.853). A pad whose width the message decides is
				# skipped in silence, as the backends skip it: `size_bits`
				# is 0 and there is no span to name.
				if placement.pad_to is not None:
					if 0 < (placement.size_bits or 0):
						arm_checks.append((at, _struct.pack(
							"<IqBxxx", at, 0, 13)))
					continue
				if placement.array_count is not None \
						or traverse.data_sized(placement):
					# A run of them, as a member's (26.1843): the scalar
					# row read one byte of it.
					arm_checks.append((at, _struct.pack(
						"<IqBxxx", at,
						0xFF if "must_be_one" in policies else 0, 13)))
					continue
				if "must_be_one" in policies:
					if placement.size_bits is None \
							or not 0 < placement.size_bits <= 63:
						whole = False
						continue
					arm_checks.append((at, _struct.pack(
						"<IqBxxx", at,
						(1 << placement.size_bits) - 1, 4)))
					continue
				arm_checks.append((at, _struct.pack("<IqBxxx", at, 0, 3)))
				continue

			# A fixed-width TEXT NUMBER arm (26.850): the spelling row,
			# the digits row, and then the value comparisons below, which
			# is the member path's order a few hundred lines above and has
			# to stay that order -- a field of non-digits that is also
			# padded is a `[minimal]` failure before it is a parse
			# failure, and reordering answers the same verdict for a
			# different reason.
			#
			# It reached neither pass. The member loop drops a dotted path
			# and this one ended by dropping everything that is not
			# `CONSTRAINED`, so a declared `decimal`, `[min]` and `[max]`
			# were enforced by none of the six readers while C published
			# the bounds as `#define`s and all four backends promised the
			# digit check in a docstring.
			if kind is traverse.Check.TEXT_NUMBER:
				if placement.scalar is None or placement.radix is None:
					whole = False
					continue
				# 26.1166: a `+` or a `-0` admitted is a parse the walkers
				# do not have, so they decline rather than refuse it.
				if placement.radix_signs:
					whole = False
					continue
				if traverse.spelling_check(placement):
					arm_checks.append((at, _struct.pack(
						"<IqBxxx", at, _spelled(placement), 10)))
				# `radix_max` rather than the type's maximum, for the
				# member path's measured reason: `decimal u16 code[3]`
				# holds 0..999, and an image carrying 65535 made the
				# walker accept a value C refuses.
				ceiling = digits_ceiling(placement)
				if ceiling is None:
					whole = False
					continue
				arm_checks.append((at, _struct.pack(
					"<IqBxxx", at, ceiling, 9)))

			# A scalar arm's value comparisons, and its enum membership.
			#
			# `DELIMITED` is in the list because a delimited TEXT NUMBER
			# classifies as that rather than as `TEXT_NUMBER` -- the
			# classification names how the span is FOUND, and for an arm
			# the delimiter is the more specific answer. So its `[min]`
			# and `[max]` fell past this test while its digits row was
			# written above, which is half a check: measured, the four
			# backends refused `199` and both walkers took it (26.852).
			# ...and `DELIMITED` only where it is a text NUMBER, which is
			# the clause this nearly asserted of the class: a delimited
			# byte-run arm with a `[max]` would get a value row the four
			# backends do not write, and both walkers would compare it
			# against a scalar read of a SPAN. Nothing in the corpus has
			# that shape, so no image would have changed and nothing would
			# have said so -- which is the night's recurring fault one
			# more time, caught before it landed rather than after.
			if kind is traverse.Check.DELIMITED \
					and placement.radix is None:
				continue
			if kind not in (traverse.Check.CONSTRAINED,
			                traverse.Check.TEXT_NUMBER,
			                traverse.Check.DELIMITED):
				# Everything else an arm can be -- a run of wide values, a
				# delimited or varint arm, a nested struct -- is checked by
				# the arm's own validator or not at all (26.410). Not a
				# reason to disown the struct: the four backends check no
				# more than this, so silence here agrees with them.
				continue
			if traverse.is_float(placement):
				arm_checks.append((at, _struct.pack(
					"<IqBxxx", at, 0, CHECK_IS_FLOAT)))
			for attr in placement.attrs:
				code = {"must_eq": 0, "min": 1, "max": 2}.get(attr.name)
				if code is None or attr.value is None:
					continue
				try:
					held = evaluate(attr.value, resolved.layout.env)
				except SituError:
					# Over a field: its program, as a member's (26.1845).
					written = bound_at.get((placement.path, attr.name))
					if written is None:
						whole = False
						continue
					arm_checks.append((at, _struct.pack(
						"<IqBxxx", at, written, BOUND_BY[attr.name])))
					continue
				if not fits_q(int(held)):
					whole = False
					continue
				arm_checks.append((at, _struct.pack(
					"<IqBxxx", at, int(held), code)))

			# Membership, on the same terms as a member's (26.421). Only
			# where the enum REJECTS an unknown value: `default = pass`
			# admits one by design (section 8.7), and an unstated default
			# IS `error`, which is why this tests for PASS rather than for
			# the absence of ERROR -- reading `None` as `pass` is the bug
			# the member path above records.
			#
			# It was left unwritten until now because an enum-typed scalar
			# arm did not compile in C++ at all (26.411/26.420), so no
			# schema could carry the construct and a row here would have
			# been a check with no backend to agree with. The four
			# backends DO emit it for such an arm, so the gap ran the
			# other way: they would refuse a value both walkers accepted,
			# and nothing could pose the case.
			held_enum = schema_enums.get(placement.type_name or "")
			if held_enum is not None \
					and held_enum.default is ast.EnumDefault.PASS:
				held_enum = None
			if held_enum is not None:
				if held_enum.name not in enum_ids:
					enum_ids[held_enum.name] = len(enum_ids)
					for member in held_enum.members:
						named_value = _member_value(resolved, held_enum, member)
						if named_value is None:
							whole = False
							continue
						if not fits_q(int(named_value)):
							whole = False
							continue
						# Appended rather than merged: `enum_admits` scans
						# this table linearly, so unlike the constraint and
						# pinned tables it carries no ordering requirement.
						enum_blob += _struct.pack(
							"<IqI", enum_ids[held_enum.name],
							int(named_value), 0)
				arm_checks.append((at, _struct.pack(
					"<IqBxxx", at, enum_ids[held_enum.name], 5)))

		# A `refuse` this image could not encode is a refusal the walk
		# cannot make, and `validate` is the one probe that cannot be
		# rendered by halves -- a partial one answers OK where the schema
		# says no.
		# A waived sealed region's own members are checked by `validate`
		# in all four backends (26.1465), and this image has no rows for
		# them: their checks are this struct's while their placements are
		# the region's. A walker that walked on would answer OK where the
		# four refuse, so it declines instead.
		asking = [entry.placement for entry in rstruct.entries
		          if entry.placement.kind == "sealed"
		          and interior.asks(schema, rstruct, entry.placement)]
		waived = any(region.unverified_ok for region in asking)
		validatable[name] = whole and name not in refusal_lost \
			and not waived
		# And a gated region's: its open now refuses a message whose
		# interior breaks one of them (26.1465), so `opened=1` is no longer
		# the constant a walker can print. Bit 2 of the region's flags says
		# so, and both walkers decline that gate's probe.
		# Or the interior's own struct does, or a rule reading into the
		# region (26.1524, 26.1533).
		checked_regions.update(region.path for region in asking
		                       if not region.unverified_ok)

	# Merge the arms' rows into both tables in placement order. A STABLE
	# sort, so that the rows a placement already had keep the order they
	# were written in -- `radix_minimal` before `radix_max`, a pad's bounds
	# before its content policy -- which several checks depend on and which
	# re-sorting by anything else would silently permute.
	def _merged(blob: bytearray, extra: list[tuple[int, bytes]],
			width: int) -> bytearray:
		if not extra:
			return blob
		rows = [(_struct.unpack_from("<I", blob, off)[0],
		         bytes(blob[off:off + width]))
		        for off in range(0, len(blob), width)]
		out = bytearray()
		for _, row in sorted(rows + extra, key=lambda pair: pair[0]):
			out += row
		return out

	constraints_blob = _merged(constraints_blob, arm_checks,
	                           CONSTRAINT_BYTES)
	pinned_blob      = _merged(pinned_blob, arm_pinned, PINNED_BYTES)

	# Ahead of the fixed point, so that a struct holding one is not
	# validatable either. Applied only when the flags were written, it
	# left `struct s { u8 a; inr x; }` validatable over an `inr` that was
	# not, and the Python walker, failing to place the region, answered OK
	# for the parent where the four backends refuse.
	unsized = {owner for owner, placement in rows
	           if placement.path in coverage.unencodable}
	for name in unsized:
		validatable[name] = False

	for _ in range(len(order) + 1):
		changed = False
		for name, _rstruct in order:
			if not validatable[name]:
				continue
			framed = [traverse.holds_of(entry.placement)
			          for entry in _rstruct.entries]
			for inner in (*nests.get(name, ()), *filter(None, framed)):
				if not validatable.get(inner, False):
					validatable[name] = False
					changed = True
					break
		if not changed:
			break

	# A struct with a member whose program did not encode. `_measurable`
	# below asks the RESOLVED SCHEMA whether an extent is computable and
	# never asks whether this image actually carries the program for it, so
	# a struct whose array size failed to compile was still written
	# `validatable | measurable`. A walker then falls back to
	# `placement.size_bits` -- the array's static MINIMUM -- and answers
	# correctly for the smallest message and wrongly by exactly the count
	# thereafter, with `validate` passing throughout (26.487).
	#
	# `whole = False` is this file's established answer, used 31 times: the
	# image cannot carry this check, so the struct is not fully validatable
	# and says so. A missing size program is the one case that never got it.
	#
	# Keyed on placement paths, which is what scopes it: `unencodable` also
	# records relations, whose keys match no placement, so a schema whose
	# RELATION the planner refuses keeps its flags and `test_pack.py:352`
	# still holds.
	structs_blob = bytearray()
	for (name, rstruct), (first, count) in zip(order, spans):
		size = (rstruct.layout.size_bits
		        if rstruct.layout.is_fixed_size else None)
		whole = name not in unsized
		flags = 1 if validatable.get(name) and whole else 0
		if _measurable(resolved, rstruct) and whole:
			flags |= 2
		if traverse.ends_in_the_frame(resolved.structs, rstruct, always=True):
			flags |= 4
		# A minimum of zero that no message reaches: a struct holding the
		# recursion is given one, CBOR's `pair` among them, and a walk that
		# measures a pair at zero met a key the frame cut short (26.1196).
		# A bit of its own rather than a changed minimum, which is also
		# `SIZE_MIN`; an image without it reads as it always did.
		if rstruct.layout.size_bits == 0 \
				and not traverse.may_be_empty(resolved.structs, name):
			flags |= 8
		# AND THE MINIMUM, which this computed and threw away (26.577).
		# `layout.size_bits` is the static minimum for a variable struct,
		# which is what the generated headers carry as `SIZE_MIN` -- and
		# every backend checks a nested view against it while the walker
		# could not, because the image said nothing. `dnsname.question`
		# is the case: its `qname` measures 0 bytes, `name`'s minimum is
		# 1, C answers BOUNDS and the walker answered OK.
		#
		# Appended rather than folded into `size`, so a reader that takes
		# the first sixteen bytes of a row and steps by the section's own
		# stride is unaffected -- which is how `walker/image.py` reads
		# every section.
		#
		# AND THE CEILING a declared cap puts on the frame, where each
		# backend's `check` asks it ahead of the members: `view.limit >
		# SIZE_MAX` (0059). Behind a variable member the run's own cap is
		# asked again in its place, and member order decides which refusal
		# a message earns (26.1681); without the struct's maximum a walker
		# could ask only the run's, and asked it first.
		# In BYTES, as `SIZE_MAX` is: a ceiling in bits passes 32 at half a
		# gigabyte. One no frame length can pass is none.
		ceiling = traverse.enforceable_max(rstruct)
		if traverse.frame_cap(rstruct) is None \
				or rstruct.layout.register is not None \
				or ceiling is None or ceiling >= NONE:
			ceiling = None
		structs_blob += _struct.pack("<IIIIII", first, count, _u32(size),
		                             flags, _u32(rstruct.layout.size_bits),
		                             _u32(ceiling))

	#
	# A TAG'S OWN CODEC JOINS IT TOO (26.579). `checksum u8 crc[4]
	# covers(summed) is crc32` names the codec that computes the checksum,
	# and the table held only a REGION's codec -- so an image said a member
	# was `auth=Covered` and nothing about what covers it. `situ-edit` could
	# not tell an AEAD tag situ cannot compute from a CRC it generates a
	# `_compute` for, wrote a PNG chunk with a stale CRC, and said "situ
	# does not compute it (14.1)" -- true of the first and false of the
	# second.
	# The codec table is built first: a region record points into it.
	kernel_tables: list[list[int]] = []
	tags_blob    = bytearray()
	codec_index: dict[str, int] = {}
	codecs_blob = bytearray()
	for _, placement in rows:
		for named in (placement.codec, placement.tag_codec):
			if named and named not in codec_index:
				codec_index[named] = len(codec_index)
				codecs_blob += _struct.pack(
					"<I", strings.intern(named)) \
					+ _kernel_row(schema, named, kernel_tables)

	varint_index: dict[str, int] = {}
	varints_blob = bytearray()
	arms_blob    = bytearray()
	delims_blob  = bytearray()
	skips_blob   = bytearray()
	# What `[trim]` removes, PER MEMBER and not per schema. `whitespace` is
	# declared per file and `import` splices another file's structs in, so a
	# `[trim]` in an imported file asks that file's set -- which is what
	# `skip` in the same file has always done. A file-level section made the
	# two attributes disagree about one question.
	ws_blob = bytearray()
	regions_blob = bytearray()
	tlvs_blob    = bytearray()
	tlv_rules_blob = bytearray()
	tlv_known_blob = bytearray()
	tlv_parts_blob = bytearray()
	tlv_extends_blob = bytearray()
	index_blob   = bytearray()
	markers_blob = bytearray()

	# The `little` constant a marker is compared against. A walker reads the
	# field big-endian and asks whether it equals this; without it the marker
	# is a number with no question attached.
	marker_decls = {decl.name: decl for decl in schema.decls
	                if isinstance(decl, ast.EndianMarkerDecl)}

	region_owners = _region_owners(rows)

	# THE MEMBERS A TAG'S SPAN MUST NOT END ON: a variant's arms.
	#
	# The span is carried as the first and last covered member, and `last`
	# is the last in BYTE ORDER -- which is the row order for everything
	# except an arm. All six of ICMP's arms sit at the variant's own
	# offset, after `rest` in the table and before it in the message, so
	# taking the highest index gave a span of 8 bytes where RFC 792 sums
	# 21: the arms are four bytes at offset 4, and `rest` is thirteen at
	# offset 8. The checksum came out `e5ca` against a correct `c4e4`.
	#
	# Excluding them is right rather than convenient: exactly one arm is
	# present in any message, they all start where the variant starts, and
	# the variant's own placement is in the list and spans whichever is
	# chosen. So the arm members add no bytes the span does not already
	# have, and only their position in the table was ever misleading.
	#
	# A member INSIDE an arm -- `body.echo.identifier` -- is excluded by
	# the same rule, since its path is under the arm's.
	#
	# `arm.member` and not `arm.path`: the field is spelled `member` on
	# `Arm`, and `getattr(arm, "path", None)` -- which `_arm_fields` above
	# tries first -- returns None for every arm in the corpus. Written
	# that way once here, it excluded nothing and the span stayed wrong
	# while the code read as though it were fixed.

	for at, (owner, placement) in enumerate(rows):
		# And a parameter typed by a marker (`parameter magic order;`),
		# whose argument is the caller's marker as read: the walker compares
		# the ARGUMENT against the same constant.
		if placement.kind == "marker" or (
				placement.parameter and placement.type_name in marker_decls):
			marker_decl = marker_decls.get(placement.type_name or "")
			# One row per `little` literal, where a format writes several
			# (26.975): a walker reads the order as little when any row for
			# the placement matches. The first is the one it always was.
			for literal in (marker_decl.literals("little")
			                if marker_decl is not None else ()):
				little = getattr(literal, "value", None)
				if little is not None:
					markers_blob += _struct.pack("<IqI", at, int(little), 0)
		if placement.varint is not None:
			varint_index.setdefault(placement.varint, len(varint_index))
			varint_decl = varint_decls.get(placement.varint)
			# `quic` is big with no terminal bits, which `be128` cannot be:
			# it has no groups, so the byte that would say what the last
			# group carries says there are none.
			big  = (varint_decl is not None
			        and varint_decl.encoding is not ast.VarintEncoding.LEB128)
			# BIT 4 IS THE TRANSFORM, and the record carried no room for
			# it until now -- so both walkers answered a `svar`'s RAW
			# encoding where all four backends answered the decoded value,
			# reading -1 as 1 and 1 as -2. Measured 2026-10-23 on a
			# two-element run: the walkers said 1 and 6, the backends -1
			# and 3. Unexercised, because the corpus declares one varint
			# type and it has no transform -- so the four-way differential
			# and the two-walker differential both passed over a
			# divergence that was certain (26.687).
			# The placement's own fact rather than the declaration looked
			# up again: `varint_signed` is beside `varint_minimal` for
			# exactly this reason, and two readings of one declaration are
			# two things to be wrong.
			zigzag = placement.varint_signed
			varints_blob += _struct.pack(
				"<IIBBBx", at, strings.intern(placement.varint),
				min(varint_decl.max_bytes if varint_decl else 10, 255),
				min(varint_decl.terminal_bits if varint_decl else 7, 255),
				(1 if placement.varint_minimal else 0) | (2 if big else 0)
				| (4 if zigzag else 0))
		# The discriminant is what makes an arm answerable: without it a
		# walker has the cases and no way to say which one this message
		# selected, which is the whole question the probe asks.
		# The arms table carries a placement index and no base, so a
		# discriminant inside a nested struct has nowhere to put one:
		# `None` says the walker cannot tell which arm was selected, which
		# is the answer it already gives for a discriminant it cannot read
		# (26.184).
		chose  = resolve_path(placement.discriminant, owner) \
			if placement.discriminant and placement.discriminant != "remaining" \
			else None
		selects = chose[0] if chose is not None and len(chose) == 2 \
			and not chose[1] else None
		reads = parsed(placement.discriminant) \
			if placement.discriminant and selects is None \
			and placement.discriminant != "remaining" else None
		if reads is not None and (chose is not None or not isinstance(
				reads, (ast.NameRef, ast.Access))):
			start = len(program.code)
			try:
				program.compile(reads, lambda p: resolve_path(p, owner),
				                consts, enum_members)
				program.emit(Op.END)
				selects = PROGRAM_SELECTS | start
			except PackError as why:
				# As a field nothing here can reach leaves it: the walker
				# cannot tell which arm. One through a struct with an
				# argument refused the whole image (26.2043).
				del program.code[start:]
				coverage.unencodable[placement.path] = str(why)
		if placement.discriminant == "remaining":
			# `switch (remaining)` (26.1125): no field selects the arm, the
			# bytes from the variant to the frame's end do.
			selects = REMAINING_SELECTS
		for arm in placement.arm_cases:
			value, chosen, arm_kind = _arm_fields(arm)
			# A `u64` discriminant may name a case above the slot, which
			# is signed (26.442): the same bits, as the C walker has
			# always compared them (26.1912). Such a row was left out and
			# the struct disowned, and what reads a member behind the
			# variant asked the table all the same.
			if value > Q_MAX:
				value -= 1 << 64
			arms_blob += _struct.pack(
				"<IIqIB3x", at, _u32(placement_index.get(chosen or "")),
				value, _u32(selects), arm_kind)
		# One ROW per alternative, all under the same placement index. The
		# table is sorted by placement and a walker binary-searches it, so
		# consecutive rows for one member cost the format nothing new -- and
		# `until "," | "]" | "}"` is three rows rather than a record that
		# would have to carry a count and a bound on it.
		#
		# `quote`, `escape` and `cap` belong to the member and are repeated
		# on each row rather than being read from the first: a walker that
		# found the second row first would otherwise get zero for all three,
		# and which row it finds first is a property of a binary search.
		for one in placement.delimiters:
			raw = one[:15]
			delims_blob += _struct.pack(
				"<IIIIBB15s3x", at,
				_u32(placement.delimiter_quote),
				_u32(placement.delimiter_escape),
				_u32(placement.delimiter_cap),
				len(raw), 1 if placement.delimiter_consumed else 0, raw)
		# One row per byte of the set, consecutive under this placement --
		# the delimiter table's arrangement, for its reason: the table is
		# sorted by placement and binary-searched, so consecutive rows cost
		# nothing and no row has to carry a count.
		for byte in placement.skip:
			skips_blob += _struct.pack("<IB3x", at, byte)
		# The same arrangement for `[trim]`, and written only where the
		# attribute is: a member with no `[trim]` has no set to state, and a
		# walker reading no row for one falls back to OWS -- which is what an
		# image written before this section carried means.
		if placement.trimmed:
			for byte in placement.trim_set:
				ws_blob += _struct.pack("<IB3x", at, byte)

		if placement.regions:
			flags = (1 if placement.sealed_by else 0) \
				| (2 if placement.unverified_ok else 0) \
				| (4 if placement.kind == "sealed"
				   and placement.path in checked_regions else 0)
			# `region_at`, not `owner`: this loop already binds `owner` to
			# the struct's name, and the shadow made the index a string to
			# every reader including mypy.
			#
			# Computed once for the whole table rather than searched per
			# row, because the relation is containment over paths and a
			# per-row search is what reached across a struct boundary
			# (26.523).
			region_at = region_owners.get(at)
			# A struct the region holds has its own members here as well,
			# and a walk summing the region counts the struct (26.1834).
			if region_at is not None and "." in placement.path[
					len(_region_scope(rows[region_at][1])) + 1:]:
				flags |= 8
			regions_blob += _struct.pack(
				"<IIIB3x", at, _u32(region_at),
				_u32(codec_index.get(placement.codec or "")), flags)
		# A TAG, WHAT COMPUTES IT, AND THE BYTES IT COVERS (26.579).
		# `covers(summed)` names regions and an `authenticated` region has
		# no placement of its own, so the span is carried as the first and
		# last MEMBER inside the covered regions -- which is what a reader
		# can locate, having every member's offset and size already. A tag
		# whose coverage is not one contiguous run carries `NONE` for both
		# and a reader declines rather than checksumming a gap.
		# `covers(before)` names no region, and its span is the message's
		# rather than the struct's: every byte from the first up to the tag
		# (26.1050). So the row carries no members and says so in bit 1 of
		# the flag word, and a reader takes the span from the message it
		# holds (26.1062).
		if placement.tag_covers or placement.tag_before \
				or placement.tag_after or placement.tag_message:
			# `traverse.covered_ends` AND NOT A COPY HERE (26.609).
			# This was a comprehension over the packer's own row table with
			# an `in_arm` closure beside it, and rung 2's builder asks the
			# same question -- does a tag cover bytes written after itself.
			# Two derivations of that would be two answers, so the rule
			# moved to the module whose header says it exists because five
			# places had grown their own copy of one.
			#
			# The mapping back to row indices stays here, because a row
			# index is the IMAGE's vocabulary and not the schema's: what
			# `traverse` answers is which members, and which placement each
			# one is written as is this function's own bookkeeping.
			#
			# `covered_rows` and not `inside`: this function already
			# binds `inside` to a `Placement` eleven hundred lines up, and
			# mypy caught the collision before anything ran. A long
			# function wants names that cannot be two things.
			row_of = {held.path: i
			          for i, (held_owner, held) in enumerate(rows)
			          if held_owner == owner}
			covered_rows = [row_of[held.path] for held
			                in traverse.covered_ends(
			                    resolved.structs[owner], placement)
			                if held.path in row_of] \
				if placement.tag_covers else []
			tags_blob += _struct.pack(
				"<IIIIIII", at,
				_u32(codec_index.get(placement.tag_codec or "")),
				_u32(covered_rows[0] if covered_rows else None),
				_u32(covered_rows[-1] if covered_rows else None),
				# `[self_as]`: what the tag's OWN bytes read as while the
				# algorithm runs over them, which the four internet
				# checksums here need and a PNG CRC outside its coverage
				# does not. A value rather than a flag because tar's
				# header sum uses spaces (14.2).
				_u32(traverse.self_as(placement.attrs)),
				# `prefix(...)`: bytes the sum runs over that the message
				# does not contain -- TCP's and UDP's pseudo-header, whose
				# addresses come from a layer this schema does not
				# describe (14.2a). A reader without them must DECLINE,
				# and without this field it would instead sum one span and
				# report a confident wrong answer. Bit 1: `covers(before)`,
				# whose span is the message ahead of the tag (26.1062); a
				# reader that predates it sees the word nonzero and
				# declines, as it should.
				#
				# Bit 2 and bits 8-31: the prefix's size in bytes, where its
				# struct is fixed-size (26.1066). A reader handed a
				# pseudo-header holds it to this length as the backends
				# hold theirs to `PREFIX_BYTES`, and without it would sum a
				# short one confidently. A reader older than this sees bits
				# it does not know and declines.
				(1 if placement.tag_prefix else 0)
				| (2 if placement.tag_before else 0)
				# Bits 3 and 4: `covers(after)` and `covers(message)`,
				# its twins (26.1117) -- from the end of the tag's own
				# struct to the message's end, and the whole message.
				| (8 if placement.tag_after else 0)
				| (16 if placement.tag_message else 0)
				| _prefix_size_bits(resolved, placement),
				# The order the codec's OUTPUT is stored in. Not
				# `placement.endian`, which is deliberately None on a
				# `u8 crc[4]` because the member's own bytes have no
				# order; what has one is the number. WOZ2 stores its CRC
				# little-endian where PNG stores its big, so a reader
				# assuming either is right by luck in this corpus.
				ENDIAN.get(placement.tag_codec_endian, 0))

		if placement.tlv_grammar is not None:
			# Bit 0: `ordering = ascending` (26.741). Bit 1: the region names
			# `known` tags and refuses every other (26.738). Bit 2: it admits
			# some of those tags once at most (26.740). Bit 3: a `known`
			# value is held to its `type` (26.1167). A walker can enforce
			# none of them, the image carrying neither the tags nor the part
			# they are matched on, and so must decline rather than call such
			# a region valid.
			regions = ((1 if placement.tlv_ordered else 0)
			           | (2 if traverse.tlv_admitted_tags(placement) is not None
			              else 0)
			           | (4 if traverse.tlv_single_tags(placement) else 0)
			           | (8 if traverse.tlv_typed_tags(schema, placement,
			                                           resolved.structs)
			              else 0))
			tag_bytes, tag_terminal, tag_flags = _number_params(
				varint_decls.get(placement.tlv_tag_varint or ""),
				_tlv_tag_name(placement), placement.endian,
				placement.marker is not None)
			# Bit 4 and the eight bytes after the identity: the raw tag that
			# ends the region (`end = 0xFF`, 26.1261). Not a policy, so not
			# in the low nibble a walker declines on.
			end_tag = placement.tlv_grammar.end
			tlvs_blob += _struct.pack(
				"<IBBBxIBBBxIQ", at,
				regions | (16 if end_tag is not None else 0),
				_policy(placement.tlv_unknown),
				_policy(placement.tlv_duplicates),
				_u32(tlv_selector_at.get(placement.path)),
				tag_bytes, tag_terminal, tag_flags,
				_u32(tlv_identity_at.get(placement.path)),
				end_tag or 0)
			# Its parts' programs and the parts read on from after the tag,
			# in declaration order, which is the order a walker applies
			# them in (26.1262).
			part_names = [decoded.name
			              for decoded in placement.tlv_grammar.tag_decode]
			for part_slot, part_code in enumerate(
					tlv_parts_at.get(placement.path, [])):
				tlv_parts_blob += _struct.pack("<III", at, part_slot,
				                               part_code)
			for extended, ext_cases in placement.tlv_grammar.extend:
				for ext_label, ext_wide, ext_bias in ext_cases:
					tlv_extends_blob += _struct.pack(
						"<IIQII", at, part_names.index(extended), ext_label,
						ext_wide, ext_bias)
			# Each tag `known` names, with what the region's policies say
			# of it: bit 0 admitted where `unknown = error` refuses the
			# rest, bit 1 admitted once (26.738, 26.740).
			known_admitted = traverse.tlv_admitted_tags(placement)
			known_once     = set(traverse.tlv_single_tags(placement))
			known_typed    = {one.tag: one for one in traverse.tlv_typed_tags(
				schema, placement, resolved.structs)}
			for known_tag in sorted({one.tag for one in
			                         placement.tlv_grammar.known}):
				held_type = known_typed.get(known_tag)
				typed_form = (0 if held_type is None
				              else 2 if held_type.most is not None
				              else 3 if held_type.struct is not None else 1)
				# 255: held to a type this row cannot carry -- an element
				# wider than its sixteen bits -- which a walker declines.
				if held_type is not None and held_type.element_bytes > 0xFFFF:
					typed_form = 255
				# One struct over the whole value (26.1956): 255 again, with
				# the struct named, and where the width is the wire it is on
				# with, above it, how deep it is followed where it can hold
				# this struct again (26.1957). A walker of 1.24 or older
				# declines it.
				if held_type is not None and held_type.fills \
						and (held_type.wire or 0) < 0xFF:
					tlv_known_blob += _struct.pack(
						"<IqBBHI", at, known_tag,
						(1 if known_admitted is not None
						 and known_tag in known_admitted else 0)
						| (2 if known_tag in known_once else 0)
						| (4 if held_type.malformed else 0), 255,
						(0xFF if held_type.wire is None else held_type.wire)
						| min(held_type.bound or 0, 0xFF) << 8,
						_u32(struct_index.get(held_type.struct or "")))
					continue
				tlv_known_blob += _struct.pack(
					"<IqBBHI", at, known_tag,
					(1 if known_admitted is not None
					 and known_tag in known_admitted else 0)
					| (2 if known_tag in known_once else 0),
					typed_form,
					held_type.element_bytes
					if held_type is not None and typed_form != 255 else 0,
					_u32(struct_index.get(held_type.struct or "")
					     if held_type is not None else None))
			# One row per rule, consecutive under this placement -- the
			# delimiter table's arrangement, for its reason: the table is
			# sorted by placement and binary-searched, so consecutive rows
			# cost nothing and no row has to carry a count.
			# `value_rule` and `rule_kind` rather than `rule` and `kind`:
			# both are bound in this scope already, and shadowing them
			# made the whole loop a type error rather than a wrong image.
			for value_rule in _value_rules(placement.tlv_grammar):
				rule_kind = TLV_RULE_KIND.get(value_rule.kind)
				if rule_kind is None:
					coverage.unencodable[placement.path] = (
						f"a tlv value rule of kind `{value_rule.kind}`")
					continue
				len_bytes, len_terminal, len_flags = _number_params(
					varint_decls.get(value_rule.length_type or ""),
					value_rule.length_type, placement.endian,
					placement.marker is not None)
				tlv_rules_blob += _struct.pack(
					"<IqBBxxIBBBxI", at,
					0 if value_rule.label is None else value_rule.label,
					rule_kind, 1 if value_rule.label is None else 0,
					_u32(value_rule.size),
					len_bytes, len_terminal, len_flags,
					_u32(tlv_size_at.get((placement.path, value_rule.label))))
		if placement.index_table is not None:
			entry_bytes = traverse.index_entry_bytes(placement)
			# And WHICH member a `base = <member>` table is measured
			# from, which the kind alone did not say: a walker could
			# not find an element without it, and an element's
			# validation needs one (26.792). A fifth word, so an image
			# packed before it reads by stride and finds `NONE`.
			base_member = getattr(placement.index_table, "base_member", None)
			base_at = next((i for i, (_held_owner, held) in enumerate(rows)
			                if base_member is not None
			                and held.path == f"{owner}.{base_member}"), None)
			index_blob += _struct.pack(
				"<IIIB3xI", at,
				_u32(None if entry_bytes is None else entry_bytes * 8),
				_u32(index_count_at.get(placement.path)),
				_index_base(placement), _u32(base_at))

	# Which member carries each struct's version. `Placement.version_field`
	# already names it -- the layout resolves `[version = ver]` onto every
	# member of the struct -- so this is the name turned into an index, not a
	# second reading of the attribute.
	versions_blob = bytearray()
	for shape, (name, _rstruct) in enumerate(order):
		carries = version_of.get(name)
		if carries is not None:
			versions_blob += _struct.pack("<II", shape, carries)

	# How deep a recursive struct may nest, and how deep the schema asks a
	# reader to follow it (0054). Two numbers because they answer different
	# questions -- past `depth` a message is malformed, past `limit` it is
	# well formed and refused anyway -- and a side table because almost no
	# struct names itself.
	#
	# Without this a walker compares its own compiled-in ceiling against
	# nothing: `WALK_DEPTH_MAX` was chosen for this corpus, and a schema
	# declaring 32 against a walker allowing 8 disagreed in silence, the walk
	# simply stopping early.
	depths_blob = bytearray()
	for shape, (name, _rstruct) in enumerate(order):
		if not traverse.is_recursive(resolved.structs, name):
			continue
		depths_blob += _struct.pack(
			"<III", shape,
			traverse.declared_depth(schema, name),
			traverse.depth_limit(schema, name))

	# -- cross-message relations (26.95) --------------------------------
	#
	# Emitted after every other program so that appending to `program.code`
	# here cannot move an offset another section already recorded. The
	# struct ids are positions in `order`, which is what every other
	# reference into the struct table already means.
	relations_blob  = bytearray()
	musts_blob      = bytearray()

	for decl in schema.relations():
		params = {param.name: param for param in decl.params}
		shapes = [shape_of.get(param.type_name) for param in decl.params]
		if any(shape is None for shape in shapes):
			coverage.unencodable[f"relation {decl.name}"] = \
				"a parameter has no struct in this image"
			continue

		def resolve_arg(path: str,
		                params: dict[str, ast.RelationParam] = params
		                ) -> tuple[int, int] | None:
			head, _, rest = path.partition(".")
			param = params.get(head)
			if param is None or not rest:
				return None
			found = resolve_in(param.type_name, rest.split("."))
			# `ARG_FIELD` carries a parameter and an index and no base, so a
			# nested target is one this cannot express. Refusing is what the
			# caller already handles.
			if found is None or found[1]:
				return None
			return (list(params).index(head), found[0])

		# `compile_relation` trusts `situc.relation` to have refused
		# everything it cannot emit, and that stopped being true when a
		# relation learned to compare arrays: the program would carry a
		# scalar read of a run, which the walker refuses at evaluation time
		# rather than here. The image says what it can answer, so a relation
		# it cannot is recorded as unencodable instead of encoded wrongly.
		#
		# The four compiled backends emit it. Teaching the image would mean a
		# new opcode in three implementations -- the packer, `walker/vm.py`
		# and `walker/c/situ_walk.c` -- with the drift test that ties them
		# together, which is its own piece of work rather than a line here.
		try:
			if any(one.bytes_equal is not None
			       for one in plan_relation(decl, resolved)):
				coverage.unencodable[f"relation {decl.name}"] = (
					"compares arrays, and the image's expression VM reads "
					"scalars")
				continue
		except RelationRefused as why:
			# Not expressible at all. Recorded rather than dropped in
			# silence: `situc pack` runs no backend, so nothing else in this
			# command has said anything, and `Coverage` exists because an
			# image is opaque. A relation that vanished between the schema
			# and the image with no line naming it is the shape 26.76 keeps
			# finding -- a report that reads clean over something it dropped.
			coverage.unencodable[f"relation {decl.name}"] = str(why)
			continue

		first = len(musts_blob) // RELATION_MUST_BYTES
		try:
			for must in decl.body:
				at = len(program.code)
				program.compile_relation(must.expr, resolve_arg)
				program.emit(Op.END)
				musts_blob += _struct.pack("<II", at, 0)
		except PackError as why:
			coverage.unencodable[f"relation {decl.name}"] = str(why)
			del musts_blob[first * RELATION_MUST_BYTES:]
			continue

		relations_blob += _struct.pack(
			"<IIIIII", strings.intern(decl.name), shapes[0] or 0,
			shapes[1] or 0, first, len(decl.body), 0)
		coverage.relations += 1

	sections.append((SECTION_STRUCTS, bytes(structs_blob), STRUCT_BYTES))
	sections.append((SECTION_PLACEMENTS, b"", PLACEMENT_BYTES))	# filled below
	sections.append((SECTION_CODE, bytes(program.code), 1))
	for section, blob, stride in (
			(SECTION_ARMS, arms_blob, ARM_BYTES),
			(SECTION_DELIMITERS, delims_blob, DELIMITER_BYTES),
			(SECTION_SKIPS, skips_blob, SKIP_BYTES),
			(SECTION_WHITESPACE, ws_blob, WHITESPACE_BYTES),
			(SECTION_REGIONS, regions_blob, REGION_BYTES),
			(SECTION_CODECS, codecs_blob, CODEC_BYTES),
			(SECTION_TAGS, tags_blob, TAG_BYTES),
			(SECTION_KERNEL_TABLES,
			 b"".join(_struct.pack(f"<{len(one)}I", *one)
			          for one in kernel_tables),
			 KERNEL_TABLE_BYTES),
			(SECTION_VARINTS, varints_blob, VARINT_BYTES),
			(SECTION_TLVS, tlvs_blob, TLV_BYTES),
			(SECTION_TLV_RULES, tlv_rules_blob, TLV_RULE_BYTES),
			(SECTION_TLV_KNOWN, tlv_known_blob, TLV_KNOWN_BYTES),
			(SECTION_RUN_RULES, run_rules_blob, RUN_RULE_BYTES),
			(SECTION_TLV_PARTS, tlv_parts_blob, TLV_PART_BYTES),
			(SECTION_TLV_EXTENDS, tlv_extends_blob, TLV_EXTEND_BYTES),
			(SECTION_INDEXES, index_blob, INDEX_BYTES),
			(SECTION_ARGUMENTS, arguments_blob, ARGUMENT_BYTES),
			(SECTION_HOLDS, holds_blob, HOLDS_BYTES),
			(SECTION_ORDERINGS, orderings_blob, ORDERING_BYTES),
			(SECTION_MARKERS, markers_blob, MARKER_BYTES),
			(SECTION_CONSTRAINTS, constraints_blob, CONSTRAINT_BYTES),
			(SECTION_ENUM_VALUES, enum_blob, ENUM_VALUE_BYTES),
			(SECTION_VERSIONS, versions_blob, VERSION_BYTES),
			(SECTION_DEPTHS, depths_blob, DEPTH_BYTES),
			(SECTION_RELATIONS, relations_blob, RELATION_BYTES),
			(SECTION_RELATION_MUSTS, musts_blob, RELATION_MUST_BYTES),
			(SECTION_PINNED_RUNS, pinned_blob, PINNED_BYTES),
			(SECTION_MESSAGES, messages_blob, MESSAGE_BYTES),
			(SECTION_LETS, lets_blob, LET_BYTES),
			(SECTION_GRAMMARS, grammars_blob, 1),
			(SECTION_FOLLOWS, follows_blob, FOLLOW_BYTES),
			(SECTION_RULE_OUTERS, rule_outers_blob, RULE_OUTER_BYTES),
			*_registry_sections(schema, strings, shape_of, let_row,
			                    placement_index)):
		if blob:
			sections.append((section, bytes(blob), stride))

	placements_blob = bytearray()
	for owner, placement in rows:
		flags = 0
		if placement.offset_bits is not None:
			flags |= OFFSET_KNOWN
		if placement.frame_relative:
			flags |= FRAME_RELATIVE
		if placement.size_max_bits == placement.size_bits:
			flags |= SIZE_FIXED
		if placement.frame_base_dynamic:
			flags |= FRAME_BASE_DYNAMIC
		if placement.pinned_bits is not None:
			flags |= PINNED
		if placement.scalar is not None and placement.scalar.signed:
			flags |= SIGNED
		# A ZIGZAG VARINT HOLDS A SIGNED VALUE, and a varint has no
		# `scalar` for the branch above to ask -- its width is in its own
		# bytes. So the flag was clear, and a reader printing through it
		# showed -1 as 18446744073709551615 while the backends, whose
		# accessor returns `int64_t`, printed -1. Measured as a two-walker
		# divergence on `edges.varint_signed`, where the BITS agreed and
		# only the signedness anybody would print them with did not
		# (26.687).
		if placement.varint is not None and placement.varint_signed:
			flags |= SIGNED
		if placement.marker is not None:
			flags |= MARKER_GOVERNED
		if placement.tag_covers or placement.tag_before \
				or placement.tag_after or placement.tag_message:
			flags |= IS_TAG
		# Bit 3 is packed decimal, and its digit count shares `radix_digits`
		# with a text number's for the reason `_signed` gives one axis over:
		# "which of those is right is not something a walk can infer from the
		# bytes, so it is a fact the image has to state" (26.81). The image
		# did not state this one, so the walker read `bcd2 seconds` holding
		# 0x45 as 69 where C read 45, and rejected a valid DS1307 reading
		# that C accepted (26.222).
		scalar = placement.scalar
		is_bcd = scalar is not None and scalar.is_bcd
		text = (1 if placement.radix_minimal else 0) \
			| (2 if placement.trimmed or placement.radix_padded else 0) \
			| (4 if placement.case_insensitive else 0) \
			| (8 if is_bcd else 0) \
			| (16 if placement.scaled else 0) \
			| (32 if placement.peek or placement.shares_byte else 0) \
			| (TEXT_PARAMETER if placement.parameter else 0) \
			| (TEXT_FRAME_CAP if placement.remaining_cap is not None else 0)
		placements_blob += _struct.pack(
			"<BBBB",
			_kind_of(placement),
			ENDIAN.get(placement.endian, 0),
			BIT_ORDER.get(placement.bit_order, 0),
			flags,
		)
		placements_blob += _struct.pack(
			"<IIIIIIIIIBBHHHH",
			# Not known and still a number: measured from the frame's end,
			# in bits like any other offset here (26.905).
			_u32(placement.offset_bits if placement.from_end is None
			     else placement.from_end * BITS_PER_BYTE),
			_u32(placement.size_bits),
			_u32(placement.size_max_bits),
			_u32(placement.element_bits),
			_u32(placement.array_count),
			_u32(code_at.get(placement.path)),
			_u32(struct_index.get(placement.type_name)),
			_u32(located_at.get(placement.path)),
			_u32(repeat_at.get(placement.path)),
			_radix(placement),
			text,
			(min(placement.array_count or 0, 0xFFFF) if placement.radix
			 else scalar.digits if is_bcd and scalar is not None else 0),
			min(placement.since or 0, 0xFFFF),
			min(placement.repeat_cap or 0, 0xFFFF),
			min(placement.pad_to or 0, 0xFFFF),
		)
	sections[1] = (SECTION_PLACEMENTS, bytes(placements_blob), PLACEMENT_BYTES)

	# The tail interns into the *core* pool rather than opening one of its
	# own under the same tag. Interning it after everything the core needs
	# leaves every core offset where it was -- the merged pool begins with
	# the core pool, byte for byte -- so `--metadata` stays additive and a
	# codec name, a varint encoding name or a relation's name resolves to
	# the same string with the tail as without it.
	tail = (_metadata(order, rows, resolved, strings, schema_enums)
	        if metadata else [])
	if strings.data:
		sections.append((SECTION_STRINGS, bytes(strings.data), 1))
	sections.extend(tail)

	out = _assemble(sections, metadata)
	coverage.structs    = len(order)
	coverage.placements = len(rows)
	for family, present in CONSTRUCTS:
		count = sum(1 for _, placement in rows if present(placement))
		if not count:
			continue
		coverage.carried[family] = count
		if family not in ENCODED:
			coverage.unencoded[family] = count
	return bytes(out), coverage


def _member_value(resolved: ResolvedSchema, enum: ast.EnumDecl,
		member: ast.EnumMember) -> int | None:
	"""What an enum member is worth, as the layout evaluated it.

	Not `member.value.value`: for `more = ','` that is the character, and
	the number is the encoding's (`CharLiteral.code`). The packer read the
	raw node and crashed on `int(',')` the first time a schema closed a
	separator with a character -- `example/json`, 26.1202 -- where every
	backend, reading the evaluated table, compiled.
	"""
	held = resolved.layout.env.enums.get(enum.name, {}).get(member.name)
	return held if isinstance(held, int) else None


def _metadata(order: list[tuple[str, ResolvedStruct]],
              rows: list[tuple[str, Placement]],
              resolved: ResolvedSchema,
              pool: _Pool,
              enums: Mapping[str, ast.EnumDecl]) -> list[tuple[int, bytes, int]]:
	"""The optional tail, as sections: the names and the capability vectors.

	These are what a walk needs in order to be *read*, not in order to work,
	which is the line the core/tail split is drawn on. A device omits them and
	loses nothing it executes; a dissector asks for them and can print.

	Returned as directory entries rather than one blob so that the tail is
	made of ordinary sections: a walker that wants names and not vectors
	takes one and skips the other, with no tail-specific parsing at all.

	The names go into the caller's pool -- the core one -- because the image
	has exactly one string section and a walker keeps the last entry under a
	tag. A pool of its own here was a second `strings = 4`, which shadowed
	the core pool rather than adding to it: with `--metadata`, dns's relation
	named `reply_to` read back as `dns_header`, and packet's codec name
	`aes_gcm_128` as `header`. Interning here rather than there also means
	the tail's offsets are the merged pool's, which is the pool a walker
	loading this image has.
	"""
	names = bytearray()
	for name, _ in order:
		names += _struct.pack("<I", pool.intern(name))
	for _, placement in rows:
		names += _struct.pack("<I", pool.intern(placement.path))

	vectors = bytearray()
	for owner, placement in rows:
		entry = resolved.find(placement.path)
		for axis in Axis:
			value  = entry.vector.get(axis) if entry is not None else None
			domain = [str(name) for name in DOMAINS[axis]]
			# The base, not the rendering. A value carrying a parameter --
			# `Covered(checksum)`, `AbsoluteStatic(0x06)`, `Fixed(2)` -- never
			# matched a domain name, so it encoded as 0xFF, which is the byte
			# for "this walker could not tell". Two states, one evidence
			# (invariant 154): a field a tag authenticates was indistinguishable
			# from a field whose auth nobody worked out, and that distinction is
			# exactly the one a reader needs before writing. 289 of 1573 bytes
			# across five examples were 0xFF and 289 of them had a value.
			#
			# The parameter is still not carried. Encoding it is a format
			# change and this is not one: the stride, the meaning of a byte,
			# and every reader that skips the section are unchanged.
			shown  = value.base if value is not None else None
			vectors.append(domain.index(shown)
			               if shown is not None and shown in domain else 0xFF)

	# AN ENUM'S MEMBERS BY NAME, for a field typed by one (26.1114). The
	# core carries a closed enum's VALUES (`enum_values`), which answer
	# whether a value is a member and cannot say what it is called; an
	# open one (`default = pass`) carries nothing at all, since no walk
	# checks it. An editor offering `server` rather than asking for 4
	# needs both kinds, so this is the tail's, keyed by placement, with
	# whether a value outside the list is admitted. A byte-run enum
	# (`u8[2] { bmp = "BM" }`) is a signature rather than a choice, and is
	# left out, as is a member whose value is not a number the row holds.
	choices = bytearray()
	for index, (_, placement) in enumerate(rows):
		held = enums.get(placement.type_name or "")
		if held is None or held.width is not None:
			continue
		admits = held.effective_default is ast.EnumDefault.PASS
		for member in held.members:
			worth = _member_value(resolved, held, member)
			if worth is None or not fits_q(worth):
				continue
			choices += _struct.pack("<IIqB7x", index,
			                        pool.intern(member.name), worth,
			                        int(admits))

	return [
		(SECTION_NAMES, bytes(names), 4),
		(SECTION_VECTORS, bytes(vectors), len(list(Axis))),
		(SECTION_CHOICES, bytes(choices), CHOICE_BYTES),
	]


def _registry_sections(schema: ast.Schema, strings: "object",
		shape_of: dict[str, int],
		let_row: dict[tuple[str, str], int],
		placement_index: dict[str, int]) -> list[tuple[int, bytes, int]]:
	"""A registry's cells and their policy words, as `std/image.situ`'s
	`image_registry_entry` and `image_registry_word` (0070)."""
	from situc.wellformed import _policy_words, cell_value

	entries = bytearray()
	words   = bytearray()
	structs = {decl.name: decl for decl in schema.structs()}
	policies = {decl.name for decl in schema.policies()}
	for registry in schema.registries():
		for entry in registry.entries:
			shape = shape_of.get(entry.type_name)
			if shape is None:
				continue		# a type the image has no shape for
			held = {attr.name: attr for attr in entry.attrs}

			def number(name: str, otherwise: int) -> int:
				attr = held.get(name)
				return attr.value.value if attr is not None else otherwise  # type: ignore[union-attr]

			def text(name: str | None, raw: str | None = None) -> int:
				said = raw if name is None else (
					held[name].value.value if name in held else None)  # type: ignore[union-attr]
				return NONE if said is None else strings.intern(said)  # type: ignore[attr-defined]

			value = cell_value(structs[entry.type_name])
			kind, at = 0, NONE
			if value is not None and (entry.type_name, value) in let_row:
				kind, at = 1, let_row[(entry.type_name, value)]
			elif value is not None and \
					f"{entry.type_name}.{value}" in placement_index:
				kind, at = 2, placement_index[f"{entry.type_name}.{value}"]
			safe = held.get("safe")
			row  = len(entries) // REGISTRY_BYTES
			entries += _struct.pack(
				"<IIIBBBBIqqIIIIII",
				strings.intern(registry.name), strings.intern(entry.key),  # type: ignore[attr-defined]
				shape or 0, 1 if entry.family else 0,
				{"lower": 1, "higher": 2}.get(
					getattr(safe.value, "name", "") if safe else "", 0),
				kind, (1 if "min" in held else 0) | (2 if "max" in held else 0),
				at, number("min", 0), number("max", 0),
				number("min_size", 0), number("max_size", NONE),
				text("default"), text("unit"), text(None, entry.summary),
				number("window", 0))
			for attr in entry.attrs:
				if attr.name not in policies:
					continue
				for word in _policy_words(attr.value) or ():
					words += _struct.pack("<III", row,
					                      strings.intern(attr.name),  # type: ignore[attr-defined]
					                      strings.intern(word))  # type: ignore[attr-defined]
	return [(SECTION_REGISTRY, bytes(entries), REGISTRY_BYTES),
	        (SECTION_REGISTRY_WORDS, bytes(words), REGISTRY_WORD_BYTES)]

