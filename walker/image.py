"""Reading a packed layout image (26.33, decision 0026 as amended).

This package is the walker: it reads an image `situc pack` wrote and answers
questions about bytes, for a format it was not compiled against. It is a
separate binary and nothing under `situc/` imports it -- the compiler emits
images and never walks one, which is what keeps "an offset is a constant" and
"an operation is absent rather than refused" true of what `situc` generates.

The image is read through the *generated* accessors for `std/image.situ`, not
by hand. Decision 0026 asked for that and it is the whole reason the format is
a schema: a hand-rolled parser here would be the one component nothing checks,
in the place whose input is least trusted.
"""

from __future__ import annotations

import struct as _struct
import sys
from dataclasses import dataclass, field

MAGIC		= b"SITU"
FORMAT_VERSION	= 10
NONE		= 0xFFFFFFFF
#: A `selects` that is a program's offset in the code and no placement, for a
#: field a nested struct places (26.1393), pack's PROGRAM_SELECTS.
PROGRAM = 0x80000000
#: `switch (remaining)`'s `selects` (26.1125), pack's REMAINING_SELECTS.
REMAINING	= 0xFFFFFFFE
HEADER_BYTES	= 20
SECTION_BYTES	= 16

#: `image_section_tag`. A kind this walker predates is skipped where the
#: image marks it ancillary and refused where it is critical (26.991).
STRUCTS, PLACEMENTS, CODE, STRINGS = 1, 2, 3, 4
ARMS, DELIMITERS, REGIONS, CODECS  = 5, 6, 7, 8
TAGS, KERNEL_TABLES                = 26, 27
LETS                              = 31
#: A registry's cells and the policy words they name (0070).
REGISTRY                          = 32
REGISTRY_WORDS                    = 33
#: An enum-typed field's members by name, and whether it admits others
#: (26.1114). Tail.
CHOICES                           = 34
#: The tags a `tlv` region knows, with what its policies say of each.
TLV_KNOWN                         = 35
#: The rules over a run's elements a `when` asks (26.1170).
RUN_RULES                         = 36
#: A tlv region's part programs and the parts read on from after its tag
#: (26.1262).
TLV_PARTS, TLV_EXTENDS            = 37, 38
#: The DFAs `[matches]` holds a run to, as records in a blob (26.1473).
GRAMMARS                          = 39
#: A `follow`'s run, its two programs and its bounds (26.1475).
FOLLOWS                           = 40
#: What a rule's body reads of its enclosing struct (26.1487).
RULE_OUTERS                       = 41
SKIPS                             = 22
WHITESPACE                        = 23
TLV_RULES                         = 24
VARINTS, TLVS, INDEXES             = 9, 10, 11
NAMES, VECTORS, MARKERS            = 12, 13, 14
CONSTRAINTS, ENUM_VALUES, VERSIONS = 15, 16, 17
DEPTHS = 21
RELATIONS, RELATION_MUSTS = 18, 19
MESSAGES = 25
ARGUMENTS = 28
#: What an argument's row says of the run it is for, in its last word: the
#: value is by the element's own index, and an element of no bytes does not end
#: the run (26.1897).
ARGUMENT_BY_INDEX, ARGUMENT_PASSES = 1, 2
HOLDS = 29
#: `[ascending]` (26.985): placement, stride, key offset and width, kind, order.
ORDERINGS = 30
PINNED_RUNS = 20

#: Every section kind this walker knows. A directory entry's kind is a
#: `u16` tag and a `u16` of flags; bit 0 of the flags marks the section
#: ANCILLARY. An unknown ancillary tag is skipped and an unknown critical
#: one refuses the image, as PNG does with chunks (26.991): skipping a
#: section that carries a check would pass what it refuses.
KNOWN_SECTIONS = frozenset({
	STRUCTS, PLACEMENTS, CODE, STRINGS, ARMS, DELIMITERS, REGIONS, CODECS,
	VARINTS, TLVS, INDEXES, NAMES, VECTORS, MARKERS, CONSTRAINTS,
	ENUM_VALUES, VERSIONS, RELATIONS, RELATION_MUSTS, PINNED_RUNS, DEPTHS,
	SKIPS, WHITESPACE, TLV_RULES, MESSAGES, TAGS, KERNEL_TABLES, ARGUMENTS,
	HOLDS, ORDERINGS, LETS, REGISTRY, REGISTRY_WORDS, CHOICES, TLV_KNOWN,
	RUN_RULES, TLV_PARTS, TLV_EXTENDS, GRAMMARS, FOLLOWS, RULE_OUTERS,
})
SECTION_ANCILLARY = 1

#: `image_check`
MUST_EQ, MINIMUM, MAXIMUM, MUST_BE_ZERO, MUST_BE_ONE, ENUM_KNOWN = range(6)

#: `image_placement.text_flags` bit 32 (0057): the member is read at the
#: cursor and not spent, so it joins no offset chain -- the member after
#: it begins where it began. Named here rather than in `report`, because
#: `walk` is what sums spans and a second copy of the number is a second
#: thing to be wrong.
PEEK = 32

#: `image_placement.text_flags` bit 64 (0050): the member is an argument the
#: caller supplies, not bytes the message carries. It occupies nothing, so
#: the member after it begins where it began -- and its own row still says
#: `offset_bits` and `size_bits`, those being where the NEXT member starts
#: and how wide the argument is. A walker without the flag therefore reads
#: the next member's first byte and hands it back as the argument, which is
#: a wrong value that reads exactly like a right one.
PARAMETER = 64

#: `image_placement.text_flags` bit 128 (0059): a `[remaining]` run whose
#: cap the schema wrote down. `size_max_bits` on the same row holds the
#: bound; this says it was DECLARED, which is what licenses refusing a
#: frame longer than it. Every bounded struct has a maximum and is read
#: out of a longer buffer every day, so the number alone cannot be the
#: condition.
FRAME_CAP = 128

#: `image_placement.flags`
OFFSET_KNOWN, FRAME_RELATIVE, SIZE_FIXED, FRAME_BASE_DYNAMIC = 1, 2, 4, 8
SIGNED, MARKER_GOVERNED, IS_TAG = 16, 32, 64
#: `[size = N]`: `size_max_bits` is a pin rather than a reachable bound.
PINNED = 128

#: `image_endian`, all four of it, from the enum `std/image.situ` declares.
#: `UNSET` was the one value this reader did not name -- the same shape as
#: `image_kind`, which named four of eight and let a consumer write a
#: correct allow-list over the wrong set (26.597).
#:
#: **It is load-bearing by absence, and that is why it is named here.**
#: `walk._order` falls through to big for anything that is not `LITTLE` or
#: `NATIVE`, so a placement carrying `UNSET` reads big-endian -- and the
#: packer writes `UNSET` 76 times across the corpus, including in
#: `keystore`, whose own `endian` is little. Measured 2026-10-08, and the
#: first count of this was wrong in the flattering direction, so the
#: breakdown is here rather than a total:
#:
#:      6   `marker_governed`     `_order` asks the marker first
#:      2   the markers THEMSELVES  read big because they decide the order
#:      3   sub-byte scalars      5, 7 and 5 bits: bit_order governs
#:     33   byte runs             read as bytes either way
#:     29   regions, variants, a tlv run -- spans, not values
#:      3   pads                  RESERVED, never read
#:
#: So not one of them has a byte-order question to answer, which
#: `test_an_unset_byte_order_has_nothing_to_order.py` asserts as a
#: partition rather than leaving to be re-derived.
#:
#: `walker/c/situ_walk.c` answers the same way: a governed member asks the
#: marker first (26.906), and a multi-byte read whose order nothing stated
#: is `SITU_WALK_UNSUPPORTED` rather than a guess at an end.
UNSET, BIG, LITTLE, NATIVE = 0, 1, 2, 3

#: The capability vocabulary, in the order the packer writes it: one byte per
#: axis per placement, holding that axis's index into the tuple below, or
#: 0xFF where the packer could not tell.
#:
#: A second copy of `situc.capability.DOMAINS`, and it has to be: this walker
#: imports nothing from the compiler but the image format, which is what lets
#: a device carry it. The copy cannot drift silently --
#: `test_the_walker_knows_the_same_axes_as_the_compiler` compares the two,
#: which is the only reason a copy is allowed to exist here.
AXES: tuple[str, ...] = (
	"size", "offset", "access", "mutate", "address", "align", "repr",
	"atomic", "canonical", "stage", "auth", "secrecy", "effect",
)

DOMAINS: dict[str, tuple[str, ...]] = {
	"size":      ("Fixed", "Bounded", "Unbounded"),
	"offset":    ("AbsoluteStatic", "FrameStatic", "MessageStatic", "Dynamic",
	              "DataPlaced", "Scanned"),
	"access":    ("Random", "Sequential"),
	"mutate":    ("InPlaceFixed", "InPlaceSlack", "Shifting", "RewriteRequired",
	              "Immutable"),
	"address":   ("Stable", "FrameStable", "Unstable"),
	"align":     ("Aligned", "Unaligned"),
	"repr":      ("MemoryIdentical", "ValueConverted", "TextConverted",
	              "ConditionallyConverted"),
	"atomic":    ("AtomicWord", "NonAtomic"),
	"canonical": ("Canonical", "CanonicalGiven", "NonCanonical"),
	"stage":     ("CompileTime", "ParseTime", "TransformTime", "VerifyGated"),
	"auth":      ("Uncovered", "Covered"),
	"secrecy":   ("Public", "Secret"),
	"effect":    ("Pure", "EffectOnRead", "EffectOnWrite", "EffectBoth"),
}

#: The byte the packer writes where it has no value for an axis.
UNKNOWN_AXIS = 0xFF


class ImageError(Exception):
	"""The image cannot be read. Never a guess: a walker that carries on
	over a malformed table produces answers that look like answers."""


@dataclass
class Placement:
	kind: int
	endian: int
	bit_order: int
	flags: int
	offset_bits: int
	size_bits: int
	size_max_bits: int
	element_bits: int
	array_count: int
	size_code: int
	type_struct: int
	located_code: int
	repeat_code: int
	radix: int
	text_flags: int
	radix_digits: int
	since: int
	repeat_cap: int
	pad_to: int

	@property
	def pinned(self) -> bool:
		return bool(self.flags & PINNED)

	@property
	def offset_known(self) -> bool:
		return bool(self.flags & OFFSET_KNOWN)

	@property
	def fixed(self) -> bool:
		return bool(self.flags & SIZE_FIXED)

	@property
	def signed(self) -> bool:
		return bool(self.flags & SIGNED)

	@property
	def marker_governed(self) -> bool:
		return bool(self.flags & MARKER_GOVERNED)

	@property
	def is_tag(self) -> bool:
		return bool(self.flags & IS_TAG)

	@property
	def parameter(self) -> bool:
		return bool(self.text_flags & PARAMETER)


#: Kernel families, matching `pack.KERNEL_*`. A reader seeing NONE is told
#: situ cannot compute that checksum, which is the honest answer for an
#: `extern` codec -- somebody's C function -- and for a kernel this build
#: does not know.
KERNEL_NONE, KERNEL_POLYNOMIAL, KERNEL_ONES_COMPLEMENT = 0, 1, 2
KERNEL_BYTE_SUM = 3
KERNEL_FLETCHER = 4


@dataclass(frozen=True)
class Kernel:
	"""What computing one derived checksum takes (26.579).

	Derived by `situc.codegen.kernel_math` at pack time and carried as
	numbers, so no reader re-derives a polynomial: a second implementation
	of one is a second answer to what a message's checksum is. `table` is
	an index into the kernel-table section, `NONE` for a family with no
	table, and `shift` is signed -- the register moves the other way for a
	reflected code.
	"""

	family: int
	width: int
	start: int
	xorout: int
	table: int
	shift: int
	reflect: int


@dataclass(frozen=True)
class Tag:
	"""A tag, what computes it, and the bytes it covers (26.579).

	`first` and `last` are MEMBER placement indices rather than regions: an
	`authenticated` region has no placement of its own, so what a reader can
	locate is the members inside it. Both are `NONE` where the coverage is
	not one contiguous run, and a reader then declines rather than
	checksumming across a gap.
	"""

	codec: int
	first: int
	last: int
	#: What the tag's OWN bytes read as while the algorithm runs over them
	#: (`[self_as]`, 14.2). `NONE` where the tag sits outside its coverage,
	#: which is PNG's case and every AEAD tag's; 0 for the four internet
	#: checksums here, which cover the two bytes they are written into.
	fill: int = NONE
	#: Whether the sum also runs over bytes the message does not contain --
	#: TCP's and UDP's pseudo-header, whose addresses belong to a layer the
	#: schema does not describe (`prefix(...)`, 14.2a). A reader holding
	#: only the message must DECLINE: summing the one span it has would
	#: produce a confident wrong answer rather than no answer.
	prefix: int = 0
	#: The byte order the codec's OUTPUT is stored in. Not the member's --
	#: a `u8 crc[4]` has none, which is why the schema carries this
	#: separately (`tag_codec_endian`). 0 unstated, 1 big, 2 little.
	endian: int = 0
	#: `covers(before)`: the sum runs over every byte of the MESSAGE ahead
	#: of the tag -- PCI VPD's RV -- so `first` and `last` are `NONE` and
	#: the span is the reader's to find from the message it holds
	#: (26.1050, 26.1062).
	before: bool = False
	#: The prefix's size in bytes, where its struct has a constant one
	#: (26.1066); `NONE` otherwise. A pseudo-header handed to a reader is
	#: held to it, as every backend holds one to `PREFIX_BYTES`, and a
	#: prefix of no known size is not summed at all.
	prefix_bytes: int = NONE
	#: `covers(after)`: every byte of the message from the end of the
	#: tag's own struct to the message's end; `covers(message)`: every
	#: byte of the message, the tag's own read as `fill` (26.1117). Like
	#: `before`, `first` and `last` are `NONE` and the span is the
	#: reader's to find from the message it holds.
	after: bool = False
	message: bool = False

	@property
	def spans_message(self) -> bool:
		return self.before or self.after or self.message


@dataclass
class Struct:
	first_placement: int
	placement_count: int
	size_bits: int
	struct_flags: int
	#: The struct's static minimum in bits, which every backend's header
	#: carries as `SIZE_MIN` and this image did not (26.577). `NONE` only
	#: for an image packed before the row grew the field.
	size_min_bits: int = NONE
	#: The frame's ceiling in BYTES where a `[remaining] max N` run puts one
	#: and every backend's `check` asks it first, `SIZE_MAX` (26.1681).
	#: `NONE` where there is none, and for an image packed before the row
	#: grew the field.
	size_max_bytes: int = NONE

	@property
	def validatable(self) -> bool:
		"""Whether the image carries every check `validate` makes here."""
		return bool(self.struct_flags & 1)

	@property
	def may_be_empty(self) -> bool:
		"""Whether a message can hold it in no bytes: a minimum of zero that
		`pack` did not mark as reached by no message (26.1196)."""
		return self.size_min_bits == 0 and not self.struct_flags & 8

	@property
	def to_the_end(self) -> bool:
		"""Whether it runs to the end of whatever frame it is handed."""
		return bool(self.struct_flags & 4)

	@property
	def measurable(self) -> bool:
		"""Whether one instance can be measured from its own bytes.

		What decides whether anything may descend into it. A struct that
		ends in its frame rather than at a length it carries has no extent
		of its own, so no backend hands back a sub-view over one -- and a
		walk that measured one anyway would be reading the frame and
		calling it the struct.
		"""
		return bool(self.struct_flags & 2)

	@property
	def fixed(self) -> bool:
		return self.size_bits != NONE


@dataclass(frozen=True)
class Relation:
	"""A cross-message relation the image carries (26.95).

	`request` and `response` are struct indices, in that order, because the
	order is temporal: the first is the message seen first. `musts` are
	offsets into the code section, each a program leaving one value.
	"""

	name: int
	request: int
	response: int
	musts: tuple[int, ...]


@dataclass
class Message:
	"""One `when` the image carries (0051).

	`name` and `text` are string ids and `owner` a struct index. `code` is an
	offset into the code section, and the program there leaves a single
	value: non-zero means the predicate holds and the message applies.

	`severity` is 0 `refuse`, 1 `warn`, 2 `note`, which is `image_severity`.
	It decides what a verdict does with the message and nothing about
	whether it is reported: all three are.
	"""

	name: int
	text: int
	owner: int
	code: int
	severity: int


@dataclass(frozen=True)
class RegistryEntry:
	"""One cell of a registry (0070), as `image_registry_entry` holds it.

	`registry`, `key`, `default`, `unit` and `summary` are string ids, the
	last three `NONE` where unstated; `cell` is the struct its bytes are a
	message of; `value_kind` is 0 (worth its bytes), 1 (a `let`, row
	`value`) or 2 (a member, placement `value`). `words` is filled from the
	`registry_words` section: (policy, word) string ids."""

	registry: int
	key: int
	cell: int
	family: bool
	safe: int
	value_kind: int
	bounded: int
	value: int
	min: int
	max: int
	min_size: int
	max_size: int
	default: int
	unit: int
	summary: int
	window_ms: int
	words: list[tuple[int, int]] = field(default_factory=list)


@dataclass(frozen=True)
class Let:
	"""A value a struct's fields assemble (26.1056, 26.1059).

	`name` is a string id, `owner` the struct whose fields it reads, and
	`code` its program, which opens with `WRAP`; the value is held to `bits`
	and read as signed where `signed` says so -- the backends' getter type.
	"""

	name: int
	owner: int
	code: int
	bits: int
	signed: bool


@dataclass
class Image:
	"""One loaded image: the tables, and the names where they were kept."""

	structs: list[Struct]			= field(default_factory=list)
	placements: list[Placement]		= field(default_factory=list)
	code: bytes				= b""
	#: The grammar section's bytes; a `[matches]` row names an offset.
	grammars: bytes				= b""
	#: Owner struct -> (run, condition program, offset program, hops,
	#: total), one per `follow` (26.1475).
	follows: dict[int, tuple[int, int, int, int, int]] = field(
		default_factory=dict)
	#: Cross-message relations, in declaration order (26.95). Absent from
	#: an image packed before the section existed, which is a section a
	#: walker skips rather than a load that fails.
	relations: list[Relation]		= field(default_factory=list)
	#: What the schema says about a message beyond its layout (0051), in
	#: declaration order. Absent from an image packed before the section
	#: existed, which a walker skips rather than failing to load.
	messages: list[Message]			= field(default_factory=list)
	lets: list[Let]				= field(default_factory=list)
	#: placement index -> (admits a value it does not name, [(string id,
	#: value)]) for an enum-typed field, in declaration order (26.1114).
	choices: dict[int, tuple[bool, list[tuple[int, int]]]] = \
		field(default_factory=dict)
	registry: list[RegistryEntry]		= field(default_factory=list)
	strings: bytes				= b""
	#: placement index -> the byte runs it may hold (0052). One for a
	#: `[must_eq]` or a `preamble`, one per arm for a byte-run enum. Keyed
	#: by placement rather than by row because the alternatives are a set:
	#: the check is membership, and a constraint carries the count so a
	#: walk that gathers a different number knows it misread the section.
	pinned_runs: dict[int, list[bytes]]	= field(default_factory=dict)

	#: placement index -> every alternative it may end at, in table order.
	#:
	#: A TUPLE because `until "," | "]" | "}"` is three rows of one table,
	#: and a walker that read the first would find the wrong end of the
	#: member with nothing to say so. The packer writes them consecutively
	#: and this collects them.
	delimiters: dict[int, tuple[bytes, ...]]	= field(default_factory=dict)
	#: placement index -> (quote, escape, cap), each `none` where the format
	#: has none. `quote` toggles: inside a quoted run the delimiter is
	#: content. `escape` applies to the byte after it, itself included.
	delimiter_rules: dict[int, tuple[int, int, int]] = field(default_factory=dict)

	#: Whether the delimiter belongs to the member: `until` against
	#: `before`. Kept apart from the rules above because it decides the
	#: SPAN rather than the scan, and those are read in different places.
	delimiter_consumed: dict[int, bool]	= field(default_factory=dict)
	#: placement index -> what `[trim]` removes there, in table order.
	#:
	#: Keyed by MEMBER and not by schema: `whitespace` is declared per file,
	#: `import` splices another file's structs in, and a member is written
	#: against the vocabulary of its own file -- which is what `skip` below
	#: has always done. A member with no row means space and tab, which is
	#: an image written before this section was keyed this way, and is the
	#: same compatibility the section directory is for.
	whitespace: dict[int, tuple[int, ...]]	= field(default_factory=dict)
	#: placement index -> the bytes that may precede it and belong to it
	#: (`skip`), in table order.
	#:
	#: A tuple rather than a set because the schema wrote them in an order
	#: and `situ dump-ast` prints them back in it; membership is the only
	#: thing the walk asks.
	skip: dict[int, tuple[int, ...]]	= field(default_factory=dict)
	#: Placements inside an `authenticated` or `sealed` region. A walk reads
	#: those through a gate, which this walker does not render.
	regions: set[int]			= field(default_factory=set)
	#: placement index -> the region's flags: bit 0 sealed, bit 1 the schema
	#: waived the gate with `[allow_unverified_read]`.
	region_flags: dict[int, int]		= field(default_factory=dict)
	#: placement index -> the region it sits inside. A region names itself,
	#: so a gate's interior is everything whose owner is the gate.
	region_owner: dict[int, int]		= field(default_factory=dict)
	#: placement index -> the codec of the region it sits inside, where that
	#: region has one: a `coded` or `sealed` region, whose bytes on the wire
	#: are the codec's output rather than its members' (26.1071).
	region_codec: dict[int, int]		= field(default_factory=dict)
	#: Placements whose width is decoded rather than declared. A varint's
	#: length is in its own bytes, so nothing after one has a computable
	#: offset until the walk can decode it.
	varints: set[int]			= field(default_factory=set)
	#: placement index -> (max_bytes, terminal_bits, big_endian). The
	#: decoder's parameters, carried rather than rederived from `max_bits`:
	#: the arithmetic is the compiler's and a second copy of it here would
	#: be a second implementation to keep in step.
	varint_rules: dict[int, tuple[int, int, bool]] = field(default_factory=dict)
	#: Members whose varint declares `minimal`: a padded encoding is a
	#: second encoding of one value and the schema does not admit it.
	varint_minimal: set[int] = field(default_factory=set)
	#: Members whose varint declares `transform = zigzag`: the groups
	#: decode to a signed value, so the raw accumulator is not the value.
	varint_zigzag: set[int] = field(default_factory=set)
	#: placement index -> the value that means little-endian.
	markers: dict[int, int]			= field(default_factory=dict)
	#: Further `little` literals of a marker that has several (26.975).
	markers_also: dict[int, set[int]]	= field(default_factory=dict)
	#: Codec index -> what computing it takes, for a derived kernel (26.579).
	kernels: dict[int, Kernel]		= field(default_factory=dict)
	#: One table per polynomial codec, indexed by `Kernel.table`.
	kernel_tables: list[tuple[int, ...]]	= field(default_factory=list)
	#: Tag placement -> its codec and the span it covers.
	tags: dict[int, Tag]			= field(default_factory=dict)
	#: placement index -> [(check, value)], in declaration order. The order
	#: is the answer: the first failure is what `validate` returns.
	constraints: dict[int, list[tuple[int, int]]] = field(default_factory=dict)
	#: The placement each constraint row names, in the order the table
	#: holds them. The dict above cannot answer this: it gathers a
	#: placement's rows wherever they are, and the C walk's `check_rows`
	#: searches the table and walks OUTWARD from what it finds, so it sees
	#: one contiguous run and nothing else. An out-of-order row is therefore
	#: invisible to the reader that tolerates it and fatal to the one that
	#: does not, which is how a wrong OK got past the Python walk (26.351).
	constraint_order: list[int] = field(default_factory=list)
	#: enum id -> the values it names.
	enum_values: dict[int, set[int]]	= field(default_factory=dict)
	#: struct index -> the placement holding its version number. A `[since]`
	#: member is present only in a message whose own version reaches it, so
	#: whether such a field is *wrong* cannot be asked until this says
	#: whether it is *there*.
	versions: dict[int, int]		= field(default_factory=dict)
	#: placement index -> (tag_varint, selector_code) for a `tlv` region
	#: (section 9.5). The section existed and nothing loaded it, and it
	#: carried no selector to load: an image said how to read an item's TAG
	#: and nothing about how far its VALUE reaches.
	tlvs: dict[int, tuple[int, int, int, bool, bool, int | None]] = field(
		default_factory=dict)
	#: placement index -> each decoded part's program, in `tag_decode`
	#: order, for a region whose parts are read on from after its tag
	#: (26.1262); and those extensions, `(slot, value, bytes, bias)` in
	#: declaration order.
	tlv_parts: dict[int, list[int]] = field(default_factory=dict)
	tlv_extends: dict[int, list[tuple[int, int, int, int]]] = field(
		default_factory=dict)
	#: The regions whose policy the image cannot carry: those declaring
	#: `ordering = ascending` (bit 0 of the row's flags, 26.741), naming
	#: `known` tags and refusing every other (bit 1, 26.738), or admitting
	#: some of them once at most (bit 2, 26.740), or holding a `known`
	#: value to its `type` (bit 3, 26.1167). Neither the tags nor the
	#: part they are matched on is in the image, so a validator declines on
	#: these rather than passes them.
	tlv_unenforceable: set[int] = field(default_factory=set)
	#: Each rule over a run's elements, by row (26.1170): (run placement,
	#: element struct, kind -- 0 any, 1 all, 2 count, 3 unique -- body
	#: program, `unique`'s key placement or NONE). 8 is `after` (26.1569):
	#: no run, the run's placement as the element, and how many stages.
	run_rules: list[tuple[int, int, int, int, int]] = field(
		default_factory=list)
	#: A rule row -> what its body reads by `arg_field 1, slot`, in slot
	#: order (26.1487): (program, run, index, variant, arm) -- the program
	#: over the enclosing struct where `run` is NONE, else over element
	#: `index` of `run`, through `arm` where that is not NONE (26.1488).
	rule_outers: dict[int, list[tuple[int, int, int, int, int]]] = field(
		default_factory=dict)
	#: placement index -> (policy bits 0-3 of the row's flags, identity
	#: program, {known tag: (bit 0 admitted and bit 1 once, typed form,
	#: element bytes, element struct)}) for a region whose policies a walk
	#: can hold, the image carrying what they are matched on (26.738,
	#: 26.740, 26.741, 26.1167). Its absence from `tlv_unenforceable` is
	#: what says so.
	tlv_policies: dict[int, tuple[int, int,
	                              dict[int, tuple[int, int, int, int]]]] = \
		field(default_factory=dict)
	#: The regions whose tag is a `minimal` varint (26.1572).
	tlv_minimal: set[int] = field(default_factory=set)
	#: placement index -> [(label, kind, is_default, size, length_varint)],
	#: in declaration order, which is the order a selector is matched in.
	#: 9.5's four ways for a value to say where it ends, the last of them by
	#: refusing.
	tlv_rules: dict[int, list[tuple[int, int, int, int,
	                                tuple[int, int, bool, bool, bool], int]]] = \
		field(default_factory=dict)
	#: placement index -> (entry_bits, count_code, measured_from) for an
	#: `indexed` region's offset table (section 9.3, decision 0024).
	#:
	#: The section has existed since indexed regions arrived and nothing
	#: loaded it, so the walk could not ask whether `count * entry_bytes`
	#: fits the frame -- the one check the four backends make about such a
	#: table -- and deferred `validate` on every struct holding one. A
	#: sqlite page declaring 2644 cells in a 46-byte frame was refused by
	#: all four and clean here.
	#:
	#: `count_code` is `NONE` where the count could not be encoded, which
	#: is still a deferral rather than a silent pass: a table whose size
	#: nothing states cannot be bounds-checked by anybody.
	indexes: dict[int, tuple[int, int, int]] = field(default_factory=dict)
	#: placement index -> the member a `base = <member>` table's offsets are
	#: measured from, or `NONE` (26.792).
	index_bases: dict[int, int] = field(default_factory=dict)
	#: What a parent hands a nested member (0068): member placement ->
	#: [(the child's parameter placement, the program computing it)],
	#: the program compiled against the parent.
	arguments: dict[int, list[tuple[int, int]]] = field(default_factory=dict)
	#: The counted runs an element of no bytes does not end, each being handed
	#: what its own index decides (26.1897).
	passes_empty: set[int] = field(default_factory=set)
	#: The runs that hand an element what its own index decides.
	by_index: set[int] = field(default_factory=set)
	#: The members whose struct takes more than the image hands it (26.1874).
	unhanded: frozenset[int] = frozenset()
	#: The struct a run of bytes holds (26.898): run placement -> struct.
	holds: dict[int, int] = field(default_factory=dict)
	#: A run whose keys ascend (26.985): run placement -> (stride, key
	#: offset, key bytes, kind, little-endian), `pack.ORDER_*` the kind.
	orderings: dict[int, tuple[int, int, int, int, bool]] = field(
		default_factory=dict)
	#: Per recursive struct, `(depth, limit)`: what the format allows and
	#: what the schema asks a reader to spend (0054). Absent for a struct
	#: that does not name itself, which is nearly all of them -- so an
	#: absent entry means "no recursion here", not "unbounded".
	depths: dict[int, tuple[int, int]]	= field(default_factory=dict)
	#: variant placement index -> (discriminant, [(case, selected, flags)])
	arms: dict[int, tuple[int, list[tuple[int, int, int]]]] = \
		field(default_factory=dict)
	#: arm -> its variant, where that states its size: the arm's frame.
	framed_by: dict[int, int]		= field(default_factory=dict)
	#: struct index -> name, and placement index -> path. Empty without the
	#: metadata tail, which a device does not carry.
	struct_names: list[str]			= field(default_factory=list)
	placement_names: list[str]		= field(default_factory=list)
	#: placement index -> axis name -> the value's base, from the same tail.
	#: Empty without it, and a walker that has no vectors says so rather than
	#: guessing: `capability_of` returns `None` for an axis it was not told.
	placement_vectors: list[dict[str, str]]	= field(default_factory=list)

	def capability_of(self, index: int, axis: str) -> str | None:
		"""One axis of one placement, or `None` where the image did not say.

		`None` is the honest answer for an image packed without the metadata
		tail, and it is a different answer from any value in the domain --
		which is the distinction the packer itself lost until 26.177, when
		every parameterised value was writing the byte for "could not tell".
		"""
		if index >= len(self.placement_vectors):
			return None
		return self.placement_vectors[index].get(axis)

	def name_of(self, index: int) -> str:
		"""A placement's path, or its index where the tail was omitted."""
		if index < len(self.placement_names):
			return self.placement_names[index]
		return f"placement[{index}]"

	def choices_of(self, index: int) -> tuple[bool, list[tuple[str, int]]] | None:
		"""An enum-typed placement's members, by name and value, and whether
		it admits a value it does not name; None where it is not one or the
		image was packed without its tail (26.1114)."""
		held = self.choices.get(index)
		if held is None:
			return None
		admits, members = held
		return admits, [(_string_at(self.strings, name), value)
		                for name, value in members]

	def struct_name(self, index: int) -> str:
		if index < len(self.struct_names):
			return self.struct_names[index]
		return f"struct[{index}]"

	def relation_name(self, index: int) -> str:
		"""A relation's declared name, decoded from the string pool.

		`Relation.name` is an offset into it, and nothing decoded one: the
		predicate had no consumer outside its own tests, so nothing ever
		needed to say which relation it had checked (26.594).
		"""
		if index >= len(self.relations):
			return f"relation[{index}]"
		return _string_at(self.strings, self.relations[index].name)

	def members(self, struct: Struct) -> list[int]:
		first = struct.first_placement
		return list(range(first, first + struct.placement_count))


def _number_is_big(flags: int) -> bool:
	"""A tlv tag's or length's order: bit 1, or bit 2 for the host's own.

	This walker answers `native` as the machine it runs on, as it does for
	a member; the C one declines (26.863).
	"""
	return bool(flags & 2) or (bool(flags & 4) and sys.byteorder == "big")


def _string_at(pool: bytes, offset: int) -> str:
	end = pool.find(b"\0", offset)
	return pool[offset:end if end >= 0 else len(pool)].decode("ascii", "replace")


def load(blob: bytes, accessors: object | None = None) -> Image:
	"""Read an image into tables.

	`accessors` is the generated module for `std/image.situ`. When it is
	given every record is read through it, which is what decision 0026 asked
	for; the fallback exists only so this module can be imported without a
	code generator to hand, and the tests pass the accessors.
	"""
	if len(blob) < HEADER_BYTES or blob[:4] != MAGIC:
		raise ImageError("not a situ image: bad magic")
	version, flags = _struct.unpack_from("<HH", blob, 4)
	if version != FORMAT_VERSION:
		raise ImageError(f"image format version {version}, this walker "
		                 f"reads {FORMAT_VERSION}")
	total, count, directory = _struct.unpack_from("<III", blob, 8)
	if total != len(blob):
		raise ImageError(f"image says {total} bytes, got {len(blob)}")

	found: dict[int, tuple[int, int, int]] = {}
	for i in range(count):
		kind, flags, offset, records, stride = _struct.unpack_from(
			"<HHIII", blob, directory + i * SECTION_BYTES)
		if kind not in KNOWN_SECTIONS:
			if flags & SECTION_ANCILLARY:
				continue
			raise ImageError(f"section {kind} is critical and this walker "
			                 "does not know it")
		if offset + records * stride > len(blob):
			raise ImageError(f"section {kind} runs past the image")
		found[kind] = (offset, records, stride)

	image = Image()
	for at, records, stride in [found.get(STRUCTS, (0, 0, 0))]:
		for i in range(records):
			# The minimum where the row carries one. Read by stride, so
			# an image packed before the field existed gives `NONE` and
			# the checks that want it decline rather than reading a
			# neighbouring row's bytes (26.577).
			struct_row = ("<IIIIII" if stride >= 24
			              else "<IIIII" if stride >= 20 else "<IIII")
			image.structs.append(Struct(*_struct.unpack_from(
				struct_row, blob, at + i * stride)))
	for at, records, stride in [found.get(PLACEMENTS, (0, 0, 0))]:
		for i in range(records):
			base = at + i * stride
			kind, endian, bit_order, pflags = _struct.unpack_from(
				"<BBBB", blob, base)
			rest = _struct.unpack_from("<IIIIIIIIIBBHHHH", blob, base + 4)
			image.placements.append(Placement(kind, endian, bit_order,
			                                  pflags, *rest))
	if CODE in found:
		at, records, stride = found[CODE]
		image.code = blob[at:at + records * stride]
	if GRAMMARS in found:
		at, records, stride = found[GRAMMARS]
		image.grammars = blob[at:at + records * stride]
	if FOLLOWS in found:
		at, records, stride = found[FOLLOWS]
		for i in range(records):
			owner, run, condition, offset, hops, total = _struct.unpack_from(
				"<IIIIII", blob, at + i * stride)
			image.follows[owner] = (run, condition, offset, hops, total)
	if STRINGS in found:
		at, records, stride = found[STRINGS]
		image.strings = blob[at:at + records * stride]

	if RELATIONS in found:
		musts_at, musts_n, musts_stride = found.get(RELATION_MUSTS, (0, 0, 0))
		at, records, stride = found[RELATIONS]
		for i in range(records):
			name, request, response, first, count, _pad = _struct.unpack_from(
				"<IIIIII", blob, at + i * stride)
			if first + count > musts_n:
				raise ImageError(f"relation {i} names musts the image lacks")
			musts = tuple(
				_struct.unpack_from("<I", blob,
				                    musts_at + (first + j) * musts_stride)[0]
				for j in range(count))
			image.relations.append(Relation(name, request, response, musts))

	if MESSAGES in found:
		at, records, stride = found[MESSAGES]
		for i in range(records):
			name, text, owner, code, severity = _struct.unpack_from(
				"<IIIIB", blob, at + i * stride)
			image.messages.append(Message(name, text, owner, code, severity))

	if CHOICES in found:
		at, records, stride = found[CHOICES]
		for i in range(records):
			where, name, value, admits = _struct.unpack_from(
				"<IIqB", blob, at + i * stride)
			_, held = image.choices.setdefault(where, (bool(admits), []))
			held.append((name, value))

	if LETS in found:
		at, records, stride = found[LETS]
		for i in range(records):
			name, owner, code, bits, signed = _struct.unpack_from(
				"<IIIBB", blob, at + i * stride)
			image.lets.append(Let(name, owner, code, bits, bool(signed)))

	if REGISTRY in found:
		at, records, stride = found[REGISTRY]
		for i in range(records):
			(registry, key, cell, family, safe, kind, bounded, value, low, high,
			 smallest, largest, default, unit, summary,
			 window) = _struct.unpack_from("<IIIBBBBIqqIIIIII", blob,
			                               at + i * stride)
			image.registry.append(RegistryEntry(
				registry, key, cell, bool(family), safe, kind, bounded,
				value, low, high, smallest, largest, default, unit, summary,
				window))
	if REGISTRY_WORDS in found:
		at, records, stride = found[REGISTRY_WORDS]
		for i in range(records):
			row, policy, word = _struct.unpack_from("<III", blob,
			                                        at + i * stride)
			if row < len(image.registry):
				image.registry[row].words.append((policy, word))

	if PINNED_RUNS in found:
		at, records, stride = found[PINNED_RUNS]
		for i in range(records):
			where, length = _struct.unpack_from("<IB", blob, at + i * stride)
			start = at + i * stride + 5
			image.pinned_runs.setdefault(where, []).append(
				blob[start:start + length])

	if DELIMITERS in found:
		at, records, stride = found[DELIMITERS]
		for i in range(records):
			where, quote, escape, cap, length, consumed = _struct.unpack_from(
				"<IIIIBB", blob, at + i * stride)
			start = at + i * stride + 18
			image.delimiters[where] = image.delimiters.get(where, ()) \
				+ (blob[start:start + length],)
			image.delimiter_rules[where] = (quote, escape, cap)
			image.delimiter_consumed[where] = bool(consumed)

	if WHITESPACE in found:
		at, records, stride = found[WHITESPACE]
		for i in range(records):
			where, byte = _struct.unpack_from("<IB", blob, at + i * stride)
			image.whitespace[where] = image.whitespace.get(where, ()) + (byte,)

	if SKIPS in found:
		at, records, stride = found[SKIPS]
		for i in range(records):
			where, octet = _struct.unpack_from("<IB", blob, at + i * stride)
			# One row per byte, consecutive under the same placement, the
			# way a delimiter's alternatives are. A walker built before
			# this section existed skips it by tag and reads the rest.
			image.skip[where] = image.skip.get(where, ()) + (octet,)

	if REGIONS in found:
		at, records, stride = found[REGIONS]
		for i in range(records):
			where, owner, codec, rflags = _struct.unpack_from(
				"<IIIB", blob, at + i * stride)
			image.regions.add(where)
			image.region_flags[where] = rflags
			if codec != NONE:
				image.region_codec[where] = codec
			# NONE means the image holds no row for the region this
			# member sits in, which is what an `authenticated` region
			# is today -- it carries no placement of its own, so its
			# members have nothing to point at. Recording the sentinel
			# would put 0xFFFFFFFF where this dict promises a placement
			# index, and the first consumer to index with it reads off
			# the end. Absent says the same thing and says it honestly
			# (26.523).
			if owner != NONE:
				image.region_owner[where] = owner

	if VARINTS in found:
		at, records, stride = found[VARINTS]
		for i in range(records):
			where, _enc, max_bytes, terminal, vflags = _struct.unpack_from(
				"<IIBBB", blob, at + i * stride)
			image.varints.add(where)
			image.varint_rules[where] = (max_bytes, terminal,
			                             bool(vflags & 2))
			# The two flags the rules tuple does not carry, because they
			# are not decode PARAMETERS: the decoder reads groups either
			# way and these decide what the value MEANS and whether the
			# encoding is admissible. Kept as sets for the same reason
			# `varints` is one -- a walker asks "is this member one of
			# those" rather than looking up a record (26.687).
			#
			# Bit 1 was read by nobody and bit 4 did not exist, so a
			# padded encoding was accepted where four backends refuse it
			# and a `svar` came back as its raw groups.
			if vflags & 1:
				image.varint_minimal.add(where)
			if vflags & 4:
				image.varint_zigzag.add(where)

	if CONSTRAINTS in found:
		at, records, stride = found[CONSTRAINTS]
		for i in range(records):
			where, value, check = _struct.unpack_from(
				"<IqB", blob, at + i * stride)
			image.constraints.setdefault(where, []).append((check, value))
			image.constraint_order.append(where)

	if ENUM_VALUES in found:
		at, records, stride = found[ENUM_VALUES]
		for i in range(records):
			enum_id, value, _pad = _struct.unpack_from(
				"<IqI", blob, at + i * stride)
			image.enum_values.setdefault(enum_id, set()).add(value)

	if TLVS in found:
		at, records, stride = found[TLVS]
		for i in range(records):
			(where, flags, _unknown, _dup, selector,
			 tag_bytes, tag_terminal, tag_flags) = _struct.unpack_from(
				"<IBBBxIBBBx", blob, at + i * stride)
			# The identity program, by stride: an image written before it
			# reads `NONE`, and its policies stay declined.
			identity = (_struct.unpack_from("<I", blob, at + i * stride
			                                + 16)[0]
			            if stride >= 20 else NONE)
			# Each policy is held where the region's identity is in the
			# image, and declined where it is not.
			if flags & 15 and identity == NONE:
				image.tlv_unenforceable.add(where)
			elif flags & 15:
				image.tlv_policies[where] = (flags & 15, identity, {})
			# The tag that ends the region (26.1261), by stride and by
			# bit 4: an image written before it reads none.
			end_tag = (_struct.unpack_from("<Q", blob, at + i * stride
			                               + 20)[0]
			           if stride >= 28 and flags & 16 else None)
			image.tlvs[where] = (selector, tag_bytes, tag_terminal,
			                     _number_is_big(tag_flags),
			                     bool(tag_flags & 1), end_tag)
			if tag_flags & 16:
				image.tlv_minimal.add(where)

	if TLV_PARTS in found:
		at, records, stride = found[TLV_PARTS]
		for i in range(records):
			where, slot, code_at = _struct.unpack_from("<III", blob,
			                                           at + i * stride)
			held_parts = image.tlv_parts.setdefault(where, [])
			while len(held_parts) <= slot:
				held_parts.append(NONE)
			held_parts[slot] = code_at

	if TLV_EXTENDS in found:
		at, records, stride = found[TLV_EXTENDS]
		for i in range(records):
			where, slot, label, wide, bias = _struct.unpack_from(
				"<IIQII", blob, at + i * stride)
			image.tlv_extends.setdefault(where, []).append(
				(slot, label, wide, bias))

	if RUN_RULES in found:
		at, records, stride = found[RUN_RULES]
		for i in range(records):
			image.run_rules.append(_struct.unpack_from(
				"<IIBxxxII", blob, at + i * stride))

	if RULE_OUTERS in found:
		at, records, stride = found[RULE_OUTERS]
		for i in range(records):
			row, slot, code, run, index, variant, arm = _struct.unpack_from(
				"<IIIIIII", blob, at + i * stride)
			slots = image.rule_outers.setdefault(row, [])
			if slot != len(slots):
				raise ImageError(f"rule {row}'s outer reads out of order")
			slots.append((code, run, index, variant, arm))

	if TLV_KNOWN in found:
		at, records, stride = found[TLV_KNOWN]
		typed_rows = stride >= 20
		for i in range(records):
			where, known_tag, known_flags = _struct.unpack_from(
				"<IqB", blob, at + i * stride)
			form, width, element = (
				_struct.unpack_from("<BHI", blob, at + i * stride + 13)
				if typed_rows else (255, 0, NONE))
			if where in image.tlv_policies:
				image.tlv_policies[where][2][known_tag] = (
					known_flags, form, width, element)
	# A region whose policy names tags (bit 1 admits only `known`, bit 2
	# admits some once, bit 3 holds some to a type) has at least one row;
	# none means an image without the section. And a typed region needs
	# rows saying how -- none narrower than that, none this image could
	# not carry. Each is declined as before.
	for where, (bits, _identity, rows) in list(image.tlv_policies.items()):
		if (bits & 14 and not rows) or (bits & 8 and any(
				form == 255 and element == NONE
				for _flags, form, _width, element
				in rows.values())):
			del image.tlv_policies[where]
			image.tlv_unenforceable.add(where)

	if TLV_RULES in found:
		at, records, stride = found[TLV_RULES]
		# Read by stride, as the struct rows are: the row grew a `size_code`
		# when a value size could be an expression over the tag's own parts,
		# and an image written before that carries the shorter row. `NONE`
		# for the kinds that need no program, which is all four of the
		# others.
		# `row_format` rather than `row`, which this function binds further
		# down to a slice of the blob.
		row_format = "<IqBBxxIBBBxI" if stride >= 28 else "<IqBBxxIBBBx"
		for i in range(records):
			fields = _struct.unpack_from(row_format, blob, at + i * stride)
			(where, label, kind, default, size,
			 len_bytes, len_terminal, len_flags) = fields[:8]
			size_code = fields[8] if len(fields) > 8 else NONE
			# **Both flag bits, as the tag row above reads both.** Bit 1 is
			# big-endian and bit 0 is `TLV_FIXED_WIDTH`, and this read only
			# the first -- so `decode_number`'s `fixed` fell to its default
			# and a `prefixed(u16)` length was decoded as a varint. 26.664
			# fixed the packer for a tag AND a length and the image reader
			# for the tag alone; the length kept the fallback that entry is
			# about, in the half nothing asked about (26.836).
			image.tlv_rules.setdefault(where, []).append(
				(label, kind, default, size,
				 (len_bytes, len_terminal, _number_is_big(len_flags),
				  bool(len_flags & 1), bool(len_flags & 16)), size_code))

	if INDEXES in found:
		at, records, stride = found[INDEXES]
		for i in range(records):
			where, entry_bits, count_code, base = _struct.unpack_from(
				"<IIIB", blob, at + i * stride)
			# The member a `base = <member>` table is measured from, where
			# the row carries it (26.792); `NONE` from an older image.
			member = (_struct.unpack_from("<I", blob, at + i * stride + 16)[0]
			          if stride >= 20 else NONE)
			image.indexes[where] = (entry_bits, count_code, base)
			image.index_bases[where] = member

	if ARGUMENTS in found:
		at, records, stride = found[ARGUMENTS]
		for i in range(records):
			where, parameter, code, says = _struct.unpack_from(
				"<IIII", blob, at + i * stride)
			image.arguments.setdefault(where, []).append((parameter, code))
			if says & ARGUMENT_PASSES:
				image.passes_empty.add(where)
			if says & ARGUMENT_BY_INDEX:
				image.by_index.add(where)

	if HOLDS in found:
		at, records, stride = found[HOLDS]
		for i in range(records):
			where, shape = _struct.unpack_from("<II", blob, at + i * stride)
			image.holds[where] = shape

	if ORDERINGS in found:
		at, records, stride = found[ORDERINGS]
		for i in range(records):
			where, step, key_at, width, kind, little = _struct.unpack_from(
				"<IIIIBB", blob, at + i * stride)
			image.orderings[where] = (step, key_at, width, kind, bool(little))

	if DEPTHS in found:
		at, records, stride = found[DEPTHS]
		for i in range(records):
			shape, depth, limit = _struct.unpack_from(
				"<III", blob, at + i * stride)
			image.depths[shape] = (depth, limit)

	if VERSIONS in found:
		at, records, stride = found[VERSIONS]
		for i in range(records):
			shape, where = _struct.unpack_from("<II", blob, at + i * stride)
			image.versions[shape] = where

	if CODECS in found:
		at, records, stride = found[CODECS]
		for i in range(records):
			# By stride and only where the row carries the kernel
			# fields, so an image packed before they existed simply has
			# no kernel to offer.
			#
			# The leading `u32` is the codec's interned NAME and is read
			# past: nothing here needs it, and a note that wants to say
			# which codec would have to take the string table with it.
			# This comment said the names were read "exactly as before",
			# which was never true of any version of this loop.
			if stride >= 32:
				_, family, width, start, xorout, table, shift, reflect = \
					_struct.unpack_from("<IIIIIIii", blob, at + i * stride)
				image.kernels[i] = Kernel(family, width, start, xorout,
				                          table, shift, reflect)

	if KERNEL_TABLES in found:
		at, records, stride = found[KERNEL_TABLES]
		for i in range(records):
			image.kernel_tables.append(_struct.unpack_from(
				"<256I", blob, at + i * stride))

	if TAGS in found:
		at, records, stride = found[TAGS]
		for i in range(records):
			if stride >= 28:
				(where, codec, first, last, fill, prefix,
				 endian) = _struct.unpack_from("<IIIIIII", blob,
				                               at + i * stride)
			else:
				where, codec, first, last = _struct.unpack_from(
					"<IIII", blob, at + i * stride)
				fill, prefix, endian = NONE, 0, 0
			# The flag word: bit 0 a prefix, bit 1 `covers(before)`, bit 2
			# the prefix's size in bits 8-31 (26.1066), bits 3 and 4
			# `covers(after)` and `covers(message)` (26.1117).
			image.tags[where] = Tag(codec, first, last, fill, prefix & 1,
			                        endian, bool(prefix & 2),
			                        prefix >> 8 if prefix & 4 else NONE,
			                        bool(prefix & 8), bool(prefix & 16))

	if MARKERS in found:
		at, records, stride = found[MARKERS]
		for i in range(records):
			where, little, _pad = _struct.unpack_from(
				"<IqI", blob, at + i * stride)
			# The first row for a placement is its `little` literal as it
			# always was; a further row is another value that says little
			# (26.975).
			if where in image.markers:
				image.markers_also.setdefault(where, set()).add(little)
			else:
				image.markers[where] = little

	if ARMS in found:
		at, records, stride = found[ARMS]
		for i in range(records):
			where, selected, value, selects, aflags = _struct.unpack_from(
				"<IIqIB", blob, at + i * stride)
			# A case past 2^63 of a discriminant that is no signed number
			# is written as the negative one of the same bits (26.1912).
			if value < 0 and selects < len(image.placements) \
					and not image.placements[selects].signed:
				value += 1 << 64
			found_arm = image.arms.setdefault(where, (selects, []))
			found_arm[1].append((value, selected, aflags))

	if VECTORS in found:
		at, records, stride = found[VECTORS]
		for i in range(records):
			row = blob[at + i * stride:at + (i + 1) * stride]
			image.placement_vectors.append({
				axis: DOMAINS[axis][row[j]]
				for j, axis in enumerate(AXES)
				if j < len(row) and row[j] < len(DOMAINS[axis])
			})

	if NAMES in found and STRINGS in found:
		at, records, stride = found[NAMES]
		offsets = [_struct.unpack_from("<I", blob, at + i * stride)[0]
		           for i in range(records)]
		names = [_string_at(image.strings, o) for o in offsets]
		split = len(image.structs)
		image.struct_names    = names[:split]
		image.placement_names = names[split:]

	takes = [sum(image.placements[at].parameter for at in image.members(one))
	         for one in image.structs]
	image.framed_by = {
		arm: variant for variant, (_selects, arms) in image.arms.items()
		if image.placements[variant].size_code != NONE
		for _case, arm, _flags in arms if arm != NONE}
	image.unhanded = frozenset(
		at for at, one in enumerate(image.placements)
		if one.type_struct != NONE
		and takes[one.type_struct] > len(image.arguments.get(at, ())))
	return image
