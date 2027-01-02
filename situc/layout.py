"""The layout solver: byte-exact placement of every field.

Offsets and sizes are tracked in **bits** throughout, and reported in bytes only
where the value is byte-aligned. project.md section 26.2 is emphatic about this:
sub-byte codecs arrive in phase 12 and a region may then begin at a bit offset,
so retrofitting bit phase into a byte-based solver is a rewrite. Carrying the
factor of eight from the start costs nothing.

Situ inserts no implicit padding (section 8.4). A byte-aligned type that would
land mid-byte is therefore an error rather than something silently nudged into
place: the schema says what the bytes are, and the solver's job is to agree or
complain.
"""

from __future__ import annotations

from math import lcm

from dataclasses import dataclass, field, replace
from enum import Enum
from collections.abc import Iterable
from typing import TypeVar

from situc import ast, element as elements, unparse
from situc.diagnostics import SituError, Span, error
from situc.expr import (Env, Interval, Relations, bits_key, bits_note, build_env,
                        element_key, evaluate,
                        interval_of, let_field_intervals, path_text,
                        relational_floor,
                        scalar_interval)
from situc.invariant import paths_in
from situc.names import counts_a_truth, is_truth, joins_and_in_or
from situc.tally import is_tally
from situc.types import (BITS_PER_DIGIT, literal_bytes, NUMERIC_BOUNDS, ScalarKind,
                         ScalarType, lookup)

# Re-exported so that every `from situc.layout import BITS_PER_BYTE` in
# the tree keeps working; `types` is the home because `unparse` needs it
# and this module imports `unparse`. The `as` spelling is what makes it
# an explicit re-export rather than an incidental one.
from situc.types import BITS_PER_BYTE as BITS_PER_BYTE


@dataclass(frozen=True)
class BitPosition:
	"""Where a bit-packed field sits inside its byte.

	The linear bit offset is the same under either bit order; what changes is
	which physical bit of the byte the field's most significant bit lands on.
	`shift` is how far left the value sits in the containing byte, which is what
	a generated accessor needs.
	"""

	byte: int
	offset_in_byte: int
	width: int
	shift: int
	straddles: bool


@dataclass(frozen=True)
class TagPart:
	"""One part decoded out of a raw tag, as schema source over `tag`.

	Source, for the reason `Arm.source` and `discriminant` are: the
	expression's shape is the schema's and identical in every target, so
	what a code backend needs is the arithmetic and its own name for the
	tag -- each of the four splices `source` straight into its output.

	AND the node, because a WALKER cannot splice anything. It reads an
	image at run time and evaluates bytecode, so the packer has to compile
	this expression rather than render it -- and re-parsing the rendered
	source to get back what was thrown away here would be a second parser
	for one grammar. `value` is None only where an image predates this.
	"""

	name: str
	source: str
	value: "ast.Expr | None"	= None


@dataclass(frozen=True)
class ValueRule:
	"""How one item's value extent is found, for one wire type.

	`label` is None for the dispatch's `default`. `kind` is one of "fixed",
	"computed", "prefixed", "self_delimiting" or "error", which are section
	9.5's five ways for a value to say where it ends -- the last of them by
	refusing.

	"computed" carries `source` and `value` for the reason `TagPart` above
	does, and it is the same pair for the same split: a code backend
	rewrites the leaf names and splices the arithmetic, and a WALKER
	compiles the node, because it evaluates bytecode over an image and can
	splice nothing. The leaves here are the tag's own parts rather than
	`tag` itself.
	"""

	label: int | None
	kind: str
	size: int | None		= None
	length_type: str | None		= None
	source: str | None		= None
	value: "ast.Expr | None"	= None


@dataclass(frozen=True)
class KnownTag:
	"""A tag the schema names, and what it says an item with it carries."""

	tag: int
	name: str
	wire: int | None		= None
	type_name: str | None		= None
	repeated: bool			= False
	#: `run` or `number` for a scalar `type` or an enum's (26.1167), or None.
	form: str | None		= None
	#: The scalar an enum `type` is stored as, None for any other type.
	backing: str | None		= None


@dataclass(frozen=True)
class TlvGrammar:
	"""How a tlv region's items are found (section 9.5).

	Everything a walk needs and nothing about policy: the policies say whether
	the region can be canonical, and this says where the next item starts.
	Held as one record rather than four fields on `Placement`, because it is
	one thing -- a region either describes its items or does not.
	"""

	tag_decode: tuple[TagPart, ...]		= ()
	#: `tag_running = { number = previous + delta }`: values carried from
	#: one item to the next, each reading its own `previous`. The leaves of
	#: `source` are `previous` and the decoded parts, so a backend rewrites
	#: two namespaces here rather than one.
	tag_running: tuple[TagPart, ...]	= ()
	#: Which decoded part the value dispatch selects on. None for the simple
	#: form, whose every value is sized the same way.
	selector: str | None			= None
	rules: tuple[ValueRule, ...]		= ()
	known: tuple[KnownTag, ...]		= ()
	#: The simple form's `length_type = u8`: one length before every value.
	length_type: str | None			= None
	#: Which decoded part a `known` key matches, or None for the raw tag
	#: (decision 0023).
	identity: str | None			= None
	#: `tag_extend`: per extended part, in order, `(label, bytes, bias)` for
	#: each value whose real value is read after the tag (26.1262).
	extend: tuple[tuple[str, tuple[tuple[int, int, int], ...]], ...] = ()
	#: `end = 0xFF`: the raw tag that ends the region where an item would
	#: start, and is the region's own last bytes (26.1261). None where the
	#: region reaches the end of its frame.
	end: int | None				= None

	def rule_for(self, wire: int) -> ValueRule | None:
		"""The arm an item with this wire type takes, `default` last."""
		for rule in self.rules:
			if rule.label == wire:
				return rule
		return next((rule for rule in self.rules if rule.label is None), None)

	@property
	def walkable(self) -> bool:
		"""Whether this says enough for a walk to find the next item."""
		return bool(self.rules) or self.length_type is not None


@dataclass(frozen=True)
class IndexTable:
	"""An `indexed` region's offset table, as a walk needs it (section 9.3).

	The table is `count` entries of `entry_bits`, and the elements follow it.
	Reaching element N is one read of entry N plus `base`, which is what buys
	Random access over elements that need not be the same size.
	"""

	#: Width of one table entry, in bits. Always a whole number of bytes.
	entry_bits: int
	#: Where the count comes from, as a member path. None where it is a
	#: literal, which `count_fixed` then carries.
	count_path: str | None		= None
	count_fixed: int | None		= None
	#: The count as it was written, for the image's program.
	count_ast: ast.Expr | None	= None
	#: What an offset is measured from (decision 0024).
	base: str			= "region"
	#: The member `base` names, for `base == "member"`.
	base_member: str | None		= None
	#: The element type, where it is a struct this backend can frame.
	element: str | None		= None


@dataclass(frozen=True)
class Arm:
	"""One `case` of a variant, as a walk needs it.

	`value` is the discriminant folded to an integer, because `case K.a:` has
	to become a comparison in four languages and each spells an enum member
	differently. Resolving it here means no backend needs an enum-name
	renderer; `source` is kept so the generated code can still say `K.a` in
	the comment beside the number.

	`member` is the path of the member this arm selects, and None for
	`default: error` -- an arm that selects nothing, whose extent is not zero
	but undefined, there being no such message.

	`opaque` tells that arm from `default: opaque;`, which also selects no
	member and means the opposite: everything left belongs to it. The two
	were indistinguishable here, so the one thing that told them apart was
	the variant's own maximum going None -- a proxy that is also None for a
	recursive arm, which has no closed-form maximum for an entirely
	different reason. Asking the arm is the fix, and it is `evidence.md`'s
	"ask the object you mean, not something correlated with it".
	"""

	source: str | None
	value: int | None
	member: str | None
	opaque: bool		= False
	#: The values that select it, first and last, where a `case` of its
	#: variant has several and `value` is the arm's own number (26.2029).
	stands: tuple[tuple[int, int], ...]	= ()


def reserved_policy(held: Placement) -> str | None:
	"""What a reserved run must hold: "must_be_zero" -- section 8.8's
	default where nothing is said -- or "must_be_one"; None for a run that
	holds anything (`[preserve]`, `[unknown]`) and for a placement that
	is not a reserved run."""
	if held.kind != "reserved":
		return None
	policies = {attr.name for attr in held.attrs}
	if policies & {"preserve", "unknown"}:
		return None
	return "must_be_one" if "must_be_one" in policies else "must_be_zero"


def _reset_meets_reserved(decl: ast.StructDecl, reset: int,
		layout: StructLayout) -> None:
	"""A register's `reset = N` holds its reserved runs at what they must
	be (26.1279): ones where `[must_be_one]`, zeros where `[must_be_zero]`
	or nothing is said (section 8.8's default). A value that disagrees
	makes the datasheet say two things, and a simulator starting from it,
	or a driver checking the register after reset, believes the wrong one.
	`import-svd` writes its gaps `[preserve]`, which hold anything."""
	for held in layout.placements:
		policy = reserved_policy(held)
		if policy is None or held.offset_bits is None:
			continue
		ones = policy == "must_be_one"
		mask = ((1 << held.size_bits) - 1) << held.offset_bits
		if (reset & mask) == (mask if ones else 0):
			continue
		low, high = held.offset_bits, held.offset_bits + held.size_bits - 1
		bits = f"bit {low}" if low == high else f"bits {low}..{high}"
		raise error(
			f"register `{decl.name}` resets to {reset:#x}, which does not "
			f"hold its reserved {bits} at `{policy}`", held.span,
			label = f"reserved [{policy}]",
			notes = ["a reserved run's policy and the reset value are two "
			         "statements of the same bits; one of them is wrong",
			         "where the bits read back as something else, say "
			         "`[preserve]` or `[unknown]`"])


@dataclass(frozen=True)
class Placement:
	"""One field or reserved region, resolved."""

	path: str
	name: str
	kind: str			# "field", "reserved" or "marker"
	type_name: str
	# None once something dynamic precedes this member: the offset exists, it
	# is just not knowable until parse time.
	offset_bits: int | None
	size_bits: int			# the lower bound, and the exact size when fixed
	scalar: ScalarType | None
	endian: ast.Endian | None
	bit_order: ast.BitOrder | None
	span: Span
	attrs: tuple[ast.Attr, ...]	= ()
	marker: str | None		= None
	array_count: int | None		= None
	element_bits: int | None	= None
	bit_position: BitPosition | None = None
	# None means unbounded above. Equal to size_bits when the size is fixed.
	size_max_bits: int | None	= None
	# The offset is measured from a frame base rather than the message base,
	# which is what an array element or a member of a dynamically placed struct
	# gets. Section 12.2: this is the island of staticness.
	frame_relative: bool		= False
	# The member whose value drives this one's size, for blame.
	sized_by: str | None		= None
	# `[size = N]` in bits (0039). The footprint is pinned to this, so
	# `size_bits` and `size_max_bits` both carry it and members after this one
	# keep their absolute offsets. The *length* is untouched: `sized_by` and
	# `size_expr` still say how many bytes are meaningful, which is why the
	# accessors need no special case -- `data_sized` asks about those two and
	# never about the extent interval.
	pinned_bits: int | None		= None
	# The byte runs this member may hold (0052). One for a `preamble`, and
	# one per arm for a field typed by a byte-run enum -- which is the same
	# question asked of a set rather than a value, so it is one field and
	# one check rather than two of each.
	# Carried rather than derived from `attrs`, because a preamble states its
	# content where a `reserved` states a policy, and the two must not be one
	# vocabulary: `reserved [must_eq = N]` is refused for exactly that reason
	# (26.233). `kind` is "reserved", so every no-accessor rule already
	# applies; this is only what the bytes must be.
	pinned_runs: tuple[bytes, ...] | None	= None
	# `pad_to(n)` alignment in bytes (0043). The member is padding to the next
	# multiple of n from the base of the struct that declares it -- 0043's
	# amendment, and not the message base this comment said for five weeks:
	# a struct's extent has to be a property of the struct, or `SIZE_FIXED`
	# is a lie for every struct holding a pad. Its length is a constant where
	# the offset is static and `align_up(offset, n) - offset` where it is
	# not, so a backend reads this rather than a `size_expr`. `kind` is "reserved", so
	# the must_be_zero validation applies unchanged.
	pad_to: int | None		= None
	# `pad_random(min, max)` -- the inclusive byte bounds a length-hiding pad
	# must fall within (14.7, decision 0045). `kind` is "reserved" and the
	# content policy is whatever the attributes say, so everything except the
	# length check is the reserved path unchanged.
	pad_bounds: tuple[int, int] | None	= None
	#: `u8 content[remaining] max 470` -- the declared cap, in ELEMENTS, on a
	#: run whose length comes from the frame (0059).
	#:
	#: Kept apart from `size_max_bits`, which every bounded member has: this
	#: says the bound was WRITTEN DOWN rather than computed, and only a
	#: declared one may refuse a frame. A struct that merely happens to have
	#: a maximum is still legitimately read out of a longer buffer.
	remaining_cap: int | None		= None
	#: `u8 ciphertext[remaining]; u8 tag[16];`: the fixed bytes after a
	#: `[remaining]` run, which it leaves them (26.894).
	tail_bytes: int				= 0
	#: `peek u8 n at end; u8 body[remaining]; u8 pad[n];`: what it leaves as
	#: well, where that is a length read before the run began (26.905).
	tail_source: str | None			= None
	tail_ast: ast.Expr | None		= None
	#: The length as written, a bare path included, which `size_ast` leaves to
	#: `sized_by`: what a run before this one has to leave it (26.905).
	length_ast: ast.Expr | None		= None
	# Set when the field's type is a varint, which the propagation table reads
	# to attach the right reasons.
	varint: str | None		= None
	varint_minimal: bool		= True
	#: Whether the declared varint applies `transform = zigzag`, which
	#: makes its groups a SIGNED number. Here beside `varint_minimal`
	#: because it is the same kind of fact and wanted in the same places:
	#: every consumer that decides what a varint's bytes mean had to look
	#: the declaration up for itself, and the differential's own driver
	#: generator could not -- it takes a resolved schema and no `ast`, so
	#: it printed a `svar` with `%llu` where the walker printed a signed
	#: integer, and the two disagreed about -39 while agreeing about its
	#: bits (26.687).
	varint_signed: bool		= False
	#: How many bits its number may take, `max_bits`; 0 where it is none.
	varint_bits: int		= 0
	#: A zero byte is no number in this encoding: EBML's first set bit says the
	#: width, so a zeroed buffer holds nothing to read (26.925).
	varint_needs_a_mark: bool	= False
	#: How many bits of its first byte are the fields' before it, where the
	#: top one of them says whether the integer goes on -- `lebprefix`, git's
	#: `more` (26.1747). 0 for every encoding that says so in its own bits.
	varint_continued_by: int	= 0
	# The earlier member that made this one's offset dynamic, and where it is
	# declared. Section 17 asks a blame chain to name the root cause and point
	# at it, not at the field that suffers.
	dynamic_cause: str | None	= None
	dynamic_cause_span: Span | None	= None
	dynamic_cause_size: str | None	= None
	#: The codec of that cause, where the cause is a coded region whose
	#: expansion has no closed form. A strictly stronger claim than
	#: `dynamic_cause`, for the same reason `Walk.scan` is one: a dynamic
	#: offset is arithmetic over values already read, and a region whose
	#: expansion is a worst case rather than a length cannot be measured
	#: by any arithmetic at all -- it has to be decoded. Carried so that
	#: the blame chain names the codec and offers the remedy that works,
	#: rather than "move the variable-length member after this one".
	dynamic_cause_codec: str | None	= None
	#: For a coded or sealed region: the codec's expansion publishes a worst
	#: case rather than a length, so the region's encoded extent is not
	#: computable from the bytes. The same fact `dynamic_cause_codec` carries
	#: for the members AFTER it, carried on the region itself -- set here
	#: because `place_coded` holds the codec declaration and the consumers
	#: do not. The differential's driver generator asked such a region for
	#: its bytes and named a `_ptr` and a `_len` no backend emits (26.689).
	expansion_open: bool		= False
	# Whether the frame this member is measured against is itself placed
	# dynamically. An element of a fixed array at a known offset is
	# frame-relative in its offset but nothing can move it, so its address is
	# still Stable; an element of an array after a variable-length member is not.
	frame_base_dynamic: bool	= False
	# For a variant: each arm's name and worst-case size, so the advisor can
	# cost equalizing them.
	#: Why this member leaves bytes no member reads, None where it leaves
	#: none. A message reads the same whatever they hold, so it has as many
	#: encodings as they have values (26.1749).
	unread: str | None		= None
	arm_sizes: tuple[tuple[str, int], ...] = ()
	#: Each of those arms' smallest size, in the same order. A frame pays
	#: padding from what its arm IS, and an arm of variable length may be
	#: nothing: FAT's two tables differ by three bytes at their largest, and
	#: an empty one padded to it costs four gigabytes (26.1743).
	arm_minimums: tuple[int, ...] = ()
	#: For a variant: the discriminant, as schema source, and one entry per
	#: arm -- the value it matches (None for `default`) against the path of
	#: the member it selects (None for `default: error`, which has none).
	#:
	#: `arm_sizes` is the worst case, which is what the advisor costs. This is
	#: what a *walk* needs: how long this instance is, which is whichever arm
	#: the discriminant picked, and the picking has to be in the generated
	#: code rather than in the compiler.
	discriminant: str | None		= None
	#: The `let` it was written as, for whoever is shown it (26.1984).
	discriminant_name: str | None	= None
	#: What it switches on where a `case` has several values, for whoever
	#: compares two schemas: `discriminant` is then the arm's number (26.2029).
	discriminant_written: str | None	= None
	arm_cases: tuple[Arm, ...]		= ()
	# For a tlv region: the policies that decide whether it can be canonical.
	tlv_unknown: str | None		= None
	tlv_duplicates: str | None	= None
	tlv_ordered: bool		= False
	# The varint used as the tag type, and whether it demands minimal
	# encodings. A non-minimal tag is a cause of non-canonicity in its own
	# right, independent of anything the items do.
	tlv_tag_varint: str | None	= None
	#: A SCALAR tag type's width in bits -- `tag_type = u8` is one byte read
	#: as a byte, not a leb128 bounded at one. None where the tag is a
	#: declared varint type, which is the other half of the same argument.
	#:
	#: Carried because every backend asked the schema for a varint
	#: declaration, found none for a scalar, and fell back to a 64-bit
	#: leb128: a tag byte at or above 0x80 then consumed the byte after it
	#: (26.664). The simple form in 9.5 has said `tag_type = u8` since the
	#: scaffolding commit.
	tlv_tag_bits: int | None	= None
	tlv_tag_minimal: bool		= True
	tlv_wire_types: tuple[int, ...]	= ()
	# How the region's items are found. Empty until the front end read the
	# item grammar, which is why nothing walked one for a long time.
	tlv_grammar: TlvGrammar | None	= None
	# For an `indexed` region: the offset table, so a backend can walk it.
	index_table: IndexTable | None	= None
	# The codec transforming this region, or the one whose region contains it.
	codec: str | None		= None
	# The authenticated and sealed regions this member sits inside, outermost
	# first, plus the region itself when it is one. Coverage is resolved from
	# this: a tag covers a region, and a member is covered when one of the
	# regions it sits in is (section 14.1).
	regions: tuple[str, ...]	= ()
	# The fields a sealed region's arguments name (0040), as source text.
	# On the region's own placement, so the wire signature can state them:
	# which field seeds the nonce and which selects the key is what those
	# bytes *mean*, a receiver that disagrees about either cannot
	# interoperate, and both are enforced by wellformed's checks (0041).
	sealed_nonce: str | None	= None
	# What the region's codec says a nonce and a tag are, where it says: the
	# advisor speaks only where nothing else has (26.878).
	sealed_nonce_bytes: int | None	= None
	sealed_tag_bytes: int | None	= None
	sealed_key: str | None		= None
	# Set on a member inside a sealed region, naming it. What makes the
	# interior VerifyGated -- the stage gate of section 14.3.
	sealed_by: str | None		= None
	# The region carries `[allow_unverified_read]`, which is the loud, greppable
	# way out of the stage gate rather than a quiet one.
	unverified_ok: bool		= False
	# For a tag or checksum placement: the regions it covers, after inference.
	tag_covers: tuple[str, ...]	= ()
	#: `covers(before)`: every byte of the message ahead of this tag, with
	#: `tag_covers` empty (26.1050).
	tag_before: bool		= False
	#: `covers(after)` and `covers(message)`, its twins (26.1117): every
	#: byte of the message from the end of the tag's own struct, and every
	#: byte of it, the tag's own read as `[self_as]`.
	tag_after: bool			= False
	tag_message: bool		= False
	# For a tag or checksum: a struct whose bytes the algorithm runs over
	# before this message's, and which this message does not contain
	# (section 14.2a). TCP's and UDP's pseudo-header.
	tag_prefix: str | None		= None
	# For a checksum: the derived codec that computes it, where the schema
	# names one (0053). `None` leaves the arithmetic with the caller, which
	# is what every checksum did before and what a `tag` still does.
	tag_codec: str | None		= None
	# The byte order the codec's OUTPUT is stored in, where a checksum names
	# one. Distinct from `endian`, which stays None because a checksum's own
	# bytes have no byte order -- they are the value. What has one is the
	# number the codec produces: WOZ2 stores its CRC little-endian and PNG
	# stores its big.
	#
	# Setting `endian` instead put `big` on a `u8[2]` in eight committed wire
	# signatures, describing an order the member does not have.
	tag_codec_endian: ast.Endian | None	= None
	#: Whether the codec computing this tag can run over a span of BITS.
	#:
	#: A polynomial code consumes one bit at a time by definition, and every
	#: backend emits a `_bits` entry point for one (26.373). A
	#: one's-complement sum adds sixteen-bit words and has no meaning over
	#: eleven bits, so a coverage that is not whole bytes has no accessor
	#: under one -- and emitting it anyway made `compute` call a function
	#: nothing writes. Carried here rather than asked of the codec table by
	#: each consumer, which is how the placement already carries
	#: `tag_codec_endian` (26.374).
	tag_codec_counts_bits: bool		= False
	# For a `coded` placement: the sibling regions its transform also runs
	# over, beyond its own extent (section 14.1a). Unlike `tag_covers` this is
	# never inferred -- empty means the region covers only itself.
	coded_covers: tuple[str, ...]	= ()
	# The tags covering these bytes. Written after the whole struct is placed,
	# because a tag is usually declared after the regions it covers.
	covered_by: tuple[str, ...]	= ()
	#: The invariant that maintains this field, if one does. Such a field
	#: is not the author's to write: only a recompute may.
	derived_by: str | None		= None
	#: `at hdr.pixel_offset`: the member sits where this field says, measured
	#: from the start of the message. It joins no offset chain and contributes
	#: nothing to the enclosing extent -- see section 9.8.
	located: str | None		= None
	#: `at ... from s`, `s` the member's own struct: `located` is counted
	#: from where this struct begins in the message, not from its start
	#: (26.1600). Every reader adds that start to `located`'s value.
	located_from_self: bool		= False
	#: Set where `at E from a` was rewritten to `a`'s start handed down plus
	#: `E` (26.1601): `a`. Rust's start is an address.
	located_handed: str | None	= None
	#: `entry(block = hdr.block) e`: what the parent hands the child, as
	#: (parameter, source) in the order written (0068). Source text, as
	#: `located` is, because every backend renders it with `_over_fields`
	#: in the PARENT. Empty for every member whose type takes none.
	arguments: tuple[tuple[str, str], ...]	= ()
	#: The same, as trees, for the packer's bytecode.
	arguments_ast: tuple[tuple[str, ast.Expr], ...]	= ()
	#: `until "\r\n"`: the member ends at the first occurrence of these bytes,
	#: found by scanning rather than computed. Everything after it has
	#: `offset = Scanned` rather than `Dynamic` -- a search that can fail,
	#: not an addition that cannot (doc/decision/0020-delimited-data.md).
	#: Every alternative the member ends at, in schema order, and empty
	#: where it is not delimited. A TUPLE and not one `bytes`, because a
	#: scan over the first of three would be wrong in a way nothing
	#: downstream could notice -- so the field's type makes every reader
	#: decide, which is what renaming it was for.
	delimiters: tuple[bytes, ...]	= ()
	#: How the delimiter is made inert inside the content, where a protocol
	#: admits it there. Both cost `canonical = NonCanonical`, because two byte
	#: sequences then encode one value.
	delimiter_quote: int | None	= None
	delimiter_escape: int | None	= None
	#: A bound on the scan, from `until D max N`.
	delimiter_cap: int | None	= None
	#: `skip`: the byte values that may precede this member and belong to
	#: it, in the order the schema wrote them. Empty for a member with no
	#: lead, which is nearly all of them.
	#:
	#: The lead is part of the member's SPAN and not of its size: `u8 kind
	#: skip` is one byte of value wherever it lands, and what the whitespace
	#: costs is the offset. So `size_bits` still says 8 and `is_fixed_size`
	#: still says yes, while the member's offset and everything after it
	#: become Scanned.
	skip: tuple[int, ...]		= ()
	#: What the author wrote, for the unparser.
	skip_shown: tuple[str, ...]	= ()
	#: Whether it was written as a bare `skip` against the file's declared
	#: set, so the unparser prints the word rather than the expansion.
	skip_declared: bool		= False
	#: `[trim]`: the byte values this member's own file calls whitespace.
	#:
	#: Resolved HERE rather than looked up per consumer, which is what
	#: `skip` above has always done and is why `skip` never had this bug.
	#: `whitespace` is declared per file and `import` splices another
	#: file's structs in, so the answer belongs to the member and not to
	#: the schema -- six readers asking a schema-level helper got the root
	#: file's set for an imported member while `skip` two lines away got
	#: its own.
	#:
	#: Empty where the member is not trimmed: a member with no `[trim]`
	#: has no set to state, and the emptiness says so rather than naming
	#: a default nobody asked for.
	trim_set: tuple[int, ...]	= ()
	#: Whether the delimiter belongs to this member: `until` against
	#: `before`. The scan is the same and only the span differs, so this is
	#: read wherever a span adds the delimiter's length and nowhere else.
	delimiter_consumed: bool	= True
	#: `until "\n" | end`: the frame's end may stand for the delimiter.
	delimiter_or_end: bool		= False
	#: The array's size expression as source, where it is not a bare field
	#: reference. `sized_by` holds a path and holds nothing for
	#: `data[(len + 1) * 8 - 2]`, so a backend reading only that emitted a
	#: length of zero for one of the commonest shapes there is -- a length
	#: field counted in units rather than bytes.
	size_expr: str | None		= None
	#: The same two expressions as a reader would write them, for `situc doc`
	#: and for the dissector's comments -- this said "and nothing else"
	#: until `dissector.py` was found reading both, one of them into text
	#: `test_dissector.py` asserts on.
	#: `size_expr` and `repeat_while` are parenthesised at
	#: every operator because they are handed to four host compilers whose
	#: precedence tables are not all situ's -- correct, and `payload[(length
	#: - 8)]` in a diagram whose whole point is to be read. The generated
	#: code takes the safe form and the picture takes this one, rather than
	#: one form being asked to be both.
	size_shown: str | None		= None
	repeat_shown: str | None	= None
	#: The same two expressions as TREES, for the wire signature, which
	#: needs neither of the renderings above. Both are source spellings, and
	#: a contract that records a spelling reports a change nobody can
	#: observe and stays silent on one everybody can: `const HEADER_BYTES`
	#: reached `.wire` by name, so redefining it moved the padding run in
	#: every cpio entry and `wire --check` said the signature was current
	#: (26.483). `wire.py` resolves these against its own const environment,
	#: which is why the tree travels rather than a third string -- the
	#: solver has no consts to substitute with.
	size_ast: ast.Expr | None	= None
	repeat_ast: ast.Expr | None	= None
	#: And `at`, which leaks the same way and which a search for `_shown`
	#: does not find, the spelling arriving on `located` under an ordinary
	#: name. `u8 payload[2] at spot + AT_BIAS` published the const by name,
	#: so redefining it moved where the member is read from and the
	#: signature did not move.
	located_ast: ast.Expr | None	= None
	#: `at 26`: the offset where `at` is a constant, in bytes from the
	#: message. None where a field decides it (26.888).
	located_bytes: int | None	= None
	#: `while (cond)`: the run ends after the element that fails this.
	#: Held as source rather than as a tree, because every consumer of it
	#: either renders it or hands it to a backend that renders it.
	repeat_while: str | None	= None
	#: A bound on the number of elements, from `while (...) max N`.
	repeat_cap: int | None		= None
	#: `while (c) | end`: the frame may end the run as well (26.927).
	repeat_or_end: bool		= False
	#: `until sum(E) == N`: what each element adds, as a reader is handed it
	#: and as a tree. The size is `situ_tally_x(N)` (26.1979).
	tally_each: str | None		= None
	tally_ast: ast.Expr | None	= None
	tally_exact: bool		= True
	#: `decimal`/`hex`: the base the value is written in. The `scalar` beside
	#: it gives the value's domain rather than its width in the buffer, which
	#: for a text number depends on the number (section 8.6.2).
	radix: int | None		= None
	#: `scaled i64 v until ","` -- the digits may carry a point and an
	#: exponent, and the value is an exact (significand, power of ten)
	#: rather than an integer or a float (0056). Set beside `radix = 10`
	#: rather than instead of it: every span accessor and every delimiter
	#: rule is the integer form's, and only the parse and the range differ.
	scaled: bool			= False
	#: `peek u8 kind;` -- read at the cursor and contributing nothing to
	#: the enclosing struct's extent, so the member after it begins where
	#: it began (0057). The arm owns the bytes; this only looked at them.
	peek: bool			= False
	#: A bit field at the top of the byte a number starts in (26.922), so the
	#: number's length counts the byte and this member spans nothing.
	shares_byte: bool		= False
	#: `peek u8 count at end;` -- bytes from the frame's end back to where
	#: this member starts: its own width and what follows it (26.905).
	from_end: int | None		= None
	#: `parameter u8 block_size;` -- an argument the caller supplies rather
	#: than bytes in the message (0050). Zero bits wide and placed nowhere:
	#: the cursor does not move for it, so the member after it begins where
	#: it began, and nothing reads a buffer at its offset.
	parameter: bool			= False

	@property
	def extent_from_own_bytes(self) -> bool:
		"""Whether this member's own length is read from its own content.

		A delimited run ends where its bytes say; a `while` run ends after the
		element its bytes fail; a varint ends at the byte whose continuation
		bit is clear. In each the length is a function of the value, so the
		value is partly readable from the length alone -- which matters where
		the value is `[secret]`, and is why `resolve` refuses that pairing.

		Deliberately NOT "the size axis is Unbounded". `u8 rest[remaining]`
		is Unbounded too and its length comes from the frame, which is public
		and which an observer already knows; refusing it would forbid the
		ordinary way to say "the rest of the message" and buy nothing. The
		question is who decides the length, not whether the layout knows it.
		"""
		return (bool(self.delimiters)
		        or self.repeat_while is not None
		        or self.varint is not None)

	@property
	def arm_widths(self) -> set[int]:
		"""The distinct sizes the arms take.

		Which is the question every caller of `arm_sizes` was actually
		asking: one width and the extent is the same whichever arm the
		discriminant picked, so nothing shifts underneath a view and nobody
		counting bytes learns which it was.

		It is a property rather than a comprehension at each site because
		`arm_sizes` pairs each size with its arm's NAME, so `set(arm_sizes)`
		counts arms rather than widths -- two arms one byte wide give a set
		of two, and a caller asking "do the arms differ?" gets yes for every
		variant with more than one arm. Three callers asked; one had it
		right, and the two that did not were written a fortnight apart by
		the same reasoning.
		"""
		return {size for _, size in self.arm_sizes}

	@property
	def delimiter(self) -> bytes:
		"""The first alternative, for readers that genuinely want one.

		A diagnostic's example, the minimum-size floor, the byte a
		`terminated` check compares -- these want *a* delimiter and are
		right with the first. **A scan is not one of them**: scanning for
		the first of three alternatives finds the wrong end of the member
		and nothing downstream could tell. So the field is `delimiters`,
		this is a property with this docstring, and every scan site was
		made to say which it meant when the field was renamed.
		"""
		return self.delimiters[0]

	@property
	def located_shown(self) -> str | None:
		"""`located` for a comment or a message: an arm's member as the
		schema has it, `opt.len` (26.1896)."""
		if self.located_ast is None or not (
				elements.reads_an_arm(self.located_ast)
				or elements.calls_in(self.located_ast, ast.LOOKUP)):
			return self.located
		return unparse.expr_shown(self.located_ast)

	@property
	def chosen_by(self) -> str:
		"""What chooses a variant's arm, as its schema says it."""
		return self.discriminant_name or self.discriminant or ""

	@property
	def is_bytes(self) -> bool:
		"""`number u32 n[size]`: an integer whose digits are its bytes."""
		return self.radix in (ast.BYTES, ast.BYTES_LOW)

	@property
	def radix_max(self) -> int | None:
		"""The largest value this text number can hold.

		Not the type's maximum. `decimal u16 code[3]` is three digits, so it
		holds 0..999 whatever `u16` would allow -- and a range check written
		against the type would accept a value the field cannot represent.

		A SIGNED text number is delimited by construction -- `wellformed`
		refuses the fixed-width form, because a sign costs a byte and a
		fixed width cannot pay it -- so there is no digit count to cap it
		with, and the type's own maximum is the answer.
		"""
		if self.radix is None or self.scalar is None:
			return None

		if self.scalar.signed:
			return (1 << (self.scalar.bits - 1)) - 1

		limit = (1 << self.scalar.bits) - 1
		if self.array_count is None:
			return limit
		return min(limit, int(self.radix ** self.array_count) - 1)

	@property
	def radix_min(self) -> int | None:
		"""The smallest value this text number can hold.

		Zero for the unsigned form, which is why nothing asked before: a
		magnitude has no lower end worth checking. A signed one does, and it
		is the type's, for `radix_max`'s reason.
		"""
		if self.radix is None or self.scalar is None:
			return None
		if not self.scalar.signed:
			return 0
		return -(1 << (self.scalar.bits - 1))

	#: `[minimal]`: leading zeros are refused, so one value has one spelling.
	#: Without it "007" and "7" are the same number written two ways, which is
	#: what `canonical` exists to report.
	radix_minimal: bool		= False
	#: The spelling rules a reader holds the digits to (26.1166), as the
	#: runtime's `digits_spelled` takes them: 1 refuses a leading zero, 2
	#: an upper-case digit, 4 a lower-case one. `[minimal]` is 1 | 2, or
	#: 1 | 4 beside `hex_case = upper`.
	radix_rules: int		= 0
	#: The sign spellings admitted beyond situ's own (26.1166): 1 a
	#: leading `+`, 2 a `-0`.
	radix_signs: int		= 0
	#: `[padded]` (26.948): the digits of a fixed-width text number may stop
	#: short, at a NUL or a space, and every byte after them to the end of
	#: the width is a NUL or a space. ustar's header is the case: `0000644`
	#: and a NUL in an eight-byte field. The span is the width either way;
	#: only where the digits end moves, so a value has several spellings.
	radix_padded: bool		= False
	#: `[trim]`: whitespace at either end is framing, not value. The member's
	#: *span* is unchanged -- the bytes are still there and still partition
	#: the struct -- but the value they carry is what is left after it.
	trimmed: bool			= False
	#: `[case_insensitive]`: two spellings differing only in ASCII case are
	#: one token, which is what an HTTP header name is.
	case_insensitive: bool		= False
	#: `[since = N]`: the member is present from protocol version N onward
	#: (section 19.4). Its offset is still static -- `[since]` is append-only
	#: by construction, so nothing before it can move -- and what varies is
	#: whether the bytes are there at all.
	since: int | None		= None
	#: The member whose value says which version this is, for a struct that
	#: has one. Copied onto every member so a backend has it to hand.
	version_field: str | None	= None
	#: The earlier member whose scan made this one's offset Scanned, for blame.
	scan_cause: str | None		= None
	scan_cause_span: Span | None	= None
	# Set on a field of a `register`: how the bus lets it be reached, and what
	# touching it does besides move a value (section 15.2).
	access_mode: ast.AccessMode | None	= None
	on_read: ast.SideEffect			= ast.SideEffect.NONE
	on_write: ast.SideEffect		= ast.SideEffect.NONE
	# The register this field belongs to, if any.
	register: ast.RegisterInfo | None	= None

	@property
	def is_fixed_size(self) -> bool:
		return self.size_max_bits == self.size_bits

	@property
	def has_static_offset(self) -> bool:
		return self.offset_bits is not None

	@property
	def is_byte_aligned(self) -> bool:
		return self.offset_bits is not None and self.offset_bits % BITS_PER_BYTE == 0

	@property
	def offset_bytes(self) -> int:
		assert self.offset_bits is not None, "offset is dynamic"
		return self.offset_bits // BITS_PER_BYTE


#: What `[trim]` removes where the member's own file declares nothing:
#: HTTP's OWS and SIP's LWS. Not `isspace`, which is locale dependent and
#: takes CR, LF, VT and FF -- three of which are framing in the protocols
#: this default is for.
OWS: tuple[int, ...] = (0x20, 0x09)


def _whitespace_of(schema: "ast.Schema", span: Span) -> tuple[int, ...]:
	"""The `whitespace` set declared by the file this span is in.

	The file's and not the root's. `whitespace` is a vocabulary the members
	of a file are written against, like the encoding a character literal
	resolves in -- unlike `target`, `endian` and `strictness`, which
	configure the compiler and must not reach the root's members from an
	imported file.
	"""
	for decl in schema.decls:
		if isinstance(decl, ast.WhitespaceDirective) \
				and decl.span.source.path == span.source.path:
			return decl.values
	return OWS


@dataclass(frozen=True)
class Material:
	"""`parameter u8 iv[12];`: bytes the caller holds (26.887).

	Not a `Placement`, because it is placed nowhere and nothing reads it: a
	placement is what every backend, both walkers and the image iterate, and
	each would have to learn to step over this. The map and the wire signature
	name it, since the layout below it is described given it.
	"""
	name: str
	path: str
	size_bytes: int
	attrs: tuple[ast.Attr, ...]	= ()


@dataclass
class StructLayout:
	name: str
	size_bits: int
	placements: list[Placement]	= field(default_factory=list)
	material: list[Material]	= field(default_factory=list)
	span: Span | None		= None
	reserved_count: int		= 0
	# None means unbounded. A struct is a frame exactly when these differ:
	# some member's size is not known until parse time (section 9.1).
	size_max_bits: int | None	= None
	#: The least a message that holds to its bounds takes, which is more than
	#: `size_bits` where two runs share a fixed total (26.1821).
	least_bits: int			= 0
	# Set when this struct was written as a `register` (section 15.2).
	register: ast.RegisterInfo | None = None
	#: Each field's value range as the solver last knew it, by the path an
	#: expression inside the struct would use. The `when` rules read the
	#: same fields and are checked against these (26.956).
	value_ranges: dict[str, Interval] = field(default_factory=dict)
	#: What the struct's named values read of its runs' elements and its
	#: variants' arms (26.1948): the range of each, by `element_key`, and the
	#: definitions that do, as text.
	let_elements: dict[str, Interval] = field(default_factory=dict)
	let_sources: list[str] = field(default_factory=list)
	#: Where a `[remaining]` run at this struct's own level carries it to
	#: the end of whatever frame holds it, so that a member of this type
	#: closes its parent's frame as the run would in place (26.1455).
	closes_the_frame: Span | None = None
	#: The names each member's declaration writes, by the member's own name:
	#: what a member that moves has to stay ahead of. Of a region's members
	#: as of the struct's, since both are placed in it.
	member_reads: dict[str, frozenset[str]] = field(default_factory=dict)

	@property
	def is_frame(self) -> bool:
		return self.size_max_bits != self.size_bits

	@property
	def is_fixed_size(self) -> bool:
		return not self.is_frame

	@property
	def is_byte_sized(self) -> bool:
		return self.size_bits % BITS_PER_BYTE == 0

	@property
	def size_bytes(self) -> int:
		"""The bytes that hold it: three for 20 bits. C++ and Rust take a
		view this long and no longer, and the last nibble was past one of
		two (26.2017)."""
		return -(-self.size_bits // BITS_PER_BYTE)

	@property
	def size_max_bytes(self) -> int | None:
		if self.size_max_bits is None:
			return None
		return self.size_max_bits // BITS_PER_BYTE


@dataclass
class SchemaLayout:
	structs: dict[str, StructLayout] = field(default_factory=dict)
	env: Env			= field(default_factory=Env)

	def lookup(self, builtin: str, path: str) -> int | None:
		"""Answer `size(X)`, `offset(X)` and `count(X)` over solved structs.

		Sizes and offsets are answered in bytes, because that is the unit a
		schema author writes them in. A value that is not a whole number of
		bytes is refused rather than rounded.
		"""
		head, _, rest = path.partition(".")
		layout = self.structs.get(head)
		if layout is None:
			return None

		if not rest:
			if builtin == "size":
				if not layout.is_byte_sized or layout.is_frame:
					return None
				return layout.size_bytes
			if builtin == "offset":
				return 0
			return None

		placement = self.find(path)
		if placement is None:
			return None

		if builtin == "size":
			if not placement.is_fixed_size:
				return None
			bits = placement.size_bits
			return None if bits % BITS_PER_BYTE else bits // BITS_PER_BYTE
		if builtin == "offset":
			offset = placement.offset_bits
			if offset is None or offset % BITS_PER_BYTE:
				return None
			return offset // BITS_PER_BYTE
		return placement.array_count

	def explain(self, builtin: str, path: str) -> tuple[str, str]:
		"""Why `lookup` had no answer: the message, and the label under it.

		`lookup` returns None for four different reasons and the caller
		reported all of them as "unknown path" -- so `size(udp_header)` on a
		struct that is plainly declared said it was not declared, when what is
		true is that it no longer *has* one size. Three of those four are
		facts about the layout rather than about the name, and a reader told
		the wrong one goes looking for a typo (invariant 18).
		"""
		unknown = (f"unknown path `{path}`", "not a declared struct or field")

		head, _, rest = path.partition(".")
		layout = self.structs.get(head)
		if layout is None:
			return unknown

		if not rest:
			if builtin != "size":
				return (f"`{builtin}` takes a member path, not a struct",
				        "a struct has no offset or count of its own")
			if layout.is_frame:
				return (f"`{head}` has no single size: its extent depends on "
				        "the data", "a variable-length struct")
			if not layout.is_byte_sized:
				return (f"`{head}` is not a whole number of bytes",
				        "a bit-packed struct")
			return unknown

		placement = self.find(path)
		if placement is None:
			return unknown

		if builtin == "size":
			if not placement.is_fixed_size:
				return (f"`{path}` has no single size: the data decides it",
				        "a variable-length member")
			return (f"`{path}` is not a whole number of bytes",
			        "a bit-packed member")
		if builtin == "offset":
			if placement.offset_bits is None:
				return (f"`{path}` has no single offset: it is placed at "
				        "run time", "a dynamically placed member")
			return (f"`{path}` does not start on a byte boundary",
			        "a bit-packed member")
		return (f"`{path}` is not a counted array", "no count to report")

	def find(self, path: str) -> Placement | None:
		head, _, _ = path.partition(".")
		layout = self.structs.get(head)
		if layout is None:
			return None
		for placement in layout.placements:
			if placement.path == path:
				return placement
		return None


# ---------------------------------------------------------------------------
# Scope: endian and bit order
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Scope:
	"""The endian and bit order in force, and where each was set.

	Both are scoped: a file-level directive, overridable per struct, overridable
	per field (section 8.3). Absent is distinct from defaulted -- section 17.0
	makes a missing directive an error at the point a field actually needs one,
	rather than picking a silent default that is undetectable at runtime.
	"""

	endian: ast.Endian | None	= None
	bit_order: ast.BitOrder | None	= None
	#: `[encoding = utf8]` on the struct: what its text members hold, where
	#: they do not say for themselves (0058).
	#:
	#: Two levels and not three. The `encoding` DIRECTIVE is a different
	#: question with a different arity -- what a character literal in this
	#: schema means, stated as a list, decidable because a literal is
	#: accepted only where every listed encoding agrees about it -- so
	#: there is no file-level value for this to inherit.
	encoding: str | None		= None
	# Set by `[endian = from(marker)]`. Distinct from `endian` being None:
	# the byte order is known, it is just not known until parse time.
	marker: str | None		= None

	def narrow(self, attrs: tuple[ast.Attr, ...], env: Env) -> Scope:
		endian    = self.endian
		bit_order = self.bit_order
		marker    = self.marker
		encoding  = self.encoding

		for attr in attrs:
			if attr.name == "endian":
				resolved = _endian_attr(attr)
				if isinstance(resolved, str):
					marker = resolved
					endian = None
				else:
					endian = resolved
					marker = None
			elif attr.name == "bit_order":
				bit_order = _attr_enum(attr, ast.BitOrder, "bit order")
			elif attr.name == "encoding":
				named = getattr(attr.value, "name", None)
				if named is not None:
					encoding = named

		# By keyword. Written positionally, inserting `encoding` above
		# `marker` in the dataclass silently swapped the two -- a member
		# carrying `[encoding = ascii]` came out with `endian-from=ascii`,
		# which is a byte order taken from a field that does not exist.
		return Scope(endian=endian, bit_order=bit_order, marker=marker,
		             encoding=encoding)

	@property
	def has_byte_order(self) -> bool:
		return self.endian is not None or self.marker is not None


def _scoped_attrs(attrs: tuple[ast.Attr, ...], scope: Scope,
		span: Span) -> tuple[ast.Attr, ...]:
	"""A member's attributes, plus the struct's encoding where it has none.

	The scope resolves onto the MEMBER rather than being consulted later,
	which is the shape `pad_to` already uses for `must_be_zero`: "the policy
	rides on the placement as an ordinary reserved attribute, so the
	existing validation needs no pad special case". Everything that reads an
	encoding reads `placement.attrs` -- the packer's `ENCODED_AS`
	constraint, both walkers, all four backends -- so a scope that arrives
	here costs nothing anywhere else (0058).

	A member that states its own wins, which is what makes this a scope and
	not a decree.
	"""
	if scope.encoding is None:
		return attrs
	if any(attr.name == "encoding" for attr in attrs):
		return attrs
	# The MEMBER's span, not the first attribute's: the common case is a
	# member with no attributes at all, and taking a span from the list
	# would have skipped exactly those.
	return (*attrs, ast.Attr(span, "encoding",
	                         ast.NameRef(span, scope.encoding)))


def _takes_an_encoding(member: object,
		tokens: dict[str, ast.TokensDecl]) -> bool:
	"""Whether a scoped encoding is one this member could carry by hand.

	**A scope must not produce an attribute combination a schema could not
	have written**, and this resolves onto the member AFTER `wellformed`
	has run -- so nothing downstream re-checks it. The condition is
	therefore `_attr_place`'s own, read from it rather than invented: a
	byte array or a delimited run (both have brackets), or a token-set
	member, whose type carries the run-ness that `u8 x[] until " "` writes
	in the brackets (0055).

	Measured before it was narrowed: the first version gave `u16 sequence`
	`encoding=utf8`, which `wellformed` refuses when a schema writes it --
	"a byte array or a delimited run -- a single scalar has no encoding to
	state" -- and which this path walked straight past.

	A text NUMBER is the one deliberate narrowing. `decimal u16 code[3]`
	could carry one by hand and a scope does not give it one: its bytes are
	digits by 8.6.2, which `radix` already states, so the attribute would
	add a claim the member does not need. A schema wanting it writes it.
	"""
	if getattr(member, "radix", None) is not None:
		return False
	if getattr(member, "array", None) is not None:
		return True
	named = getattr(member, "type_ref", None)
	return named is not None and named.name in tokens


def _endian_attr(attr: ast.Attr) -> ast.Endian | str:
	"""Resolve `[endian = ...]`, which may name an order or defer to a marker."""
	if (isinstance(attr.value, ast.Call) and attr.value.name == "from"
			and len(attr.value.args) == 1
			and isinstance(attr.value.args[0], ast.NameRef)):
		return attr.value.args[0].name

	return _attr_enum(attr, ast.Endian, "endianness")


EnumT = TypeVar("EnumT", bound=Enum)


def _attr_enum(attr: ast.Attr, enum: type[EnumT], described: str) -> EnumT:
	if attr.value is None:
		raise error(f"`{attr.name}` needs a value", attr.span,
		            label = f"expected `{attr.name} = <{described}>`")

	if not isinstance(attr.value, ast.NameRef):
		raise error(f"expected a {described}", attr.value.span)

	for candidate in enum:
		if candidate.value == attr.value.name:
			return candidate

	options = ", ".join(f"`{item.value}`" for item in enum)
	raise error(
		f"unknown {described} `{attr.value.name}`",
		attr.value.span,
		label = f"expected one of {options}",
	)


@dataclass(frozen=True)
class Extent:
	"""A running bit offset that may have stopped being a single number.

	`lo == hi` means the cursor is still exact and every member so far has had
	a fixed size. Once they differ, every subsequent member's offset is dynamic
	-- which is the locality rule of section 11.3, expressed as a value rather
	than as a flag somebody has to remember to set.
	"""

	lo: int
	hi: int | None
	#: How many unbounded members are behind the cursor, and the most the
	#: others since the first of them take: what is left to measure a member
	#: by once `hi` is None.
	unbounded: int	= 0
	past: int	= 0

	@property
	def is_exact(self) -> bool:
		return self.hi == self.lo

	def advance(self, size: Interval) -> Extent:
		lo = self.lo + size.lo
		if size.hi is None:
			return Extent(lo, None, self.unbounded + 1, self.past)
		if self.hi is None:
			return Extent(lo, None, self.unbounded, self.past + size.hi)
		return Extent(lo, self.hi + size.hi)

	def since(self, start: Extent) -> Interval:
		"""What was placed between an earlier cursor and this one.

		Not `hi` less `hi`: behind an unbounded member both are None, and a
		variant of a `u16` and nothing was measured as unbounded for where
		it stood -- gzip's header checksum, behind a file name (26.1744).
		"""
		lo = self.lo - start.lo
		if self.unbounded != start.unbounded:
			return Interval(lo, None)
		return Interval(lo, (self.hi or 0) + self.past
		                    - (start.hi or 0) - start.past)

	def back(self, bits: int) -> Extent:
		"""The cursor `bits` earlier, inside the last member placed."""
		if self.hi is None:
			return replace(self, lo=self.lo - bits, past=self.past - bits)
		return replace(self, lo=self.lo - bits, hi=self.hi - bits)


def _complements_held(layout: StructLayout, lo: int,
		hi: int | None) -> tuple[int, int | None]:
	"""The least and the worst case where two adjacent runs share a fixed total.

	`u8 field[length]; u8 payload[183 - length];` is 183 bytes whatever
	`length` is, and an interval summed member by member says 366: each run
	at its own maximum, which no message reaches. MPEG-TS's adaptation field
	(26.1188) was reported at twice its size, and `advise` told the
	transport stream to pad its arms to it. Corrected where the second run's
	size is `K - E` for the first's `E`, the element widths agree and `E`
	cannot pass `K`. The least is what a message that holds to its bounds
	takes, so it is not the struct's own minimum, which a reader checks
	before it has read anything; every offset stays as the walk found it.
	"""
	if hi is None:
		return lo, None
	own = [held for held in layout.placements
	       if held.path.count(".") == 1 and held.kind == "field"]
	for first, second in zip(own, own[1:]):
		taken = first.size_expr or first.sized_by
		# Neither elsewhere: a run placed by `at` added nothing to take back,
		# and the struct was said to be one byte long (26.1818).
		if not taken or not second.size_expr or first.peek or second.peek \
				or first.located is not None or second.located is not None \
				or first.from_end is not None or second.from_end is not None \
				or first.element_bits is None \
				or first.element_bits != second.element_bits \
				or first.size_max_bits is None or second.size_max_bits is None:
			continue
		whole, minus, rest = second.size_expr.partition("-")
		if not minus or not whole.strip().isdigit() \
				or rest.strip().strip("()").strip() != taken.strip("() "):
			continue
		total = int(whole) * first.element_bits
		if first.size_max_bits > total:
			continue
		hi -= first.size_max_bits + second.size_max_bits - total
		lo += total - first.size_bits - second.size_bits
	return lo, hi


@dataclass
class Walk:
	"""Solver state threaded through one struct's members."""

	fields: dict[str, Interval]
	cursor: Extent
	# What a field's own bound says of it in terms of another field, which an
	# interval cannot hold: `relational_floor` reads it.
	relations: Relations = field(default_factory=dict)
	# Set once a `[remaining]` member has been placed at this level, for
	# `_leave_the_tail` to judge what followed.
	closed_span: Span | None = None
	#: Which run that was. A `[remaining]` in a region that ends by its own
	#: means closes nothing, so the first such row need not be this one.
	closed_path: str | None = None
	#: Inside an arm, whose run is one arm's.
	nested: bool = False
	#: The struct type that closed the frame, where a member of a struct
	#: ending in a run did rather than a run of this struct's own (26.1455).
	closed_by: str | None = None
	#: And that struct's own run, for the note.
	closed_run: Span | None = None
	# The first member whose size was not fixed, which is what every later
	# member's Dynamic offset traces back to.
	cause: tuple[str, Span, str] | None = None
	# The codec of that cause, where the cause is a coded region whose
	# expansion has no closed form. Set with `cause` and only then, so the
	# two cannot disagree about which member is being blamed.
	decode_cause: str | None = None
	# The first member or coded region whose end is found by scanning for a
	# delimiter -- both, since 26.689: a region's extent is the scan rather
	# than the expansion (section 13.6), so what follows one is reached the
	# same way. Separate from
	# `cause` because it is a strictly stronger claim: a dynamic offset is
	# arithmetic over values already read and cannot fail, while reaching a
	# member past a scan means searching, and the delimiter may not be there
	# (doc/decision/0020-delimited-data.md).
	scan: tuple[str, Span] | None = None
	# Fields that exist only after a transform has run. Recorded so a reference
	# to one gets the decidability diagnostic of section 13.3 rather than a
	# bare "not in scope".
	behind_codec: dict[str, str] = field(default_factory=dict)
	# The authenticated and sealed regions enclosing the members being placed,
	# outermost first.
	regions: tuple[str, ...] = ()
	# The innermost sealed region, if any, and whether it opted out of the
	# stage gate.
	sealed_by: str | None = None
	unverified_ok: bool   = False
	#: Fields typed by a byte-run enum, and that enum's name: no interval,
	#: a run having no number (0052), but a variant may switch on one
	#: (26.1468).
	byte_runs: dict[str, str] = field(default_factory=dict)


# ---------------------------------------------------------------------------
# The solver
# ---------------------------------------------------------------------------


def solve(schema: ast.Schema) -> SchemaLayout:
	env    = build_env(schema)
	result = SchemaLayout(env=env)
	solver = Solver(schema, result)
	solver.run()
	return result


#: The bits C, C++ and Rust gather a bit field in: eight bytes, no ninth.
MAX_SPAN_BITS = 64

#: The longest frame a runtime's view can describe: its length is a 32-bit
#: count in C, C++ and Rust (26.993).
VIEW_BYTES_MAX = (1 << 32) - 1


def _check_bound_shape(name: str, value: ast.Expr, env: Env) -> None:
	"""Refuse a bound no backend can render, here where `map` sees it (26.983).

	`invariant.bound` renders a bound that is not a constant from a closed set
	of shapes -- a sibling's value, one element of a run, `size`, `offset` or
	`count` of a member, and `+ - * / %` over those -- and the four backends
	refused anything else from `_attr_checks`. That is the emitters, so `map`,
	`wire`, `pack` and the dissector published artifacts for `[max =
	remaining]`, `[max = popcount(n)]` and `[max = lens[0]]` where `build`
	exited 1: the class 26.233 closed for a string and `invariant.OPERATORS`
	for `%`, one shape at a time. This is the whole set, stated once.
	"""
	from situc.invariant import BUILTINS, OPERATORS

	try:
		evaluate(value, env)
		return				# a constant: folded, nothing to render
	except SituError:
		pass

	def fault(expr: ast.Expr) -> ast.Expr | None:
		if isinstance(expr, (ast.IntLiteral, ast.CharLiteral, ast.NameRef)):
			return None
		if isinstance(expr, ast.Access):
			# A path, or one element of a run: `a[0].n`.
			base = expr.base
			while isinstance(base, ast.Access):
				base = base.base
			return None if isinstance(base, (ast.NameRef, ast.Index)) \
				else expr
		if isinstance(expr, ast.Binary):
			if expr.op not in OPERATORS:
				return expr
			return fault(expr.left) or fault(expr.right)
		if isinstance(expr, ast.Call) and expr.name in BUILTINS \
				and len(expr.args) == 1 \
				and isinstance(expr.args[0], (ast.NameRef, ast.Access)):
			return None
		return expr

	held = fault(value)
	if held is None:
		return
	from situc.unparse import expr_to_source
	raise error(
		f"`[{name}]` reads `{expr_to_source(held)}`, which no reader "
		"compares against",
		held.span,
		label = "not a bound a message can be checked against",
		notes = ["a bound is a constant, a sibling's value, one element of "
		         "a run (`a[0].n`), `size`, `offset` or `count` of a "
		         "member, or `+ - * / %` over those",
		         "a condition over the message is a `when`, which reads "
		         "more (0051)"],
	)


def _divides(expr: ast.Expr) -> bool:
	"""Whether an expression contains `/` or `%` anywhere.

	The two operators whose meaning is not shared: C, C++ and Rust truncate
	toward zero, Python and Lua floor. Everything else in a bound means the
	same thing in all six descriptions, so there is nothing to ask about.

	**This narrowing has no observable effect today, and is kept anyway.**
	Sabotaged, the suite stays green: the name test beside it already skips
	every bound that cannot resolve, and a bound that resolves and does not
	divide passes `interval_of` regardless. It is here so that the population
	the guard evaluates is the population it reasons about -- which is
	exactly what the first version got wrong, running over every bound and
	refusing a forward reference in a check written about division. An
	early-out that keeps a check pointed at its own subject is worth more
	than the test that would demonstrate it.

	Said plainly rather than left for a reader to discover, because a
	condition presented as a guard and unable to fail is the thing this file
	keeps finding elsewhere.
	"""
	if isinstance(expr, ast.Binary):
		return (expr.op in ("/", "%")
		        or _divides(expr.left) or _divides(expr.right))
	inner = getattr(expr, "operand", None)
	return _divides(inner) if inner is not None else False


class Solver:
	def __init__(self, schema: ast.Schema, result: SchemaLayout) -> None:
		self.schema  = schema
		self.result  = result
		self.structs = {decl.name: decl for decl in schema.structs()}
		self.enums   = {decl.name: decl for decl in schema.enums()}
		self.tokens  = {decl.name: decl for decl in schema.token_sets()}
		self.markers = {decl.name: decl for decl in schema.markers()}
		self.varints = {decl.name: decl for decl in schema.varints()}
		self.codecs  = {decl.name: decl for decl in schema.codecs()}
		self.scopes  = _scopes(schema)
		#: Structs whose layout is being computed right now. A name arriving
		#: here twice is a struct that names itself, which `[depth = N]`
		#: permits and which `recursive_placeholder` answers (0054).
		self.in_progress: set[str] = set()

	def run(self) -> None:
		# A post-order walk, and a struct that names itself is answered by
		# `in_progress` rather than by recursing into it again.
		for name in self.structs:
			self.layout_of(name)

		self.check_pins()

	def layout_of(self, name: str) -> StructLayout:
		existing = self.result.structs.get(name)
		if existing is not None:
			return existing

		if name in self.in_progress:
			# A struct naming itself, which `[depth = N]` is what permits
			# (0054). Returning here is the whole of what stops the solver:
			# without it `layout_of` re-enters for the same name and dies in
			# `Scope.narrow` at Python's recursion limit, which is what
			# section 2's "non-terminating" meant concretely.
			#
			# What it returns is the floor: a self-reference contributes at
			# least nothing -- the recursion has to be able to stop in the
			# data or the type describes one size -- and at most an amount
			# the count above it decides. That is exactly a variable-length
			# nested member, which every backend already handles, so the
			# recursion costs no new machinery below this line.
			return self.recursive_placeholder(name)

		self.in_progress.add(name)
		try:
			return self._layout_of(name)
		finally:
			self.in_progress.discard(name)

	def _leads_back_by_at(self, member: ast.Field | ast.Reserved,
			name: str) -> bool:
		"""Whether `member` is placed by `at` and its struct holds one of
		those whose layout is in flight.

		A member placed by `at` takes no bytes of its frame, so a cycle
		through one says nothing of the extents of the structs in it. Laid
		out from there, the placeholder fell to whichever member met the
		first struct declared: a struct of four bytes was given no size
		where it stood, and what followed it was read from its own start
		(26.1890).
		"""
		if getattr(member, "located", None) is None:
			return False
		seen: set[str] = set()
		todo = [name]
		while todo:
			here = todo.pop()
			if here in self.in_progress:
				return True
			if here in seen or here not in self.structs:
				continue
			seen.add(here)
			todo += _types_named(self.structs[here].members)
		return False

	def recursive_placeholder(self, name: str) -> StructLayout:
		"""What a self-reference is worth while its own layout is in flight.

		Zero to unbounded. The lower bound is honest: a recursive type whose
		recursion cannot terminate in the data describes exactly one size, and
		`[depth]` would be a fixed nesting count rather than a bound -- so the
		floor of a self-reference is the case where it stops.

		The upper bound is `None` rather than a number derived from `[depth]`,
		and that is a limit worth stating rather than hiding. Unrolling N
		times gives a finite maximum only where the counts above the recursion
		are themselves bounded; with an unbounded `u16 count` the honest
		maximum at depth 32 is astronomically large and no use to a caller
		sizing a buffer. So a usable bound needs `[max]` on the count as well
		as `[depth]` on the type, which is the same thing openmlx4 met from
		the other end when a missing `[max]` derived `size=20..17179869200`
		and they called the number the schema's silence becoming visible.
		"""
		decl = self.structs[name]
		return StructLayout(name=name, size_bits=0, span=decl.span,
		                    register=decl.register, size_max_bits=None)

	def _layout_of(self, name: str) -> StructLayout:
		decl   = self.structs[name]
		scope  = self.scopes[name].narrow(decl.attrs, self.result.env)
		layout = StructLayout(name=name, size_bits=0, span=decl.span,
		                      register=decl.register)

		# `fields` accumulates as the walk proceeds, so a size expression can
		# only ever name a field declared before it. That is the
		# no-forward-reference rule of section 10, enforced by construction
		# rather than by a check.
		state  = Walk(fields={}, cursor=Extent(0, 0))
		self.place_members(decl, decl.members, scope, layout, name, state)
		_leave_the_tail(layout, state, set(self.tokens))
		layout.closes_the_frame = state.closed_span
		# Kept for the `when` rules, which read the same fields by the same
		# ranges and were checked against none of them (26.956).
		layout.value_ranges = {name: held for name, held
		                       in state.fields.items() if "[" not in name}
		layout.member_reads = dict(_member_reads(decl.members))
		self.resolve_coverage(decl, layout)
		self.resolve_invariants(decl, layout)

		layout.size_bits = state.cursor.lo
		layout.least_bits, layout.size_max_bits = _complements_held(
			layout, state.cursor.lo, state.cursor.hi)

		# A versioned struct is as small as its first version and as large as
		# its last, so its extent is a range even though every member in it
		# sits at a static offset. Both facts are true at once, and only
		# because `[since]` is append-only: nothing moves, and what varies is
		# how much of the struct is there (section 19.4).
		earliest = _first_versioned(layout)
		if earliest is not None:
			layout.size_bits = earliest
		else:
			layout.size_bits -= _versioned_tail_bits(layout)

		# A `peek` does not consume, so it advances no cursor and adds
		# nothing to the extent -- which is right, and left the MINIMUM
		# short by the bytes it reads. A struct cannot be read at all
		# without them: the variant that follows a peek switches on them.
		#
		# So a peeked member at a static offset raises the minimum to its
		# own end. Measured before the change: `struct { u8 a; peek u8
		# next; variant ... }` accepted a ONE-byte buffer and read byte 1,
		# which is not there -- while the same shape behind a
		# variable-length member was refused "outside the frame", because
		# a dynamic offset gets a runtime check instead. The two
		# disagreed, and the static one disagreed in the direction that
		# reads past the input. Reported by hull as finding 14, whose own
		# repro needed nesting; it does not.
		#
		# Here rather than in the four backends and the walker, which all
		# read this minimum: one decision, five consumers.
		# ...and only this struct's OWN peeks. `layout.placements` carries
		# a variant arm's interior and a run element's as well, under a
		# dotted path, and counting those raises the minimum to a byte the
		# data may never reach: a `peek` forty bytes inside ONE arm made a
		# one-byte message of the OTHER arm refused, and a peek in a run's
		# element made an empty run refused. Reported by hull as finding
		# 16, against this fix two commits after it landed.
		#
		# The test is `traverse.is_own_member`'s -- no dot in the name
		# below this struct -- written out rather than imported, because
		# `traverse` is built on this module.
		own = f"{name}."
		# To a whole byte, as a read takes one: `peek u3 major` raised the
		# minimum to three bits, and a struct of no whole size is measured by
		# nothing.
		reaches = [-(-(held.offset_bits + held.size_bits) // BITS_PER_BYTE)
		           * BITS_PER_BYTE
		           for held in layout.placements
		           if held.peek and held.offset_bits is not None
		           and held.size_bits is not None
		           and held.path.startswith(own)
		           and "." not in held.path[len(own):]]
		if reaches:
			layout.size_bits = max(layout.size_bits, *reaches)
			if layout.size_max_bits is not None:
				layout.size_max_bits = max(layout.size_max_bits,
				                           layout.size_bits)

		if decl.register is not None and decl.register.reset is not None:
			_reset_meets_reserved(decl, decl.register.reset, layout)

		self.result.structs[name] = layout
		return layout

	def place_members(self, decl: ast.StructDecl, members: tuple[ast.Member, ...],
			scope: Scope, layout: StructLayout, prefix: str, state: Walk,
			last_in_frame: bool = True) -> None:
		"""Place each member in turn.

		`last_in_frame` says whether anything follows these members in the
		frame. An arm is placed as a list of one, so its member was always
		"last" and `[remaining]` there was accepted with a member after the
		variant -- which a `[remaining]` run swallows (26.782).
		"""
		for index, member in enumerate(members):
			if members is decl.members:
				self.admit_lets(decl, index, layout, state)
			self.admit_elements(decl, member, layout, state)
			if isinstance(member, ast.PositionalBlock):
				# A positional block is a staticness assertion, not a frame: its
				# members keep accumulating into the enclosing struct, and
				# anything dynamic inside one is an error (section 9.2).
				before = state.cursor
				self.place_members(decl, member.members, scope, layout, prefix, state)
				if state.cursor.hi != state.cursor.lo and before.hi == before.lo:
					raise error(
						"a `positional` block cannot contain a dynamic member",
						member.span,
						label = "staticness is asserted here",
						notes = ["`positional` exists so the compiler defends a "
						         "region the author wants to stay static "
						         "(project.md section 9.2)",
						         "move the dynamic member outside the block"],
					)
			elif isinstance(member, ast.Variant):
				self.place_variant(decl, member, scope, layout, prefix, state,
				                   last_in_frame and index == len(members) - 1)
			elif isinstance(member, ast.Opaque):
				self.place_opaque(member, scope, layout, prefix, state,
				                  last_in_frame and index == len(members) - 1)
			elif isinstance(member, ast.Tlv):
				self.place_tlv(member, scope, layout, prefix, state)
			elif isinstance(member, (ast.Coded, ast.Sealed)):
				self.place_coded(decl, member, scope, layout, prefix, state)
			elif isinstance(member, ast.Authenticated):
				self.place_authenticated(decl, member, scope, layout, prefix, state)
			elif isinstance(member, ast.TagField):
				self.place_tag(member, scope, layout, prefix, state)
			elif isinstance(member, ast.Indexed):
				self.place_indexed(decl, member, scope, layout, prefix, state)
			elif isinstance(member, ast.MarkerField):
				self.place_marker(decl, member, scope, layout, prefix, state)
			elif isinstance(member, ast.Pad):
				self.place_pad(member, scope, layout, prefix, state)
			elif isinstance(member, (ast.Field, ast.Reserved)):
				last = last_in_frame and index == len(members) - 1
				self.place_one(decl, member, scope, layout, prefix, state, last)
		if members is decl.members:
			self.admit_lets(decl, len(members), layout, state)

	def admit_lets(self, decl: ast.StructDecl, after: int,
			layout: StructLayout, state: Walk) -> None:
		"""What the named values declared here read of a run's element or an
		arm (26.1948), as a size there would, and the order asked of one that
		may be negative: the wellformed pass, which asks it of the fields
		(26.1431), does not know an element's range."""
		from situc.unparse import expr_to_source
		from situc.wellformed import _check_let_order

		enums   = {one.name for one in self.schema.enums()}
		varints = {member.name for member in decl.members[:after]
		           if isinstance(member, ast.Field) and member.array is None
		           and (member.type_ref.name in self.varints
		                or member.type_ref.name in enums)}
		for let in decl.lets:
			if let.after != after:
				continue
			calls = elements.calls_in(let.expr)
			paths = [one for one in elements.paths_in(let.expr)
			         if not self._names_a_token(one)]
			for one in paths:
				path = path_text(one) or ""
				held = state.fields.get(path)
				if held is None:
					raise error(
						f"`let {let.name}` reads `{path}`, which is "
						"not one number every reader finds", one.span,
						label = "not a number of a struct declared before it",
						notes = ["a named value reads what a size could: a "
						         "number of a nested struct, `hdr.len`, an "
						         "element of a run and a number of an arm "
						         "(26.1948)"])
				layout.let_elements[path] = held
			# A varint of this struct's own, whose range its type does not say
			# to `let_field_intervals` (26.1995), nor an enum's (26.2039).
			for name in sorted(ast.names_in(let.expr)):
				if name in varints and name in state.fields:
					layout.let_elements[name] = state.fields[name]
			for call in calls:
				layout.let_elements[element_key(call)] = \
					self._element_admitted(decl, call, layout, state).interval
			if calls:
				layout.let_sources.append(
					expr_to_source(let.expr, explicit=True))
			if calls or paths or varints:
				_check_let_order(let, let.expr, {
					**let_field_intervals(decl.members[:after]),
					**layout.let_elements})

	def _names_a_token(self, path: ast.Access) -> bool:
		return isinstance(path.base, ast.NameRef) \
			and path.base.name in self.tokens

	def admit_elements(self, decl: ast.StructDecl, member: ast.Member,
			layout: StructLayout, state: Walk) -> None:
		"""The range of each run element this member is sized or placed by,
		kept beside the fields' where its interval is asked, and a refusal of
		what no reader finds by multiplying (26.1895)."""
		from situc.unparse import expr_to_source

		given = elements.arguments_of(self.schema, decl, member)
		array = getattr(member, "array", None)
		size  = getattr(array, "size", None)
		if any(one.value is not None and elements.reads_index(
				expr_to_source(one.value, explicit=True)) for one in given):
			# As many elements as the count can be, or as a view has bytes.
			env  = self.result.env.with_layout(
				self.result.lookup, self.result.explain
			).with_fields(state.fields)
			most = None if size is None or isinstance(size, ast.Remaining) \
				else interval_of(size, env).hi
			state.fields[ast.EACH_TEXT] = Interval(0, min(
				VIEW_BYTES_MAX, VIEW_BYTES_MAX if most is None
				else max(0, most - 1)))
		asked = [getattr(array, "size", None), getattr(member, "size", None),
		         getattr(member, "located", None),
		         *(arg.value for arg in given)]
		for expr in asked:
			for call in elements.calls_in(expr):
				self._element_admitted(decl, call, layout, state)

	def _element_admitted(self, decl: ast.StructDecl, call: ast.Call,
			layout: StructLayout, state: Walk) -> elements.ElementRead:
		"""What `call` reads, with its range kept in `state`."""
		from situc.unparse import expr_to_source

		index = ast.element_parts(call)[1]
		# Asked of every index, so that one naming nothing in scope or
		# dividing by zero is refused as in a size.
		which = interval_of(index, self.result.env.with_layout(
			self.result.lookup, self.result.explain
		).with_fields(state.fields))
		read = elements.read_of(call, decl.name, layout.placements,
		                        self.result.structs, state.fields)
		count = read.run.array_count
		if which.hi is not None and which.hi < 0 \
				or count is not None and which.lo >= count:
			raise error(
				f"`{read.run.name}` has no element"
				f" `{expr_to_source(index)}`", index.span,
				label = f"range is {which.render()}",
				notes = ["the first is 0, and the last is "
				         + (f"{count - 1}" if count is not None else
				            "one below its count")])
		state.fields[element_key(call)] = read.interval
		return read

	def place_opaque(self, member: ast.Opaque, scope: Scope,
			layout: StructLayout, prefix: str, state: Walk,
			last: bool) -> None:
		"""A sized region with no interior schema (section 9.4)."""
		env    = self.result.env.with_layout(self.result.lookup, self.result.explain).with_fields(state.fields)
		size   = interval_of(member.size, env)
		cursor = state.cursor

		if size.lo < 0:
			raise error("an opaque region may not have a negative size",
			            member.size.span, label = f"range is {size.render()}")
		if size.is_point and size.value() == 0:
			raise error(
				"opaque length is zero",
				member.size.span,
				label = "evaluates to 0",
				notes = ["a zero-length region occupies no bytes and can never "
				         "be read or written; remove it instead, as an array "
				         "of none (26.2086)"],
			)
		# `opaque o[remaining]` ends its frame as `u8 o[remaining]` does and
		# leaves the same members after it their bytes. Its size was written
		# down as none, and only C measured one (26.1835).
		to_end = isinstance(member.size, ast.Remaining)
		if to_end and state.nested and not last:
			raise error(
				"`[remaining]` must be the last member of its frame",
				member.size.span,
				label = "runs to the end of the frame",
				notes = ["a member after this one would have no bytes to "
				         "occupy (project.md section 8.5)"],
			)
		if to_end and not state.nested and state.closed_span is None:
			state.closed_span = member.size.span
			state.closed_path = f"{prefix}.{member.name}"

		bits = Interval(size.lo * BITS_PER_BYTE,
		                None if size.hi is None else size.hi * BITS_PER_BYTE)

		layout.placements.append(Placement(
			path          = f"{prefix}.{member.name}",
			name          = member.name,
			kind          = "opaque",
			type_name     = "opaque",
			offset_bits   = cursor.lo if cursor.is_exact else None,
			size_bits     = bits.lo,
			size_max_bits = bits.hi,
			scalar        = None,
			endian        = None,
			bit_order     = scope.bit_order,
			span          = member.span,
			attrs         = member.attrs,
			sized_by      = "remaining" if to_end else _path_of(member.size),
			size_expr     = _expression_source(member.size),
			size_shown    = _expression_source(member.size, explicit=False),
			size_ast      = _expression_tree(member.size),
			dynamic_cause      = state.cause[0] if state.cause else None,
			dynamic_cause_span = state.cause[1] if state.cause else None,
			dynamic_cause_size = state.cause[2] if state.cause else None,
			dynamic_cause_codec = state.decode_cause,
			scan_cause         = state.scan[0] if state.scan else None,
			scan_cause_span    = state.scan[1] if state.scan else None,
		))

		if state.cause is None and bits.hi != bits.lo:
			state.cause = (member.name, member.span, _render_extent(bits))

		state.cursor = cursor.advance(bits)

	def place_pad(self, member: ast.Pad, scope: Scope,
			layout: StructLayout, prefix: str, state: Walk) -> None:
		"""`pad_to(n)` -- padding to the next multiple of n bytes (0043)."""
		cursor = state.cursor
		unit   = member.to * BITS_PER_BYTE

		if cursor.is_exact:
			# The offset is known, so the padding is a constant: how many
			# bytes carry the cursor to the next multiple of n.
			pad  = (-cursor.lo) % unit
			bits = Interval(pad, pad)
			offset = cursor.lo
		else:
			# The offset is a runtime sum of lengths, so the padding is too --
			# 0 to n-1 bytes, resolved by the same offset function every
			# member after a variable one already gets.
			bits = Interval(0, unit - BITS_PER_BYTE)
			offset = None

		# Padding is `must_be_zero` unless the schema says `[preserve]`,
		# because a sender varying it varies bytes the format calls fixed
		# (8.8). The policy rides on the placement as an ordinary reserved
		# attribute, so the existing validation needs no pad special case.
		name  = _pad_name(layout, prefix)
		names = {attr.name for attr in member.attrs}
		if "preserve" in names or "unknown" in names:
			policy = member.attrs
		else:
			policy = (*member.attrs,
			          ast.Attr(member.span, "must_be_zero", None))

		layout.placements.append(Placement(
			path          = f"{prefix}.{name}",
			name          = name,
			kind          = "reserved",
			type_name     = "u8",
			offset_bits   = offset,
			size_bits     = bits.lo,
			size_max_bits = bits.hi,
			scalar        = lookup("u8"),
			endian        = None,
			bit_order     = scope.bit_order,
			span          = member.span,
			attrs         = policy,
			pad_to        = member.to,
			dynamic_cause      = state.cause[0] if state.cause else None,
			dynamic_cause_span = state.cause[1] if state.cause else None,
			dynamic_cause_size = state.cause[2] if state.cause else None,
			dynamic_cause_codec = state.decode_cause,
			scan_cause         = state.scan[0] if state.scan else None,
			scan_cause_span    = state.scan[1] if state.scan else None,
		))
		state.cursor = cursor.advance(bits)

	def stated_behind(self, decl: ast.StructDecl,
			region: ast.Coded | ast.Sealed, codec: ast.CodecDecl,
			state: Walk) -> dict[str, Interval]:
		"""The numbers declared after a region that states its bytes on the
		wire, which its interior's size may read: gzip's `isize`, the last
		four bytes of the member (26.1532).

		Elsewhere a size reads only what is before it, because what follows
		is placed by that size. Here it is not: `[size]` places what follows
		the region, and the interior is how much decoding must give.
		"""
		if codec.expansion is not ast.Expansion.UNBOUNDED \
				or isinstance(region, ast.Sealed) \
				or region not in decl.members \
				or not any(attr.name == "size" for attr in region.attrs):
			return {}
		found: dict[str, Interval] = {}
		for member in decl.members[decl.members.index(region) + 1:]:
			if not isinstance(member, ast.Field) or member.array is not None \
					or member.radix is not None or member.until is not None \
					or member.name in state.fields \
					or any(attr.name == "since" for attr in member.attrs):
				continue
			scalar = lookup(member.type_ref.name)
			if scalar is not None and scalar.kind is ScalarKind.UINT:
				found[member.name] = self.constrain(
					scalar_interval(scalar.bits, signed=False), member.attrs)
		return found

	def place_coded(self, decl: ast.StructDecl, region: ast.Coded | ast.Sealed,
			scope: Scope, layout: StructLayout, prefix: str, state: Walk) -> None:
		"""A region whose bytes are the output of a transform (section 13.5).

		The interior is laid out as though untransformed, because that is what
		it is once decoded; the region's own extent is the interior's extent put
		through the codec's expansion. The lattice reads the property signature
		and nothing else -- this function never learns what the algorithm does.

		`sealed` comes here too: it is `coded` plus authentication (decision
		0009), and the transform half is identical down to this function. What
		it adds is the coverage stamp and the stage gate below.
		"""
		sealed = isinstance(region, ast.Sealed)
		codec = self.codecs.get(region.codec)
		assert codec is not None, "wellformed rejects an unknown codec"

		cursor = state.cursor
		slot   = len(layout.placements)

		# The interior is placed at the region's base. Its offsets are what the
		# decoded bytes look like, which is what a caller addresses.
		behind = self.stated_behind(decl, region, codec, state)
		inner = Walk(fields={**behind, **state.fields}, cursor=cursor,
		             relations=dict(state.relations),
		             byte_runs=dict(state.byte_runs),
		             cause=state.cause, decode_cause=state.decode_cause)
		self.place_members(decl, region.members, scope, layout,
		                   f"{prefix}.{region.name}", inner)
		# A run reaches the frame's end through a region only where the two
		# ends are one. A delimited region ends at its scan, so the run is the
		# rest of the region and what follows is not behind it (13.6). A codec
		# that changes the length has the run in decoded bytes and the frame
		# in wire bytes, so nothing can be taken off it (26.894).
		# A struct that closes the frame inside the region is not handed up:
		# the region's own end, and not the frame's, is what such a struct
		# reaches, and what follows it in the region may be empty -- `t i;
		# u8 d[n];` behind a gate is a message wherever `n` is zero
		# (26.1455).
		if (getattr(region, "until", None) is None
				and codec.expansion is ast.Expansion.PRESERVING
				and state.closed_span is None and inner.closed_by is None):
			state.closed_span = inner.closed_span
			state.closed_path = inner.closed_path

		# The interior's fields are deliberately not merged back into the
		# enclosing scope. Section 13.3: the expression language may not
		# reference transform output, because a schema that could branch on a
		# decoded value would make "is this in-place mutable?" undecidable.
		for name in inner.fields:
			if name not in state.fields and name not in behind:
				state.behind_codec[name] = region.codec
				state.behind_codec[f"{region.name}.{name}"] = region.codec

		placed      = inner.cursor.since(cursor)
		interior_lo = placed.lo
		# Its oldest version carries none of its `[since]` members, so the
		# minimum is without them -- what `_versioned_tail_bits` says of a
		# struct's own tail. Counted, a whole version-1 message was refused
		# as short of bytes it never had (26.774).
		inside = f"{prefix}.{region.name}."
		interior_lo -= sum(
			held.size_bits for held in layout.placements[slot:]
			if held.since is not None and held.is_fixed_size
			and held.path.startswith(inside)
			and "." not in held.path[len(inside):])
		interior    = Interval(interior_lo, placed.hi)
		# Whole bytes: a ratio can land between them and a member cannot
		# sit on half a byte. See `_whole_bytes` for what the floor below
		# `size_max_bytes` was costing.
		extent      = _whole_bytes(_expand(codec, interior))

		# A delimited region's extent is the scan, not the interior put
		# through the expansion. The two answer different questions: the
		# expansion says how much the transform *could* grow the interior to,
		# and the delimiter says where the encoded bytes actually stop. Only
		# the second is on the wire (section 13.6).
		until = getattr(region, "until", None)
		if until is not None:
			extent = self.delimited_extent(region, until, state)

		# A size the message states for the encoded bytes (26.1498): a
		# compressing codec's output says nothing of its input, so the wire
		# extent is the field's and the interior is what decoding must fill.
		wire = next((attr.value for attr in region.attrs
		             if attr.name == "size" and attr.value is not None), None)
		if wire is not None:
			if codec.expansion is not ast.Expansion.UNBOUNDED or sealed \
					or until is not None:
				raise error(
					"`[size]` on a region is for a codec whose output says "
					"nothing of its input",
					region.span, label = "its extent is already known",
					notes = [f"`{region.codec}` expands by "
					         f"`{codec.expansion.value}`, so the region's bytes "
					         "follow from its interior; `[size]` states them "
					         "for a compressing codec (26.1498)"])
			env  = self.result.env.with_layout(
				self.result.lookup, self.result.explain).with_fields(state.fields)
			size = interval_of(wire, env)
			if size.lo < 0:
				raise error("a region may not have a negative size",
				            wire.span, label = f"range is {size.render()}")
			extent = Interval(size.lo * BITS_PER_BYTE,
			                  None if size.hi is None
			                  else size.hi * BITS_PER_BYTE)

		# `[max = N]`: the most bytes decoding may give (26.1503), for the
		# codec whose output nothing else bounds, and a number the caller
		# can size a buffer by.
		bound = next((attr for attr in region.attrs
		              if attr.name == "max" and attr.value is not None), None)
		if bound is not None:
			if codec.expansion is not ast.Expansion.UNBOUNDED or sealed:
				# The settled rule (test_wellformed's numeric bound "where
				# there is no value"): a bound nothing enforces is refused.
				# A compressing codec's region is the one place `[max]` is
				# read, by the decode.
				raise error(
					"`[max]` means nothing here",
					bound.span, label = "this codec's output is already bounded",
					notes = [
						"a bound compares an ordinary field's value; on a "
						"region it is the most a compressing codec may "
						f"decode to, and `{region.codec}` expands by "
						f"`{codec.expansion.value}` (26.1503)"])
			try:
				most = (evaluate(bound.value, self.result.env)
				        if bound.value is not None else None)
			except SituError:
				most = None
			if not isinstance(most, int) or not 0 < most <= 0xFFFFFFFF:
				raise error(
					"a region's `[max]` is a constant from 1 to 2^32 - 1",
					bound.span, label = "the caller's buffer is sized by it",
					notes = ["a bound read from the message would be the "
					         "attacker's to choose (26.1503)"])

		layout.placements.insert(slot, Placement(
			path          = f"{prefix}.{region.name}",
			name          = region.name,
			kind          = "sealed" if sealed else "coded",
			type_name     = region.codec,
			offset_bits   = cursor.lo if cursor.is_exact else None,
			size_bits     = extent.lo,
			size_max_bits = extent.hi,
			scalar        = None,
			endian        = None,
			bit_order     = scope.bit_order,
			span          = region.span,
			attrs         = region.attrs,
			codec         = region.codec,
			sealed_nonce  = _region_argument(region, "nonce"),
			sealed_nonce_bytes = codec.nonce_bytes,
			sealed_tag_bytes   = codec.tag_bytes,
			sealed_key    = _region_argument(region, "key"),
			# `getattr`, because `sealed` shares this function and has no
			# `covers` clause of its own -- same reason as `until` above.
			coded_covers  = tuple(getattr(region, "covers", ())),
			delimiters    = until.delimiters if until is not None else (),
			delimiter_consumed = until.consumed if until is not None
			                     else True,
			delimiter_cap = (evaluate(until.cap, self.result.env)
			                 if until is not None and until.cap is not None
			                 else None),
			dynamic_cause      = state.cause[0] if state.cause else None,
			dynamic_cause_span = state.cause[1] if state.cause else None,
			dynamic_cause_size = state.cause[2] if state.cause else None,
			dynamic_cause_codec = state.decode_cause,
			scan_cause         = state.scan[0] if state.scan else None,
			scan_cause_span    = state.scan[1] if state.scan else None,
			expansion_open     = (until is None and wire is None
			                      and not expansion_is_closed_form(codec)),
			# `[size = remaining]` as `x[remaining]` says it, the word in
			# `sized_by`: a zTXt's text runs to its chunk's end (26.1503).
			sized_by      = ("remaining" if isinstance(wire, ast.Remaining)
			                 else _path_of(wire) if wire is not None
			                 else None),
			size_expr     = (_expression_source(wire) if wire is not None
			                 else None),
			size_shown    = (_expression_source(wire, explicit=False)
			                 if wire is not None else None),
			size_ast      = (_expression_tree(wire) if wire is not None
			                 else None),
		))

		# Everything the region contains carries the codec, so the propagation
		# table can read it without walking back up the tree.
		for index in range(slot + 1, len(layout.placements)):
			held = layout.placements[index]
			layout.placements[index] = replace(held, codec=region.codec)

		if sealed:
			# The region's own placement is stamped along with its interior: a
			# tag covers the sealed bytes, and the region is those bytes.
			self.stamp_region(layout, slot, region.name,
			                  sealed_by     = region.name,
			                  unverified_ok = _has_attr(region.attrs,
			                                            "allow_unverified_read"))

		if until is not None and state.scan is None:
			# A delimited region ends wherever the terminator turns out to
			# be, so reaching anything past it is a SEARCH -- the same claim
			# `place_field` records for a delimited member, and recorded in
			# the same place for the same reason: after the placement, so
			# the region is not blamed for its own delimiter.
			#
			# It was recorded for members only, so a field after a delimited
			# REGION reported a dynamic offset -- arithmetic over values
			# already read -- where the generated accessor calls the
			# region's `_span` scan. One question, two constructs, one of
			# them wired (26.689).
			state.scan = (region.name, region.span)

		if state.cause is None and extent.hi != extent.lo:
			state.cause = (region.name, region.span, _render_extent(extent))
		# And whether it is the CODEC that makes it unmeasurable, which is a
		# stronger claim than a varying extent: a length-preserving codec
		# over `u8 body[n]` varies with `n` and is still arithmetic over a
		# value already read. A delimited region is excluded because its
		# extent is the scan rather than the expansion -- where the bytes
		# stop is on the wire, whatever the transform did to them on the way
		# past (section 13.6).
		#
		# Asked whatever the first cause was. It sat inside the test above,
		# so a region behind `u8 pre[m]` -- whose cause `pre` already was --
		# never recorded that nothing after it can be placed, and the
		# differential's driver asked for a setter all four decline (26.966).
		if state.decode_cause is None and extent.hi != extent.lo \
				and until is None and wire is None \
				and not expansion_is_closed_form(codec):
			state.decode_cause = region.codec

		state.cursor = cursor.advance(extent)

	def place_authenticated(self, decl: ast.StructDecl, region: ast.Authenticated,
			scope: Scope, layout: StructLayout, prefix: str, state: Walk) -> None:
		"""Plaintext covered by a tag (section 14.1).

		The block transforms nothing and opens no scope: its members accumulate
		into the enclosing struct at the offsets they would have had anyway, and
		keep the struct's namespace. All it contributes is a name for a span of
		bytes, so that a tag can say it covers them.
		"""
		cursor = state.cursor
		slot   = len(layout.placements)

		self.place_members(decl, region.members, scope, layout, prefix, state)

		placed = state.cursor.since(cursor)

		layout.placements.insert(slot, Placement(
			path          = f"{prefix}.{region.name}",
			name          = region.name,
			kind          = "authenticated",
			type_name     = "authenticated",
			offset_bits   = cursor.lo if cursor.is_exact else None,
			size_bits     = placed.lo,
			size_max_bits = placed.hi,
			scalar        = None,
			endian        = None,
			bit_order     = scope.bit_order,
			span          = region.span,
			attrs         = region.attrs,
			dynamic_cause      = state.cause[0] if state.cause else None,
			dynamic_cause_span = state.cause[1] if state.cause else None,
			dynamic_cause_size = state.cause[2] if state.cause else None,
			dynamic_cause_codec = state.decode_cause,
			scan_cause         = state.scan[0] if state.scan else None,
			scan_cause_span    = state.scan[1] if state.scan else None,
		))

		self.stamp_region(layout, slot, region.name)

	def stamp_region(self, layout: StructLayout, start: int, name: str,
			sealed_by: str | None = None, unverified_ok: bool = False) -> None:
		"""Record which regions a run of placements sits inside.

		Prepended rather than assigned, so nesting comes out outermost-first:
		the inner region has already stamped itself by the time the outer one
		runs. The innermost sealed region wins the stage gate for the same
		reason.

		Not a member of an `authenticated` region placed by `at` or from the
		end: the region is a span of the message, and those bytes are wherever
		the message says. Counted in, the map had the tag cover them, and C
		called an offset no such member has (26.1812).
		"""
		apart: set[str] = set()
		for index in range(start, len(layout.placements)):
			held = layout.placements[index]
			if not sealed_by and (held.located is not None
			                      or held.from_end is not None
			                      or held.path.rpartition(".")[0] in apart):
				apart.add(held.path)
				continue
			layout.placements[index] = replace(
				held,
				regions       = (name,) + held.regions,
				sealed_by     = held.sealed_by or sealed_by,
				unverified_ok = held.unverified_ok or unverified_ok,
			)

	def resolve_invariants(self, decl: ast.StructDecl,
			layout: StructLayout) -> None:
		"""Coverage, for a derived field rather than a tag (open question 3).

		The shape is the tag's exactly. A field the expression reads is covered
		by the invariant, so writing it leaves something stale and the same
		dirty bit says so. The field the invariant maintains is not the
		author's to write at all, which the `derived_by` marker below turns
		into a refusal in every backend without any of them knowing what an
		invariant is.
		"""

		invariants = [held for held in self.schema.invariants()
		              if held.derived.partition(".")[0] == decl.name]
		if not invariants:
			return

		from situc.wellformed import _calls_in

		depends: dict[str, list[str]] = {}
		derived: dict[str, str] = {}

		for held in invariants:
			field = held.derived.partition(".")[2]
			name  = f"invariant {field}"
			derived[field] = name
			sized = {path for call in _calls_in(held.expr)
			         if call.name != "offset" for path in paths_in(call)}
			for path in paths_in(held.expr):
				read = path.partition(".")[2]
				if path == decl.name:
					self._lean_on_the_whole(decl, layout, held, field, depends)
				elif read:
					if path in sized:
						self._refuse_to_measure_by_itself(decl, layout, held,
						                                  field, read)
					depends.setdefault(read, []).append(name)

		for index, placed in enumerate(layout.placements):
			local = placed.path.partition(".")[2]

			if local in derived:
				layout.placements[index] = replace(
					placed, derived_by=derived[local])
			elif local in depends:
				layout.placements[index] = replace(
					placed,
					covered_by=tuple(sorted(set(placed.covered_by)
					                        | set(depends[local]))))

	def _said_by(self, decl: ast.StructDecl, layout: StructLayout,
			measured: set[str]) -> set[str]:
		"""`measured`, and every member and value that says how long one of
		them is, which arm it has, or whether it is there."""
		reads = dict(layout.member_reads)
		for let in decl.lets:
			reads[let.name] = frozenset(ast.names_in(let.expr))
		locals_ = {placed.path.partition(".")[2]: placed
		           for placed in layout.placements}
		later   = _later(locals_)
		found   = set(measured)
		fresh   = set(measured)
		while fresh:
			read  = {one for name in fresh for one in reads.get(name, ())}
			read |= {later[name] for name in fresh if name in later}
			fresh = {one for one in read
			         if one in locals_ or one in reads} - found
			found |= fresh
		return found

	def _refuse_to_measure_by_itself(self, decl: ast.StructDecl,
			layout: StructLayout, held: ast.Invariant, field: str,
			read: str) -> None:
		"""`u8 n; u8 a[n * 2];` and `n == size(a)`: storing what was worked
		out changes what it was worked out from (26.2129)."""
		if field not in self._said_by(decl, layout, {read.partition(".")[0]}):
			return
		raise error(
			f"`{held.derived}` cannot be worked out from `{decl.name}.{read}`, "
			"which it says the size of", held.span,
			label = "circular",
			notes = ["storing it would change what it was worked out from",
			         "a field that sizes or chooses a member needs no "
			         "invariant: a builder writes it from the member"])

	def _lean_on_the_whole(self, decl: ast.StructDecl, layout: StructLayout,
			held: ast.Invariant, field: str,
			depends: dict[str, list[str]]) -> None:
		"""`size(s)`: what may change how long the struct is (26.2124), its
		members of no fixed size and what those are sized or chosen by.

		The derived field is not among them: `u8 body[length - 4]` is as long
		as `length` says, so `length` measured from it holds what it held.
		"""
		locals_ = {placed.path.partition(".")[2]: placed
		           for placed in layout.placements}
		found   = self._said_by(decl, layout, {
			name for name, placed in locals_.items()
			if "." not in name and placed.located is None
			and (not placed.is_fixed_size or name in _later(locals_))})
		if field in found:
			raise error(
				f"`{held.derived}` cannot be `size({decl.name})`: it says how "
				f"long `{decl.name}` is", held.span,
				label = "circular",
				notes = ["a member is sized by it, so the struct is as long as "
				         "it says already, and a builder writes it from that "
				         "member's length",
				         "where the frame says the length and this field "
				         "repeats it, size the member by `remaining`"])

		def may_change_it(name: str) -> bool:
			"""A member inside one that varies, `inner.n`, by its own struct's
			terms; an arm's fixed one, whatever it says, does not."""
			parts = name.split(".")
			above = [locals_.get(".".join(parts[:at]))
			         for at in range(1, len(parts))]
			return "[" not in name and parts[0] in found and all(
				one is not None and not one.is_fixed_size for one in above) \
				and not (above and above[-1] is not None
				         and above[-1].kind == "variant"
				         and locals_[name].is_fixed_size)

		for name in filter(may_change_it, locals_):
			depends.setdefault(name, []).append(f"invariant {field}")

	def resolve_coverage(self, decl: ast.StructDecl, layout: StructLayout) -> None:
		"""Join tags to the bytes they cover, once the whole struct is placed.

		Deferred to here because a tag is normally declared after the regions it
		covers -- 5.3 puts it last -- so at the moment the regions are placed
		there is nothing yet to join them to.

		Well-formedness has already established that every named region exists
		and that coverage is disjoint or nested, so this only has to apply what
		those checks allowed.
		"""
		from situc.wellformed import auth_regions, coverage_of, tag_fields

		# NOT `if not regions: return`. A struct can declare no region of
		# its own and still carry tags, when every region belongs to a
		# nested member: `twin_sigs` holds an `inner_left` and an
		# `inner_right` and declares nothing itself. Returning here left
		# both members' `covered_by` as the inner structs had written it
		# -- the bare leaf `sig`, unambiguous inside `inner_left` and
		# ambiguous once two of them sit side by side, which is how a
		# setter came to mark the wrong tag's bit (26.467).
		#
		# Only the first loop below needs this struct's own regions; the
		# rest works from `tag_covers`, which a nested placement brings
		# with it.
		regions = auth_regions(decl.members)

		# A TAG THIS STRUCT DID NOT DECLARE arrives here from a nested struct
		# that covers its own region: laying `outer` out inlines `inner`'s
		# placements, `isig` among them, and `tag_fields(decl.members)` does
		# not reach into a referenced struct's members -- it recurses through
		# regions, not through types. So its coverage is resolved FIRST, from
		# what the nested layout already worked out, and this struct's own
		# tags are resolved from the AST as they always were.
		#
		# Before this the second loop below asked `next()` for such a tag with
		# no default and got `StopIteration` -- a traceback rather than a
		# diagnostic, for a shape the language allows (26.437).
		# `covers(before)` names no region, so a struct holding one may hold
		# none and still has its tag resolved (26.1050).
		own = {tag.name: tag for tag in tag_fields(decl.members)
		       if regions or tag.spans_message}

		variants = {held.path for held in layout.placements
		            if held.kind == "variant"} | {decl.name}
		for index, held in enumerate(layout.placements):
			if held.kind not in ("tag", "checksum"):
				continue
			# By where it is, since a nested struct may hold one of the same
			# name: this struct's `tag` gave `inner.tag` its own coverage,
			# and the inner region was covered by nothing (26.2044).
			tag = own.get(held.name) \
				if held.path.rpartition(".")[0] in variants else None
			if tag is None:
				# The nested struct's own layout resolved it; `tag_covers`
				# came across with the placement, and re-deriving it here
				# from this struct's members would be deriving it from the
				# wrong declaration.
				continue
			layout.placements[index] = replace(
				held, tag_covers=coverage_of(tag, regions),
				tag_prefix=tag.prefix, tag_before=tag.before,
				tag_after=tag.after, tag_message=tag.message)

		# (owning struct's path, region name) -> the tags covering it. A
		# region may appear under more than one tag when coverage nests
		# (decision 0011), and the OWNER is in the key because the name
		# alone is not unique: two sibling members that each hold an
		# `authenticated body` both say `body` (26.519).
		covering: dict[tuple[str, str], list[str]] = {}
		# Innermost first is narrowest first: coverage is disjoint or nested, so
		# a tag covering fewer regions is the inner one. That is the order the
		# generated code must recompute in, because an inner tag's own bytes are
		# input to the outer one.
		order: dict[str, tuple[int, int]] = {}

		# Built from the PLACEMENTS rather than from `decl.members`, which is
		# what lets a nested struct's tag stale the bytes it covers. Reading
		# only this struct's own members left `outer.nested.a` reported as
		# staling `osig` and not `isig`, though it sits inside `ibody` -- a
		# dirty bit that is wrong rather than absent, which 14.1 says is the
		# one outcome this pass must not produce.
		# Keyed on the tag's PATH within this struct, not its leaf name. Two
		# nested members can both hold a tag called `sig`, and on the leaf
		# they are one key: the second overwrote the first's `order` entry,
		# and every member covered by either reported the same ambiguous
		# label. What that cost is 26.467 -- `twin_sigs.right.y`'s setter
		# marking `twin_sigs.left`'s dirty bit, silently, because the label
		# resolved to whichever obligation came first.
		local = {id(held): held.path[len(decl.name) + 1:]
		         for held in layout.placements}

		# Keyed on the region's PATH in this struct, not on its name, and
		# resolved by containment rather than by matching the name a member
		# happens to carry. `regions` records the NAMES of the regions a
		# member sits inside, and a nested struct brings its own along
		# unqualified: two siblings that each hold an `authenticated body`
		# both say `body`, so a dict keyed on the name merged them and every
		# member of either reported BOTH tags. `outer.first.x` read
		# `Covered(first.sig, second.sig)` where `second.sig` covers nothing
		# of `first` -- authentication claimed for bytes that do not have it,
		# which is the unsafe direction (26.519).
		#
		# This is 26.467's fix one dict over. That entry keyed the TAG on its
		# path for the same reason, two nested members both holding a `sig`;
		# the region stayed on its leaf name and the collision moved rather
		# than went.
		#
		# Qualifying `regions` at the point a nested layout is inlined would
		# be the other repair and is not taken: those names are compared
		# against a struct's own bare region names in six modules, so the
		# meaning of the field would move under all of them. Containment is
		# computed here instead, where it is the question being asked.
		# A region is identified by the struct that OWNS it, which is the
		# path it sits under. `tag.path` and the region's path share that
		# parent, because a tag names the regions of its own struct.
		#
		# NOT by containment over paths, which was the first repair and is
		# wrong: a region does not prefix its members' paths. `outer.first.x`
		# is a sibling of `outer.first.body`, not a child, and membership is
		# recorded only in `regions`. Testing `startswith` therefore matched
		# nothing and every member lost its coverage -- the UNDER-claiming
		# direction, which is worse than the bug, and it is why this is
		# written down rather than quietly replaced.
		def owner_of(path: str) -> str:
			return path.rpartition(".")[0]

		by_path = {held.path: held for held in layout.placements}

		def reaches(owner: str, region: str, path: str) -> bool:
			"""Whether `path` sits inside `owner`'s region `region`.

			Descending from the tag's struct to the member, EVERY step has
			to be inside the region -- not merely the first and last. The
			rule this replaced asked only that the member's owner descend
			from the tag's, which is true of a nested struct declared
			BESIDE the covered region as well as one declared inside it.

			`regions` holds bare names, so the two are indistinguishable
			by name alone: a member whose type declares its own `body`
			says `body` exactly as a member inside the covering struct's
			`body` does. What separates them is the step between --
			`signed_whole.piece` carries `whole_body`, so everything under
			it is inside; `outer_body.nested` carries nothing, so its
			`body` is its own and the outer tag covers none of it.

			Getting this wrong claimed authentication for bytes that do
			not have it, and it reached the committed wire signature,
			where `outer_sum covers:` named two members of a struct it
			does not authenticate at all (26.528).
			"""
			if not path.startswith(owner + "."):
				return False
			# The step below the owner is in its region or it is not, and
			# what is further down goes with it. A member holds the regions
			# of each struct it is inside, outermost first, so the owner's
			# are behind those it is itself in: a region of the same name
			# further out is not its own (26.2044).
			step  = by_path.get(
				owner + "." + path[len(owner) + 1:].split(".")[0])
			outer = by_path.get(owner)
			return step is not None and region in step.regions[
				len(outer.regions) if outer is not None else 0:]

		for position, held in enumerate(layout.placements):
			if held.kind not in ("tag", "checksum") or not held.tag_covers:
				continue
			order[local[id(held)]] = (len(held.tag_covers), position)
			for region in held.tag_covers:
				covering.setdefault((owner_of(held.path), region),
				                    []).append(local[id(held)])

		for index, held in enumerate(layout.placements):
			# Name AND owner. `regions` records the NAMES of the regions a
			# member sits inside, and a nested struct brings its own along
			# unqualified -- two siblings that each hold an `authenticated
			# body` both say `body`, so matching on the name alone merged
			# them and every member of either reported BOTH tags.
			# `outer.first.x` read `Covered(first.sig, second.sig)` where
			# `second.sig` covers nothing of `first`: authentication claimed
			# for bytes that do not have it (26.519).
			#
			# The owner disambiguates them. A region encloses this member
			# only if the struct owning the region owns this member too, or
			# owns an ancestor of it -- `outer.second` is neither for
			# anything under `outer.first`. This is 26.467's fix one dict
			# over: that entry keyed the TAG on its path for the same
			# reason, two nested members each holding a `sig`, and left the
			# region on its leaf name so the collision moved rather than
			# went.
			tags = {name
			        for (owner, region), names in covering.items()
			        if region in held.regions
			        and reaches(owner, region, held.path)
			        for name in names}
			# A tag does not cover itself. It can now sit inside the region it
			# covers (14.2, `[self_as]`), and coverage means "writing these
			# bytes leaves that tag stale" -- which is false of the bytes the
			# tag is *written into*, and would tell a caller that computing
			# the checksum invalidates the checksum.
			tags.discard(local[id(held)])
			if not tags:
				continue

			# A nested struct's invariants stay, which no tag here says.
			layout.placements[index] = replace(
				held, covered_by=(
					*(one for one in held.covered_by
					  if one.startswith("invariant ")),
					*sorted(tags, key=lambda name: order[name])))

		self._cover_ahead(layout, local, order)

	def _cover_ahead(self, layout: StructLayout, local: dict[int, str],
			order: dict[str, tuple[int, int]]) -> None:
		"""`covers(before)`: a write to any byte ahead of the tag stales it
		(26.1050).

		Ahead is placement order, which is message order within one
		instance of this struct. Inside a run that order wraps: a member of
		an earlier element precedes a later element's tag whatever their
		positions in the flattened list, so a tag under a run is staled by
		every member. Ordered last among the tags, since it covers the
		most and every other tag's bytes are among them.
		"""
		# `covers(message)` is staled by every member, wherever it sits;
		# `covers(after)` by none of this struct's, whose bytes are behind
		# it -- what it covers is the enclosing struct's (26.1117).
		ahead = [(position, local[id(held)], held)
		         for position, held in enumerate(layout.placements)
		         if held.kind in ("tag", "checksum")
		         and (held.tag_before or held.tag_message
		              or held.tag_after)]
		if not ahead:
			return
		by_path = {held.path: held for held in layout.placements}

		def repeated(path: str) -> bool:
			parts = path.split(".")
			for depth in range(2, len(parts)):
				step = by_path.get(".".join(parts[:depth]))
				if step is not None and (step.array_count is not None
				                         or step.size_expr is not None
				                         or step.sized_by is not None
				                         or step.repeat_while is not None):
					return True
			return False

		for position, name, held in ahead:
			order[name] = (1 << 30, position)
		for index, member in enumerate(layout.placements):
			names = {name for position, name, held in ahead
			         if member is not held
			         and (held.tag_message
			              or (held.tag_after
			                  and _after_its_struct(member.path, held.path,
			                                        index, position))
			              or (held.tag_before
			                  and (index < position
			                       or repeated(held.path))))}
			if not names:
				continue
			# A nested member arrives carrying its own struct's label for
			# the tag -- `body.rv.sum` inside `field` -- which names nothing
			# here, where the same tag is `second.body.rv.sum`. Dropped, so
			# a setter cannot mark a bit by a name this struct does not have
			# (the shape 26.467 met for region tags).
			inner = {label for label in member.covered_by
			         if label not in order
			         and any(("." + label) in ("." + name)
			                 and ("." + name).endswith("." + label)
			                 for _, name, _ in ahead)}
			merged = (set(member.covered_by) - inner) | names
			layout.placements[index] = replace(
				member, covered_by=tuple(sorted(
					merged, key=lambda name: order.get(name, (0, 0)))))


	def _codec_counts_bits(self, codec: str | None) -> bool:
		"""Whether `codec` can run over a span that is not whole bytes."""
		decl = self.codecs.get(codec or "")
		return (decl is not None and decl.kernel is not None
		        and decl.kernel.family is ast.KernelFamily.POLYNOMIAL)

	def place_tag(self, member: ast.TagField, scope: Scope, layout: StructLayout,
			prefix: str, state: Walk) -> None:
		"""An authentication tag or a checksum (section 14.1).

		Laid out as the byte string it is. What makes it a tag rather than an
		array is its coverage, which is resolved once the whole struct is placed
		-- a tag is normally declared after the regions it covers, so it cannot
		be resolved here.
		"""
		env    = self.result.env.with_layout(self.result.lookup, self.result.explain).with_fields(state.fields)
		cursor = state.cursor
		scalar = member.type_ref.scalar

		# 0046: a PARITY field may be any width and an AUTHENTICATION tag may
		# not. No AEAD produces five bits, and 14.3's stage gate hands a
		# region's interior out on that tag -- so the mechanism goes sub-byte
		# and the cryptographic rule does not move.
		narrow = scalar is not None and scalar.is_bit_packed

		if scalar is None or (narrow and member.kind is not ast.TagKind.CHECKSUM):
			raise error(
				f"a {member.kind.value} must be a whole-byte scalar type",
				member.type_ref.span,
				label = (f"`{member.type_ref.name}` is {scalar.bits} bits"
				         if scalar is not None
				         else f"`{member.type_ref.name}` is not a scalar type"),
				notes = ["a tag is a byte string produced by an algorithm, so it "
				         "has no bit-level structure to describe",
				         "`tag u8[16];` for a 128-bit tag",
				         "a `checksum` may be any width, because a parity field "
				         "is not what a region's interior is handed out on "
				         "(0046)"],
			)

		if member.array is None:
			# A sub-byte checksum is one value and its type is the width. The
			# parser refuses a length here and requires one everywhere else,
			# so this is the only way to arrive without one.
			count = Interval(1, 1)
		else:
			count = (interval_of(member.array.size, env)
			         if member.array.size else Interval(0, 0))
			if not count.is_point or count.lo <= 0:
				raise error(
					f"a {member.kind.value} needs a constant length",
					member.array.span,
					label = f"length is {count.render()}",
					notes = ["the algorithm fixes the tag width, so a "
					         "data-dependent one describes no algorithm at all"],
				)

		bits = count.lo * scalar.bits

		layout.placements.append(Placement(
			path          = f"{prefix}.{member.name}",
			name          = member.name,
			kind          = member.kind.value,
			type_name     = member.type_ref.name,
			offset_bits   = cursor.lo if cursor.is_exact else None,
			size_bits     = bits,
			size_max_bits = bits,
			scalar        = scalar,
			# A tag's bytes have no byte order: they are the value. Setting
			# the scope's here to give 0053's computed checksum somewhere to
			# read it from was wrong twice over -- it put `big` on a `u8[2]`
			# in eight committed wire signatures, describing an order the
			# member does not have. What has one is the codec's OUTPUT, so
			# that goes in `tag_codec_endian` and this stays None.
			endian        = None,
			tag_codec     = member.codec,
			tag_codec_endian = (
				# Its own, where the packet's is not it: SCTP and PPP send a
				# CRC's low byte first among numbers that go high byte
				# first (26.2061).
				scope.narrow(tuple(attr for attr in member.attrs
				                   if attr.name == "endian"), env).endian
				if member.codec else None),
			tag_codec_counts_bits = self._codec_counts_bits(member.codec),
			bit_order     = scope.bit_order,
			span          = member.span,
			attrs         = member.attrs,
			array_count   = count.lo if member.array is not None else None,
			element_bits  = scalar.bits,
			regions       = state.regions,
			dynamic_cause      = state.cause[0] if state.cause else None,
			dynamic_cause_span = state.cause[1] if state.cause else None,
			dynamic_cause_size = state.cause[2] if state.cause else None,
			dynamic_cause_codec = state.decode_cause,
			scan_cause         = state.scan[0] if state.scan else None,
			scan_cause_span    = state.scan[1] if state.scan else None,
		))

		state.cursor = cursor.advance(Interval(bits, bits))

	def place_tlv(self, member: ast.Tlv, scope: Scope, layout: StructLayout,
			prefix: str, state: Walk) -> None:
		"""A schema-free run of tag-length-value items (section 9.5).

		Nothing about its extent is knowable here: the items are whatever the
		data holds. It is Unbounded, and everything after it is Dynamic.
		"""
		cursor     = state.cursor
		tag_type   = member.argument("tag_type")
		tag_varint = (self.varints.get(tag_type.name)
		              if isinstance(tag_type, ast.NameRef) else None)
		tag_scalar = (lookup(tag_type.name)
		              if tag_varint is None and isinstance(tag_type,
		                                                   ast.NameRef)
		              else None)

		layout.placements.append(Placement(
			path          = f"{prefix}.{member.name}",
			name          = member.name,
			kind          = "tlv",
			type_name     = "tlv",
			offset_bits   = cursor.lo if cursor.is_exact else None,
			size_bits     = 0,
			size_max_bits = None,
			scalar        = None,
			# The region's own byte order, which its tag and its length
			# prefixes are read in. This was None, and the four backends
			# disagree about what None means -- Python's helper answers
			# "little" for it and Rust's answers big-endian, each
			# documented as a default for a field that HAS no order. So a
			# `u16` tag or a `prefixed(u16)` length would have been read
			# two ways by four backends, invisibly while every such read
			# in the tree is one byte wide (26.665).
			endian        = scope.endian,
			# And the marker beside it, because `scope.endian` is None
			# again exactly when the order comes from an `endian_marker`
			# -- so the fix above held for a struct with a declared order
			# and the marker case re-entered by the one route it does not
			# cover. A clause true of the case that motivated it, asserted
			# of the class: `[endian = from(byte_order)]` left this None,
			# the backends resolved None statically and disagreed, and a
			# u16 tag was read little by Python and big by the other three
			# whatever the marker said (26.833).
			marker        = scope.marker,
			bit_order     = scope.bit_order,
			span          = member.span,
			attrs         = member.attrs,
			tlv_unknown   = member.unknown.value,
			tlv_duplicates = member.duplicates.value,
			tlv_ordered   = member.ordered,
			tlv_tag_varint = tag_varint.name if tag_varint else None,
			tlv_tag_bits  = tag_scalar.bits if tag_scalar else None,
			tlv_tag_minimal = tag_varint.minimal if tag_varint else True,
			tlv_wire_types = member.wire_types,
			tlv_grammar   = _tlv_grammar(member, {
				enum.name: enum.backing.scalar.name
				for enum in self.schema.enums()
				if enum.width is None and enum.backing.scalar is not None}),
			dynamic_cause      = state.cause[0] if state.cause else None,
			dynamic_cause_span = state.cause[1] if state.cause else None,
			dynamic_cause_size = state.cause[2] if state.cause else None,
			dynamic_cause_codec = state.decode_cause,
			scan_cause         = state.scan[0] if state.scan else None,
			scan_cause_span    = state.scan[1] if state.scan else None,
		))

		if state.cause is None:
			state.cause = (member.name, member.span, "Unbounded")

		state.cursor = cursor.advance(Interval(0, None))

	def place_indexed(self, decl: ast.StructDecl, member: ast.Indexed,
			scope: Scope, layout: StructLayout, prefix: str, state: Walk) -> None:
		"""An offset table then elements (section 9.3).

		The table is `count` entries of `offset_type`; the elements follow. The
		indirection is what buys O(1) access to an element whose size is not
		fixed, and it is why insertion is unsupported: every later offset would
		have to move.
		"""
		from situc.unparse import expr_to_source

		env      = self.result.env.with_layout(self.result.lookup, self.result.explain).with_fields(state.fields)
		cursor   = state.cursor
		element  = member.members[0]

		offset_type = member.argument("offset_type")
		if offset_type is not None and not isinstance(offset_type, ast.NameRef):
			raise error(
				"`offset_type` names a type, not a value",
				offset_type.span,
				label = "expected a type name such as `u16`",
				notes = ["the table's entry width decides how far the region "
				         "can reach; `offset_type = u16` says it in the "
				         "vocabulary the rest of the schema uses"],
			)
		if offset_type is None or not isinstance(offset_type, ast.NameRef):
			raise error(
				"an `indexed` region needs `offset_type`",
				member.span,
				label = "expected `offset_type = u16` or similar",
				notes = ["the table's entry width decides how far the region can "
				         "reach, so it cannot be inferred"],
			)

		width = lookup(offset_type.name)
		if width is None:
			raise error(
				f"unknown type `{offset_type.name}`",
				offset_type.span,
				label = "no type of this name",
				notes = ["`offset_type` takes a whole-byte scalar: `u8`, "
				         "`u16`, `u32`"],
			)
		if width.is_bit_packed:
			raise error(
				f"`{offset_type.name}` is not a whole-byte scalar",
				offset_type.span,
				label = "invalid offset type",
			)

		count_expr = member.argument("count")
		if count_expr is None:
			raise error(
				"an `indexed` region needs `count`",
				member.span,
				label = "expected `count = <field>`",
				notes = ["the table's length has to come from somewhere the "
				         "parser can read before it"],
			)

		count = interval_of(count_expr, env)
		if not count.lo_known or count.lo < 0:
			raise error("an offset table's count may be negative",
			            count_expr.span, label = "must be zero or more",
			            notes = _never_negative(count_expr))
		# `n + 1` is no path and no number: the arithmetic, as an array's
		# length has it, or no reader had a count at all (26.1862).
		reckoned = _path_of(count_expr) is None and not count.is_point
		table = Interval(
			count.lo * width.bits,
			None if count.hi is None else count.hi * width.bits)

		# The elements themselves: reached through the table, so their extent
		# is whatever remains rather than something this pass can total.
		layout.placements.append(Placement(
			path          = f"{prefix}.{member.name}",
			name          = member.name,
			kind          = "indexed",
			unread        = "the table may place its elements in any order "
			                "and leave gaps between them",
			arguments     = (self.arguments_of(decl, element, state)
			                 if isinstance(element, ast.Field) else ()),
			arguments_ast = tuple(
				(arg.name, arg.value)
				for arg in getattr(element, "arguments", ())
				if arg.value is not None),
			type_name     = element.type_ref.name if isinstance(element, ast.Field)
			                else "indexed",
			offset_bits   = cursor.lo if cursor.is_exact else None,
			size_bits     = table.lo,
			size_max_bits = None,
			scalar        = None,
			# The table's entries are scalars in the region's byte order. It
			# was None here, so a backend reading an entry had nothing to ask
			# and defaulted -- which reads a big-endian table little end
			# first and yields a plausible offset.
			endian        = scope.endian,
			# And the marker, for the TLV placement's reason: `scope.endian`
			# is None again exactly when the order comes from a marker, so
			# the fix above left the marker case defaulting by the one route
			# it does not cover. Measured: a u16 offset entry inside
			# `[endian = from(...)]` was read little by Python and big by C
			# whatever the marker said (26.833).
			marker        = scope.marker,
			bit_order     = scope.bit_order,
			span          = member.span,
			sized_by      = _path_of(count_expr),
			size_expr     = expr_to_source(count_expr) if reckoned else None,
			size_ast      = count_expr if reckoned else None,
			index_table   = IndexTable(
				entry_bits  = width.bits,
				count_path  = _path_of(count_expr),
				count_fixed = count.lo if count.is_point else None,
				count_ast   = count_expr,
				base        = member.base.value,
				base_member = member.base_member,
				element     = (element.type_ref.name
				               if isinstance(element, ast.Field) else None),
			),
			dynamic_cause      = state.cause[0] if state.cause else None,
			dynamic_cause_span = state.cause[1] if state.cause else None,
			dynamic_cause_size = state.cause[2] if state.cause else None,
			dynamic_cause_codec = state.decode_cause,
			scan_cause         = state.scan[0] if state.scan else None,
			scan_cause_span    = state.scan[1] if state.scan else None,
		))

		if state.cause is None:
			state.cause = (member.name, member.span, "Unbounded")

		state.cursor = cursor.advance(Interval(table.lo, None))

	def place_variant(self, decl: ast.StructDecl, variant: ast.Variant,
			scope: Scope, layout: StructLayout, prefix: str, state: Walk,
			last_in_frame: bool = True) -> None:
		"""A variant occupies the extent of whichever arm is selected.

		Section 9.6: the size is the size of the selected arm, so unless every
		arm is the same size the variant makes everything after it dynamic. The
		arms are laid out at the same base, because exactly one of them is
		present.
		"""
		self.check_discriminant(variant, state)
		if not state.nested:
			self.refuse_no_arm(variant, state, decl)

		cursor = state.cursor
		if cursor.is_exact and cursor.lo % BITS_PER_BYTE != 0:
			raise error(
				f"variant `{variant.name}` must start on a byte boundary",
				variant.span,
				label = f"lands {cursor.lo % BITS_PER_BYTE} bits into a byte",
			)

		# The variant's own entry is inserted here, before its arms, so the map
		# reads container-then-contents like every other aggregate.
		slot = len(layout.placements)

		# circular at module scope
		from situc.unparse import (case_to_source, expr_to_source,
		                           switched_to_source)

		stood = {} if variant.written is None else \
			self.check_stands(variant, variant.written, prefix, layout)
		chosen = variant.discriminant if variant.written is None else \
			self.without_idle_ends(variant, variant.written, prefix, layout,
			                       state)
		low: int | None  = None
		high: int | None = 0
		arm_sizes: list[tuple[str, int]] = []
		by_name: dict[str, int | None] = {}
		arm_minimums: list[int] = []
		arm_cases: list[Arm] = []

		runs = self.discriminant_runs(variant, state)
		cased: dict[int, ast.Expr] = {}
		for arm in variant.arms:
			source = None if arm.value is None else case_to_source(arm)
			value  = (None if arm.value is None
			          else evaluate(arm.value, self.result.env) if runs is None
			          else self.fold_run_case(variant, arm.value, runs))
			if value is not None and arm.value is not None:
				if value in cased:
					first = expr_to_source(cased[value])
					raise error(
						f"variant `{variant.name}` has two cases for one value",
						arm.value.span,
						label = f"`case {first}` is read for it, and never this",
						notes = [f"both are {value}: no message reaches the "
						         "second arm (26.1973)"])
				cased[value] = arm.value
				if runs is None:
					self.refuse_past_type(variant, arm.value, int(value),
					                      prefix, layout)

			if arm.member is None:
				# `error` rejects the message and `opaque` consumes the rest;
				# neither contributes a fixed extent of its own.
				if arm.is_opaque and not last_in_frame \
						and variant.size is None:
					# `u8 rest[remaining]` in an arm is refused here, and
					# this is that without a name: the walkers read the
					# member after it out of the arm's own bytes (26.1415).
					raise error(
						"`default: opaque` must be the last member of its"
						" frame",
						arm.span,
						label = "takes everything to the end of the frame",
						notes = ["a member after this one would have no bytes "
						         "to occupy (project.md section 8.5)",
						         "a size on the variant, `variant v[n] switch "
						         "...`, says where it ends"])
				if arm.is_opaque:
					# The rest may be nothing: with the named arms' sizes
					# alone, a message whose discriminant names none and
					# whose frame ends there was shorter than the minimum
					# and no view of it could be had (26.1383).
					low, high = 0, None
				arm_cases.append(Arm(source, value, None,
				                     opaque = arm.is_opaque,
				                     stands = stood.get(value, ())))
				continue

			arm_cases.append(Arm(source, value,
			                     f"{prefix}.{variant.name}.{_arm_name(arm)}",
			                     stands = stood.get(value, ())))
			seen   = len(layout.placements)
			# A variant that states its size is its arms' frame (26.1040):
			# an arm's `[remaining]` ends where the variant does, so what
			# follows the variant is not after it in its frame. Passing the
			# variant's own position refused `rec r[remaining]` in such an
			# arm whenever a member came after the variant (openmlx4,
			# 2026-11-19, while 26.1109 was being written).
			extent = self.arm_extent(decl, arm, scope, layout, prefix, variant,
			                         state,
			                         last_in_frame or variant.size is not None)

			# **An anonymous arm member is named by the placement, not by a
			# placeholder.** `_arm_name` falls back to the string `"arm"`
			# where the member has no name of its own -- `case 1: reserved
			# u8 [must_be_zero];` -- and its own docstring calls that "a
			# placeholder reaching a user-facing artifact". The placement
			# the layout creates is `<reserved0>`, so the arm named a
			# member nobody has.
			#
			# Three consumers were wrong about it before this was fixed, and
			# each was wrong differently (26.839, 26.848): `gen-checks`
			# emitted a check for bytes nobody had selected, the variant-arm
			# census counted the arm nowhere, and a REFUSAL MESSAGE named
			# `arm_holder.body.arm` to the author. The last is why this is
			# fixed in the layout rather than guarded around: a diagnostic
			# citing a member that does not exist is the one instance a user
			# meets.
			#
			# Read from the placement rather than predicting the counter:
			# `<reserved{n}>` is numbered as the layout walks, so guessing
			# `n` here would be a second answer to a question the layout
			# already answers.
			if _arm_name(arm) == "arm":
				made = next((held.path for held in layout.placements[seen:]
				             if held.path.startswith(
					             f"{prefix}.{variant.name}.")), None)
				if made is not None:
					arm_cases[-1] = replace(arm_cases[-1], member = made)
			if isinstance(arm.member, ast.Field):
				self.check_arm_bit_run(arm.member, scope)
			# AN ARM IS A WHOLE NUMBER OF BYTES (26.435), which is what makes
			# the byte-aligned start above worth checking: everything after
			# the variant then lands on a byte boundary whichever arm the
			# message selects. A four-bit arm gives the next member a bit
			# phase decided by the discriminant, and `check_alignment` refuses
			# exactly that for an ordinary member -- `u4 x; u8 after;` is
			# *`u8` must start on a byte boundary* -- while saying nothing
			# about the same field inside a `case`.
			#
			# Measured before it was refused: C declined the whole struct
			# with *20 bits, not a whole number of bytes, so no accessors are
			# generated*, and C++, Rust and Python emitted accessors for it.
			# One honest decline and three descriptions of a layout situ
			# cannot express.
			if extent.lo % BITS_PER_BYTE != 0 \
					or (extent.hi is not None
					    and extent.hi % BITS_PER_BYTE != 0):
				raise error(
					f"arm `{_arm_name(arm)}` must be a whole number of bytes",
					arm.span,
					label = (f"{extent.lo} bits" if extent.hi == extent.lo
					         else f"{extent.lo}..{extent.hi} bits"),
					notes = [
						"the variant starts on a byte boundary, so an arm "
						"that is not a whole number of bytes gives every "
						"member after it a bit phase the discriminant "
						"decides -- and situ inserts no implicit padding "
						"(section 8.4)",
						"widen the arm to a whole number of bytes, or close "
						"it with a `reserved` field",
					])
			low    = extent.lo if low is None else min(low, extent.lo)
			by_name[_arm_name(arm)] = extent.hi
			if extent.hi is None or high is None:
				high = None
			else:
				high = max(high, extent.hi)
				arm_sizes.append((_arm_name(arm), extent.hi))
				held_by = (self.result.structs.get(
					layout.placements[seen].type_name or "")
					if seen < len(layout.placements) else None)
				arm_minimums.append(
					held_by.least_bits if held_by is not None
					and held_by.size_bits == extent.lo else extent.lo)

		total  = Interval(low or 0, high)
		unread = None

		# `[equalize]` pads every arm to the largest, which is section 17.0's
		# explicit resolution for unequal arms: the ambiguity is accepted and
		# its consequence reported, or it is paid off in padding.
		if _has_attr(variant.attrs, "equalize"):
			if high is None:
				raise error(
					f"`[equalize]` needs every arm to have a known size",
					variant.span,
					label = "one arm is unbounded",
					notes = ["an `opaque` default arm has no size to pad to"],
				)
			if any(least != high for least in arm_minimums):
				unread = ("`[equalize]` pads a shorter arm to the largest, "
				          "and nothing reads or checks the padding")
			total        = Interval(high, high)
			arm_sizes    = []
			by_name      = {}
			arm_minimums = []

		# `variant body[length]` (26.1040): the variant occupies what the
		# expression says whichever arm is selected -- MQTT's remaining
		# length -- exactly as an `opaque` region sized by a field does, and
		# the arm is read within those bytes rather than to the frame's end.
		sized: dict[str, object] = {}
		if variant.size is not None:
			env  = self.result.env.with_layout(
				self.result.lookup, self.result.explain).with_fields(state.fields)
			size = interval_of(variant.size, env)
			if size.lo < 0:
				raise error("a variant may not have a negative size",
				            variant.size.span,
				            label = f"range is {size.render()}")
			total = Interval(size.lo * BITS_PER_BYTE,
			                 None if size.hi is None
			                 else size.hi * BITS_PER_BYTE)
			sized = dict(
				sized_by   = _path_of(variant.size),
				# Always the source, a bare path included: a variant has no
				# count branch for `sized_by` to drive, so every backend
				# reads the window from this one field.
				# Explicit, as a member's size and an argument are (26.1369).
				size_expr  = expr_to_source(variant.size, explicit=True),
				size_shown = _expression_source(variant.size, explicit=False),
				size_ast   = _expression_tree(variant.size),
			)
			if not (total.lo == total.hi == low == high) and not all(
					arm.is_error or (arm.member is not None
					                 and self._takes_the_rest(arm.member, variant.size))
					for arm in variant.arms):
				unread = ("the variant's length is stated apart from its "
				          "arm's, and nothing reads what a shorter arm leaves")

		layout.placements.insert(slot, Placement(
			path          = f"{prefix}.{variant.name}",
			name          = variant.name,
			kind          = "variant",
			type_name     = "variant",
			offset_bits   = cursor.lo if cursor.is_exact else None,
			size_bits     = total.lo,
			size_max_bits = total.hi,
			scalar        = None,
			endian        = None,
			bit_order     = scope.bit_order,
			span          = variant.span,
			attrs         = variant.attrs,
			dynamic_cause      = state.cause[0] if state.cause else None,
			dynamic_cause_span = state.cause[1] if state.cause else None,
			dynamic_cause_size = state.cause[2] if state.cause else None,
			dynamic_cause_codec = state.decode_cause,
			scan_cause         = state.scan[0] if state.scan else None,
			scan_cause_span    = state.scan[1] if state.scan else None,
			unread        = unread,
			arm_sizes     = tuple(arm_sizes),
			arm_minimums  = tuple(arm_minimums),
			# `a >= 3 != 0` is a chain to Python and no Rust (26.1966), and
			# `a || b && c` an error to gcc's `-Wparentheses` (26.2088).
			discriminant  = expr_to_source(chosen, explicit=
				counts_a_truth(chosen) or joins_and_in_or(chosen)),
			discriminant_name = switched_to_source(variant)
			                    if variant.named or variant.written
			                    or elements.calls_in(chosen, ast.LOOKUP)
			                    else None,
			discriminant_written = None if variant.written is None
			                       else expr_to_source(variant.written),
			# `default` last wherever it was written: it is every value no
			# case names, and each reader asks the arms in this order, so
			# one written first took the cases after it (26.1771).
			arm_cases     = tuple(sorted(
				arm_cases, key = lambda case: case.value is None)),
			**sized,		# type: ignore[arg-type]
		))

		if state.cause is None and total.hi != total.lo:
			state.cause = (variant.name, variant.span, _render_extent(total))

		_refuse_a_pad_beside_bytes(variant, cursor, dict(arm_sizes))
		if isinstance(variant.discriminant, ast.Remaining):
			if _has_attr(variant.attrs, "equalize"):
				raise error(
					f"variant `{variant.name}` switches on `remaining` and "
					f"asks for `[equalize]`",
					variant.span,
					label = "the arms' sizes are what selects them",
					notes = ["padding every arm to the largest leaves the "
					         "frame's length nothing to tell them apart by "
					         "(26.1125)"],
				)
			_check_length_decided(variant, by_name, arm_cases,
			                      last_in_frame)
		state.cursor = cursor.advance(total)

	def _takes_the_rest(self, member: ast.Member, size: ast.Expr | None = None,
			inside: tuple[str, ...] = ()) -> bool:
		"""Whether `member` reads every byte of a frame it is given.

		By taking `[remaining]`, or by the very length the frame was given,
		or by holding a member that does. A length that merely comes to the
		same is not looked for: the claim made of a member that is missed is
		the weaker one.
		"""
		if isinstance(member, ast.Variant):
			return isinstance(member.size, ast.Remaining) or member.size is None \
				and all(arm.is_error or (arm.member is not None
				        and self._takes_the_rest(arm.member, None, inside))
				        for arm in member.arms)
		from situc.unparse import expr_to_source

		array = getattr(member, "array", None)
		taken = array.size if array is not None else getattr(member, "size", None)
		if isinstance(taken, ast.Remaining):
			return True
		if taken is not None:
			return size is not None and not isinstance(member, ast.Reserved) \
				and self._is_bytes(member) \
				and expr_to_source(taken, explicit=True) \
				    == expr_to_source(size, explicit=True)
		if getattr(member, "until", None) or getattr(member, "repeat", None):
			return False
		held = getattr(member, "members", ())
		if isinstance(member, ast.Field):
			decl = self.structs.get(member.type_ref.name)
			if decl is None or decl.name in inside:
				return False
			held, inside = decl.members, (*inside, decl.name)
		return any(self._takes_the_rest(one, None, inside) for one in held)

	def _is_bytes(self, member: ast.Member) -> bool:
		if isinstance(member, ast.Opaque):
			return True
		if not isinstance(member, ast.Field):
			return False
		scalar = member.type_ref.scalar
		return scalar is not None and scalar.bits == BITS_PER_BYTE

	def _jumps(self, member: ast.Field | ast.Reserved,
			cursor: Extent) -> str | None:
		"""What `at` leaves unread: the bytes between here and there. Not a
		`peek`, which reads bytes that are another member's."""
		if getattr(member, "located", None) is None \
				or getattr(member, "peek", False):
			return None
		at = self._located_bytes(member)
		if at is not None and cursor.is_exact \
				and cursor.lo == at * BITS_PER_BYTE:
			return None
		return ("the bytes `at` jumps over belong to no member, so nothing "
		        "reads or checks them")

	def arm_extent(self, decl: ast.StructDecl, arm: ast.VariantArm, scope: Scope,
			layout: StructLayout, prefix: str, variant: ast.Variant,
			state: Walk, last_in_frame: bool = True) -> Interval:
		"""Lay one arm out at the variant's base and report its extent.

		Every arm starts where the variant starts: exactly one is present, so
		they overlay rather than follow one another.
		"""
		assert arm.member is not None

		arm_state = Walk(fields=dict(state.fields), cursor=state.cursor,
		                 relations=dict(state.relations),
		                 byte_runs=dict(state.byte_runs),
		                 cause=state.cause, decode_cause=state.decode_cause,
		                 nested=True)

		self.place_members(decl, (arm.member,), scope, layout,
		                   f"{prefix}.{variant.name}", arm_state, last_in_frame)
		# What a size behind the variant may read of this arm (26.1896).
		name  = _arm_name(arm)
		range_ = arm_state.fields.get(name)
		if range_ is not None:
			state.fields[f"{variant.name}[].{name}"] = range_
		return arm_state.cursor.since(state.cursor)

	def check_not_behind_codec(self, expr: ast.Expr, state: Walk) -> None:
		"""Refuse an expression that names a field inside a coded region.

		The first of section 13.3's three prohibitions, and the one that keeps
		the whole system decidable: if a size or a discriminant could come from
		transform output, the compiler would have to run the transform to answer
		a capability question, and it never does.
		"""
		path = path_text(expr)
		if path is None:
			return

		codec = state.behind_codec.get(path)
		if codec is None:
			return

		raise error(
			f"`{path}` is inside a `{codec}` region and cannot be referenced here",
			expr.span,
			label = "transform output",
			notes = [
				"the expression language may not reference transform output "
				"(project.md section 13.3)",
				"the compiler reasons about property signatures, never about "
				"what a transform produces; a size that depended on decoded "
				"content would make in-place mutability undecidable",
				"move the field outside the region, or size this member from "
				"something outside it",
			],
		)

	def refuse_no_arm(self, variant: ast.Variant, state: Walk,
			decl: ast.StructDecl | None = None) -> None:
		"""A variant whose discriminant can hold no case, and whose default
		is `error`, refuses every message: `u8 k [max = 3]; variant v switch
		(k) { case 7: ...; default: error; }` was accepted (26.1457)."""
		path = path_text(variant.discriminant)
		held = state.fields.get(path) if path is not None else None
		default = variant.default_arm
		if held is None or default is not None and (
				default.member is not None or default.is_opaque):
			return
		values = []
		for arm in variant.arms:
			if arm.value is None:
				continue
			try:
				values.append(int(evaluate(arm.value, self.result.env)))
			except SituError:
				return
		# A closed enum holds its members only (26.1457).
		field = next((one for one in getattr(decl, "members", ())
		              if isinstance(one, ast.Field) and one.name == path),
		             None)
		closed = self.closed_values(field) if field is not None else None
		if any(held.lo <= value and (held.hi is None or value <= held.hi)
		       and (closed is None or value in closed) for value in values):
			return
		hi = "any" if held.hi is None else held.hi
		holds = f"holds {held.lo} to {hi}" if closed is None else \
			"holds " + ", ".join(str(one) for one in sorted(closed)
			                     if held.lo <= one
			                     and (held.hi is None or one <= held.hi))
		raise error(
			f"no case of variant `{variant.name}` is a value `{path}` can hold",
			variant.discriminant.span,
			label = holds,
			notes = [f"every other value is `default: error`, so `validate` "
			         "would refuse every message: no message satisfies this "
			         "schema (26.1457)"])

	def refuse_past_type(self, variant: ast.Variant, value: ast.Expr,
			number: int, prefix: str, layout: StructLayout) -> None:
		"""A case the field switched on has no bits for: `case 300` of a
		`u8`, dead beside arms that are read (26.1973). A `[max]` below the
		case is no reason: `validate` refuses the field, and by its name."""
		path = path_text(variant.written or variant.discriminant)
		read = next((one for one in layout.placements
		             if one.path == f"{prefix}.{path}"), None)
		if read is None or read.scalar is None or read.varint is not None \
				or read.scalar.kind not in (
				ScalarKind.UINT, ScalarKind.SINT, ScalarKind.BIT):
			return
		held = scalar_interval(read.scalar.bits, read.scalar.signed)
		if held.hi is None or held.lo <= number <= held.hi:
			return
		raise error(
			f"variant `{variant.name}` has a case `{path}` never is",
			value.span,
			label = f"{number}, and `{path}` holds {held.lo} to {held.hi}",
			notes = ["no message reaches this arm (26.1973)"])

	def check_stands(self, variant: ast.Variant, switched: ast.Expr,
			prefix: str, layout: StructLayout
			) -> dict[int | None, tuple[tuple[int, int], ...]]:
		"""The values of each `case` by its arm's number, where one has
		several: no value twice, no range that is empty, and none the switched
		field has no bits for (26.2029)."""
		from situc.unparse import expr_to_source	# circular at module scope

		held: list[tuple[int, int, ast.CaseRange]] = []
		stood: dict[int | None, tuple[tuple[int, int], ...]] = {}
		for arm in variant.arms:
			if arm.value is None:
				continue
			number = int(evaluate(arm.value, self.result.env))
			for one in arm.stands:
				lo = int(evaluate(one.lo, self.result.env))
				hi = lo if one.hi is None \
					else int(evaluate(one.hi, self.result.env))
				if hi < lo:
					raise error(
						f"variant `{variant.name}` has a case of no value",
						one.span,
						label = f"{lo} is past {hi}",
						notes = ["`lo .. hi` has both in it (26.2029)"])
				twice = next((other for first, last, other in held
				              if lo <= last and first <= hi), None)
				if twice is not None:
					first_is = expr_to_source(twice.lo) + (
						"" if twice.hi is None
						else f" .. {expr_to_source(twice.hi)}")
					raise error(
						f"variant `{variant.name}` has two cases for one value",
						one.span,
						label = f"`{first_is}` is read for it, and never this",
						notes = ["a value is in one case only (26.1973)"])
				held.append((lo, hi, one))
				stood[number] = (*stood.get(number, ()), (lo, hi))
				for end, value in ((one.lo, lo), (one.hi or one.lo, hi)):
					self.refuse_past_type(variant, end, value, prefix, layout)
		return stood

	def without_idle_ends(self, variant: ast.Variant, switched: ast.Expr,
			prefix: str, layout: StructLayout, state: Walk) -> ast.Expr:
		"""The arm's number, less each end of a range that every value of the
		switched field is within: `k >= 0` of a `u8` is an error where a
		compiler is asked about comparisons with one answer (26.2029)."""
		path = path_text(switched)
		read = next((one for one in layout.placements
		             if one.path == f"{prefix}.{path}"), None)
		lowest: int | None  = None if path is not None else 0
		highest: int | None = None
		if read is not None and read.scalar is not None \
				and read.varint is None and read.radix is None \
				and read.scalar.kind in (
				ScalarKind.UINT, ScalarKind.SINT, ScalarKind.BIT):
			bits    = read.scalar.bits
			signed  = read.scalar.kind is ScalarKind.SINT
			lowest  = -(1 << bits - 1) if signed else 0
			highest = (1 << bits - signed) - 1
		elif read is not None and (read.varint is not None
				and not read.varint_signed or read.radix is not None):
			lowest = 0
		mask = switched.right.value if isinstance(switched, ast.Binary) \
			and switched.op == "&" \
			and isinstance(switched.right, ast.IntLiteral) else None
		# What an expression comes to, where no mask says it: `a > 3` is 0 or
		# 1, and `a & b` of two bytes is never 300 (26.2130).
		reach = None if path is not None else interval_of(
			switched, self.result.env.with_layout(
				self.result.lookup, self.result.explain
			).with_fields(state.fields))

		def idle(expr: ast.Expr) -> bool:
			if not isinstance(expr, ast.Binary) \
					or expr.op not in (">=", "<="):
				return False
			end = int(evaluate(expr.right, self.result.env))
			if reach is not None and mask is None:
				return end <= reach.lo if expr.op == ">=" else \
					reach.hi is not None and end >= reach.hi
			return end == (lowest if expr.op == ">=" else highest)

		def dead(low: int, high: int | None) -> bool:
			"""Whether the switch is never this value, or any of these."""
			if reach is not None and (
					(low if high is None else high) < reach.lo
					or reach.hi is not None and low > reach.hi):
				return True
			return mask is not None and (
				bool(low & ~mask) if high is None else low > mask)

		for arm in variant.arms:
			said = [(int(evaluate(one.lo, self.result.env)),
			         None if one.hi is None
			         else int(evaluate(one.hi, self.result.env)))
			        for one in arm.stands]
			if arm.is_error or not said or not all(
					dead(low, high) for low, high in said) \
					or len(said) == 1 and said[0][1] is not None:
				continue
			raise error(
				f"variant `{variant.name}` has a case its switch never is",
				arm.stands[0].lo.span,
				label = "none of it is a value of the expression",
				notes = ["a value among others that it is not is left out of "
				         "what is compared (26.2085)"])

		def past(expr: ast.Expr) -> bool:
			"""Whether this asks after nothing the switch is."""
			if not isinstance(expr, ast.Binary):
				return False
			if expr.op == "||":
				return past(expr.left) and past(expr.right)
			if expr.op == "&&":
				return isinstance(expr.left, ast.Binary) \
					and isinstance(expr.right, ast.Binary) \
					and expr.left.op == ">=" \
					and expr.left.span == expr.right.span \
					and dead(*(int(evaluate(side.right, self.result.env))
					           for side in (expr.left, expr.right)))
			return expr.op == "==" and dead(
				int(evaluate(expr.right, self.result.env)), None)

		def kept(expr: ast.Expr) -> ast.Expr:
			if not isinstance(expr, ast.Binary):
				return expr
			if expr.op == "<=" and mask is not None \
					and int(evaluate(expr.right, self.result.env)) > mask:
				# `k & 3` is no more than the 3, and g++ knows that it is
				# no more than 255 (26.2057).
				assert isinstance(switched, ast.Binary)
				return replace(expr, right = switched.right)
			if expr.op == "&&" and expr.left.span == expr.right.span \
					and isinstance(expr.right, ast.Binary) \
					and expr.right.op == "<=":
				if idle(expr.left) and idle(expr.right):
					raise error(
						f"variant `{variant.name}` has a case of every value",
						expr.span,
						label = "no other is ever chosen",
						notes = ["write its member without a variant "
						         "(26.2029)"])
				if idle(expr.left):
					return kept(expr.right)
				return expr.left if idle(expr.right) \
					else replace(expr, right = kept(expr.right))
			if expr.op == "||":
				# `k & 3` is never the 9 of `case 1, 9`, and gcc says so of
				# a comparison that asks (26.2085).
				sides = [side for side in (expr.left, expr.right)
				         if not past(side)]
				if len(sides) == 1:
					return kept(sides[0])
			if expr.op == "+":
				# A `case 9: error;` of `k & 3` has no number to come to.
				for side, other in ((expr.right, expr.left),
				                    (expr.left, expr.right)):
					if isinstance(side, ast.Binary) and side.op == "*" \
							and isinstance(side.left, ast.Binary) \
							and side.left.op != "&&" and past(side.left):
						return kept(other)
			if expr.op in ("||", "+", "*"):
				return replace(expr, left = kept(expr.left),
				               right = kept(expr.right))
			return expr

		return kept(variant.discriminant)

	def discriminant_runs(self, variant: ast.Variant,
			state: Walk) -> dict[str, bytes] | None:
		"""The arms of the byte-run enum a variant switches on, if it does.

		Keyed by member name, as `env.byte_enums` holds them."""
		path = path_text(variant.discriminant)
		held_by = state.byte_runs.get(path) if path is not None else None
		return (None if held_by is None
		        else self.result.env.byte_enums.get(held_by))

	def fold_run_case(self, variant: ast.Variant, value: ast.Expr,
			arms: dict[str, bytes]) -> int:
		"""A case over a byte-run enum, as the number every backend compares.

		Equality is all a case asks, so the fold needs only to be the one
		the readers use: the run read first byte most significant, which
		is the order the bytes stand in and so no byte order at all. A
		case names a member of the discriminant's own enum, or a literal
		of its width (26.1468)."""
		width = len(next(iter(arms.values())))
		held: bytes | None = None
		if isinstance(value, ast.Access) \
				and isinstance(value.base, ast.NameRef):
			held = arms.get(value.name)
		elif isinstance(value, ast.StringLiteral):
			held = literal_bytes(value.value)
		if held is None or len(held) != width:
			raise error(
				f"a case of variant `{variant.name}` is not one of its "
				f"discriminant's {width}-byte runs",
				value.span,
				label = "expected a member of the enum, or a literal of "
				        f"{width} bytes",
				notes = ["the variant switches on a byte-run enum (26.1468)"])
		return int.from_bytes(held, "big")

	def check_switched_on(self, variant: ast.Variant, state: Walk) -> None:
		"""An expression selects as a field does, where every reader computes
		it alike: over whole numbers read already, no step of it below zero
		or past 31 bits, which is where the languages part (26.1882)."""
		env = self.result.env.with_layout(
			self.result.lookup, self.result.explain).with_fields(state.fields)
		if isinstance(variant.written, ast.Remaining):
			raise error(
				f"variant `{variant.name}` has a case of several lengths",
				variant.written.span,
				label = "the frame's length is switched on by one at a time",
				notes = ["write a case for each (26.2029)"])
		switched = path_text(variant.written) if variant.written is not None \
			else None

		def held(expr: ast.Expr) -> None:
			# A field with a sign beside one of its own cases is ordered as
			# it is in every language, which is all that is asked of it.
			if switched is not None and isinstance(expr, ast.Binary) \
					and expr.op in ("==", ">=", "<=") \
					and path_text(expr.left) == switched:
				return
			# As is one beside a number: `length < 0` (26.2091).
			if isinstance(expr, ast.Binary) and expr.op in (
					"==", "!=", "<", "<=", ">", ">=") \
					and path_text(expr.left) is not None \
					and not paths_in(expr.right):
				beside = interval_of(expr.right, env)
				if beside.hi is not None and beside.hi < 1 << 31 \
						and beside.lo >= (-(1 << 31) if interval_of(
							expr.left, env).lo < 0 else 0):
					return
			if isinstance(expr, ast.Binary):
				held(expr.left)
				held(expr.right)
			elif isinstance(expr, ast.Unary):
				held(expr.operand)
			elif isinstance(expr, ast.Call) and expr.name == ast.LOOKUP:
				held(expr.args[0])
			elif not isinstance(expr, (ast.NameRef, ast.Access,
			                           ast.IntLiteral)):
				raise error(
					f"variant `{variant.name}` cannot switch on this",
					expr.span,
					label = "not arithmetic over fields read before it",
					notes = ["whether bytes are left is `switch (remaining) { "
					         "case 0: ...; default: ...; }`"]
					if isinstance(expr, ast.Remaining) else None)
			got = interval_of(expr, env)
			most = (1 << 31) - 1
			if got.lo_known and got.lo >= 0 and (
					got.hi is not None and got.hi <= most
					or isinstance(expr, (ast.NameRef, ast.Access))
					or isinstance(expr, ast.Binary)
					and expr.op in ("&", "|", "^", ">>")):
				return
			raise error(
				f"variant `{variant.name}` switches on what may be below zero "
				"or past 31 bits",
				expr.span,
				label = f"this is {got.render()}",
				notes = ["bound the fields with `[max = N]`, or mask what is "
				         "read, `(flags >> 28) & 7`: past there the languages "
				         "compute otherwise (26.1882)"])

		held(variant.discriminant)
		reach = interval_of(variant.discriminant, env)
		mask  = None
		if isinstance(variant.discriminant, ast.Binary) \
				and variant.discriminant.op == "&":
			mask = next((side.value for side in (
				variant.discriminant.left, variant.discriminant.right)
				if isinstance(side, ast.IntLiteral)), None)
		if is_truth(variant.discriminant):
			mask = 1
		for arm in variant.arms:
			if arm.value is None:
				continue
			value = int(evaluate(arm.value, self.result.env))
			if value < reach.lo or reach.hi is not None and value > reach.hi \
					or mask is not None and value & ~mask:
				raise error(
					f"variant `{variant.name}` has a case its switch never is",
					arm.value.span,
					label = f"{value} is not a value of the expression")

	def check_discriminant(self, variant: ast.Variant, state: Walk) -> None:
		"""The discriminant must be parsed strictly before the variant.

		Section 9.6 makes a forward reference an error: the selector has to be
		readable before the thing it selects, or nothing can be parsed at all.
		"""
		self.check_not_behind_codec(variant.discriminant, state)

		path = path_text(variant.discriminant)
		if path is None and isinstance(variant.discriminant, ast.Remaining):
			return
		if path is None:
			return self.check_switched_on(variant, state)

		held_by = state.byte_runs.get(path) if path is not None else None
		if held_by is not None:
			width = self.enums[held_by].width or 0
			if width > 8:
				raise error(
					f"variant `{variant.name}` switches on `{path}`, a run of "
					f"{width} bytes",
					variant.discriminant.span,
					label = "at most eight bytes",
					notes = ["a byte-run enum is compared as one word of at "
					         "most 64 bits, its first byte the most "
					         "significant (26.1468)"])
			return

		if path not in state.fields:
			known = ", ".join(sorted(one for one in state.fields
			                         if "[" not in one)[:6]) or "none"
			raise error(
				f"`{path}` is not readable before variant `{variant.name}`",
				variant.discriminant.span,
				label = ("bits, and not a number" if bits_note(path, state.fields)
				         else "not declared yet"),
				notes = [*bits_note(path, state.fields),
				         "the discriminant must be parsed strictly before the "
				         "variant in layout order (project.md section 9.6)",
				         f"fields in scope here: {known}"],
			)

	def place_marker(self, decl: ast.StructDecl, member: ast.MarkerField,
			scope: Scope, layout: StructLayout, prefix: str, state: Walk) -> None:
		"""A marker field is its backing type, read before any order is known.

		It carries no endianness of its own: the bytes are compared as a
		sequence, which is the only way to read a value whose byte order it is
		itself announcing.
		"""
		# `endian_marker magic;` names the marker, which in a namespace is
		# the block's, `zz::magic`; the field keeps the plain name (26.1558).
		from situc.namespaces import namespace_of, qualify
		space = namespace_of(decl.name)
		marker = self.markers.get(member.name) or (
			self.markers.get(qualify(space, member.name)) if space else None)
		if marker is None:
			raise error(
				f"unknown endian marker `{member.name}`",
				member.span,
				label = "not declared",
				notes = ["declare it with `endian_marker " + member.name
				         + " : u16 { little = ..., big = ..., }`"],
			)

		scalar = marker.backing.scalar
		assert scalar is not None, "the parser rejects a non-scalar backing"

		cursor = state.cursor
		if cursor.is_exact and cursor.lo % BITS_PER_BYTE != 0:
			raise error(
				f"marker `{member.name}` must start on a byte boundary",
				member.span,
				label = f"lands {cursor.lo % BITS_PER_BYTE} bits into a byte",
			)

		layout.placements.append(Placement(
			path          = f"{prefix}.{member.name}",
			name          = member.name,
			kind          = "marker",
			type_name     = marker.name,
			offset_bits   = cursor.lo if cursor.is_exact else None,
			size_bits     = scalar.bits,
			size_max_bits = scalar.bits,
			scalar        = scalar,
			endian        = None,
			bit_order     = scope.bit_order,
			span          = member.span,
			attrs         = member.attrs,
			element_bits  = scalar.bits,
		))

		state.fields[member.name] = scalar_interval(scalar.bits, signed=False)
		state.cursor = cursor.advance(Interval.point(scalar.bits))

	def place_one(self, decl: ast.StructDecl, member: ast.Field | ast.Reserved,
			scope: Scope, layout: StructLayout, prefix: str, state: Walk,
			last: bool) -> None:
		if isinstance(member, ast.Field) and member.material:
			assert member.array is not None and member.array.size is not None
			layout.material.append(Material(
				member.name, f"{prefix}.{member.name}",
				evaluate(member.array.size, self.result.env), member.attrs))
			return

		local = scope.narrow(member.attrs, self.result.env)

		# A reserved region has no name, but the map still has to name it: an
		# entry that collided with the struct's own path would be unreadable and
		# would break `find`. Angle brackets cannot occur in an identifier, so
		# the synthesised name can never clash with a real one.
		if isinstance(member, ast.Field):
			name = member.name
		elif getattr(member, "bounds", None) is not None:
			# `pad_random` earns `<pad>` for the reason `pad_to` did (0043):
			# a reviewer who cannot see that a field is padding cannot see
			# that removing it changes what an observer learns. `<reserved0>`
			# says nothing about intent, and padding for traffic analysis is
			# the case where intent is the whole point.
			name = _pad_name(layout, prefix)
		else:
			name = f"<reserved{layout.reserved_count}>"
			layout.reserved_count += 1

		path   = f"{prefix}.{name}"
		scalar = self.effective_scalar(member, local)

		# `skip` widens the cursor BEFORE this member rather than after it,
		# which is the whole difference from `until`. A delimiter is at the
		# member's end, so reaching the member is still arithmetic and only
		# what follows it is a search; a lead is at the member's start, so
		# this member is the first one nobody can compute the offset of.
		skip = getattr(member, "skip", None)
		if skip is not None:
			state.cursor = state.cursor.advance(Interval(0, None))

		cursor = state.cursor

		element = self.element_extent(member, local)
		count   = self.array_extent(member, state, last)
		total   = _multiply(element, count)
		self.close_by_a_struct(member, state, count)
		if state.closed_span is not None and state.closed_path is None:
			state.closed_path = path

		if getattr(member, "repeat", None) is not None:
			total = self.repeated_extent(member, state)
		elif member.until is not None:
			total = self.delimited_extent(member, member.until, state)
		elif isinstance(member, ast.Field) and member.radix is not None \
				and member.array is not None:
			# `decimal u16 code[3]` is three *digits*, which is three bytes.
			# The generic path multiplied the count by the scalar's width and
			# made it six -- because everywhere else `[n]` counts elements of
			# the declared type, and here the declared type is the value's
			# domain rather than its storage (8.6.2). Silently a field of the
			# wrong width, which every offset after it inherits.
			digits = count.value() if count.is_point else None
			if digits is not None:
				total = Interval.point(digits * BITS_PER_BYTE)
			else:
				# A digit is a byte, whoever states how many (26.924).
				element = Interval.point(BITS_PER_BYTE)
				total   = _multiply(element, count)

		if self.is_bit_run(member, scalar):
			total = self.bit_run_extent(decl, member, scalar, cursor, count)

		pinned = self.pinned_extent(member, total)
		if pinned is not None:
			total = pinned

		# `pad_random(min, max)` narrows the extent to its bounds (0045).
		#
		# The construct does not SIZE the run -- the length still comes from
		# `[remaining]` or a field, which is what its record means by "not a
		# new way to size a run" -- but a bound that narrows nothing is not a
		# ceiling. The whole reason the bounds exist is that "a peer can
		# claim a megabyte of padding inside a frame and a reader that trusts
		# it has no ceiling to check against", and a reader gets that ceiling
		# from the extent: without this the map still reports Unbounded and
		# the bounds reach only `validate`.
		#
		# The CEILING only, and the minimum deliberately not. The record's
		# argument is entirely about the ceiling -- "a peer can claim a
		# megabyte of padding inside a frame and a reader that trusts it has
		# no ceiling to check against" -- and raising the floor says
		# something different: that the frame must REACH the pad's minimum,
		# which for a run that is whatever is left is not a placement fact
		# at all. Measured: with the floor raised, a three-byte frame made
		# the C walk answer BOUNDS where the four backends answer
		# CONSTRAINT, because the pad's minimum stopped fitting as a
		# placement. The minimum is a length rule and `validate` is where a
		# length rule belongs.
		#
		# Intersected rather than replacing, so a pad whose run is already
		# tighter than its bounds keeps the tighter answer.
		bounds = getattr(member, "bounds", None)
		if bounds is not None:
			low  = total.lo
			high = bounds[1] * BITS_PER_BYTE
			if total.hi is not None:
				high = min(total.hi, high)
			if low > high:
				raise error(
					f"`pad_random({bounds[0]}, {bounds[1]})` cannot hold this "
					"run",
					member.span,
					label = f"the run is at least {total.lo // BITS_PER_BYTE} "
					        f"bytes and the pad admits at most {bounds[1]}",
					notes = ["a pad whose two halves disagree describes a "
					         "message that cannot validate, which is 17.0's "
					         "rule and the one `[size = N]` is already held "
					         "to"],
				)
			total = Interval(low, high)

		self.check_shared(member, local)
		self.check_whole_bytes(decl, member, scalar, element)
		self.check_alignment(decl, member, scalar, cursor, element)
		position = self.bit_position(scalar, local, cursor, element)

		# The bit fields before it are the top of this number's first byte, so
		# it starts where they did and the byte is counted once (26.922).
		shared = self._shared_bits(member)
		if shared:
			cursor = cursor.back(shared)
			layout.placements[:] = [
				replace(held, shares_byte = True)
				if held.offset_bits is not None
				and cursor.lo <= held.offset_bits else held
				for held in layout.placements]

		layout.placements.append(Placement(
			path           = path,
			name           = name,
			kind           = "field" if isinstance(member, ast.Field) else "reserved",
			type_name      = member.type_ref.name,
			# None for a located member: its offset is whatever the field
			# says, and the cursor position where it was *written* is a
			# different number that reads like an answer.
			#
			# A literal `at 26` is NOT an exception to that, which was
			# tried and reverted: `offset_bits` is struct-relative
			# everywhere else and `at` is measured from the MESSAGE (9.8),
			# so filling it in from the literal reports a message offset
			# where every reader expects a struct one. What `ossacli`
			# reported is real and the answer is not here -- see 26.667.
			offset_bits    = (None if getattr(member, "located", None) is not None
			                  or getattr(member, "from_end", None) is not None
			                  else cursor.lo if cursor.is_exact else None),
			size_bits      = total.lo,
			size_max_bits  = total.hi,
			pinned_bits    = pinned.lo if pinned is not None else None,
			pinned_runs    = self._pinned_runs(member),
			pad_bounds     = getattr(member, "bounds", None),
			# The DECLARED cap, so a backend can tell it from a maximum that
			# was merely computed: only the first may refuse a frame (0059).
			remaining_cap  = self._remaining_cap(member),
			scalar         = scalar,
			endian         = local.endian,
			bit_order      = local.bit_order,
			span           = member.span,
			attrs          = (_scoped_attrs(member.attrs, local, member.span)
			                  if _takes_an_encoding(member, self.tokens)
			                  else member.attrs),
			marker         = local.marker,
			varint         = (member.type_ref.name
			                  if member.type_ref.name in self.varints else None),
			varint_minimal = self._varint_minimal(member),
			varint_signed = self._varint_signed(member),
			varint_bits   = (self.varints[member.type_ref.name].max_bits
			                 if member.type_ref.name in self.varints else 0),
			varint_needs_a_mark = self._varint_needs_a_mark(member),
			varint_continued_by = self._varint_continued_by(member),
			# Not for a delimited member. `array_extent` returns one run for
			# `x[] until "D"` because that is what a run is, and recording it
			# here said "an array of exactly one element", which is false and
			# was believed: the classifier called it an ARRAY, `doc` labelled
			# it `x[1]` and drew a one-byte box, the dissector read one byte
			# and misaligned the rest of the packet, and gen-checks sized an
			# instance from it. Four consumers, one lie, and each of them
			# needed its own code to disbelieve it.
			# ...and a `while` run is the same lie with a different construct
			# in front of it. How many elements there are is whichever one
			# first fails the condition, which is not a number this knows.
			array_count    = (count.value()
			                  if count.is_point and member.array
			                  and member.until is None
			                  and getattr(member, "repeat", None) is None
			                  else None),
			element_bits   = element.lo if element.is_point else None,
			bit_position   = position,
			frame_relative = False,
			sized_by       = self.sizing_field(member),
			size_expr      = _size_source(member),
			size_shown     = _size_source(member, explicit=False),
			size_ast       = _size_tree(member),
			length_ast     = (member.array.size if member.array else None),
			access_mode    = _access_mode(member, decl),
			on_read        = _read_effect(member, decl),
			on_write       = _side_effect(member.attrs, "on_write"),
			register       = decl.register,
			dynamic_cause      = state.cause[0] if state.cause else None,
			dynamic_cause_span = state.cause[1] if state.cause else None,
			dynamic_cause_size = state.cause[2] if state.cause else None,
			dynamic_cause_codec = state.decode_cause,
			delimiters         = member.until.delimiters if member.until else (),
			delimiter_consumed = (member.until.consumed if member.until
			                      else True),
			delimiter_or_end   = bool(member.until and member.until.or_end),
			skip               = skip.values if skip else (),
			skip_shown         = skip.shown if skip else (),
			skip_declared      = bool(skip and skip.declared),
			repeat_while       = _repeat_source(member),
			repeat_shown       = _repeat_source(member, explicit=False),
			repeat_ast         = _repeat_tree(member),
			repeat_cap         = self._repeat_cap(member),
			repeat_or_end      = _repeat_or_end(member),
			tally_each         = (unparse.expr_to_source(each, explicit = True)
			                      if (each := _adds(member)) is not None
			                      else None),
			tally_ast          = _adds(member),
			tally_exact        = getattr(getattr(member, "tally", None),
			                             "exact", True),
			radix              = self._radix(member, local),
			scaled             = bool(getattr(member, "scaled", False)),
			peek               = bool(getattr(member, "peek", False)),
			from_end           = self._from_end(member, scalar),
			parameter          = bool(getattr(member, "parameter", False)),
			radix_minimal      = _has_attr(member.attrs, "minimal"),
			radix_rules        = spelling_rules(member.attrs),
			radix_signs        = ((1 if _has_attr(member.attrs, "plus_sign")
			                       else 0)
			                      | (2 if _has_attr(member.attrs,
			                                        "negative_zero") else 0)),
			radix_padded       = _has_attr(member.attrs, "padded"),
			trimmed            = _has_attr(member.attrs, "trim"),
			trim_set           = (_whitespace_of(self.schema, member.span)
			                      if _has_attr(member.attrs, "trim") else ()),
			since              = _since_of(member),
			version_field      = _version_field(decl),
			# Or the token set's, which is where the flag lives for a
			# member typed by one (0055). Without this the lattice called
			# such a member Canonical while the generated comparison folded
			# case -- a map claiming a property the code does not have,
			# which is the one thing the map must never do.
			case_insensitive   = (_has_attr(member.attrs, "case_insensitive")
			                      or self._token_folds_case(member)),
			delimiter_quote    = _delimiter_byte(member, "quoted"),
			delimiter_escape   = _delimiter_byte(member, "escape"),
			delimiter_cap      = self._scan_cap(member),
			scan_cause         = state.scan[0] if state.scan else None,
			scan_cause_span    = state.scan[1] if state.scan else None,
			located            = _located_source(member),
			located_ast        = _located_tree(member),
			located_bytes      = self._located_bytes(member),
			unread             = self._jumps(member, cursor),
			located_from_self  = getattr(member, "located_from", None)
			                     is not None,
			located_handed     = getattr(member, "located_handed", None),
			arguments          = self.arguments_of(decl, member, state),
			arguments_ast      = tuple(
				(arg.name, arg.value)
				for arg in elements.arguments_of(self.schema, decl, member)
				if arg.value is not None),
		))

		if member.until is not None and state.scan is None:
			# The scan begins *after* this member: reaching this one is still
			# arithmetic, and reaching anything past it is a search. Setting it
			# before the placement would have blamed the delimited member for
			# its own delimiter.
			state.scan = (name, member.span)

		if skip is not None:
			# After the placement for the same reason, from the other end:
			# this member's own offset is scanned because of its own lead,
			# which the `skipped-lead` row says in its own words. What the
			# blame chain is for is the members AFTER it, which would
			# otherwise report a dynamic offset with nothing named.
			if state.scan is None:
				state.scan = (name, member.span)
			if state.cause is None:
				state.cause = (name, member.span, "Unbounded")

		if isinstance(member, ast.Field) and member.type_ref.scalar is None:
			self.absorb_nested(member, layout, path, cursor, element,
			                   layout.placements[-1])

		self.record_interval(member, scalar, state, path, name)

		if getattr(member, "parameter", False):
			# An argument, not bytes (0050): the cursor does not move, so the
			# member after it begins where it began.
			#
			# AFTER `record_interval`, which is the part that is easy to get
			# wrong and was: that call records the member's VALUE RANGE, not
			# a claim on bytes, and it is what puts the name in scope. Moved
			# above it on a guess about overlapping intervals, a `[stream]`
			# parameter sizing a member was refused with "`n` is not in scope
			# here" -- the construct's whole purpose, defeated by a guard
			# guarding nothing.
			return

		if getattr(member, "peek", False):
			# A peeked member is read at the cursor and not spent (0057), so
			# the member after it begins where it began. Same rule as the
			# located member below -- do not advance -- and a different
			# reason: that one is placed somewhere else, this one is placed
			# here and costs nothing.
			#
			# The struct's members still partition its bytes: a member
			# contributing zero owns none of them, and a partition admits an
			# empty part.
			return

		if getattr(member, "located", None) is not None:
			# A located member is a *reference*: it sits where a field says,
			# so it neither follows the member before it nor puts anything
			# after it. Advancing the cursor past it would place the next
			# member at an offset nothing means -- the sum of a running
			# position and an absolute one.
			#
			# It also cannot make anything after it dynamic, for the same
			# reason: what follows a located member is whatever followed the
			# member before it.
			return

		if state.cause is None and total.hi != total.lo:
			state.cause = (name, member.span, _render_extent(total))

		state.cursor = cursor.advance(total)

	def repeated_extent(self, member: ast.Field | ast.Reserved,
			state: Walk) -> Interval:
		"""How many bits a `while` run occupies (section 8.6.6).

		At least one element, because the first is parsed before the predicate
		is evaluated -- a `while` run is never empty, and whether the run is
		there at all is a `variant`'s question rather than this one's.

		Unbounded above unless `max N` caps the count, which is the only thing
		that can: how many elements there are is in the data.
		"""
		repeat = getattr(member, "repeat", None)
		assert repeat is not None

		# `self.structs` holds declarations; the laid-out element is in the
		# result, and asking the wrong one for a size is how this first
		# reached for an attribute a `StructDecl` does not have.
		element = self.result.structs.get(member.type_ref.name)
		floor   = element.size_bits if element is not None else BITS_PER_BYTE
		cap     = self._repeat_cap(member)

		if cap is None:
			return Interval(floor, None)

		ceiling = element.size_max_bits if element is not None else None
		return Interval(floor, None if ceiling is None else ceiling * cap)

	def _repeat_cap(self, member: ast.Field | ast.Reserved) -> int | None:
		repeat = getattr(member, "repeat", None)
		if repeat is None or repeat.cap is None:
			return None
		return evaluate(repeat.cap, self.result.env)

	def delimited_extent(self, member: ast.Member,
			until: ast.Until, state: Walk) -> Interval:
		"""How many bits a delimited member occupies, delimiter included.

		The delimiter is part of the member's extent even though it is not part
		of its value, for the same reason `nul_terminated` counts its capacity:
		members partition their struct's bytes exactly, and a delimiter nobody
		owned would be a hole between two members.

		The minimum is an empty content plus the shortest delimiter -- and no
		delimiter where the member does not own one: `before` leaves it to the
		next member and `| end` lets the frame stand in for it, so counting
		it refused a frame that ends there (26.930). The maximum is the cap
		where one is given, and unbounded otherwise -- which is the honest
		answer, and the reason `until D max N` exists for callers who need a
		smaller promise than "as far as the buffer goes".
		"""
		owned = until.consumed and not until.or_end
		floor = (min(len(one) for one in until.delimiters) * BITS_PER_BYTE
		         if owned else 0)

		if until.cap is None:
			return Interval(floor, None)

		env  = self.result.env.with_layout(self.result.lookup, self.result.explain).with_fields(state.fields)
		size = interval_of(until.cap, env)

		if size.hi is None or size.hi < len(until.delimiter):
			raise error(
				f"a scan capped below its own delimiter can never succeed",
				until.cap.span,
				label = f"cap is {size.render()} bytes",
				notes = [f"the delimiter is {len(until.delimiter)} byte(s), so "
				         f"a member of at most {size.hi} could not hold it",
				         "the cap bounds the whole member, delimiter included"],
			)

		return Interval(floor, size.hi * BITS_PER_BYTE)

	def _scan_cap(self, member: ast.Field | ast.Reserved) -> int | None:
		if member.until is None or member.until.cap is None:
			return None
		return evaluate(member.until.cap, self.result.env)

	def _varint_minimal(self, member: ast.Field | ast.Reserved) -> bool:
		varint = self.varints.get(member.type_ref.name)
		return True if varint is None else varint.minimal

	def _varint_continued_by(self, member: ast.Field | ast.Reserved) -> int:
		varint = self.varints.get(member.type_ref.name)
		if varint is None \
				or varint.encoding is not ast.VarintEncoding.LEBPREFIX:
			return 0
		return varint.shared_bits

	def _varint_needs_a_mark(self, member: ast.Field | ast.Reserved) -> bool:
		varint = self.varints.get(member.type_ref.name)
		return varint is not None and varint.encoding in (
			ast.VarintEncoding.EBML, ast.VarintEncoding.EBML_ID)

	def _varint_signed(self, member: ast.Field | ast.Reserved) -> bool:
		"""Whether this member's varint decodes to a signed number.

		False for a member that is not a varint at all, which is what
		every caller wants: the question is "does this hold a signed
		value", and a scalar answers it through `scalar.signed`.
		"""
		varint = self.varints.get(member.type_ref.name)
		return (varint is not None
		        and varint.transform is ast.VarintTransform.ZIGZAG)

	def record_interval(self, member: ast.Field | ast.Reserved,
			scalar: ScalarType | None, state: Walk, path: str, name: str) -> None:
		"""Make this member visible to the size expressions that follow it.

		Only scalars are recorded: a struct has no value, and an array's
		elements are not addressable from an expression.
		"""
		if not isinstance(member, ast.Field):
			return

		# A byte-run enum has no value either, but it is what a FourCC
		# format switches on -- PNG's chunk type, RIFF's and MP4's ids --
		# so its width is kept for `check_discriminant` (26.1468).
		# The parser widened it to `u8[width]` (`_widen_byte_enum_fields`),
		# and that span is the type's own.
		enum = self.enums.get(member.type_ref.name)
		if enum is not None and enum.width is not None \
				and member.array is not None \
				and member.array.span == member.type_ref.span:
			state.byte_runs[name] = enum.name
			return

		# An array has no single value, so nothing about it is nameable --
		# and a *text number* is not an array, however much its bracket looks
		# like one. `hex u32 namesize[8]` is one number in eight digits, and
		# a cpio header is thirteen of them, one of which is the length of
		# the name that follows. It fell through here and the diagnostic said
		# "no fields are in scope at this point", which reads as though
		# nothing preceded it -- the same sentence the varint case below
		# quotes, one construct along. 26.31 records this exact distinction
		# for the classifier; this is the other place that had to learn it.
		if member.array is not None and member.radix is None:
			size = member.array.size
			if member.type_ref.name == "bit" and isinstance(size, ast.IntLiteral):
				state.fields[bits_key(name)] = Interval(size.value, size.value)
			return

		# A token set has no single scalar value either: what it holds is a
		# span, and which arm it matched is reported rather than computed
		# with. Without this it reached the `scalar is None` return below by
		# luck rather than by rule.
		if member.type_ref.name in self.tokens:
			return

		if member.type_ref.name in self.structs:
			self.record_nested_intervals(member, state, name)
			return

		# A varint is a value like any other, and its range is what `max_bits`
		# declares. It was recorded nowhere, so `u8 payload[n]` for a varint
		# `n` was refused with "no fields are in scope at this point" -- which
		# reads as though nothing preceded it. Section 9.7 calls describing
		# protobuf impossible without varints, and a length-prefixed field is
		# what a varint is usually for.
		varint = self.varints.get(member.type_ref.name)
		if varint is not None:
			state.fields[name] = self.constrain(
				scalar_interval(varint.max_bits,
				                signed=varint.transform is not None),
				member.attrs)
			return

		if scalar is None:
			return
		# Nor a float: section 10 has no floating point, and C read an
		# `f32` sizing a run as one thing and the other five as another
		# (26.1553). Unrecorded, a size naming it is refused by name.
		if scalar.kind.name == "FLOAT":
			return

		# The digits bound the value, and more tightly than the type does:
		# `decimal u16 code[3]` holds 0..999 whatever a u16 would allow. The
		# same number `Placement.radix_max` reports, computed here from the
		# same two inputs rather than read back from a placement that does
		# not exist yet.
		if member.radix is not None and member.array is not None:
			digits = self._radix_digits(member)
			if digits is not None:
				limit = min((1 << scalar.bits) - 1,
				            int(member.radix ** digits) - 1)
				self.check_bound_arithmetic(member.attrs, state)
				# Not in an arm: another arm's message satisfies the schema.
				if not member.scaled and not state.nested:
					self.refuse_no_value(member, Interval(0, limit),
					                     f"{digits} digits")
				state.fields[name] = self.constrain(Interval(0, limit),
				                                    member.attrs)
				return

		self.check_bound_arithmetic(member.attrs, state)
		if scalar.kind is not ScalarKind.FLOAT and not member.scaled \
				and not state.nested:
			self.refuse_no_value(member,
			                     scalar_interval(scalar.bits, scalar.signed),
			                     f"`{scalar.name}`", self.closed_values(member),
			                     state.fields)
		state.fields[name] = self.constrain(
			scalar_interval(scalar.bits, scalar.signed), member.attrs)
		self.record_relations(member, state, name)

	def record_relations(self, member: ast.Field, state: Walk,
			name: str) -> None:
		"""A bound written over a field, for `relational_floor` (26.902).

		A member of this struct only: a nested struct's bound names its own
		fields, and those are not the paths a size here reads.
		"""
		if "." in name:
			return
		held = [(attr.name, attr.value) for attr in member.attrs
		        if attr.name in ("min", "max", "must_eq")
		        and isinstance(attr.value, ast.Expr)
		        and not isinstance(attr.value, ast.StringLiteral)]
		if held:
			state.relations[name] = held

	def _radix(self, member: ast.Field | ast.Reserved,
			scope: Scope) -> int | None:
		"""The member's radix, which for `number` says the byte order too."""
		radix: int | None = getattr(member, "radix", None)
		if radix != ast.BYTES:
			return radix
		if scope.marker is not None or scope.endian not in (
				ast.Endian.BIG, ast.Endian.LITTLE):
			assert isinstance(member, ast.Field)
			raise error(
				f"`number {member.name}` has no byte order the schema states",
				member.span, label = "which byte is first?",
				notes = ["add `[endian = big]` or `[endian = little]`: one a "
				         "marker or the machine decides is not read here"])
		return ast.BYTES if scope.endian is ast.Endian.BIG \
			else ast.BYTES_LOW

	def _radix_digits(self, member: ast.Field) -> int | None:
		"""How many digits a fixed-width text number is written in."""
		if member.array is None or member.array.size is None:
			return None
		try:
			return int(evaluate(member.array.size, self.result.env))
		except SituError:
			return None

	def record_nested_intervals(self, member: ast.Field, state: Walk,
			name: str) -> None:
		"""A nested struct's scalars are visible as `member.field`.

		This is what lets `u8 opts[hdr.length]` work: `hdr` is a struct, and
		`length` is one of its fields.
		"""
		nested = self.result.structs.get(member.type_ref.name)
		if nested is None:
			return

		# Any depth, through plain struct members (26.1097). One level was
		# the rule, so FS2's sentinel `switch (section.hdr.next)` was refused
		# as "not readable before" -- by depth, not by the CRC over `hdr`,
		# which openmlx4 took it for: one level into the same authenticated
		# body built. A path is readable when every step before its leaf is
		# a nested struct held once, at a place the struct decides: not a
		# variant's arm, not a run, not a located member, not a region's.
		steps = {one.path[len(nested.name) + 1:]: one
		         for one in nested.placements}

		def reachable(tail: str) -> bool:
			head = tail.split(".")[:-1]
			for at in range(len(head)):
				step = steps.get(".".join(head[:at + 1]))
				if step is None or step.kind != "field" \
						or step.type_name not in self.result.structs \
						or step.array_count is not None \
						or step.size_expr is not None \
						or getattr(step, "located", None) is not None:
					return False
			return True

		for inner in nested.placements:
			# A varint is a field like any other here: a header that ends in
			# its body's length is the shape QUIC and MQTT both have (26.920).
			declared = self.varints.get(inner.varint or "")
			if declared is not None and inner.kind == "field" \
					and inner.array_count is None and inner.size_expr is None:
				tail = inner.path[len(nested.name) + 1 :]
				if reachable(tail):
					state.fields[f"{name}.{tail}"] = self.constrain(
						scalar_interval(declared.max_bits,
						                signed=declared.transform is not None),
						inner.attrs)
				continue
			if inner.kind != "field" or inner.scalar is None:
				continue
			# ...and a text number is not an array, one level down. `u8
			# name[header.namesize]` in a cpio entry names a field of the
			# nested header that is eight hex digits, and this dropped it for
			# having a bracket.
			tail = inner.path[len(nested.name) + 1 :]
			if inner.array_count is not None and inner.radix is None:
				# A label of bytes is what `switch (h.kind)` asks, one level
				# down as at the top (26.1970).
				label = self.enums.get(inner.type_name or "")
				if label is not None and label.width == inner.array_count \
						and reachable(tail):
					state.byte_runs[f"{name}.{tail}"] = label.name
				if inner.scalar.name == "bit":
					state.fields[bits_key(f"{name}.{tail}")] = Interval(
						inner.array_count, inner.array_count)
				continue
			if not reachable(tail):
				continue

			limit = inner.radix_max
			held  = (Interval(0, limit) if limit is not None
			         else scalar_interval(inner.scalar.bits, inner.scalar.signed))
			state.fields[f"{name}.{tail}"] = self.constrain(held, inner.attrs)

	def check_bound_arithmetic(self, attrs: tuple[ast.Attr, ...],
			state: Walk) -> None:
		"""Refuse a bound whose arithmetic the six descriptions disagree about.

		**`/` and `%` only, and only where every name resolves.** The first
		version ran `interval_of` over every bound -- which evaluates the
		whole expression and therefore refuses anything it cannot resolve --
		so a bound naming a field declared later in the struct became an
		error, in a guard written about division. fuzznet's
		`[max = chunks - 1]` reads a field two bytes further on, had compiled
		since that schema existed, and stopped at 74f3742; they bisected it
		against the committed schema and carried a red gate rather than
		working around it.

		That is a capable check aimed at a wider population than the one it
		was built for, and situ's own corpus could not have shown it: no
		committed schema here has a forward-referencing bound, so every
		example passed and the guard looked right.

		A bound that is not a compile-time constant is not thereby wrong: one
		naming a sibling is checked against a message in front of you, so the
		value is there to read, and every backend renders it as a run-time
		comparison. It renders it as *text* -- and `/` and `%` truncate toward
		zero in C, C++ and Rust while Python and Lua floor. Measured on
		`[must_eq = (0 - b0) / 2 + 128]` over the two bytes `03 7f`: the C
		description answered SITU_OK and the Python one raised, wanting 126.
		Six descriptions of one layout disagreeing about which messages are
		valid, which is the property the compiler exists to hold.

		`interval_of` has carried exactly this refusal from the start -- "the
		left operand of `%` may be negative", with a note suggesting
		`[min = N]`. It carried it for SIZE expressions, because a size is
		what asked. A bound reaches the same backends by another route and had
		never asked, so the rule was live on one of the two paths that need
		it.

		It runs in the solver rather than in each backend's `_attr_checks`,
		for the reason 26.233 gives about the string case: `map` and `wire`
		call `solve` and not codegen, so a guard in an emitter lets those two
		publish an artefact -- the artefact `--check` diffs in review -- for a
		schema that does not compile. Reported by openmlx4, who found them
		exiting 0 where `build` exited 1 and had been about to recommend
		`situc map --check` as their gate.

		Called from `record_interval` and not from `constrain`, which takes no
		`Walk`. That is also the right population rather than a convenience:
		`record_interval` returns early for anything that is not a scalar, and
		a `[must_eq = "BM"]` on a byte run is a comparison of bytes rather
		than arithmetic. Attached one level out, this refused the signature in
		six committed schemas.

		The env is the walk's, not the schema's. `constrain` takes the
		constant env deliberately -- a bound that folds narrows an interval
		and one that does not narrows nothing -- while this asks whether the
		arithmetic can be spelled at all, which needs the siblings in scope
		because the whole hazard is about a field's range.
		"""
		from situc.invariant import paths_in

		env = self.result.env.with_layout(
			self.result.lookup, self.result.explain).with_fields(state.fields)
		for attr in attrs:
			if attr.name not in NUMERIC_BOUNDS or attr.value is None:
				continue
			_check_bound_shape(attr.name, attr.value, self.result.env)
			if not _divides(attr.value):
				continue
			# A bound may name a field declared LATER in the struct, and
			# whether that is legal is somebody else's question -- it was
			# before this guard existed and it still is. `interval_of`
			# evaluates the whole expression and so refuses a name it cannot
			# resolve, which turned a scope decision into an arithmetic
			# refusal. Asked by resolving the names rather than by reading
			# the diagnostic, because a message is the wrong thing to branch
			# on.
			# A SUBSCRIPTED name is not a forward reference, so the skip
			# above does not cover it: `n[0].n` cannot be a field declared
			# later under any spelling. Before `paths_in` reported the
			# subscript at all this read as the resolvable `n` and the check
			# ran by accident; reporting it honestly made the skip fire and
			# turned two refusals into silence (26.497).
			if any(name.partition(".")[0] not in state.fields
			       and name not in state.fields
			       and "[" not in name
			       for name in paths_in(attr.value)):
				continue
			interval_of(attr.value, env)

	def refuse_no_value(self, member: ast.Field, held: Interval,
			what: str, allowed: list[int] | None = None,
			fields: dict[str, Interval] | None = None) -> None:
		"""A field whose own bounds leave it no value makes every message wrong.

		`u8 a [must_eq = 300]` and `u8 a [min = 5, max = 3]` were accepted,
		and every reader's `validate` refused every message (26.1457): a
		schema no message satisfies is refused (26.1455). Only constant
		bounds are read, in the domain they are written in -- the raw
		integer, or for BCD the decoded number, whose range the raw one
		holds, so nothing that can be met is refused for it.
		"""
		lo, hi = held.lo, held.hi
		bounds: dict[str, tuple[int, ast.Attr]] = {}
		for attr in member.attrs:
			if attr.name not in ("min", "max", "must_eq") \
					or attr.value is None \
					or isinstance(attr.value, ast.StringLiteral):
				continue
			try:
				value = evaluate(attr.value, self.result.env)
			except SituError:
				self.refuse_no_reach(member, held, what, attr, fields)
				continue
			bounds[attr.name] = (int(value), attr)
		if "min" in bounds:
			lo = max(lo, bounds["min"][0])
		if "max" in bounds:
			hi = bounds["max"][0] if hi is None else min(hi, bounds["max"][0])
		if "must_eq" in bounds:
			value, attr = bounds["must_eq"]
			if lo <= value and (hi is None or value <= hi):
				self.refuse_no_member(member, allowed, value, value, attr)
				return
			typed    = held.lo <= value and (held.hi is None
			                                 or value <= held.hi)
			range_of = (f"its bounds allow {lo} to {hi}" if typed
			            else f"{what} holds {held.lo} to {held.hi}")
			raise error(
				f"`{member.name}` must equal {value}, and {range_of}",
				attr.span, label = "no value meets this",
				notes = _no_value_notes(member.name))
		if hi is not None and lo > hi:
			attr = (bounds.get("min") or bounds["max"])[1]
			raise error(
				f"no value of `{member.name}` is at least {lo} and at most "
				f"{hi}", attr.span, label = "no value meets this",
				notes = [f"{what} holds {held.lo} to {held.hi}",
				         *_no_value_notes(member.name)])
		said = bounds.get("min") or bounds.get("max")
		if said is not None:
			self.refuse_no_member(member, allowed, lo, hi, said[1])

	def refuse_no_reach(self, member: ast.Field, held: Interval, what: str,
			attr: ast.Attr, fields: dict[str, Interval] | None) -> None:
		"""`u8 b [must_eq = a + 300]`: a bound over fields whose every value
		lies outside what the field holds, which `validate` refuses always."""
		if attr.name != "must_eq" or fields is None or attr.value is None:
			return
		env = self.result.env.with_layout(
			self.result.lookup, self.result.explain).with_fields(fields)
		try:
			reach = interval_of(attr.value, env)
		except SituError:
			return
		if not reach.lo_known or reach.hi is None:
			return
		if reach.lo > (held.hi if held.hi is not None else reach.lo) \
				or reach.hi < held.lo:
			values = (f"{reach.lo}" if reach.lo == reach.hi
			          else f"a value from {reach.lo} to {reach.hi}")
			raise error(
				f"`{member.name}` must equal {values}, and {what} holds "
				f"{held.lo} to {held.hi}",
				attr.span, label = "no value meets this",
				notes = _no_value_notes(member.name))

	def closed_values(self, member: ast.Field) -> list[int] | None:
		"""The values a field of a closed enum may hold, or None."""
		enum = self.enums.get(member.type_ref.name)
		if enum is None or enum.width is not None \
				or enum.effective_default is not ast.EnumDefault.ERROR:
			return None
		try:
			return [int(evaluate(one.value, self.result.env))
			        for one in enum.members]
		except SituError:
			return None

	def refuse_no_member(self, member: ast.Field, allowed: list[int] | None,
			lo: int, hi: int | None, attr: ast.Attr) -> None:
		"""A closed enum's field whose bounds admit none of its members:
		`e a [must_eq = 2]` where `e` names only 1 and refuses the rest."""
		if allowed is None or any(lo <= value and (hi is None or value <= hi)
		                          for value in allowed):
			return
		raise error(
			f"no member of `{member.type_ref.name}` meets `{member.name}`'s "
			"bounds", attr.span, label = "no member meets this",
			notes = [f"`{member.type_ref.name}` refuses every other value "
			         "(`default = error`)", *_no_value_notes(member.name)])

	def constrain(self, base: Interval, attrs: tuple[ast.Attr, ...]) -> Interval:
		"""Narrow a field's range by the constraints it declares.

		`[must_eq = 4]` collapses the interval to a point, which is what makes
		`x[hdr.n]` a fixed array rather than a dynamic one. Section 10 states
		this outright, and it is the whole reason a schema can pin a generic
		format into a static one.
		"""
		lo, hi = base.lo, base.hi
		env    = self.result.env

		for attr in attrs:
			if attr.value is None:
				continue
			# A value that is not a compile-time constant narrows nothing and
			# is somebody else's to refuse -- `[max = n]` naming a sibling is
			# read by the bound machinery, not here. **A string is different:
			# no reading of it is an integer**, so swallowing it let
			# `situc map` exit 0 on a schema `situc build` exits 1 on, and
			# the map is the artefact `--check` diffs in review (26.233).
			if (attr.name in NUMERIC_BOUNDS
					and isinstance(attr.value, ast.StringLiteral)):
				raise error(
					f"`[{attr.name}]` compares a value, and this is text",
					attr.value.span,
					label = "expected a number here",
					notes = ["a byte string has no single value to compare "
					         "against -- for a magic or a signature the "
					         "bytes are the member, not a bound on it"])
			try:
				value = evaluate(attr.value, env)
			except SituError:
				continue

			if attr.name == "must_eq":
				return Interval.point(value)
			if attr.name == "max":
				hi = value if hi is None else min(hi, value)
			elif attr.name == "min":
				lo = max(lo, value)

		return Interval(lo, hi)

	def _from_end(self, member: ast.Field | ast.Reserved,
			scalar: ScalarType | None) -> int | None:
		"""Bytes from the frame's end to where a `peek ... at end` starts."""
		held = getattr(member, "from_end", None)
		if held is None:
			return None
		assert scalar is not None and isinstance(member, ast.Field), \
			"wellformed refuses a peek of no scalar"
		after = evaluate(held, self.result.env)
		if after < 0:
			raise error("`at end` counts back from the frame's end",
			            held.span, label = f"this is {after}")
		if scalar.bits % BITS_PER_BYTE:
			raise error(
				f"`{member.name}` is read from the frame's end and is not "
				"whole bytes", member.span,
				label = f"{scalar.bits} bits",
				notes = ["the frame ends on a byte, so a member measured from "
				         "it has to be bytes (26.905)"])
		return scalar.bits // BITS_PER_BYTE + int(after)

	def _located_bytes(self, member: ast.Field | ast.Reserved) -> int | None:
		"""An `at` no member decides, as its value (26.888)."""
		located = getattr(member, "located", None)
		# Counted from the struct, a constant is no message offset: the
		# struct's own start is added at every read (26.1600).
		if getattr(member, "located_from", None) is not None:
			return None
		if located is None or set(paths_in(located)) \
				- set(self.result.env.named_constants):
			return None
		return evaluate(located, self.result.env)

	def sizing_field(self, member: ast.Field | ast.Reserved) -> str | None:
		"""The field whose value drives this member's size, for blame."""
		if member.array is None or member.array.size is None:
			return None
		if isinstance(member.array.size, ast.Remaining):
			return "remaining"
		return path_text(member.array.size)

	def arguments_of(self, decl: ast.StructDecl,
			member: ast.Field | ast.Reserved, state: Walk) -> tuple[tuple[str, str], ...]:
		"""The arguments a parent hands this member, each held to its
		parameter's type (0068).

		Here rather than in `wellformed` because the question needs the
		solver: an argument's range is its interval over the fields declared
		before it. A value the parameter cannot hold would be truncated by C
		and C++, wrapped by Rust and kept whole by Python -- four answers to
		one message -- so it is refused rather than converted.
		"""
		from situc.unparse import expr_to_source

		given = elements.arguments_of(self.schema, decl, member)
		if not given:
			return ()
		child = self.structs[member.type_ref.name]
		wanted = {held.name: held for held in child.members
		          if isinstance(held, ast.Field) and held.argument}

		# `remaining` as no view can exceed: every runtime's view length is a
		# 32-bit count, and an argument -- unlike a capability -- is a value
		# a parameter must hold. Here only, set by the holder (26.993): a
		# member's capability still measures `remaining` as unbounded.
		from dataclasses import replace as _replace
		env = _replace(self.result.env.with_layout(
			self.result.lookup, self.result.explain).with_fields(state.fields),
			remaining_max = VIEW_BYTES_MAX)
		found: list[tuple[str, str]] = []
		for arg in given:
			assert arg.value is not None
			scalar = wanted[arg.name].type_ref.scalar
			assert scalar is not None, "check_parameters refuses a struct"
			# Where this struct begins, handed down to a member counted
			# from it (26.1601): a place in the message.
			if isinstance(arg.value, ast.Call) and arg.value.name == "offset" \
					and len(arg.value.args) == 1 \
					and isinstance(arg.value.args[0], ast.NameRef):
				value = Interval(0, VIEW_BYTES_MAX)
			else:
				value  = interval_of(arg.value, env)
			room   = scalar_interval(scalar.bits, scalar.signed)
			if not value.lo_known or value.hi is None \
					or room.hi is None or value.lo < room.lo or value.hi > room.hi:
				raise error(
					f"`{arg.name}` may not hold this argument",
					arg.value.span,
					label = f"range is {value.render()}",
					notes = [f"`{child.name}.{arg.name}` is a "
					         f"`{wanted[arg.name].type_ref.name}`, which "
					         f"holds {room.render()}",
					         "a value it cannot hold would be truncated by "
					         "some backends and kept by others, so it is "
					         "refused rather than converted (decision 0068)",
					         "bound the field it reads with `[max]`, or widen "
					         "the parameter"])
			# Every operator parenthesised, as a size's is: each backend
			# hands this text to a compiler with its own precedence table,
			# and `inner(v = (a + b) | 4)` printed minimally was `a + b | 4`,
			# which C's and C++'s `-Wparentheses` refuse (26.1368).
			found.append((arg.name, expr_to_source(arg.value, explicit=True)))
		return tuple(found)

	def absorb_nested(self, member: ast.Field, layout: StructLayout, path: str,
			cursor: Extent, element: Interval, parent: Placement) -> None:
		"""Copy a nested struct's placements into the parent, rebased.

		The map names every reachable field, so `Header.flags.urgent` has to
		appear with its offset relative to the outermost struct.

		Three cases, and the difference between them is the whole of section
		12.2. An array's elements are described once, frame-relative, because
		`recs[].value` names every element rather than one. A struct at a
		dynamic offset is likewise frame-relative: its interior is static
		relative to a base nobody knows yet, which is the island of staticness.
		A struct at a known offset simply adds.

		A struct the message places -- `at`, or counted from the end -- is
		the second case and not the third: the cursor is where it was
		written, not where it is, and adding it named offsets belonging to
		whatever follows (26.1541).
		"""
		nested = self.result.structs.get(member.type_ref.name)
		if nested is None:
			return

		array  = member.array is not None
		suffix = "[]" if array else ""
		placed = parent.located is not None or parent.from_end is not None
		framed = array or placed or not cursor.is_exact

		# The element base moves only when the array itself is dynamically
		# placed. A fixed array at a known offset is frame-relative in its
		# offsets but nothing can shift it.
		base_dynamic = placed or not cursor.is_exact
		cause        = (parent.dynamic_cause, parent.dynamic_cause_span,
		                parent.dynamic_cause_size) if parent.dynamic_cause else None

		# The element itself gets an entry, not only its members. Section 11.4
		# names `Message.recs[]` as a thing with a size and an offset, because
		# that is what a capability requirement addresses.
		if array:
			layout.placements.append(Placement(
				path           = f"{path}[]",
				name           = f"{member.name}[]",
				kind           = "element",
				type_name      = member.type_ref.name,
				offset_bits    = 0,
				size_bits      = element.lo,
				size_max_bits  = element.hi,
				scalar         = None,
				endian         = None,
				bit_order      = None,
				span           = member.span,
				frame_relative = True,
				frame_base_dynamic = base_dynamic,
				dynamic_cause      = cause[0] if cause else None,
				dynamic_cause_span = cause[1] if cause else None,
				dynamic_cause_size = cause[2] if cause else None,
			))

		for inner in nested.placements:
			tail = inner.path[len(nested.name) :]

			# What is measured from a frame of its own -- a run's element,
			# a member of a struct the message places -- moves with that
			# frame and not with this one (26.1541).
			if framed or inner.frame_relative:
				offset = inner.offset_bits
			elif inner.offset_bits is None:
				offset = None
			else:
				offset = cursor.lo + inner.offset_bits

			# `replace` rather than a field list. What differs between a
			# member and the same member seen from its parent is the path, the
			# offset it is measured from, and what it cost to reach -- and
			# nothing else, because it is the same bytes.
			#
			# The list this replaces was hand-maintained and had fallen
			# behind by six fields, among them `repeat_while`: a run inside a
			# nested struct lost the fact that it was a run, and read
			# `access=Random` in the parent's map while the identical bytes
			# read `access=Sequential` under their own struct. It survived
			# because `array_count` was also being set to a false 1, and the
			# generic array row happened to reach the same answer.
			layout.placements.append(replace(
				inner,
				path           = f"{path}{suffix}{tail}",
				# An invariant of the nested struct by the field it keeps, as
				# a tag is by its path: this struct may keep one of that name.
				covered_by     = tuple(
					f"invariant {path.partition('.')[2]}{suffix}."
					f"{one.removeprefix('invariant ')}"
					if one.startswith("invariant ") else one
					for one in inner.covered_by),
				offset_bits    = offset,
				frame_relative = framed or inner.frame_relative,
				frame_base_dynamic = base_dynamic or inner.frame_base_dynamic,
				dynamic_cause      = cause[0] if cause else None,
				dynamic_cause_span = cause[1] if cause else None,
				dynamic_cause_size = cause[2] if cause else None,
			))

	# -- widths -----------------------------------------------------------

	def _remaining_cap(self, member: ast.Member) -> int | None:
		"""The `max N` on a `[remaining]` run, in elements, or None.

		Only where the size IS `remaining`: a counted run is bounded by its
		count and a delimited one by `until D max N`, so a cap elsewhere
		would be a second spelling of something already said, and
		`wellformed` refuses it by name.
		"""
		array = getattr(member, "array", None)
		if array is None or array.cap is None:
			return None
		if not isinstance(array.size, ast.Remaining):
			return None
		return evaluate(array.cap, self.result.env)


	def _pinned_runs(self, member: ast.Field | ast.Reserved
			) -> tuple[bytes, ...] | None:
		"""The byte runs this member may hold, or None where it is not one.

		A `preamble` states one. A field typed by a byte-run enum may hold
		any arm -- unless the enum's default is `pass`, which says unknown
		values are accepted and is therefore no check at all.
		"""
		pinned = getattr(member, "pinned", None)
		if pinned is not None:
			return (pinned,)

		arms = self.result.env.byte_enums.get(member.type_ref.name)
		if arms is None:
			return None
		enum = self.enums.get(member.type_ref.name)
		if enum is not None and enum.default is ast.EnumDefault.PASS:
			return None
		return tuple(arms.values())

	def effective_scalar(self, member: ast.Field | ast.Reserved,
			scope: Scope) -> ScalarType | None:
		"""The scalar a field actually stores, seeing through an enum.

		An enum is its backing type as far as layout and representation go
		(section 8.7 makes the backing type mandatory for exactly this reason),
		so a `MsgType` field backed by `u8` must report the same `repr` and
		`atomic` as a plain `u8`. Only a struct-typed field has no scalar.
		"""
		if member.type_ref.scalar is not None:
			return self.narrowed(member, member.type_ref.scalar)

		enum = self.enums.get(member.type_ref.name)
		if enum is not None:
			return enum.backing.scalar

		# A token set stores a run of bytes, exactly as `u8 x[] until " "`
		# does, and the two placements are otherwise identical -- a delimited
		# member with no declared count (0055). Answering `None` here made it
		# a member with no scalar, which every "is this a byte run or a run
		# of records" question in the tree reads as a run of RECORDS: the
		# generated conformance tests asked it for `_count` and `_at`,
		# accessors a byte run does not have and no backend emits. The
		# element type is what separates the two, so the element type is what
		# this has to answer.
		if member.type_ref.name in self.tokens:
			return lookup("u8")

		return None

	def narrowed(self, member: ast.Field | ast.Reserved,
			scalar: ScalarType) -> ScalarType:
		"""A BCD field's declared width, where it declares one (8.1).

		`bcd<d>` is a nibble a digit, which is what a display wants and what a
		register file usually is not: a DS1307 spends the top bit of its
		seconds register on Clock Halt and two bits of its hours register on
		12/24 and PM, leaving seven and six bits of decimal under them. Every
		driver masks those off before decoding, which is the work a
		description exists to remove -- and `bcd2` at eight bits could not
		describe the register at all (26.35).

		`[bits = N]` narrows the *top* digit and leaves the rest whole, which
		is what the hardware does: three bits of tens above four of units is
		0..79, and the field's own `[max]` says which of those are meant.
		Everything else follows the ordinary bit-packing rules -- this is a
		seven-bit field, and the byte it shares is the schema's to lay out.
		"""
		attr = next((one for one in member.attrs if one.name == "bits"), None)
		if attr is None:
			return scalar

		if not scalar.is_bcd:
			raise error(
				f"`[bits]` is for a packed-decimal field, and "
				f"`{member.type_ref.name}` is not one",
				attr.span,
				label = "not a `bcd` type",
				notes = ["every other type carries its width in its name --"
				         " `u7` is seven bits",
				         "`bcd<d>` names digits rather than bits, which is why"
				         " it is the one that can be narrowed"],
			)

		if attr.value is None:
			raise error(
				"`[bits]` needs a width",
				attr.span,
				label = "no value",
				notes = [f"`{member.type_ref.name}` is {scalar.bits} bits;"
				         " say how many of them this field takes",
				         "for example `[bits = 7]`, which is a control bit"
				         " above two decimal digits"],
			)

		bits  = evaluate(attr.value, self.result.env)
		floor = (scalar.digits - 1) * BITS_PER_DIGIT

		if bits > scalar.bits:
			raise error(
				f"`{member.type_ref.name}` is {scalar.bits} bits and this asks"
				f" for {bits}",
				attr.span,
				label = "wider than the type",
				notes = ["`[bits]` narrows a packed-decimal field; padding it"
				         " out would be a different type"],
			)
		if bits <= floor:
			raise error(
				f"{bits} bits leaves no room for {scalar.digits} digits",
				attr.span,
				label = f"needs more than {floor}",
				notes = [f"the lower {scalar.digits - 1} digit(s) are a whole"
				         f" nibble each, which is {floor} bits",
				         "the top digit takes what is left, and cannot take"
				         " nothing"],
			)

		return replace(scalar, bits=bits)

	def close_by_a_struct(self, member: ast.Field | ast.Reserved,
			state: Walk, count: Interval) -> None:
		"""A member whose struct ends in a `[remaining]` run closes this frame.

		The run takes the rest of whatever frame holds the struct, so the
		struct does too, and what follows it here has no bytes: every reader
		refused every message of `rest r; u8 x;` while the schema was
		accepted (26.1420). In place, `u8 r[remaining]; u8 x;` leaves the
		tail its bytes (26.894); through a struct nothing can, since the
		struct's own layout is solved once for every place it is used. So
		such a member closes the frame as a run of this struct's would, and
		`_leave_the_tail` judges what follows (26.1455).
		"""
		name = getattr(member.type_ref, "name", None)
		if name not in self.structs or member.until is not None \
				or getattr(member, "repeat", None) is not None:
			return
		# Placed by `at`, it is elsewhere in the message and the rest it
		# takes is from there: this frame goes on (26.1592).
		if getattr(member, "located", None) is not None:
			return
		# In an arm, the arm is one of several: a message of another arm
		# satisfies the schema, so nothing here makes every message wrong.
		if state.nested:
			return
		nested = self.layout_of(name)
		if nested.closes_the_frame is None or (member.array is not None
				and isinstance(member.array.size, ast.Remaining)):
			return
		if count.lo >= 2 and nested.size_bits > 0:
			raise error(
				f"each `{name}` takes the rest of the frame, so the second "
				"has no bytes",
				member.array.span if member.array is not None else member.span,
				label = f"at least {count.lo} of them",
				notes = _closing_notes(name, nested.closes_the_frame),
			)
		# A run that may hold no element leaves the frame to what follows:
		# `u8 n; rest r[n]; u8 x;` is a message wherever `n` is zero.
		if state.closed_span is None and count.lo >= 1:
			state.closed_span = member.type_ref.span
			state.closed_by   = name
			state.closed_run  = nested.closes_the_frame

	def element_extent(self, member: ast.Field | ast.Reserved,
			scope: Scope) -> Interval:
		"""The size of one element, which may itself be a range for a frame."""
		type_ref = member.type_ref

		if type_ref.scalar is not None:
			# `narrowed` first: a `bcd2 [bits = 7]` is a seven-bit field, and
			# asking the type for its width places it as eight and reports it
			# as straddling the byte it fits in.
			scalar = self.narrowed(member, type_ref.scalar)
			self.check_directives(member, scalar, scope)
			return Interval.point(scalar.bits)

		# A varint carries its own byte order in its encoding, so it needs no
		# `endian` in scope: the continuation bit decides the order.

		enum = self.enums.get(type_ref.name)
		if enum is not None:
			backing = enum.backing.scalar
			assert backing is not None, "parser rejects non-scalar enum backing"
			self.check_directives(member, backing, scope)
			return Interval.point(backing.bits)

		# A token set is a run of bytes, so its element is a byte and the
		# delimiter supplies the count -- `delimited_extent` above. The enum
		# branch cannot serve it: an enum answers with its backing scalar's
		# width because that IS the member's extent, and a token set has no
		# width of its own to answer with (0055).
		if type_ref.name in self.tokens:
			return Interval.point(BITS_PER_BYTE)

		varint = self.varints.get(type_ref.name)
		if varint is not None:
			# Section 8.1.1: one to ceil(max_bits / 7) bytes. The lower bound is
			# one byte even for a zero value, because the continuation bit has
			# to be somewhere.
			return Interval(BITS_PER_BYTE, varint.max_bytes * BITS_PER_BYTE)

		if type_ref.name in self.structs:
			nested = (self.recursive_placeholder(type_ref.name)
			          if self._leads_back_by_at(member, type_ref.name)
			          else self.layout_of(type_ref.name))
			return Interval(nested.size_bits, nested.size_max_bits)

		# An import in the file changes what this error means. `wellformed`
		# already steps aside for exactly this case -- a type may legitimately
		# live in the imported file -- and then the solver, which has to have a
		# layout, fails here instead. Without the note the author is told their
		# type does not exist, which is not what went wrong: the type may be
		# perfectly good and the resolution that would find it is not built.
		# No import note any more: `imports.expand` splices an imported
		# file's declarations in before any check runs (17.0a), so a name
		# that is still unknown here is unknown everywhere.
		raise error(f"unknown type `{type_ref.name}`", type_ref.span,
		            label="not declared")

	def _token_folds_case(self, member: ast.Member) -> bool:
		"""Whether this member's type is a case-insensitive token set."""
		name = getattr(getattr(member, "type_ref", None), "name", None)
		decl = self.tokens.get(name) if name is not None else None
		return decl is not None and decl.case_insensitive

	def pinned_extent(self, member: ast.Member,
			total: Interval) -> Interval | None:
		"""`[size = N]` as an extent, or None where the member has no pin.

		The footprint becomes exactly N bytes and the extent expression goes
		on saying how many of them are meaningful (0039). Where the schema
		already committed to more than N, the pin is refused rather than
		silently winning: a member whose expression can reach 200 bytes inside
		a 64-byte pin describes a message that cannot validate, and refusing it
		is 17.0's rule about a construct whose two halves disagree.
		"""
		from situc.parser import evaluate_literal

		attr = next((one for one in getattr(member, "attrs", ())
		             if one.name == "size"), None)
		if attr is None or attr.value is None:
			return None

		value = evaluate_literal(attr.value)
		if value is None or value <= 0:
			raise error(
				"`[size = N]` needs a positive literal byte count",
				attr.span,
				label = "not a positive integer literal",
				notes = ["a footprint the compiler cannot see is one no offset "
				         "after this member can be computed from "
				         "(decision 0039)"],
			)

		pinned = value * BITS_PER_BYTE
		if total.lo > pinned:
			raise error(
				f"`{getattr(member, 'name', '?')}` is pinned to {value} bytes "
				f"and needs at least {total.lo // BITS_PER_BYTE}",
				attr.span,
				label = f"smaller than the member's own minimum",
				notes = ["the extent expression says how much of the pinned "
				         "footprint is meaningful, so a minimum above it is a "
				         "message that could never validate",
				         "widen the pin, or bound the length that drives it "
				         "(decision 0039)"],
			)

		return Interval.point(pinned)

	def array_extent(self, member: ast.Field | ast.Reserved, state: Walk,
			last: bool) -> Interval:
		"""How many elements, as a range.

		A single-point range is a fixed array however it was written, so a
		count driven by a `[must_eq]` field is as static as a literal.
		"""
		if member.array is None:
			return Interval.point(1)

		if member.array.size is None:
			# `until` and `while` are the other two things that can say where
			# an array stops, and both say it after the brackets rather than
			# inside them: the length is not a number the schema knows, it is
			# wherever the delimiter turns out to be (8.6.1) or wherever the
			# condition first fails (8.6.6).
			if member.until is not None or getattr(member, "repeat", None):
				return Interval.point(1)
			raise error(
				"an array needs a size here",
				member.array.span,
				label = "expected a length",
				notes = ["what is left of the frame is `[remaining]`",
				         "the empty form `[]` is only legal inside an `indexed` "
				         "region, or with `until` or `while` to say where it "
				         "stops"],
			)

		if isinstance(member.array.size, ast.Remaining):
			# Not in an arm: the run is one arm's, so what follows the
			# variant cannot be taken off it (26.782). The rest is
			# `_leave_the_tail`'s to judge, once it is placed.
			elsewhere = getattr(member, "located", None) is not None
			if not last and state.nested and not elsewhere:
				raise error(
					"`[remaining]` must be the last member of its frame",
					member.array.span,
					label = "runs to the end of the frame",
					notes = ["a member after this one would have no bytes to "
					         "occupy (project.md section 8.5)"],
				)
			if not state.nested and state.closed_span is None \
					and not elsewhere:
				state.closed_span = member.array.span
			# As many as the frame holds, of what takes none of it: every
			# reader divided by the element's size (26.1588).
			element = self.result.structs.get(member.type_ref.name)
			if element is not None and element.is_fixed_size \
					and element.size_bits == 0:
				raise error(
					f"`{member.type_ref.name}` takes no bytes, so no number of "
					"them fills the frame",
					member.array.span,
					label = "as many as fit is any number",
					notes = ["a member placed by `at` is elsewhere in the "
					         "message and takes none of its struct's bytes",
					         "say how many there are, or leave the run out"],
				)
			# The frame's extent is not known here, and for a top-level struct
			# it is not known at all. Unbounded is the honest answer -- unless
			# the schema states a smaller one, which is what `max N` is for
			# (0059). A body-only schema whose real cap lives in the enclosing
			# record has no field to size this from and can still say how far
			# it reaches.
			if member.array.cap is None:
				return Interval(0, None)

			env = self.result.env.with_layout(
				self.result.lookup, self.result.explain).with_fields(state.fields)
			cap = interval_of(member.array.cap, env)
			if cap.hi is None or cap.hi < 0:
				raise error(
					"a `max` on a `[remaining]` run needs a constant bound",
					member.array.cap.span,
					label = "the solver cannot bound this",
					notes = ["the cap says how far the run may reach, so it "
					         "has to be a number the layout can state",
					         "a bound that depends on the data is the count "
					         "form: `u8 body[n]`"],
				)
			# ELEMENTS, not bytes, because this cap sits where a count sits.
			# `u8 name[n]` is n elements and `u8 c[remaining] max 470` is at
			# most 470 of them; `until D max N` counts BYTES because a scan
			# counts bytes, and the two are the same number for the `u8` run
			# either form is usually written on. Each spelling counts what
			# the form it belongs to counts (0059).
			return Interval(0, cap.hi)

		# A cap belongs to the form that has no other bound. A counted run
		# is bounded by its count and a delimited one by `until D max N`,
		# so `max` anywhere else states something nothing reads -- which
		# 14.5 refuses by name rather than accepting and ignoring.
		if member.array.cap is not None:
			raise error(
				"`max` means nothing on a run whose length is already bounded",
				member.array.cap.span,
				label = "the count above already bounds this run",
				notes = ["`max` bounds a run whose length comes from the "
				         "frame: `u8 tail[remaining] max 470` (0059)",
				         "a delimited run's cap is spelled `max N` after "
				         "`until`, which bounds the scan instead"],
			)

		self.check_not_behind_codec(member.array.size, state)

		env   = self.result.env.with_layout(self.result.lookup, self.result.explain).with_fields(state.fields)
		count = interval_of(member.array.size, env)

		# One field bounded by another, which no interval holds (26.902).
		if count.lo_known and count.lo < 0:
			floor = relational_floor(member.array.size, env, state.relations)
			if floor is not None and floor >= 0:
				count = Interval(floor, count.hi)

		if not count.lo_known:
			# Distinct from the negative case, and worth its own sentence: the
			# solver has not shown this is negative, it has failed to show
			# that it is not. That used to read as `[0, inf]` and pass, the
			# widening having handed the check the answer it was looking for.
			raise error(
				"array length has no lower bound the solver can derive",
				member.array.size.span,
				label = "may be negative",
				notes = ["every field an expression reads has to be bounded for "
				         "its result to be (project.md section 8.5)",
				         "`[min = N]` on the fields it reads is what supplies one"],
			)

		if count.lo < 0:
			raise error(f"array length {count.render()} may be negative",
			            member.array.size.span, label="must be zero or more",
			            notes=_never_negative(member.array.size))

		if count.is_point and count.value() == 0:
			raise error(
				"array length is zero",
				member.array.size.span,
				label = "evaluates to 0",
				notes = ["a zero-length field occupies no bytes and can never be "
				         "read or written; remove it instead"],
			)

		return count

	# -- placement rules --------------------------------------------------

	def check_directives(self, member: ast.Field | ast.Reserved,
			scalar: ScalarType, scope: Scope) -> None:
		"""Section 17.0: a missing directive is an error, never a default.

		Endianness matters only for a scalar wider than a byte, and bit order
		only for one that packs. Demanding both everywhere would make trivial
		schemas noisy for no safety gain.
		"""
		if scalar.bits > BITS_PER_BYTE and not scope.has_byte_order:
			raise error(
				f"no endianness in scope for `{member.type_ref.name}`",
				member.span,
				label = "multi-byte scalar with no byte order",
				notes = ["add `endian big;` or `endian little;` at file level, or "
				         "`[endian = ...]` on the struct or the field",
				         "situ never guesses where the wrong choice is "
				         "undetectable at runtime (project.md section 17.0)"],
			)

		if scalar.is_bit_packed and scope.bit_order is None:
			raise error(
				f"no bit order in scope for `{member.type_ref.name}`",
				member.span,
				label = "sub-byte field with no bit order",
				notes = ["add `bit_order msb_first;` or `bit_order lsb_first;` at "
				         "file level, or `[bit_order = ...]` on the struct"],
			)

	def _shared_bits(self, member: ast.Field | ast.Reserved) -> int:
		"""How many bits of this member's first byte are fields' before it."""
		varint = self.varints.get(member.type_ref.name)
		return varint.shared_bits if varint is not None else 0

	def check_shared(self, member: ast.Field | ast.Reserved,
			scope: Scope) -> None:
		"""What a number sharing its first byte cannot also be (26.922).

		Each of these compiled and read the wrong bits: a run states the top
		bits of its first element alone, and under `lsb_first` the first
		field takes the low bits, which are the number's. No varint is placed
		by `at` (26.1815).
		"""
		if not self._shared_bits(member):
			return
		why = None
		if member.array is not None:
			why = "a run states the bits above its first element alone"
		elif scope.bit_order is ast.BitOrder.LSB_FIRST:
			why = "under `lsb_first` the field before it takes the low bits"
		if why is not None:
			raise error(
				f"`{member.type_ref.name}` shares its first byte with the bit "
				f"fields before it: {why}",
				member.span, label = "cannot be placed this way")

	def check_whole_bytes(self, decl: ast.StructDecl,
			member: ast.Field | ast.Reserved, scalar: ScalarType | None,
			element: Interval) -> None:
		"""What is stepped over or placed by `at` is whole bytes (26.1815).

		An element is found by a stride in bytes and `at` counts bytes, so
		neither says which bits. A run of a four-bit struct named a size C
		does not have, and `u4 x at 1` stopped `situc`. One such struct held
		by another named that size too, and has no accessors to be read by
		(26.1867). A register's run is of registers, each its own access.
		"""
		if decl.register is not None \
				or (element.lo % BITS_PER_BYTE == 0
				    and (element.hi or 0) % BITS_PER_BYTE == 0):
			return
		run    = (member.array is not None
		          or getattr(member, "repeat", None) is not None
		          or getattr(member, "until", None) is not None)
		placed = (getattr(member, "located", None) is not None
		          or getattr(member, "from_end", None) is not None)
		if not placed and scalar is not None:
			return
		raise error(
			f"`{member.type_ref.name}` is not a whole number of bytes, so it "
			+ ("cannot be placed by `at`" if placed else
			   "cannot be a run" if run else "cannot be a member"),
			member.span,
			label = f"{element.lo} bits",
			notes = ["`at` counts bytes" if placed
			         else "each element starts where the one before it ends, "
			              "and that is found in bytes" if run
			         else "a struct is read through a view of its own, which "
			              "is of whole bytes",
			         "close it with a `reserved` of the bits left over"],
		)

	@staticmethod
	def is_bit_run(member: ast.Field | ast.Reserved,
			scalar: ScalarType | None) -> bool:
		"""A run of values that are no whole number of bytes (26.1837)."""
		return (member.array is not None and scalar is not None
		        and scalar.is_bit_packed
		        and getattr(member, "radix", None) is None)

	def bit_run_extent(self, decl: ast.StructDecl,
			member: ast.Field | ast.Reserved, scalar: ScalarType | None,
			cursor: Extent, count: Interval) -> Interval:
		"""How far a run of bit fields reaches, and which of them there are.

		A run of a stated number is that many bit fields side by side and
		takes exactly their bits. One the message counts is whole bytes: what
		follows it starts on a byte, so its bits are rounded up. Every reader
		found an element by a stride in bytes, which for four bits is zero:
		each index read the same nibble, and the member behind the run was
		read from the run's own start (26.1837).
		"""
		assert scalar is not None and member.array is not None
		width = scalar.bits
		shown = member.type_ref.name

		def refuse(why: str, label: str, *notes: str) -> None:
			raise error(f"a run of `{shown}` {why}", member.span,
			            label = label, notes = list(notes))

		if member.array.size is None:
			refuse("cannot end where a value or a condition says",
			       "an element is no whole number of bytes",
			       "a scan looks at whole bytes, and an element here starts "
			       "inside one", "count the run by a field before it, or by "
			       "`[remaining]`")
		if not isinstance(member, ast.Field):
			refuse("cannot be reserved", "no policy covers its elements",
			       "what is reserved is checked by the byte",
			       "write whole bytes as `reserved u8[N]`, and the bits left "
			       f"over as one `reserved u{width}` each")
		if _since_of(member) is not None:
			refuse("cannot start at a version", "added by `[since]`",
			       "the struct's tail is counted in whole members",
			       "put the run in a struct of its own, and add that")
		if isinstance(member, ast.Field) and member.peek:
			refuse("cannot be peeked at", "read here and spent later",
			       "a peek is one value, read before the member that holds it",
			       "peek at one field")
		if scalar.is_bcd and scalar.digits != 1:
			refuse("has digits that are no whole number of bytes",
			       f"{scalar.digits} digits each",
			       "`validate` holds every nibble of a run to a digit, and "
			       "looks at them by the byte",
			       "write the run as single digits, `bcd1`, or as an even "
			       "number of them, `bcd2` or `bcd4`")
		for name in ("nul_terminated", "chars", "ascending", "encoding"):
			if _has_attr(member.attrs, name):
				refuse(f"cannot be `[{name}]`", "read by the byte",
				       f"an element of {width} bits starts inside a byte, and "
				       f"`[{name}]` compares whole ones",
				       f"drop `[{name}]`, or make the elements whole bytes")
		if cursor.is_exact and self._straddles(cursor.lo, width, count) \
				and not _has_attr(decl.attrs, "allow_straddle"):
			refuse("has elements that straddle a byte boundary",
			       f"{width} bits each",
			       "straddling silently forces a multi-byte "
			       "read-modify-write, so it has to be declared (project.md "
			       "section 8.2)",
			       f"add `[allow_straddle]` to `struct {decl.name}`, or start "
			       "the run where its elements fit inside bytes")

		if cursor.is_exact and any(
				at + width > MAX_SPAN_BITS
				for at in self._phases(cursor.lo, width, count)):
			refuse("has elements that touch nine bytes",
			       f"{width} bits each, and not every one from a byte",
			       "C, C++ and Rust gather the bytes an element touches in "
			       "64 bits, and the ninth pushes the first out",
			       "make the elements whole bytes, or no wider than 57 bits")

		if count.is_point and not isinstance(member.array.size, ast.Remaining):
			return Interval.point(width * count.value())

		if isinstance(member.array.size, ast.Remaining) \
				and BITS_PER_BYTE % width:
			refuse("cannot take the rest of the frame",
			       f"{width} bits do not divide a byte",
			       "a frame ends on a byte, so what is left after the last "
			       "element could be another element or could be filler",
			       "count the run by a field before it")
		if cursor.is_exact and cursor.lo % BITS_PER_BYTE:
			refuse("that the message counts has to start on a byte",
			       f"lands {cursor.lo % BITS_PER_BYTE} bits into a byte",
			       "how many bytes it takes would depend on the fields before "
			       "it as well as on its count",
			       "close the byte with a `reserved` of the bits left over, or "
			       "put the length field in a byte of its own")
		return _whole_bytes(_multiply(Interval.point(width), count))

	def check_arm_bit_run(self, member: ast.Field, scope: Scope) -> None:
		"""An arm's run whose values can be wrong has nobody to say so.

		`validate` looks at the values of a struct's own runs, and at an arm's
		where they are bytes.
		"""
		scalar = self.effective_scalar(member, scope)
		enum   = self.enums.get(member.type_ref.name)
		if not self.is_bit_run(member, scalar):
			return
		assert scalar is not None
		if scalar.is_bcd or enum is not None:
			raise error(
				f"a run of `{member.type_ref.name}` cannot be an arm",
				member.span,
				label = "its values are not checked here",
				notes = [f"an arm's elements are read as numbers, and a "
				         f"`{member.type_ref.name}` is one of a few",
				         "declare the run in a struct of its own, and let the "
				         "arm be that struct"])

	@staticmethod
	def _phases(start: int, width: int, count: Interval) -> list[int]:
		"""How far into its byte each element of a run starts. The pattern
		repeats after eight, so no more than that many are looked at."""
		most = BITS_PER_BYTE if count.hi is None else min(BITS_PER_BYTE,
		                                                  count.hi)
		return [(start + at * width) % BITS_PER_BYTE for at in range(most)]

	def _straddles(self, start: int, width: int, count: Interval) -> bool:
		"""Whether any element of a run crosses a byte."""
		return any(at + width > BITS_PER_BYTE
		           for at in self._phases(start, width, count))

	def check_alignment(self, decl: ast.StructDecl, member: ast.Field | ast.Reserved,
			scalar: ScalarType | None, extent: Extent, element: Interval) -> None:
		"""Byte-aligned types must start on a byte boundary.

		Situ inserts no implicit padding (section 8.4), so a whole-byte type
		landing mid-byte cannot be nudged into place. Saying so is the whole
		point: the alternative is a layout that silently disagrees with the
		format being described.

		`scalar` is the effective one, so an `enum E : u4` packs exactly as a
		bare `u4` does. Reading the syntactic type here would make a sub-byte
		enum demand a byte boundary it can never have.
		"""
		packed = scalar is not None and scalar.is_bit_packed
		shared = self._shared_bits(member)

		if shared and (not extent.is_exact
		               or extent.lo % BITS_PER_BYTE != shared):
			raise error(
				f"`{member.type_ref.name}` shares its first byte, and the "
				f"{shared} bit{'s' if shared != 1 else ''} above it are not "
				"stated here",
				member.span,
				label = (f"lands {extent.lo % BITS_PER_BYTE} bits into a byte"
				         if extent.is_exact else "after a dynamic member"),
				notes = [f"state the top {shared} bits as bit fields just "
				         "before it, in a struct of their own where something "
				         "before them has no fixed size: a writer has to be "
				         "told them, and a reader asks for them by name"],
			)
		if shared:
			return

		if not extent.is_exact:
			# A dynamic cursor cannot be checked here, and a bit-packed field
			# cannot be placed against one: its bit phase within the resolved
			# byte is not something this phase computes. Refused rather than
			# guessed -- a wrong bit offset is undetectable at runtime.
			if packed:
				raise error(
					f"`{member.type_ref.name}` is bit-packed and cannot follow a "
					"dynamically sized member",
					member.span,
					label = "no resolvable bit position",
					notes = [
						"the byte it lands in is only known at parse time, and "
						"bit phase across a dynamic boundary arrives with the "
						"sub-byte codecs of phase 12",
						"move this field before the dynamic member, or widen it "
						"to a whole number of bytes",
						"or put the run in a struct of its own, which "
						"starts on a byte wherever it stands"
						if member.array is not None else
						"or put it, with the bits beside it, in a struct of "
						"its own, which starts on a byte wherever it stands",
					],
				)
			return

		cursor = extent.lo
		width  = element.lo

		# Both checks below are about buffers, where the byte is the unit of
		# access and a field crossing one costs a read-modify-write. A register
		# is reached as a single access of `access_width` bits, so every field
		# in it is a bit range within one word: starting mid-byte costs nothing,
		# and crossing a byte boundary costs nothing either.
		if decl.register is not None:
			return

		if not packed and cursor % BITS_PER_BYTE != 0:
			stray = cursor % BITS_PER_BYTE
			raise error(
				f"`{member.type_ref.name}` must start on a byte boundary",
				member.span,
				label = f"lands {stray} bit{'s' if stray != 1 else ''} into byte "
				        f"{cursor // BITS_PER_BYTE}",
				notes = [
					f"the preceding bit fields occupy {stray} of 8 bits",
					"situ inserts no implicit padding (project.md section 8.4); "
					f"add `reserved u{BITS_PER_BYTE - stray};` to close the byte",
				],
			)

		if not packed:
			return

		first = cursor // BITS_PER_BYTE
		last  = (cursor + width - 1) // BITS_PER_BYTE
		# Stated or not: the ninth byte pushed the first out of the gather, so
		# three languages read another number than Python and a write put
		# noughts over the field before it (26.1848).
		if cursor % BITS_PER_BYTE + width > MAX_SPAN_BITS:
			raise error(
				f"bit field `{member.type_ref.name}` touches nine bytes",
				member.span,
				label = f"{width} bits from bit {cursor % BITS_PER_BYTE} of "
				        f"byte {first}",
				notes = [
					"C, C++ and Rust gather the bytes a field touches in 64 "
					"bits, and a ninth has no place there",
					"write it as two fields, the top bits and the rest, or "
					"start it on a byte",
				],
			)
		if first == last or _has_attr(decl.attrs, "allow_straddle"):
			return

		raise error(
			f"bit field `{member.type_ref.name}` straddles a byte boundary",
			member.span,
			label = f"occupies bits {cursor % BITS_PER_BYTE}..{cursor % BITS_PER_BYTE + width - 1} "
			        f"from byte {first}",
			notes = [
				"straddling silently forces a multi-byte read-modify-write, so it "
				"has to be declared (project.md section 8.2)",
				f"add `[allow_straddle]` to `struct {decl.name}`, or reorder the "
				"fields so this one fits inside a byte",
			],
		)

	def bit_position(self, scalar: ScalarType | None, scope: Scope,
			extent: Extent, element: Interval) -> BitPosition | None:
		if scalar is None or not scalar.is_bit_packed or not extent.is_exact:
			return None

		cursor = extent.lo
		width  = element.lo
		local  = cursor % BITS_PER_BYTE
		first = cursor // BITS_PER_BYTE
		last  = (cursor + width - 1) // BITS_PER_BYTE

		# msb_first fills from the most significant bit down, so a field's shift
		# is what remains below it in the byte. lsb_first fills upward, so the
		# shift is the offset itself.
		if scope.bit_order is ast.BitOrder.MSB_FIRST:
			shift = BITS_PER_BYTE - local - width if width <= BITS_PER_BYTE - local else 0
		else:
			shift = local

		return BitPosition(
			byte           = first,
			offset_in_byte = local,
			width          = width,
			shift          = shift,
			straddles      = first != last,
		)

	# -- pins -------------------------------------------------------------

	def check_pins(self) -> None:
		"""A pin asserts the solved offset; it never places a field.

		This is the bug class field numbers were incidentally papering over
		(project.md section 4): insert a field above a pinned one and the pin
		catches the drift.
		"""
		env = self.result.env.with_layout(self.result.lookup, self.result.explain)

		for name, decl in self.structs.items():
			layout = self.result.structs[name]
			for member in _all_fields(decl.members):
				if member.pin is None:
					continue

				placement = _find(layout, f"{name}.{member.name}")
				assert placement is not None, "every field is placed"

				try:
					expected = evaluate(member.pin, env)
				except SituError as refused:
					refused.diagnostic.notes.insert(
						0, "`@` holds a place the layout gives to what you "
						"expect; a place the message says is `at`: "
						"`u8 name[4] at offset;`")
					raise
				self.check_pin(member, placement, expected)

	def check_pin(self, member: ast.Field, placement: Placement, expected: int) -> None:
		if placement.offset_bits is None:
			raise error(
				f"`{member.name}` has no static offset, so the pin cannot hold",
				member.pin.span if member.pin else member.span,
				label = f"pinned to {_hex(expected)}",
				notes = [
					f"a dynamically sized member precedes it"
					+ (f": `{placement.sized_by}` drives it" if placement.sized_by
					   else ""),
					"a pin asserts a compile-time offset; move the field before "
					"the dynamic member, or drop the pin",
				],
			)

		if not placement.is_byte_aligned:
			raise error(
				f"`{member.name}` is not at a byte offset, so the pin cannot hold",
				member.pin.span if member.pin else member.span,
				label = f"pinned to byte {expected}",
				notes = [
					f"solved offset is byte {placement.offset_bytes}, bit "
					f"{placement.offset_bits % BITS_PER_BYTE}",
					"`@` takes a byte offset (project.md section 27.5)",
				],
			)

		if placement.offset_bytes == expected:
			return

		drift = placement.offset_bytes - expected
		raise error(
			f"offset pin on `{member.name}` does not match the computed layout",
			member.pin.span if member.pin else member.span,
			label = f"pinned to {_hex(expected)}, solved to {_hex(placement.offset_bytes)}",
			notes = [
				f"the field sits {abs(drift)} byte{'s' if abs(drift) != 1 else ''} "
				f"{'later' if drift > 0 else 'earlier'} than the pin claims",
				"a pin asserts the solver's answer, it does not place the field "
				"(project.md section 4)",
				f"either correct the pin to {_hex(placement.offset_bytes)}, or fix "
				"the layout above this field",
			],
		)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _path_of(expr: ast.Expr) -> str | None:
	return path_text(expr)


#: Expansion forms whose output length is a FUNCTION of the input length.
#: The other two -- a bounded ratio and an unbounded one -- publish a worst
#: case, which is not a length: nothing in the bytes says where such a region
#: ends, so no arithmetic places what follows it and the decoder is the only
#: thing that can say. `traverse.region_extent` gates on this, so the one
#: authority decides both the extent and the diagnostic.
CLOSED_FORM_EXPANSION = frozenset({
	ast.Expansion.PRESERVING,
	ast.Expansion.FIXED_ADD,
	ast.Expansion.RATIO_EXACT,
	ast.Expansion.RATIO_PADDED,
})


def expansion_is_closed_form(codec: object) -> bool:
	"""Whether a codec's expansion gives the output length from the input.

	Loosely typed because `traverse.region_extent` takes its codec as an
	`object` -- the lattice reads a property signature and the signature may
	arrive from a kernel rather than from a declaration.
	"""
	return getattr(codec, "expansion", None) in CLOSED_FORM_EXPANSION


def _expand(codec: ast.CodecDecl, interior: Interval) -> Interval:
	"""Output extent as a function of input extent (section 13.2).

	Pure property arithmetic: the expansion form decides this and nothing else
	does. An exact ratio keeps the output a linear function of the input, which
	is why interior offsets survive it and why the earlier draft's blanket
	"all ratios are unbounded" was wrong -- Manchester at 2:1 is the
	counterexample.
	"""
	if codec.expansion is ast.Expansion.PRESERVING:
		return interior

	if codec.expansion is ast.Expansion.FIXED_ADD:
		added = codec.expansion_add	# already bits (0046)
		return Interval(interior.lo + added,
		                None if interior.hi is None else interior.hi + added)

	if codec.expansion is ast.Expansion.UNBOUNDED:
		return Interval(interior.lo, None)

	# A ratio may carry an addend as well, which only a pipeline produces: a
	# stage that appends parity followed by one that expands scales the parity
	# too. The form stays the ratio, because the form is what decides whether
	# interior positions survive, and the addend rides along in the arithmetic
	# (doc/decision/0016-composed-expansion.md).
	assert codec.ratio is not None
	numerator, denominator = codec.ratio
	added = codec.expansion_add	# already bits (0046)

	def scale(bits: int) -> int:
		return -(-bits * numerator // denominator) + added	# ceil, then the addend

	if codec.expansion is ast.Expansion.RATIO_EXACT:
		return Interval(scale(interior.lo),
		                None if interior.hi is None else scale(interior.hi))

	if codec.expansion is ast.Expansion.RATIO_PADDED:
		# A group is the smallest run of input that is both a whole number of
		# bytes and a whole number of symbols, so the group size follows from
		# the ratio rather than being declared: base64's six-bit symbols give
		# lcm(8, 6) = 24 input bits, and base32's five-bit ones give 40.
		group_in  = lcm(BITS_PER_BYTE, denominator)
		group_out = group_in // denominator * numerator

		def pad(bits: int) -> int:
			return -(-bits // group_in) * group_out + added

		return Interval(pad(interior.lo),
		                None if interior.hi is None else pad(interior.hi))

	# ratio_bounded: worst case known, actual data-dependent.
	return Interval(interior.lo,
	                None if interior.hi is None else scale(interior.hi))


def _whole_bytes(extent: Interval) -> Interval:
	"""A region's extent, rounded up to whole bytes.

	**A coded region occupies whole bytes however the ratio divides.** The
	expansion arithmetic is in bits (0046) and a ratio can land between
	bytes: `ratio_bounded(1001, 1000) + 20` over a 446411-byte interior
	gives 3575020 bits, which is 446877.5 bytes. The member after it
	starts on a byte boundary and the message is byte-addressed, so half a
	byte is not an extent anything can have.

	Left alone it cost more than the odd `3575020bit` in the map, which is
	how bbq-predictor found it. `size_max_bytes` is `size_max_bits //
	BITS_PER_BYTE`, a FLOOR, so the generated `SITU_MONTH_TAIL_SIZE_MAX`
	came out 446879 where the worst case is 446880 -- a static buffer
	sized from situ's own promise, one byte short of the message it is
	promised to hold. Rounding here rather than at the division because a
	floor and a ceiling are both wrong answers to a question that should
	not arise: the extent is whole bytes before anybody divides it.

	The low bound rounds up too, and for the same reason: the fewest WHOLE
	bytes a region can occupy is the ceiling of its bit minimum, and
	flooring it would admit a buffer one byte short at the other end.
	"""
	return Interval(
		-(-extent.lo // BITS_PER_BYTE) * BITS_PER_BYTE,
		None if extent.hi is None
		else -(-extent.hi // BITS_PER_BYTE) * BITS_PER_BYTE)


def _arm_name(arm: ast.VariantArm) -> str:
	"""What to call this arm in a diagnostic or a suggestion.

	Every arm form has a name in the schema and this knew about one of them,
	so an `opaque` arm was reported to the author as `arm` -- a placeholder
	reaching a user-facing artifact, which invariant 16 is the general form
	of: a label is not an identifier, and neither is a fallback.
	"""
	if arm.member is None:
		return "default"
	name = getattr(arm.member, "name", None)
	return str(name) if name else "arm"


def _tlv_grammar(member: ast.Tlv, backings: dict[str, str]) -> TlvGrammar:
	"""The region's item grammar, as a backend needs it. `backings` is what
	each enum is stored as.

	The AST nodes carry spans and the schema's own expression trees; a backend
	needs the arithmetic and the numbers. This is the same lowering `Arm` gets
	for a variant, for the same reason.
	"""
	length = member.argument("length_type")

	return TlvGrammar(
		# Explicit, as `tag_running` beside it is: `(tag + 0) >> 3` printed
		# minimally was refused by `-Wparentheses` (26.1370).
		tag_decode  = tuple(TagPart(part.name,
		                            unparse.expr_to_source(part.value,
		                                                   explicit=True),
		                            part.value)
		                    for part in member.tag_decode),
		tag_running = tuple(TagPart(part.name,
		                            unparse.expr_to_source(part.value,
		                                                   explicit=True),
		                            part.value)
		                    for part in member.tag_running),
		selector    = member.value_size.selector if member.value_size else None,
		rules       = tuple(_value_rule(case) for case in
		                    (member.value_size.cases if member.value_size else ())),
		known       = tuple(KnownTag(tag.tag, tag.name, tag.wire, tag.type_name,
		                             tag.repeated, tag.form,
		                             backings.get(tag.type_name or ""))
		                    for tag in member.known),
		length_type = length.name if isinstance(length, ast.NameRef) else None,
		identity    = member.identity_part(),
		end         = member.end_tag(),
		extend      = tuple(
			(one.part, tuple((case.label,
			                  (lookup(case.type_name).bits  # type: ignore[union-attr]
			                   // BITS_PER_BYTE),
			                  case.bias) for case in one.cases))
			for one in member.tag_extend),
	)


def _value_rule(case: ast.ValueCase) -> ValueRule:
	if isinstance(case.rule, ast.FixedValue):
		return ValueRule(case.label, "fixed", size=case.rule.size)
	if isinstance(case.rule, ast.ComputedValue):
		return ValueRule(case.label, "computed",
		                 source=unparse.expr_to_source(case.rule.expr,
		                                               explicit=True),
		                 value=case.rule.expr)
	if isinstance(case.rule, ast.PrefixedValue):
		return ValueRule(case.label, "prefixed",
		                 length_type=case.rule.length_type)
	if isinstance(case.rule, ast.SelfDelimiting):
		return ValueRule(case.label, "self_delimiting")
	return ValueRule(case.label, "error")


def _render_extent(size: Interval) -> str:
	lo = size.lo // BITS_PER_BYTE
	if size.hi is None:
		return f"Unbounded (at least {lo} bytes)"
	return f"Bounded({lo}, {size.hi // BITS_PER_BYTE})"


def _multiply(element: Interval, count: Interval) -> Interval:
	"""Total extent of `count` elements of `element` size."""
	if element.hi is None or count.hi is None:
		return Interval(element.lo * count.lo, None)
	return Interval(element.lo * count.lo, element.hi * count.hi)


def _scopes(schema: ast.Schema) -> dict[str, Scope]:
	"""The byte and bit order in force at each struct, by declaration position.

	A directive applies to what follows it and to nothing before it, which is
	what anyone reading top to bottom assumes. It used to apply to the whole
	file with the last one winning, so `endian native;` on line 3 silently
	rewrote the struct on line 2 -- a wrong answer that no diagnostic could
	reach, since both readings produce a valid layout.

	Positional scoping is also what lets one file describe a protocol whose
	layers disagree about byte order, without giving every struct in it an
	`[endian = ...]` attribute.
	"""
	# Per FILE, and the docstring above is why: positional scoping is what
	# lets one file describe a protocol whose layers disagree about byte
	# order. `import` splices another file's declarations in ahead of this
	# one's, so a single running variable made that "one list" instead --
	# and a file declaring no `endian` inherited the last imported one.
	#
	# That is the one refusal 17.0 is proudest of, defeated by a line the
	# importing file never wrote: `endian` is mandatory because situ never
	# guesses where the wrong choice is undetectable at run time, and an
	# import was answering for it. A struct takes the directives from its
	# own source, in its own source's order.
	endian: dict[str, ast.Endian | None]       = {}
	bit_order: dict[str, ast.BitOrder | None]  = {}
	scopes: dict[str, Scope]                   = {}

	for decl in schema.decls:
		where = decl.span.source.path
		if isinstance(decl, ast.EndianDirective):
			endian[where] = decl.endian
		elif isinstance(decl, ast.BitOrderDirective):
			bit_order[where] = decl.bit_order
		elif isinstance(decl, ast.StructDecl):
			scopes[decl.name] = Scope(endian.get(where),
			                          bit_order.get(where))

	return scopes


ACCESS_MODES = {mode.value: mode for mode in ast.AccessMode}
SIDE_EFFECTS = {effect.value: effect for effect in ast.SideEffect}


def _access_mode(member: ast.Field | ast.Reserved,
		decl: ast.StructDecl) -> ast.AccessMode | None:
	"""The access mode written on a register field.

	`rw` where a register field says nothing: it is the mode that claims least
	about the hardware, and a field the schema does not describe is one the
	compiler should not assume is special. Outside a register there is no mode
	at all -- bytes in a buffer are not reached over a bus.
	"""
	if decl.register is None or isinstance(member, ast.Reserved):
		return None

	for attr in member.attrs:
		mode = ACCESS_MODES.get(attr.name)
		if mode is not None:
			return mode
	return ast.AccessMode.RW


def _read_effect(member: ast.Field | ast.Reserved,
		decl: ast.StructDecl) -> ast.SideEffect:
	"""What reading this field does, from the clause *or* from the mode.

	`rc` and `rs` are `on_read = clear` and `on_read = set` written in
	SystemRDL's other vocabulary, and situ read only the clause -- so a
	read-to-clear field declared the short way was `effect = Pure`, which is
	the axis reporting a destructive read as a pure one.
	"""
	declared = _side_effect(member.attrs, "on_read")
	if declared is not ast.SideEffect.NONE:
		return declared

	mode = _access_mode(member, decl)
	if mode is not None and mode.reading_has_an_effect:
		return (ast.SideEffect.CLEAR if mode is ast.AccessMode.RC
		        else ast.SideEffect.SET)
	return ast.SideEffect.NONE


def _side_effect(attrs: tuple[ast.Attr, ...], name: str) -> ast.SideEffect:
	for attr in attrs:
		if attr.name != name:
			continue
		if isinstance(attr.value, ast.NameRef):
			effect = SIDE_EFFECTS.get(attr.value.name)
			if effect is not None:
				return effect
		raise error(f"`{name}` needs one of "
		            f"{', '.join(sorted(SIDE_EFFECTS))}",
		            attr.span, label="not a side effect")
	return ast.SideEffect.NONE


def spelling_rules(attrs: tuple[ast.Attr, ...]) -> int:
	"""A text number's spelling rules as bits (26.1166): 1 no leading zero,
	2 no upper-case digit, 4 no lower-case one."""
	said = {attr.name: getattr(attr.value, "name", None) for attr in attrs}
	rules = 0
	if "minimal" in said or said.get("leading_zeros") == "refused":
		rules |= 1
	case = said.get("hex_case")
	if case == "upper":
		rules |= 4
	elif case == "lower" or "minimal" in said:
		rules |= 2
	return rules


def _has_attr(attrs: tuple[ast.Attr, ...], name: str) -> bool:
	return any(attr.name == name for attr in attrs)


def _member_reads(
		members: tuple[ast.Member, ...]) -> Iterable[tuple[str, frozenset[str]]]:
	for member in members:
		name = getattr(member, "name", None)
		if name is not None:
			yield name, frozenset(ast.names_in(member))
		yield from _member_reads(getattr(member, "members", ()))


def _types_named(members: tuple[ast.Member, ...]) -> Iterable[str]:
	"""Every type a struct's members name, through its arms and blocks."""
	for member in members:
		name = getattr(getattr(member, "type_ref", None), "name", None)
		if name is not None:
			yield name
		yield from _types_named(
			tuple(member.members_of()) if isinstance(member, ast.Variant)
			else getattr(member, "members", ()))


def _all_fields(members: tuple[ast.Member, ...]) -> list[ast.Field]:
	found: list[ast.Field] = []
	for member in members:
		if isinstance(member, ast.PositionalBlock):
			found.extend(_all_fields(member.members))
		elif isinstance(member, ast.Field):
			found.append(member)
	return found


def _find(layout: StructLayout, path: str) -> Placement | None:
	for placement in layout.placements:
		if placement.path == path:
			return placement
	return None


def _hex(value: int) -> str:
	return f"0x{value:02X}"


def _own_versioned(layout: StructLayout) -> list[Placement]:
	"""The `[since]` members of this struct's own version, its arms' included.

	A struct it holds is in `placements` too, under the path of the member
	holding it, and where ITS version 1 ends says nothing of where this
	one does: `{ u8 c; inner held; u32 z; }` had a minimum of three bytes
	for seven, and `{ u8 c; inner held at c; }` three for one, which refused
	a whole message (26.1399).
	"""
	held = {placement.path for placement in layout.placements
	        if placement.kind == "field"}

	def nested(path: str) -> bool:
		parts = path.replace("[]", "").split(".")
		return any(".".join(parts[:length]) in held
		           for length in range(2, len(parts)))

	return [placement for placement in layout.placements
	        if placement.since is not None and not nested(placement.path)]


def _first_versioned(layout: StructLayout) -> int | None:
	"""Where the first `[since]` member starts, which is version 1's extent."""
	starts = [placement.offset_bits for placement in _own_versioned(layout)
	          if placement.offset_bits is not None]
	return min(starts) if starts else None


def _versioned_tail_bits(layout: StructLayout) -> int:
	"""What the `[since]` members add, where none of them is at a static
	offset -- behind `u8 d[n]`, say -- so `_first_versioned` cannot say
	where version 1 ends. Append-only puts them last, so the minimum less
	their sizes is version 1's. The minimum carried them, and every
	backend refused a whole version-1 message as short (26.768).

	A variant with such an arm counts for what it adds: the arm a version 1
	message lacks is no bytes (26.947), so it may be none (26.1399).
	"""
	versioned = _own_versioned(layout)
	if not versioned or any(placement.offset_bits is not None
	                        for placement in versioned):
		return 0
	own = [placement for placement in versioned
	       if placement.path.count(".") == 1]
	variants = [placement for placement in layout.placements
	            if placement.kind == "variant"
	            and any(one.path.startswith(placement.path + ".")
	                    for one in versioned)]
	return sum(placement.size_bits for placement in [*own, *variants])


def _since_of(member: ast.Field | ast.Reserved) -> int | None:
	from situc.wellformed import _since_of as read

	return read(member)


def _later(placed: dict[str, Placement]) -> dict[str, str]:
	"""Each member a later version brought, by the field that says which; a
	run's `since` stands on a placement of its own under it."""
	return {name.partition(".<since:")[0]: held.version_field
	        for name, held in placed.items()
	        if held.since is not None and held.version_field is not None}


def _version_field(decl: ast.StructDecl) -> str | None:
	from situc.wellformed import _version_field as read

	return read(decl)


def _size_source(member: ast.Field | ast.Reserved,
		explicit: bool = True) -> str | None:
	"""An array's size as source, when it is more than a field reference."""
	array = getattr(member, "array", None)
	if not explicit and getattr(member, "tally", None) is not None:
		assert isinstance(member, ast.Field)
		return unparse.tally_to_source(member)
	return (None if array is None
	        else _expression_source(array.size, explicit=explicit))


def _expression_source(size: ast.Expr | None,
		explicit: bool = True) -> str | None:
	"""A declared size as source, when it is more than a field reference.

	Shared with `place_opaque`, which had no version of this at all: an
	`opaque` region sized `[n + 1]` recorded neither `sized_by` (it holds a
	path and there is none) nor this, so every backend computed its length as
	zero and read whatever followed it out of the region's own bytes. The
	docstring on `size_expr` describes exactly that failure for arrays, where
	it was found and fixed; `opaque` asks the same question and was never
	given the same answer.
	"""
	from situc.unparse import expr_to_source

	if size is None:
		return None
	if isinstance(size, ast.Remaining) or _path_of(size) is not None:
		return None		# `[remaining]` and `[n]` are already handled

	# And a constant. `octets[4]` has no field path either, and reporting it
	# here made `traverse.classify` call a fixed array variable -- which is
	# the same fact `array_count` already carries, said a second time and
	# believed instead.
	#
	# `remaining` is not a path and not a constant: `u64 x[remaining / 8]`
	# names no field, so it was taken for one, and every reader read ONE
	# `u64` where the schema states a run -- silently, since 8f327801
	# brought this test, with nothing in the tree writing the shape until
	# git's pack index did (26.986).
	if not paths_in(size) and not _reads_remaining(size) \
			and not is_tally(size):
		return None

	# `explicit=True`: this text is handed to four host compilers, whose
	# precedence tables are not all situ's. See `expr_to_source`.
	return expr_to_source(size, explicit=True) if explicit \
		else unparse.expr_shown(size)


def _reads_remaining(expr: ast.Expr) -> bool:
	"""Whether `remaining` appears anywhere in a size expression."""
	if isinstance(expr, ast.Remaining):
		return True
	if isinstance(expr, ast.Binary):
		return _reads_remaining(expr.left) or _reads_remaining(expr.right)
	if isinstance(expr, ast.Unary):
		return _reads_remaining(expr.operand)
	if isinstance(expr, ast.Call):
		return any(_reads_remaining(arg) for arg in expr.args)
	return False


def _region_argument(region: ast.Member, name: str) -> str | None:
	"""A sealed region's `nonce = ...` or `key = ...`, as source text."""
	from situc.unparse import expr_to_source

	for arg in getattr(region, "args", ()):
		if arg.name == name and arg.value is not None:
			return expr_to_source(arg.value)
	return None


def _leave_the_tail(layout: StructLayout, state: Walk,
		tokens: frozenset[str] | set[str] = frozenset()) -> None:
	"""A `[remaining]` run leaves the fixed members after it their bytes.

	`commitment[32] | ciphertext | tag[16]` is most AEAD frames, and a frame
	that carries no length of its own has nothing else to size the middle by
	(26.669). So the run is the frame less what follows, which has to be a
	number: two members both reaching for the end cannot both have it (26.894).
	"""
	at = next((index for index, held in enumerate(layout.placements)
	           if held.path == state.closed_path), None)
	if at is None or state.closed_span is None:
		return
	run    = layout.placements[at]
	parent = run.path.rpartition(".")[0]
	# Beside the run: the interior of a nested member is counted by that
	# member, and the rows under the run are the run's -- `body.x` and
	# `body[]`, and not `body_crc32`, which a bare prefix also matched: a
	# trailer named after the run dropped out of the tail, and gzip's body
	# took its CRC's four bytes (26.1322).
	after  = [held for held in layout.placements[at + 1:]
	          if f"{parent}.".startswith(f"{held.path.rpartition('.')[0]}.")
	          and not held.path.startswith((f"{run.path}.", f"{run.path}["))]
	# A member placed by `at` joins no offset chain (9.8), and a `peek` at
	# the end is not spent: neither stands behind the run, and counting
	# them took their bytes off it, so the run's last byte was nobody's
	# and `validate` took the frame (26.1456).
	apart  = {held.path for held in after
	          if held.located is not None or held.from_end is not None}
	inside = tuple(f"{path}{mark}" for path in apart for mark in ".[")
	after  = [held for held in after
	          if held.path not in apart and not held.path.startswith(inside)]
	if not after:
		return
	movable = [held for held in after if not held.is_fixed_size
	           or held.size_bits % BITS_PER_BYTE or held.delimiters
	           or held.repeat_while is not None]
	sized   = [held for held in movable if _sized_before(
	           held, layout.placements[:at], parent)]
	movable = [held for held in movable if held not in sized]
	# The run is bytes: plain `u8`, or bytes read AS something -- a text
	# number's digits, a token set's spelling -- whose span is the same
	# frame less the tail. `14d` is digits then a unit (0070).
	bytes_run = run.kind == "opaque" or run.element_bits == BITS_PER_BYTE and (
		run.type_name == "u8" or run.radix is not None
		or run.type_name in tokens)
	if state.closed_by is not None:
		# A member placed by `at`, or a `peek` at the frame's end, takes no
		# bytes at the cursor, and one that may be empty leaves a message
		# that is all struct: only what has bytes after the struct is
		# refused, as it alone makes every message wrong.
		held = next((held for held in after if held.size_bits
		             and held.located is None and not held.peek
		             and held.from_end is None), None)
		if held is None:
			return
		raise error(
			f"a `{state.closed_by}` takes the rest of the frame, so "
			f"`{held.name}` has no bytes",
			state.closed_span,
			label = "runs to the end of the frame",
			notes = _closing_notes(state.closed_by, state.closed_run),
		)
	if movable or not bytes_run:
		raise error(
			"`[remaining]` must be the last member of its frame",
			state.closed_span,
			label = "runs to the end of the frame",
			notes = [f"`{(movable or after)[0].name}` has no bytes to occupy "
			         "unless a run of bytes leaves them: what follows has to "
			         "be fixed-size or a run of `u8` whose length was read "
			         "before this one began, and the run a run of `u8` "
			         "(26.894, 26.905)",
			         "for records: `u8 body[remaining] [holds = T];`, with "
			         "the run inside `T` (26.898)"],
		)
	tail_ast: ast.Expr | None = None
	for held in sized:
		assert held.length_ast is not None, "`_sized_before` asked"
		tail_ast = held.length_ast if tail_ast is None else ast.Binary(
			held.span, "+", tail_ast, held.length_ast)
	layout.placements[at] = replace(
		run, tail_ast = tail_ast,
		tail_source = " + ".join(f"({held.size_expr or held.sized_by})"
		                         for held in sized) or None,
		tail_bytes  = sum(held.size_bits for held in after
		                  if held not in sized) // BITS_PER_BYTE)


def _no_value_notes(name: str) -> list[str]:
	"""Why a field with no value left is refused."""
	return [f"`validate` checks `{name}`'s bounds, so it would refuse every "
	        "message: no message satisfies this schema (26.1457)"]


def _closing_notes(name: str, run: Span | None) -> list[str]:
	"""What to do instead, for a struct that takes the rest of the frame."""
	where = "" if run is None else f" on line {run.line}"
	return [f"`{name}` ends in a `[remaining]` run{where}, which reaches the "
	        "end of whatever frame holds it, so no message satisfies this "
	        "schema (26.1455)",
	        f"give that run a length, or move what follows into `{name}` "
	        "after the run, where a run of bytes leaves fixed members their "
	        "bytes (26.894)"]


def _sized_before(held: Placement, before: list[Placement],
		parent: str) -> bool:
	"""Whether a run of bytes after a `[remaining]` run is known ahead of it.

	Its length has to be a value read before the run began, or the two reach
	for the end together and neither can say where the other starts.
	"""
	if held.element_bits != BITS_PER_BYTE or held.type_name != "u8" \
			or held.delimiters or held.repeat_while is not None \
			or held.length_ast is None \
			or isinstance(held.length_ast, ast.Remaining):
		return False
	prefix = f"{parent}." if parent else ""
	read   = {place.path.removeprefix(prefix) for place in before}
	return all(path.split(".")[0] in read for path in paths_in(held.length_ast))


def _refuse_a_pad_beside_bytes(variant: ast.Variant, cursor: Extent,
		sizes: dict[str, int]) -> None:
	"""A pad arm at a run-time offset shares its variant with nothing solid.

	Its length depends on where it starts, so it is a number to align by and
	not a length to add, and one variant cannot be both. Every member after
	it lost its accessor while `validate` went on calling them (26.889).
	"""
	pads = [arm for arm in variant.arms if isinstance(arm.member, ast.Pad)]
	if cursor.is_exact or not pads:
		return
	shut = {_arm_name(arm) for arm in pads}
	for name, size in sizes.items():
		if name in shut or size == 0:
			continue
		raise error(
			f"arm `{name}` holds bytes beside an arm that pads",
			pads[0].span,
			label = "this pad's length depends on where the variant starts",
			notes = ["a pad at a run-time offset aligns the offset and bytes "
			         "add to it, and one variant cannot do both",
			         "put `[align = n]` on the arm that wants it, or a "
			         "variant of pads on the same discriminant in front of "
			         "this one (26.889)"],
		)


def _pad_name(layout: StructLayout, prefix: str) -> str:
	"""`<pad>`, and `<pad2>` for the next one in the same scope.

	Two were one path, so `resolved.find` answered for the first and C
	emitted `situ_p_pad_offset` twice and did not compile. A format that pads
	after each of two opaques has this: all of XDR.
	"""
	taken = sum(held.name.startswith("<pad")
	            and held.path.rpartition(".")[0] == prefix
	            for held in layout.placements)
	return f"<pad{taken + 1}>" if taken else "<pad>"


def _never_negative(size: ast.Expr) -> list[str]:
	"""How a length that subtracts is written so that it cannot go below zero:
	the pair every example settles on, the size and the rule that says which
	messages it was about."""
	if not isinstance(size, ast.Binary) or size.op != "-":
		return ["`[min = N]` on the fields it reads raises what it can be"]
	whole, less = (unparse.expr_shown(one) for one in (size.left, size.right))
	notes = [f"write it `[max({whole}, {less}) - {less}]`, and refuse the "
	         f"message where `{whole} < {less}` in a `when`"]
	if isinstance(size.left, ast.NameRef) \
			and isinstance(size.right, ast.IntLiteral):
		notes.append(f"or `[min = {less}]` on `{whole}`, where it never is")
	return notes


def _located_source(member: ast.Field | ast.Reserved) -> str | None:
	from situc.unparse import expr_to_source

	located = getattr(member, "located", None)
	# Explicit, for every compiler's precedence: `at (a + b) | 4` printed
	# minimally was refused by C's and C++'s `-Wparentheses` (26.1369).
	return None if located is None else expr_to_source(located, explicit=True)


def _located_tree(member: ast.Field | ast.Reserved) -> ast.Expr | None:
	located = getattr(member, "located", None)
	return None if located is None else located


def transform_covers(placements: Iterable[Placement],
		region: Placement) -> list[Placement]:
	"""The placements a `coded` region's transform runs over (14.1a).

	The region itself, plus the members its `covers` clause names,
	scoped to the region's own struct. `coded_covers` holds BARE names
	and a list of placements carries nested structs' members under
	dotted paths, so an unscoped search binds `covers(flags)` to
	`sub.flags` while `wellformed` validated the clause against the
	top-level namespace -- and the two then disagree about which bytes
	the transform ran over.

	**Here because the question was being asked twice.** `traverse`
	tested the local name for a dot and `resolve` tested the owner, and
	the language makes those equivalent: a `covers` clause resolves
	against the top level, so a region nested deeper cannot name a
	sibling at all -- `wellformed` answers "covers unknown span". So
	this consolidation fixes nothing and is worth doing anyway, because
	two spellings of one rule is how this family has produced fourteen
	faults, and the pair that agreed today is the pair nobody was
	watching (26.532).

	It also de-duplicates, where the older spelling appended the region
	to a list that could already contain it.
	"""
	mine = region.path.rpartition(".")[0]
	return [held for held in placements
	        if held is region
	        or (held.name in region.coded_covers
	            and held.path.rpartition(".")[0] == mine)]


def regions_covered_by(placements: Iterable[Placement],
		tag: Placement) -> list[Placement]:
	"""The regions one tag authenticates, among `placements`.

	`tag_covers` holds BARE region names, so a name is an answer only
	together with the struct it was declared in -- and a list of
	placements carries nested structs' regions under dotted paths. A
	struct declaring its own `authenticated body` while holding a member
	whose type declares one has two placements called `body`, and a
	match on the name alone takes both.

	Here rather than in each caller because there are three, in three
	modules, and this family's whole shape is one rule landing in one
	place and not its neighbour (26.519 through 26.529). The callers
	hold different things -- `traverse` a `ResolvedStruct`'s entries and
	`resolve` a `StructLayout`'s placements -- so the argument is the
	placements and each caller passes what it has.
	"""
	mine = tag.path.rpartition(".")[0]
	return [held for held in placements
	        if held.name in tag.tag_covers
	        and held.kind in ("authenticated", "sealed")
	        and held.path.rpartition(".")[0] == mine]


def _expression_tree(size: ast.Expr | None) -> ast.Expr | None:
	"""The same expression `_expression_source` renders, untouched.

	Gated identically, so `size_ast` is present exactly when `size_expr` is:
	a bare path and a bare constant are already carried elsewhere, and a
	second copy of either is a second thing to be wrong.
	"""
	if size is None:
		return None
	if isinstance(size, ast.Remaining) or _path_of(size) is not None:
		return None
	return size if paths_in(size) or is_tally(size) else None


def _size_tree(member: ast.Field | ast.Reserved) -> ast.Expr | None:
	array = getattr(member, "array", None)
	return None if array is None else _expression_tree(array.size)


def _repeat_tree(member: ast.Field | ast.Reserved) -> ast.Expr | None:
	repeat = getattr(member, "repeat", None)
	return None if repeat is None else repeat.predicate


def _adds(member: ast.Field | ast.Reserved) -> ast.Expr | None:
	"""What each element adds, of a run that ends at a sum (26.1979)."""
	held = getattr(member, "tally", None)
	return held.each if held is not None else None


def _repeat_or_end(member: ast.Field | ast.Reserved) -> bool:
	"""Whether a `while` run says the frame may end it (26.927)."""
	repeat = getattr(member, "repeat", None)
	return repeat is not None and repeat.or_end


def _repeat_source(member: ast.Field | ast.Reserved,
		explicit: bool = True) -> str | None:
	from situc.unparse import expr_to_source

	repeat = getattr(member, "repeat", None)
	# `explicit=True` for `_expression_source`'s reason: a `while` predicate
	# is the one place a *comparison* reaches a host compiler as text, and
	# comparisons are exactly where Python and Rust disagree with situ.
	return (None if repeat is None
	        else expr_to_source(repeat.predicate, explicit=explicit))


def _delimiter_byte(member: ast.Field | ast.Reserved, name: str) -> int | None:
	"""The one byte `[quoted = '"']` or `[escape = '\\']` names.

	One byte, not a string: quoting is a state toggle and escaping applies to
	the byte after, and neither generalises to a sequence without becoming a
	grammar. A schema that needs more than this needs a parser, which is the
	line doc/decision/0020-delimited-data.md draws.
	"""
	if member.until is None:
		return None

	for attr in member.attrs:
		if attr.name != name or attr.value is None:
			continue
		if not isinstance(attr.value, ast.StringLiteral):
			raise error(
				f"`{name}` takes a one-byte string",
				attr.span,
				label = "expected a string literal",
				notes = [f'`[{name} = "\\\\"]`, the byte that makes a delimiter '
				         "inert"],
			)
		raw = attr.value.value.encode("latin-1")
		if len(raw) != 1:
			raise error(
				f"`{name}` takes exactly one byte, not {len(raw)}",
				attr.span,
				label = f"{len(raw)} bytes",
				notes = ["quoting is a state toggle and escaping applies to the "
				         "byte after it; neither generalises to a sequence "
				         "without becoming a grammar"],
			)
		return raw[0]
	return None


def _after_its_struct(member: str, tag: str, index: int, position: int) -> bool:
	"""Whether `member` lies after the struct that declares the `covers(after)`
	tag at `tag` (26.1117): placed after it, and not inside that struct.
	A tag declared directly in this layout's struct has nothing after its
	struct here; one in a nested header has the members its parent places
	behind the header."""
	owner = tag.rpartition(".")[0]
	return index > position and not (member + ".").startswith(owner + ".")


def _check_length_decided(variant: ast.Variant, sizes: dict[str, int | None],
		cases: list[Arm], last_in_frame: bool) -> None:
	"""`switch (remaining)`: the frame's length decides the shape (26.1125).

	Each `case N` arm is read when N bytes remain, so it has to be exactly
	N bytes -- otherwise it is never read as itself -- and the variant has
	to end the frame, or what follows it would count. A default arm the
	size of some case would be read as that case, so it cannot be one.
	"""
	if not last_in_frame:
		raise error(
			f"variant `{variant.name}` switches on `remaining` and is not the "
			f"frame's last member",
			variant.span,
			label = "something follows it",
			notes = ["`remaining` here is the bytes from the variant to the "
			         "frame's end, so a member after it would be counted as "
			         "the arm's"],
		)
	taken: set[int] = set()
	for arm in cases:
		if arm.value is None:
			continue
		if arm.member is None:
			# `error`, or `opaque`, which is whatever is left.
			taken.add(arm.value)
			continue
		name = (arm.member or "").rsplit(".", 1)[-1]
		bits = sizes.get(name)
		if bits is None or bits != arm.value * BITS_PER_BYTE:
			said = ("has no fixed size" if bits is None
			        else f"is {bits // BITS_PER_BYTE} bytes")
			raise error(
				f"arm `{name}` of `{variant.name}` is read when "
				f"{arm.value} bytes remain, and {said}",
				variant.span,
				label = "never read as itself",
				notes = ["with `switch (remaining)`, a `case N` arm is the "
				         "shape N bytes take, so it is exactly N bytes"],
			)
		taken.add(arm.value)
	for arm in cases:
		if arm.value is not None:
			continue
		name = (arm.member or "").rsplit(".", 1)[-1]
		bits = sizes.get(name)
		if bits is not None and bits // BITS_PER_BYTE in taken:
			raise error(
				f"default arm `{name}` of `{variant.name}` is "
				f"{bits // BITS_PER_BYTE} bytes, which a `case` claims",
				variant.span,
				label = "read as that case instead",
				notes = ["a default arm of a length-decided variant takes "
				         "the lengths no `case` names"],
			)

