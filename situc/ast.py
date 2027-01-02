"""AST node definitions.

The AST is the single source of truth (project.md section 25): it is built once
from the source text and every later pass reads it. Nodes carry spans because
every diagnostic has to point at source.

Nodes hold what the author wrote, not what it means. Resolution of type names,
evaluation of expressions and computation of layout all happen in later passes
against this tree, never by re-parsing.
"""

from __future__ import annotations

import operator

from collections.abc import Collection, Mapping
from dataclasses import dataclass, field, fields, is_dataclass, replace
from enum import Enum
from typing import Any, TypeVar

from situc.diagnostics import Span
from situc.types import ScalarType


class Node:
	"""Base for every node. Subclasses are dataclasses carrying a `span`."""

	span: Span


# ---------------------------------------------------------------------------
# Expressions (project.md section 10)
#
# Parsed here, evaluated in phase 2 (constants and pins) and phase 5 (interval
# arithmetic over field references).
# ---------------------------------------------------------------------------


class Expr(Node):
	pass


#: The radix of `number u32 n[size]`, an integer whose digits are its bytes
#: (26.1983). A member's own is this where the high byte is first and
#: `BYTES_LOW` where the low one is.
BYTES     = 256
BYTES_LOW = 257


@dataclass(frozen=True)
class IntLiteral(Expr):
	span: Span
	value: int
	text: str


@dataclass(frozen=True)
class OnlyOne(IntLiteral):
	"""The index of what a variant holds, which is a run of the one arm that
	is chosen: nobody writes it, `opt.len` being the read (26.1896)."""


@dataclass(frozen=True)
class StringLiteral(Expr):
	span: Span
	value: str


@dataclass(frozen=True)
class CharLiteral(Expr):
	"""`','`: one character, whose bytes an encoding decides.

	Kept apart from `IntLiteral` all the way to evaluation, and that is the
	point rather than an implementation detail. `0x2C` is a number and means
	that number; `','` is a character and means whatever the schema's
	`encoding` says -- which for a structural byte is the same number in
	ASCII, UTF-8 and every ISO-8859 part, and is a different number in
	UTF-16. Writing the number asserts an agreement nobody checked; writing
	the character asks the compiler to check it.
	"""

	span: Span
	value: str
	#: What the schema's declared encodings agree it is worth,
	#: resolved where it was written. Carried on the node rather
	#: than looked up later, because every consumer wants the
	#: NUMBER and only two want the character: the unparser, which
	#: prints the schema back, and a diagnostic. Resolving it once
	#: also puts the refusal at the literal, which is where a
	#: reader can see which encodings disagreed.
	code: int = 0


@dataclass(frozen=True)
class NameRef(Expr):
	"""A bare identifier."""

	span: Span
	name: str


@dataclass(frozen=True)
class Access(Expr):
	"""A dotted step: `hdr.length`, `MsgType.hello`, `recs[].value`.

	A path is a chain of these rather than a list of names, because an index can
	appear in the middle of one: `Message.recs[].value` is a capability path the
	requirement predicates of section 16 have to name.
	"""

	span: Span
	base: Expr
	name: str


@dataclass(frozen=True)
class Remaining(Expr):
	"""`remaining`: to the end of the enclosing frame."""

	span: Span


def names_in(node: object) -> set[str]:
	"""Every bare name written anywhere under `node`, `remaining` among them:
	a keyword, so no member is called that."""
	if isinstance(node, NameRef):
		return {node.name}
	if isinstance(node, Remaining):
		return {"remaining"}
	if isinstance(node, tuple):
		return set().union(*(names_in(one) for one in node)) if node else set()
	if is_dataclass(node) and not isinstance(node, type):
		found: set[str] = set()
		for part in fields(node):
			held = getattr(node, part.name)
			if isinstance(held, (Node, tuple)):
				found |= names_in(held)
		return found
	return set()


@dataclass(frozen=True)
class Call(Expr):
	"""`size(X)`, `offset(X)`, `align_up(x, n)`, and the capability predicates.

	The expression language has no user-defined functions (section 10); this is
	the fixed builtin set, and which names are legal is decided by the pass that
	evaluates the call, not here.
	"""

	span: Span
	name: str
	args: tuple[Expr, ...]


@dataclass(frozen=True)
class Lookup(Call):
	"""One number of a table (26.2038): a `LOOKUP`, and what its schema calls
	the table, for showing it. What is computed is said by the arguments."""

	table: str = ""


@dataclass(frozen=True)
class Quantified(Expr):
	"""`any(r in s.rules: r.right == none)` -- a rule over a run's elements.

	`kind` is `any`, `all`, `count` or `unique`; `var` names each element
	in `body`, and only there. `unique` holds when no two elements share
	the value of `body`, its key. `after(c in s.chunks: p, q)` is whether an
	element `p` holds of comes after one `q` holds of, and a third predicate
	is what that one comes after in turn (26.1569).
	`all(a, b in s.run: pred)` asks each element `b` beside the one before
	it, `a`, and `sum(r in s.run: r.n)` adds them up (26.1571). A `when`
	alone may hold one: the run's own elements bound the iteration, as they bound `sum`
	(section 10).
	"""

	span: Span
	kind: str
	var: str
	run: Expr
	body: Expr
	#: `after`'s predicates, joined in `body` by `&&` so that whatever reads a
	#: body's names or its arithmetic reads them all; `stages` takes them apart.
	parts: int = 1
	#: What `body` calls the element before the one in hand, "" where it
	#: names none.
	prior: str = ""


#: The rules over a run's elements a `when` may state.
QUANTIFIERS = ("any", "all", "count", "unique", "after", "sum")

#: Those that may ask an element beside the one before it.
OF_PAIRS = ("any", "all", "count")

#: The most predicates an `after` chains.
AFTER_MOST = 8


def stages(body: Expr, parts: int) -> list[Expr]:
	"""An `after`'s predicates as written: the last element's first, then
	what each comes after."""
	found: list[Expr] = []
	for _ in range(parts - 1):
		assert isinstance(body, Binary) and body.op == "&&"
		found.insert(0, body.right)
		body = body.left
	return [body, *found]


@dataclass(frozen=True)
class Unary(Expr):
	span: Span
	op: str
	operand: Expr


@dataclass(frozen=True)
class Binary(Expr):
	span: Span
	op: str
	left: Expr
	right: Expr


@dataclass(frozen=True)
class Index(Expr):
	"""`recs[]` or `recs[3]`: an element reference inside a capability path."""

	span: Span
	base: Expr
	index: Expr | None


#: The call one element of a run is, in what sizes or places a member: the
#: run, the index, and where the run is of structs the path below its element.
#: A call because every pass goes through a call's arguments, so the run and
#: what the index reads are seen wherever a size's fields are; not a name
#: anybody can write (26.1895).
ELEMENT = "[]"


#: What a `const` of several numbers is, `{ 0, 32, 40 }` (26.2038): a call, as
#: every pass goes through one's arguments. Not a name anybody can write.
TABLE = "{}"

#: And one of those numbers, `kbps[i]`: the index and then all of them, zero
#: where there is no such one. Nobody writes it so.
LOOKUP = "lookup"


#: `index` in what a run hands its elements: which of them, from 0, as a call
#: of nothing, so that its text is read again as what it is and by no pass as
#: a field (26.1897). Nobody writes it so.
EACH = "index"

#: And that text.
EACH_TEXT = "index()"


def with_each(expr: Expr) -> Expr:
	"""`expr`, an argument, with each bare `index` in it as `EACH`."""
	if isinstance(expr, NameRef) and expr.name == EACH:
		return Call(expr.span, EACH, ())
	if isinstance(expr, Binary):
		return replace(expr, left=with_each(expr.left),
		               right=with_each(expr.right))
	if isinstance(expr, Unary):
		return replace(expr, operand=with_each(expr.operand))
	if isinstance(expr, Call):
		return replace(expr, args=tuple(with_each(one) for one in expr.args))
	return expr


def element_parts(call: Call) -> tuple[Expr, Expr, str]:
	"""An `ELEMENT` call's run, its index, and its path, "" for a number."""
	path = call.args[2] if len(call.args) == 3 else None
	return call.args[0], call.args[1], \
		path.value if isinstance(path, StringLiteral) else ""


def with_elements(expr: Expr, arms: Mapping[str, Collection[str]] = {},
		) -> Expr:
	"""`expr`, a size, a place or an argument, with each `run[k]` and
	`run[k].path` as its `ELEMENT` call (26.1895), and each `variant.member`
	too, `arms` being the variants declared so far and what their arms are
	called (26.1896)."""
	if isinstance(expr, (Access, Index)):
		path: list[str] = []
		held: Expr = expr
		while isinstance(held, Access):
			path.insert(0, held.name)
			held = held.base
		if isinstance(held, NameRef) and path \
				and path[0] in arms.get(held.name, ()):
			return Call(expr.span, ELEMENT, (
				held, OnlyOne(expr.span, 0, "0"),
				StringLiteral(expr.span, ".".join(path))))
		if not isinstance(held, Index) or held.index is None:
			return expr
		args: tuple[Expr, ...] = (with_elements(held.base, arms),
		                          with_elements(held.index, arms))
		if path:
			args += (StringLiteral(expr.span, ".".join(path)),)
		return Call(expr.span, ELEMENT, args)
	if isinstance(expr, Binary):
		return replace(expr, left=with_elements(expr.left, arms),
		               right=with_elements(expr.right, arms))
	if isinstance(expr, Unary):
		return replace(expr, operand=with_elements(expr.operand, arms))
	if isinstance(expr, Call):
		return replace(expr, args=tuple(with_elements(one, arms)
		                                for one in expr.args))
	return expr


# ---------------------------------------------------------------------------
# Shared pieces
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Attr(Node):
	"""One entry of an attribute list: a bare flag or `key = value`."""

	span: Span
	name: str
	value: Expr | None = None
	# Verbatim source of a value the parser retains but does not interpret --
	# a `{ ... }` map of known tags, a `switch (...)` over wire types. Keeping
	# the text is what lets the AST stay a faithful record of the schema even
	# where a later phase owns the meaning.
	raw: str | None    = None


@dataclass(frozen=True)
class ArraySpec(Node):
	"""`[N]`, `[expr]`, `[remaining]` or `[]`.

	An absent `size` is the empty form `[]`, legal only where a count comes from
	elsewhere (an `indexed` region, phase 6).
	"""

	span: Span
	size: Expr | None
	#: `u8 content[remaining] max 470` -- the largest this run may be, where
	#: its length comes from the frame and the schema knows a smaller bound
	#: than "as far as the buffer goes" (0059).
	#:
	#: The same word in the same position as `until D max N`, and for the
	#: same meaning. NOT the `[max]` attribute, which is a claim about a
	#: VALUE that `validate` compares -- an array has no single value, which
	#: is why 14.5 refuses it there and why this is syntax instead.
	#:
	#: Only where the size is `remaining`: a counted run is bounded by its
	#: count and a delimited one by `until D max N`, so a cap anywhere else
	#: would be a second spelling of something already said.
	cap: Expr | None = None


@dataclass(frozen=True)
class Until(Node):
	"""`until "\\r\\n"` or `before ','` -- where a delimited member stops
	(section 8.6.1).

	One node for both, because they differ in one bit and in nothing else:
	the scan is the same search and the span is the only thing that moves.
	Named `Until` for the keyword that came first.

	The delimiter is bytes rather than text: a schema may frame on `0x00` as
	readily as on CRLF, and the lexer's string literal already carries either.

	**Several of them, because a scalar in a text format usually ends at
	whichever of a set comes first.** A JSON number ends at `,`, `]`, `}` or
	a space; a shell word at a space, a tab or a newline. One delimiter could
	not say that, so such a field could not be described at all -- the schema
	either refused it or measured it wrongly. `until "," | "]" | "}"` is the
	same alternation `[must_eq]` and `encoding` take.

	Where two alternatives match at the same offset the LONGER one wins, so
	`until "\\r" | "\\r\\n"` ends the member after the newline rather than
	before it. Stated because the two are not interchangeable: the span
	includes the delimiter, so which one matched decides where the next
	member starts.

	`quoted` and `escape` are how a protocol says the delimiter may appear
	inside the content after all. Without one of them the content simply may
	not contain the delimiter, which is not a restriction situ invented --
	content that did would be unrepresentable, since writing it back would
	produce different framing. See doc/decision/0020-delimited-data.md.

	`cap` bounds the scan. A delimiter that is not there makes an unbounded
	read on a buffer whose end is the only thing stopping it, and an embedded
	caller usually wants the smaller promise.
	"""

	span: Span
	delimiters: tuple[bytes, ...]
	quoted: int | None	= None
	escape: int | None	= None
	cap: Expr | None	= None
	#: Whether the delimiter belongs to the member -- `until` against
	#: `before`.
	#:
	#: A TERMINATOR ends what precedes it and is part of it: a CRLF belongs
	#: to the line it ends, which is why a delimited member's span has
	#: always included it. A SEPARATOR stands between two things and belongs
	#: to neither: the comma in `{"a":1,"b":2}` is not part of the `1`, and
	#: a member that swallowed it would leave the byte after it as the next
	#: member's first.
	#:
	#: One word could not say both, and every text format has both. The scan
	#: is identical and only the span differs, which is why this is a flag
	#: on the delimiter rather than a second construct.
	consumed: bool		= True
	#: `until "\n" | end`: the frame's end may stand for the delimiter, so
	#: `validate` does not ask for one (26.895). A text format's last line
	#: is the case: nothing obliges it to end in a newline.
	or_end: bool		= False
	#: Each delimiter as the schema wrote it, `'a'` or `"ab"` including the
	#: quotes. The bytes are what everything computes with; this is what the
	#: unparser prints, so a schema written with characters comes back with
	#: characters. `IntLiteral.text` is the same idea and for the same
	#: reason: a spelling that means the identical thing is still the
	#: author's, and `dump-ast` printing something they did not write is a
	#: round trip that has lost information nobody can get back.
	shown: tuple[str, ...]	= ()

	@property
	def delimiter(self) -> bytes:
		"""The first alternative.

		Kept for the readers that genuinely want one -- a diagnostic's
		example, the minimum-size floor -- and deliberately NOT used by
		anything that scans: a scan over the first of three alternatives is
		wrong in a way nothing downstream would notice, which is why
		`delimiters` is the field and this is a property with a docstring
		saying so.
		"""
		return self.delimiters[0]

	@property
	def is_relaxed(self) -> bool:
		"""Whether the delimiter may occur in the content.

		When it may, two byte sequences can encode one value and the field is
		NonCanonical. When it may not, the exclusion is enforced and the round
		trip is total.
		"""
		return self.quoted is not None or self.escape is not None


@dataclass(frozen=True)
class Skip(Node):
	"""`skip` -- a run of bytes that may precede a member and belongs to it.

	Whitespace between tokens is what every text format has and no layout
	construct could say. `until` and `before` describe where a member
	*ends*; this describes where one *begins*, which is a different fact and
	needed a different word.

	The bytes are the member's. A schema's members partition their struct
	exactly, so the run cannot belong to nobody -- and it cannot belong to
	what came before, because the member before it is finished. What it
	costs is the member's offset: reaching it means reading the run, which
	is a scan, so the member and everything after it drop to `Scanned`.

	One BYTE per alternative rather than a string, which is the difference
	from `Until`. A skip is a membership test repeated -- "while the next
	byte is one of these" -- and a two-byte alternative would be a repeated
	match of a sequence, which is a construct situ does not have. A
	character whose encoding gives it more than one byte is refused with the
	encoding named.
	"""

	span: Span
	#: The byte values, in the order the schema wrote them.
	values: tuple[int, ...]
	#: What the author wrote, for the unparser: `'\t'` including the quotes.
	shown: tuple[str, ...]	= ()
	#: True where the schema wrote a bare `skip` and meant the file's
	#: `whitespace` set. Kept so the unparser prints the word rather than
	#: the expansion -- the same reason `Until.shown` exists.
	declared: bool		= False


@dataclass(frozen=True)
class While(Node):
	"""`while (separator == 0x2D)` -- a run that ends after an element that
	fails a predicate (section 8.6.6), or at the frame's end as well where
	`| end` says the frame may end it (26.927).

	Different from `until` in the quantifier, which is the whole of it.
	`until` asks about the position *before* each element: is the terminator
	standing where an element would start. `while` asks about the element
	just read. Two real protocols wanted the second and neither could be
	written with the first: SMTP's multiline reply ends after the line whose
	separator is a space, and an IPv6 extension chain ends after the header
	whose `next_header` names an upper-layer protocol.

	The predicate reads the element's own fields, and nothing else. It cannot
	see the enclosing struct, because the enclosing struct's later members are
	placed *after* this run and asking about them would be circular.

	A `while` run is never empty: the first element is parsed before the
	predicate is evaluated. Whether the run is there at all is a different
	question, and a `variant` is what asks it.
	"""

	span: Span
	predicate: Expr
	cap: Expr | None = None
	or_end: bool = False


@dataclass(frozen=True)
class Tally(Node):
	"""`until sum(slots) == count - 1` -- a run ending where what its elements
	add up to reaches a number (26.1979).

	`each` reads the element's own fields, as a `while` does. The number is the
	enclosing struct's, and is the run's size: `situ_tally_x(number)`. Asked
	before each element, as `until` is, so a run may be empty. `exact` is `==`:
	the last element may not go past the number, where `>=` lets it.
	"""

	span: Span
	each: Expr
	exact: bool = True


@dataclass(frozen=True)
class TypeRef(Node):
	"""A scalar type or a named user type.

	`scalar` is set when the name resolved in the scalar table; otherwise this
	is a reference to a struct or enum declared elsewhere, resolved in a later
	pass.
	"""

	span: Span
	name: str
	scalar: ScalarType | None = None

	@property
	def is_scalar(self) -> bool:
		return self.scalar is not None


# ---------------------------------------------------------------------------
# Struct members
# ---------------------------------------------------------------------------


class Member(Node):
	pass


@dataclass(frozen=True)
class Field(Member):
	span: Span
	name: str
	type_ref: TypeRef
	array: ArraySpec | None		= None
	pin: Expr | None		= None
	attrs: tuple[Attr, ...]		= ()
	until: Until | None		= None
	#: `T x[] while (cond)` -- a run ending after the element that fails it.
	repeat: While | None		= None
	#: `T x[] until sum(E) == N` -- what each element adds (26.1979).
	tally: Tally | None		= None
	#: `decimal u32 n until ":"` -- the value is written as digits rather than
	#: stored as bits. 10 or 16; None for an ordinary scalar. The scalar type
	#: gives the value's domain, not its width in the buffer, because a text
	#: number's width in the buffer depends on the number (section 8.6.2).
	radix: int | None		= None
	#: `scaled i64 v until ","` -- a decimal number that may carry a point
	#: and an exponent, read as an exact pair rather than as a float (0056).
	#:
	#: Set WITH `radix = 10` rather than instead of it, because a scaled
	#: number is a text number in every respect but its value: the
	#: delimiter, the span accessors and where `[minimal]` may sit are all
	#: the integer form's, and only the parse and the range differ. A
	#: separate flag is what lets each of those be a deliberate decision
	#: instead of an inherited one.
	scaled: bool			= False
	#: `peek u8 kind;` -- the member is read at the cursor and contributes
	#: nothing to the enclosing struct's extent, so the member after it
	#: begins where it began (0057).
	#:
	#: `before` for dispatch: a delimiter may belong to the member it ends
	#: or to neither side, and a discriminant has that problem one
	#: construct along -- it is read to choose, and the bytes belong to the
	#: arm.
	peek: bool			= False
	#: `peek u8 count at end;` -- the same read, measured from the frame's
	#: end: how many bytes after the member the frame runs on. RTP's padding
	#: count and ESP's trailer are read there before what they size (26.905).
	from_end: Expr | None		= None
	#: `parameter u8 block_size;` -- an argument the CALLER supplies, not a
	#: member of the message at all (0050). Zero bytes wide, no offset, and
	#: read by every expression that reads a field: a size, an `at`, a
	#: `[since]`, a `require`, an `invariant`. That reuse is the point of
	#: spelling it as a member rather than inventing a second expression
	#: world -- none of those has to learn that this one costs no bytes.
	#:
	#: `[stream]` says the argument is fixed for a stream rather than
	#: varying per message, which is what lets it reach an expression that
	#: MOVES a member: a dissector can carry a per-stream fact as a
	#: preference and cannot carry a per-message one at all.
	parameter: bool			= False
	#: `u8 pixels[n] at hdr.pixel_offset` -- the member sits where a field
	#: says, measured from the start of the message rather than from the
	#: member before it. Distinct from `pin`, which asserts the offset the
	#: solver computed and never places anything.
	#:
	#: Such a member is a *reference* rather than a member in the ordinary
	#: sense: it contributes nothing to the enclosing struct's extent, and
	#: nothing is placed after it.
	located: Expr | None		= None
	#: `at ifd_offset from tiff_header`: counted from where that struct
	#: begins rather than from the message (26.1600). The member's own struct
	#: for now; one it is carried in is not yet a place.
	located_from: str | None	= None
	#: Set by `holders` where it rewrote `at E from a`, `a` a struct this one
	#: is carried in, to `at a_start + E`: `a` (26.1601). Rust reads it, the
	#: start it is handed being an address there. And on the parameter that
	#: carries that start, which Rust's builder counts from its own (26.1926).
	located_handed: str | None	= None
	#: `u8 kind skip;` -- a run of bytes that precedes this member and
	#: belongs to it. Before `until` in the declaration because it says
	#: where the member *begins*, and the two are read in the order the
	#: bytes are.
	skip: Skip | None		= None
	#: `entry(block = hdr.block) files[n];` -- the arguments a parent hands
	#: a struct that takes `parameter`s (0068). Named, every parameter
	#: once, each an expression in the PARENT's scope at this member. Empty
	#: for every member whose type takes none, which is nearly all of them.
	arguments: tuple[Attr, ...]	= ()

	@property
	def material(self) -> bool:
		"""`parameter u8 iv[12];` -- bytes the caller holds (26.887).

		Named for a codec and read by no expression, so it has no value, no
		placement and no argument on any view: the caller hands it to their
		own primitive, which is where a `nonce =` has always gone.
		"""
		return self.parameter and self.array is not None

	@property
	def argument(self) -> bool:
		"""A `parameter` every view carries: one value expressions read."""
		return self.parameter and self.array is None


@dataclass(frozen=True)
class Reserved(Member):
	"""`reserved u3 [must_be_zero];` -- a first-class declaration, not an
	annotation on an unnamed field (section 8.8)."""

	span: Span
	type_ref: TypeRef
	array: ArraySpec | None		= None
	attrs: tuple[Attr, ...]		= ()
	until: Until | None		= None
	#: `preamble u8[4] = "WOZ2";` -- the bytes this run is pinned to (0052).
	#: A preamble is a reserved run whose content is stated rather than
	#: governed by a policy, so it shares every other property: anonymous,
	#: therefore no accessor, and checked on validate.
	#:
	#: `None` is an ordinary `reserved`. The two are one node because the
	#: only thing that differs is what the bytes must be, and a separate
	#: node would have duplicated placement, layout and every backend's
	#: no-accessor rule to say so.
	pinned: bytes | None		= None
	#: `pad_random(min, max) u8[remaining];` -- the inclusive byte bounds a
	#: length-hiding pad must fall within (14.7, decision 0045).
	#:
	#: A third spelling on this node for `pinned`'s reason, and it is the
	#: same reason: a pad is a reserved run, anonymous and therefore without
	#: an accessor, checked on validate. What it adds is BOUNDS, which
	#: nothing else expresses -- `[max = N]` is refused on an array because
	#: an array has no single value to bound, and there is no minimum at
	#: all. Without them a peer can claim a megabyte of padding inside a
	#: frame and a reader has no ceiling to check it against.
	#:
	#: The content policy is not here: it is whatever the attributes say,
	#: `must_be_zero` or nothing. 0045 refused a `random` policy outright --
	#: a pad of random bytes and a pad of any other bytes are the same
	#: bytes, so declaring it would state what no reader can test.
	bounds: tuple[int, int] | None	= None


@dataclass(frozen=True)
class Pad(Member):
	"""`pad_to(4);` -- explicit padding to the next multiple of n bytes,
	measured from the struct that holds it (section 8.4, decision 0043).

	Its size is the solver's, not the schema's: `align_up(offset, n) - offset`,
	a constant where the offset is static and a computed length where it is
	not. Padding is `must_be_zero` unless `[preserve]`, because a sender that
	varies it varies bytes the format calls fixed (8.8)."""

	span: Span
	to: int
	attrs: tuple[Attr, ...]		= ()


@dataclass(frozen=True)
class CaseRange(Node):
	"""One of the values of a `case`: `lo`, or `lo .. hi` with both in it."""

	span: Span
	lo: Expr
	hi: Expr | None = None


@dataclass(frozen=True)
class VariantArm(Node):
	"""One `case` of a variant, or its `default`.

	`member` is None for `default: error;`, which rejects an unknown
	discriminant rather than accepting it -- the default default, and
	deliberately so (section 14.5).
	"""

	span: Span
	value: Expr | None		# None for the default arm
	member: Member | None
	is_error: bool			= False
	is_opaque: bool			= False
	#: What the schema says there, in a variant of which some `case` has
	#: several values: `value` is then the arm's number, from 1 (26.2029).
	stands: tuple[CaseRange, ...]	= ()

	@property
	def is_default(self) -> bool:
		return self.value is None


@dataclass(frozen=True)
class Variant(Member):
	"""A discriminated union selected by an already-parsed field (section 9.6).

	The discriminant must be parsed strictly before the variant in layout
	order; a forward reference is an error. Unless every arm is the same size,
	the variant makes everything after it dynamic -- which the advisor points
	out, along with the padding cost of equalizing them.
	"""

	span: Span
	name: str
	discriminant: Expr
	arms: tuple[VariantArm, ...]
	attrs: tuple[Attr, ...]	= ()
	#: `variant body[length] switch (...)`: the bytes the variant occupies,
	#: whichever arm is selected -- MQTT's remaining length (26.1040).
	#: None where the selected arm's own extent is the variant's.
	size: Expr | None = None
	#: Not one the author wrote: `versions.carry` put a `[since]` member
	#: that is no single scalar in it (26.1792).
	carried: bool = False
	#: The `let` that `discriminant` was written as, whose definition stands
	#: there now: what a reader is told the arms are chosen by (26.1984).
	named: str | None = None
	#: What the schema switches on, where a `case` has several values:
	#: `discriminant` is then the number of the arm that has it (26.2029).
	written: Expr | None = None

	def members_of(self) -> list[Member]:
		"""The members the arms declare, skipping the policy-only arms."""
		return [arm.member for arm in self.arms if arm.member is not None]

	@property
	def default_arm(self) -> VariantArm | None:
		for arm in self.arms:
			if arm.is_default:
				return arm
		return None


@dataclass(frozen=True)
class Opaque(Member):
	"""A region with a size but no interior schema (section 9.4).

	Deliberately collapses structural capability in exchange for flexibility:
	treat-as-bytes, whole-region replace if same size, no interior access. An
	opaque region can later gain structure via a stage transition, which is how
	sealed payloads work.
	"""

	span: Span
	name: str
	size: Expr
	attrs: tuple[Attr, ...] = ()


class IndexBase(Enum):
	"""What an offset in the table is measured from (decision 0024).

	`REGION` is the default and the safe one: an offset that cannot mean
	anything outside the region is one the region's own extent bounds. The
	other two can name bytes anywhere in the message, so they are declared.
	"""

	#: From the start of the indexed region -- the table's own first byte.
	REGION  = "region"
	#: From the start of the message, which is what `at expr` means (9.8).
	MESSAGE = "message"
	#: From the start of a member declared before the region.
	MEMBER  = "member"


@dataclass(frozen=True)
class Indexed(Member):
	"""An offset table followed by elements, FlatBuffers style (section 9.3).

	Buys O(1) random access through one indirection, and elements that need not
	be fixed size. Insertion is not supported: the offsets would shift.
	"""

	span: Span
	name: str
	args: tuple[Attr, ...]
	members: tuple[Member, ...]
	#: What the offsets are measured from. `base` names it; absent means the
	#: region itself, which is the only choice that cannot reach outside it.
	base: IndexBase		= IndexBase.REGION
	#: The member `base` names, for `IndexBase.MEMBER` and nothing else.
	base_member: str | None	= None

	def argument(self, name: str) -> Expr | None:
		for arg in self.args:
			if arg.name == name:
				return arg.value
		return None


class UnknownPolicy(Enum):
	ERROR    = "error"
	SKIP     = "skip"
	PRESERVE = "preserve"


class DuplicatePolicy(Enum):
	ERROR   = "error"
	ALLOWED = "allowed"


# ---------------------------------------------------------------------------
# The item grammar of a `tlv` region (section 9.5)
#
# A tlv region says how to find its items: how to decode a raw tag into named
# parts, and how each part decides where the value ends. That is a grammar, and
# for a long time it was kept as the verbatim source text of three arguments,
# "interpreted by the pass that needs them" -- a pass nobody wrote. What read
# it instead was a hand-written walk in the C runtime with protobuf's `tag >> 3`
# and its four wire types baked in, which is a second description of the format
# the schema already describes. These nodes are the first description.
# ---------------------------------------------------------------------------


class ValueRule(Node):
	"""How one item's value extent is found, once its wire type is known."""


@dataclass(frozen=True)
class SelfDelimiting(ValueRule):
	"""`self_delimiting`: the value carries its own extent.

	Legal only for a type that does -- a varint, a nul-terminated run. Section
	9.5 says so and `wellformed` holds it to that, because a fixed-width type
	declared self-delimiting would make the walk read a length that is not
	there.
	"""

	span: Span


@dataclass(frozen=True)
class FixedValue(ValueRule):
	"""`8`: a literal byte count."""

	span: Span
	size: int


@dataclass(frozen=True)
class PrefixedValue(ValueRule):
	"""`prefixed(pb_varint)`: a length in that type, then that many bytes."""

	span: Span
	length_type: str


@dataclass(frozen=True)
class ComputedValue(ValueRule):
	"""`length`, or `length + 13`: a byte count the tag's own parts give.

	The fourth way a value says where it ends, and the one the four forms
	above could not express: a length packed into the tag byte beside the
	type. CoAP is the worked case -- a four-bit delta and a four-bit length
	in one byte -- and nothing else here can size a value from what the tag
	decoded to.

	It is an expression rather than a bare part name because a member's
	extent already is one: `u8 body[n + 13]` is accepted over a field read
	a moment earlier, and the parts are in scope at exactly the point this
	dispatch runs. One decision, taken once, spelled the same way in both
	places.

	Every name in it is a part `tag_decode` produced, which `wellformed`
	holds it to -- the parts are what decide where the value ends, so a
	name that is not one of them is a value that has not been read.
	"""

	span: Span
	expr: "Expr"


@dataclass(frozen=True)
class RejectValue(ValueRule):
	"""`error`: a wire type this schema does not describe.

	A rejection, not a gap. Protobuf's groups (wire types 3 and 4) are the
	worked example: the walk must stop rather than guess an extent.
	"""

	span: Span


@dataclass(frozen=True)
class ValueCase(Node):
	"""One arm of the `value_size` dispatch. A `label` of None is `default`."""

	span: Span
	label: int | None
	rule: ValueRule


@dataclass(frozen=True)
class ExtensionCase(Node):
	"""`case 13: u8 + 13`: where the part holds `label`, its value is the
	`type_name` read after the tag, plus `bias`."""

	span: Span
	label: int
	type_name: str
	bias: int


@dataclass(frozen=True)
class TagExtension(Node):
	"""`delta = switch (delta) { case 13: u8 + 13, case 14: u16 + 269 }`

	A decoded part whose value, for some of its values, is in bytes after
	the tag rather than in the tag: CoAP's option header, whose delta and
	length nibbles of 13 and 14 say one or two bytes follow, biased by 13
	and 269 (RFC 7252 section 3.1; 26.1262). Read in declaration order,
	each from where the last left off."""

	span: Span
	part: str
	cases: tuple[ExtensionCase, ...]


@dataclass(frozen=True)
class ValueSize(Node):
	"""`value_size = switch (wire) { case 0: self_delimiting, ... }`

	`selector` names a part `tag_decode` produces, and nothing else: the
	dispatch happens after the tag is decoded and before the value is read, so
	the only thing in scope is what the tag decoded to.
	"""

	span: Span
	selector: str
	cases: tuple[ValueCase, ...]

	def default(self) -> ValueCase | None:
		return next((case for case in self.cases if case.label is None), None)


@dataclass(frozen=True)
class TagPart(Node):
	"""One named part decoded out of a raw tag: `field = tag >> 3`.

	`value` is an expression over `tag` alone. The parts are what the rest of
	the region's grammar may name.
	"""

	span: Span
	name: str
	value: Expr


@dataclass(frozen=True)
class KnownTag(Node):
	"""One entry of the `known` map: a tag number given a name and a type.

	Two forms, both from section 9.5. The simple one is `0x01 : Mtu` and gives
	only a name; the general one is
	`1 : { name = user_id, wire = 0, type = pb_varint }` and pins the wire type
	an item with this tag must carry.
	"""

	span: Span
	tag: int
	name: str
	wire: int | None       = None
	type_name: str | None  = None
	#: `type = u8[]` -- the value is a run of that type rather than one of it.
	repeated: bool         = False
	#: `form = run` or `form = number` (26.1167): which of the two readings
	#: of a scalar `type` the schema means -- a whole number of it, or one
	#: integer of at most its width. None holds the value to neither.
	form: str | None       = None


@dataclass(frozen=True)
class Tlv(Member):
	"""A schema-free region of tag-length-value items (section 9.5).

	Capabilities: sequential iteration, append if slack exists, lookup by tag
	O(n), no stable addressing across any mutation, item mutation in place only
	if same size.

	`unknown` and `duplicate_tags` both default to `error`, deliberately: an
	unknown tag or a repeated one is a malleability surface, and accepting one
	silently is what situ refuses to do (section 14.5).
	"""

	span: Span
	name: str
	args: tuple[Attr, ...]
	unknown: UnknownPolicy		= UnknownPolicy.ERROR
	duplicates: DuplicatePolicy	= DuplicatePolicy.ERROR
	ordered: bool			= False
	attrs: tuple[Attr, ...]		= ()
	# Wire types the `value_size` dispatch accepts. Protobuf's packed-versus-
	# unpacked ambiguity is visible here and nowhere else: a repeated scalar
	# may be written as several scalar items or as one length-prefixed one.
	#
	# Derived from `value_size` rather than scanned for separately. It used to
	# be the only thing read out of the dispatch, by a pass that counted `case`
	# labels while skipping their bodies.
	wire_types: tuple[int, ...]	= ()
	#: How a raw tag decodes into named parts. Empty for the simple form,
	#: whose tag is the whole of the tag.
	tag_decode: tuple[TagPart, ...]	= ()
	#: How the value's extent is found. None for the simple form, which says
	#: it with `length_type` instead.
	value_size: ValueSize | None	= None
	#: The tags this schema names, in the order written.
	known: tuple[KnownTag, ...]	= ()
	#: `tag_running = { number = previous + delta }`: a value carried from
	#: one item to the next. Each definition's `previous` is its own value
	#: for the item before, and zero before the first -- which is CoAP's
	#: option number, the running sum of every delta ahead of it.
	#:
	#: The parts above are computed from the tag and nothing else, so no
	#: item can say what it is NUMBERED; that is the layout half of 26.142,
	#: and the state situ carried inside codecs and nowhere here.
	tag_running: tuple[TagPart, ...] = ()
	#: `tag_extend = { delta = switch (delta) { case 13: u8 + 13 } }`:
	#: parts whose value is, for some values, in bytes after the tag.
	tag_extend: tuple[TagExtension, ...] = ()
	#: `tag_identity = field`: which decoded part a `known` key matches.
	#: See doc/decision/0023-tlv-tag-identity.md. None where it was not
	#: written, which `identity_part` resolves and `wellformed` refuses where
	#: it cannot be.
	identity: str | None		= None

	def end_tag(self) -> int | None:
		"""`end = 0xFF`: the raw tag that ends the region, or None.

		CoAP's payload marker: where an item would start, a byte of `0xFF`
		is not an item but the end of the options, and the payload follows
		it. The tag is the region's own last bytes, and a region that says
		where it ends is one a member may follow (26.1261)."""
		value = self.argument("end")
		return value.value if isinstance(value, IntLiteral) else None

	def identity_part(self) -> str | None:
		"""The part a `known` key matches, or None for the raw tag.

		Declared where more than one part could be meant, inferred where only
		one could. Guessing is what this exists to avoid: matching on a wire
		type where a field number was meant returns the wrong item, and
		nothing about the message says so.
		"""
		if self.identity is not None:
			return self.identity
		if len(self.tag_decode) == 1 and not self.tag_running:
			return self.tag_decode[0].name
		# A running value is declared to BE the identity or it is not the
		# identity: inferring it from a single part would quietly key a
		# lookup on the delta where the number was meant, which is the
		# wrong-part fault 0023 exists for arriving by inference.
		return None

	def running(self, name: str) -> TagPart | None:
		"""The accumulator of that name, or None."""
		return next((one for one in self.tag_running if one.name == name),
		            None)

	def part(self, name: str) -> TagPart | None:
		return next((part for part in self.tag_decode if part.name == name), None)

	def rule_for(self, wire: int) -> ValueRule | None:
		"""The dispatch arm an item with this wire type takes, `default` last."""
		for case in self.value_size.cases if self.value_size else ():
			if case.label == wire:
				return case.rule
		default = self.value_size.default() if self.value_size else None
		return default.rule if default else None

	def argument(self, name: str) -> Expr | None:
		for arg in self.args:
			if arg.name == name:
				return arg.value
		return None


@dataclass(frozen=True)
class Coded(Member):
	"""A region transformed by a codec, with an interior schema (section 13.5).

	The general form. `sealed` (phase 8) is this plus authentication: a codec
	over a region is a transform question, and encryption is one instance of it
	rather than the only one. See doc/decision/0009-coded-regions.md.
	"""

	span: Span
	name: str
	codec: str
	args: tuple[Attr, ...]
	members: tuple[Member, ...]
	attrs: tuple[Attr, ...] = ()
	#: `coded pn(hp) covers(first) { u8 number[..]; }` -- regions *outside*
	#: this one whose bytes the transform also runs over, beyond the region's
	#: own extent (section 14.1a).
	#:
	#: Additive, not a replacement: the codec sees the union of this region
	#: and everything named here. Empty is the ordinary case and means the
	#: region covers only itself -- unlike a tag, where an empty `covers` is
	#: inference over every region in the struct. There is nothing to infer
	#: here, because a transform that reached beyond its own bytes without
	#: being told to would be a surprise rather than a default.
	#:
	#: Header protection is what this is for: QUIC masks the first byte and
	#: the packet number under one operation, and the two are not adjacent.
	covers: tuple[str, ...] = ()
	#: `coded body(dot_stuffing) until "\r\n.\r\n" { ... }` -- a region whose
	#: extent is found by scanning rather than computed from its interior.
	#:
	#: Scan first, then decode. That is the order the protocols that need this
	#: specify: SMTP's dot-stuffing protects the terminator, so the sequence
	#: is unambiguous in the *encoded* bytes and would not be in the decoded
	#: ones (section 13.6).
	until: Until | None = None


@dataclass(frozen=True)
class Authenticated(Member):
	"""`authenticated { ... }`: plaintext covered by a tag (section 14.1).

	The block transforms nothing: its members are laid out exactly where they
	would have been without it, and they stay in the enclosing struct's
	namespace, which is why 5.3 addresses `Packet.hdr.seq` and not
	`Packet.authenticated.hdr.seq`. All the block does is name a region a tag
	can cover, which is why it carries a name at all.
	"""

	span: Span
	name: str
	members: tuple[Member, ...]
	attrs: tuple[Attr, ...] = ()


@dataclass(frozen=True)
class Sealed(Member):
	"""`sealed(codec, nonce = ref) { ... }`: encrypted and covered.

	`coded` plus authentication, exactly as decision 0009 planned it: the
	transform half is shared with `Coded` down to the layout function, and this
	construct adds tag coverage and the `VerifyGated` stage of section 14.3.
	Unlike `authenticated`, the interior is a region with its own namespace --
	the bytes there are the codec's output, not the struct's.
	"""

	span: Span
	name: str
	codec: str
	args: tuple[Attr, ...]
	members: tuple[Member, ...]
	attrs: tuple[Attr, ...] = ()
	#: `sealed body(aead) until "\xC0" { ... }` -- the same clause `Coded`
	#: carries, for the same reason: a region whose extent is found by
	#: scanning rather than computed from its interior.
	#:
	#: Sealed rather than only coded because authenticated dot-stuffing is a
	#: real shape -- a body that ends at a delimiter AND carries a tag -- and
	#: 13.6 already settles the framing for it: the scan is over the ENCODED
	#: bytes either way, because that is the form the terminator is
	#: unambiguous in.
	#:
	#: `covers` is deliberately NOT here, and the asymmetry is not an
	#: oversight: AEAD associated data is what `authenticated { ... }` is, so
	#: `sealed ... covers(x)` would be a second spelling of a construct the
	#: language already has (26.533, 26.535).
	until: Until | None = None


class TagKind(Enum):
	TAG      = "tag"
	CHECKSUM = "checksum"


@dataclass(frozen=True)
class TagField(Member):
	"""`tag u8[16] covers(a, b);` (section 14.1).

	`checksum` is the same construct with a non-cryptographic algorithm: it
	shares the entire coverage and dirty-bit mechanism, because the question
	"which bytes does this field have to be recomputed for" does not depend on
	whether the answer is a MAC or a CRC.

	An empty `covers` is inference, not absence: every authenticated and sealed
	region in the enclosing struct, in declaration order.
	"""

	span: Span
	name: str
	type_ref: TypeRef
	#: None for a sub-byte checksum, where the type IS the width:
	#: `checksum u5 crc covers(token) is crc5_usb;`. USB's token packet
	#: carries a five-bit CRC and a run of five-bit checksums is not
	#: something anybody writes, so the length is required exactly where it
	#: says something -- a byte string -- and refused where it would be
	#: noise (0046).
	array: ArraySpec | None
	covers: tuple[str, ...]		= ()
	kind: TagKind			= TagKind.TAG
	attrs: tuple[Attr, ...]		= ()
	#: `checksum u16 sum covers(hdr, payload) prefix(udp_pseudo);` -- a struct
	#: whose bytes the algorithm runs over *before* this message's, and which
	#: this message does not contain (section 14.2a).
	#:
	#: TCP's and UDP's checksums are the case. They cover a pseudo-header made
	#: of the source and destination addresses, the protocol number and the
	#: transport length -- two of which belong to the IP layer, which is why
	#: the kernel's `csum_tcpudp_nofold` takes `saddr` and `daddr` as
	#: arguments rather than reading them out of the datagram.
	#:
	#: A pseudo-header is a byte layout, which is what situ describes; what
	#: situ cannot do is fill one in from this message alone. So the clause
	#: names a declared struct and the generated code says how many bytes the
	#: caller has to hand over and in what shape. Computing the sum was
	#: already the caller's (14.1), so this widens *which bytes are covered*
	#: and nothing else.
	prefix: str | None		= None
	#: `checksum u8 crc[4] covers(body) is crc32;` -- the codec that
	#: computes this checksum, or None where the caller does (0053).
	#:
	#: A `tag` may not carry one: situ declines to implement AEAD, and 14.1
	#: is right about that. A checksum over a `derived` codec is the case
	#: 14.1 was not written about -- no key, no secret-dependent branch, and
	#: situ already generates the algorithm from a kernel description.
	codec: str | None		= None
	#: `checksum u8 rv covers(before) is vpd_sum;` -- every byte of the
	#: MESSAGE ahead of this tag, wherever in it the tag sits (26.1050).
	#: PCI VPD's RV is the case: the byte that makes the image, from its
	#: first byte through itself, sum to zero. `covers` is empty beside it,
	#: since the bytes are the message's and no region of this struct's.
	before: bool			= False
	#: `checksum u8 dcrc[4] covers(after) is crc32;` -- every byte of the
	#: message from the end of the tag's own struct to the message's end
	#: (26.1117): U-Boot's data CRC, kept in a nested header and covering
	#: the payload that follows it.
	after: bool			= False
	#: `checksum u8 crc[2] covers(message) is fs2_crc [self_as = 0xFFFF];`
	#: -- every byte of the message, the tag's own read as `[self_as]`
	#: (26.1117): FS2's image CRC.
	message: bool			= False

	@property
	def spans_message(self) -> bool:
		"""Whether the coverage is bytes of the message rather than regions
		of this struct: `before`, `after` or `message`."""
		return self.before or self.after or self.message

	@property
	def infers_coverage(self) -> bool:
		return not self.covers and not self.spans_message


@dataclass(frozen=True)
class PositionalBlock(Member):
	"""`positional { ... }`: a locally-checked staticness guarantee.

	Redundant by default, since positional layout is the default. It exists so
	the compiler can defend a region the author wants to stay static
	(section 9.2).
	"""

	span: Span
	members: tuple[Member, ...]


# ---------------------------------------------------------------------------
# Declarations
# ---------------------------------------------------------------------------


class Decl(Node):
	pass


class TargetKind(Enum):
	BUFFER	= "buffer"
	MMIO	= "mmio"
	FILE	= "file"


class Endian(Enum):
	BIG	= "big"
	LITTLE	= "little"
	NATIVE	= "native"


class BitOrder(Enum):
	MSB_FIRST = "msb_first"
	LSB_FIRST = "lsb_first"


@dataclass(frozen=True)
class TargetDirective(Decl):
	span: Span
	kind: TargetKind
	#: `target file append`. Written rather than implied, because it is not
	#: true of files as such: it makes the top-level extent growable and turns
	#: every address `Unstable`, since a resize invalidates every outstanding
	#: pointer. Six of the seven file-format examples are not growable (0047).
	append: bool = False


@dataclass(frozen=True)
class EndianDirective(Decl):
	span: Span
	endian: Endian


@dataclass(frozen=True)
class BitOrderDirective(Decl):
	span: Span
	bit_order: BitOrder


@dataclass(frozen=True)
class EncodingDirective(Decl):
	"""`encoding utf8;`, or `encoding ascii | utf8 | iso8859_1;`.

	What a character literal means, stated once for the schema. A LIST
	rather than one name because that is what a text format actually offers:
	an HTTP header is ASCII by specification and ISO-8859-1 in practice, and
	a schema that had to pick one would be wrong about half the traffic.

	Declaring several is not vagueness -- it is the strongest thing a schema
	can say about bytes whose encoding the data does not carry, and it is
	decidable: a character literal is accepted only where every listed
	encoding gives it the same single code unit. `','` is 0x2C in all of
	them and passes; `'e' with an acute accent is one byte in ISO-8859-1
	and two in UTF-8, and is refused with both spellings named.
	"""

	span: Span
	encodings: tuple[str, ...]


@dataclass(frozen=True)
class WhitespaceDirective(Decl):
	"""`whitespace ' ' | '\\t' | '\\r' | '\\n';` -- what this format calls
	whitespace.

	A file-level statement for `encoding`'s reason: which bytes may stand
	between tokens is a property of the FORMAT and not of any one member,
	and a schema repeating the set at every token would be four chances to
	write down a different one. JSON's set is RFC 8259 section 2's four
	bytes; HTTP's optional whitespace is two, space and horizontal tab; and
	the difference between them is exactly why situ does not choose.

	It is also what makes `skip` decidable. A member may name its own set
	inline, and a bare `skip` means this one -- so a schema that says
	`skip` without declaring one is refused rather than being given a
	default somebody would have had to guess.
	"""

	span: Span
	#: The byte values, in the order the schema wrote them.
	values: tuple[int, ...]
	#: What the author wrote, for the unparser.
	shown: tuple[str, ...]	= ()


@dataclass(frozen=True)
class ImportDirective(Decl):
	"""`import "other.situ";`, or `import std "kernels.situ";`.

	Two resolutions, spelled differently on purpose. Without `std` the path is
	read relative to the importing file, which is what `imports.py` has always
	done and what keeps an import's meaning independent of how situc was
	invoked. With it, the path is read from the directory situ installs its
	own schemas into -- one directory, not a search path, so there is still
	nothing to disambiguate.
	"""
	span: Span
	path: str
	library: bool = False


@dataclass(frozen=True)
class NamespaceDecl(Decl):
	"""`namespace outer { ... }` (doc/decision/0012-namespaces.md).

	A namespace scopes type names and nothing else. It is not a struct: a
	struct is a byte layout, so wrapping declarations in one would change the
	wire format, and the whole point here is to organise names without touching
	bytes.

	Flattened away immediately after parsing -- every declaration inside comes
	out with a qualified name, and no later pass learns that namespaces exist.
	"""

	span: Span
	name: str
	decls: list[Decl]


class Strictness(Enum):
	STRICT  = "strict"
	LENIENT = "lenient"


@dataclass(frozen=True)
class StrictnessDirective(Decl):
	"""`strictness = lenient;` (section 14.5).

	`strict` is the default and needs no directive; the whole point of the
	construct is that relaxing has to be written down. `lenient` sets
	`canonical = NonCanonical` for the schema, because accepting what the schema
	does not describe means more than one byte sequence encodes a value.
	"""

	span: Span
	strictness: Strictness


@dataclass(frozen=True)
class ConstDecl(Decl):
	span: Span
	name: str
	value: Expr


@dataclass(frozen=True)
class GrammarDecl(Decl):
	"""`grammar label = "[a-z]([a-z0-9-]*[a-z0-9])?";` (26.1473).

	A regular language over bytes, which a field's `[matches = label]`
	holds its bytes to. The pattern is the literal's bytes, in
	`situc.grammar`'s syntax; it checks, and builds nothing (8.6.5).
	"""

	span: Span
	name: str
	pattern: StringLiteral


class EnumDefault(Enum):
	ERROR	= "error"
	PASS	= "pass"


@dataclass(frozen=True)
class EnumMember(Node):
	span: Span
	name: str
	value: Expr


@dataclass(frozen=True)
class EnumDecl(Decl):
	span: Span
	name: str
	backing: TypeRef
	members: tuple[EnumMember, ...]
	default: EnumDefault | None = None
	#: `enum format : u8[2] { bmp = "BM" }` -- the element count where the
	#: backing is a byte run rather than a scalar (0052). `None` is an
	#: ordinary enum.
	#:
	#: Not sugar for a `u16`: `"BM"` as a `u16` is 0x424D or 0x4D42
	#: depending on endianness, and an author writing a *signature* is not
	#: thinking about byte order at all. A span has none, so the arm means
	#: the same thing under both -- which is why every format reference
	#: writes signatures as text.
	width: int | None = None

	@property
	def effective_default(self) -> EnumDefault:
		"""Unknown values are rejected unless the schema says otherwise
		(section 8.7): the safe option is the silent one."""
		return self.default or EnumDefault.ERROR


@dataclass(frozen=True)
class PolicyDecl(Decl):
	"""`policy scope { estate, host }` -- words a registry's entries may use
	for an attribute situ does not own (0070).

	A registry's consumer has policy of its own -- fuzznet's cells stand at
	an estate or a host, and a client hides the advanced ones -- and situ
	checks the words without deciding what they mean: an entry naming a
	word its policy does not declare is a typo, refused at compile time
	rather than carried to a reader that would ignore it."""

	span: Span
	name: str
	words: tuple[str, ...]


@dataclass(frozen=True)
class RegistryEntry(Node):
	"""`"archive/gone" : duration [min = 1, default = "14d"] "summary";`

	One cell of a keyspace: the key, the struct its value is a message of,
	the attributes bounding and describing it, and what a client shows for
	it. A key ending in `/` is a FAMILY, whose instances add one word."""

	span: Span
	key: str
	#: The struct the cell's bytes are a message of, as a member's type is
	#: held -- its own span inside it, so a round trip compares the name.
	type_ref: "TypeRef"
	attrs: tuple[Attr, ...] = ()
	summary: str | None = None

	@property
	def family(self) -> bool:
		return self.key.endswith("/")

	@property
	def type_name(self) -> str:
		return self.type_ref.name

	@property
	def type_span(self) -> Span:
		return self.type_ref.span


@dataclass(frozen=True)
class RegistryDecl(Decl):
	"""`registry node_settings { ... }` -- a keyspace of typed cells (0070)."""

	span: Span
	name: str
	entries: tuple[RegistryEntry, ...]


@dataclass(frozen=True)
class TokensDecl(Decl):
	"""`tokens verb { helo = "HELO", ... }` -- a set of text keywords (0055).

	Not a mode of `EnumDecl`, and the reason is extent rather than taste. An
	enum's backing type is mandatory and fixes how wide one value is, so an
	enum decides its member's extent and its arms must agree in length. A
	token set has no width at all: the member's delimiter has already said
	where it ends, and the set only says which spellings are legal. Arms of
	differing length are the whole point, and are refused in an enum because
	there they would mean a search.
	"""

	span: Span
	name: str
	members: tuple[EnumMember, ...]
	default: EnumDefault | None = None
	#: `tokens verb [case_insensitive] { ... }`. A property of the protocol's
	#: vocabulary rather than a knob: SMTP's verbs are case-insensitive and
	#: HTTP's methods are not, and both schemas said so before 0055 existed.
	case_insensitive: bool = False

	@property
	def effective_default(self) -> EnumDefault:
		"""Unknown spellings are refused unless the schema says otherwise,
		which is `EnumDecl`'s rule and for the same reason."""
		return self.default or EnumDefault.ERROR


class VarintEncoding(Enum):
	#: Base-128, low group first, continuation bit set on every byte but the
	#: last. DWARF's, protobuf's.
	LEB128 = "leb128"
	#: Base-128, high group first, otherwise the same. ASN.1's identifier
	#: octets, MIDI's delta times, SQLite's record varints.
	BE128  = "be128"
	#: The top two bits of the first byte say one, two, four or eight bytes,
	#: and the rest is the value, high byte first. QUIC's and HTTP/3's
	#: (RFC 9000, section 16). No continuation bit, so `max_bits` is one of
	#: four widths and the length is known from the first byte.
	QUIC   = "quic"
	#: A first byte below a threshold is the value, and above it a marker for
	#: how many bytes hold it. One read, three published tables: see `MARKED`.
	DER         = "der"
	COMPACTSIZE = "compactsize"
	LENENC      = "lenenc"
	#: The same in the low five bits of a byte whose top three are the major
	#: type, which the struct states as a bit field before it (RFC 8949, 3).
	CBOR        = "cbor"
	#: In the low `prefix` bits of a byte shared with fields before it, where
	#: all of them set says leb128 groups follow, added to that value. HPACK's
	#: and QPACK's (RFC 7541, 5.1).
	HPACK       = "hpack"
	#: In the low five bits of a BER identifier, where all of them set says
	#: be128 groups hold the number instead (X.690, 8.1.2).
	BERTAG      = "bertag"
	#: Base-128, low group first, where bit six of the last group is the sign.
	#: DWARF's and WebAssembly's. A signed value, and it goes the way a zigzag
	#: one does: the read hands the zigzag form to the one signed path.
	SLEB128     = "sleb128"
	#: The first set bit says the width and is not the value (RFC 8794, 4).
	EBML        = "ebml"
	#: The same bytes with that bit kept: an element ID, as written in hex.
	EBML_ID     = "ebml_id"
	#: A number spelled as a code point, to FLAC's seven bytes.
	UTF8        = "utf8"
	#: Base-128, high group first, where a following group adds one first, so
	#: no number has two spellings. Git's delta offset, Bitcoin Core's VARINT.
	BIJECTIVE128 = "bijective128"
	#: Base-128, low group first, whose first group is the low `prefix` bits of
	#: a byte shared with fields. Git's pack entry.
	LEBPREFIX   = "lebprefix"
	#: The low seven bits of a byte whose top bit is a flag: below 126 the
	#: value, 126 a 16-bit and 127 a 64-bit one after it, high byte first.
	#: A WebSocket frame's payload length beside its mask bit (RFC 6455,
	#: 5.2).
	WEBSOCKET   = "websocket"
	#: Bytes that add up, each 255 but the last. LZ4's and LZO's longer
	#: lengths, H.264's and H.265's SEI type and size, Xiph's lacing in
	#: Vorbis headers and Matroska.
	LACING      = "lacing"


@dataclass(frozen=True)
class MarkedForm:
	"""One table of a marked integer, which each reader holds a copy of.

	A first byte below `direct` is the value. `first` is the first marker, and
	marker `first + i` says `widths[i]` bytes follow. Anything else is no
	number in this form: BER's indefinite 0x80, MySQL's NULL at 0xFB.
	"""

	#: What the image says in place of the bits a last group carries.
	code: int
	direct: int
	first: int
	widths: tuple[int, ...]
	big: bool
	#: The first byte's bits that are the number's.
	mask: int = 0xFF


MARKED = {
	#: X.690, 8.1.3: the definite form, with a length of up to eight bytes.
	VarintEncoding.DER: MarkedForm(200, 0x80, 0x81, (1, 2, 3, 4, 5, 6, 7, 8),
	                               True),
	#: Bitcoin's CompactSize.
	VarintEncoding.COMPACTSIZE: MarkedForm(201, 0xFD, 0xFD, (2, 4, 8), False),
	#: MySQL's length-encoded integer.
	VarintEncoding.LENENC: MarkedForm(202, 0xFB, 0xFC, (2, 3, 8), False),
	#: CBOR's head, and it is 24 and up that are the markers.
	VarintEncoding.CBOR: MarkedForm(203, 24, 24, (1, 2, 4, 8), True, 0x1F),
	#: WebSocket's payload length. Past the LEBPREFIX codes, 221 to 226.
	VarintEncoding.WEBSOCKET: MarkedForm(227, 126, 126, (2, 8), True, 0x7F),
}


class VarintTransform(Enum):
	ZIGZAG = "zigzag"


#: The forms that have a `prefix`.
PREFIXED = (VarintEncoding.HPACK, VarintEncoding.LEBPREFIX)

#: What the image says of each form with no groups a last byte's bits describe.
VARINT_CODE = {
	VarintEncoding.BERTAG:       204,
	VarintEncoding.SLEB128:      205,
	VarintEncoding.EBML:         206,
	VarintEncoding.EBML_ID:      207,
	VarintEncoding.UTF8:         208,
	VarintEncoding.BIJECTIVE128: 209,
}


#: The image's code for `lacing` less its `max_bits`, which is the limit its
#: readers hold: the longest is more bytes than the image has room to say.
LACING_CODE = 220


@dataclass(frozen=True)
class VarintDecl(Decl):
	"""A variable-length integer type (section 8.1.1).

	Required rather than optional: describing protobuf is impossible without
	them. The capability consequences are severe and have to be reported
	clearly, because this is exactly the construct users reach for without
	understanding the cost.
	"""

	span: Span
	name: str
	encoding: VarintEncoding
	max_bits: int
	minimal: bool
	transform: VarintTransform | None = None
	#: A declared ceiling on the encoded length, where the format sets one
	#: shorter than seven bits per byte would need. See `terminal_bits`.
	declared_max_bytes: int | None = None
	#: How many bits of its first byte a prefixed integer has.
	prefix: int | None = None

	@property
	def shared_bits(self) -> int:
		"""How many bits of the first byte are the fields' before it."""
		if self.encoding in PREFIXED:
			assert self.prefix is not None
			return 8 - self.prefix
		if self.encoding in (VarintEncoding.CBOR, VarintEncoding.BERTAG):
			return 3
		if self.encoding is VarintEncoding.WEBSOCKET:
			return 1
		return 0

	@property
	def max_bytes(self) -> int:
		"""Worst-case encoded length.

		Seven payload bits per byte unless the format says otherwise, which
		some do: SQLite's varint stops at nine bytes where seven-bit groups
		would need ten.
		"""
		if self.encoding is VarintEncoding.QUIC:
			return (self.max_bits + 2) // 8
		if self.encoding in MARKED:
			return 1 + min(width for width in MARKED[self.encoding].widths
			               if width * 8 >= self.max_bits)
		if self.encoding in (VarintEncoding.HPACK, VarintEncoding.BERTAG):
			return 1 + (self.max_bits + 6) // 7
		if self.encoding is VarintEncoding.LEBPREFIX:
			assert self.prefix is not None
			return 1 + (max(self.max_bits - self.prefix, 0) + 6) // 7
		if self.encoding is VarintEncoding.EBML_ID:
			return self.max_bits // 8
		if self.encoding is VarintEncoding.UTF8:
			return 1 if self.max_bits <= 7 else (self.max_bits + 3) // 5
		if self.encoding is VarintEncoding.LACING:
			return ((1 << self.max_bits) - 1) // 0xFF + 1
		if self.declared_max_bytes is not None:
			return self.declared_max_bytes
		return (self.max_bits + 6) // 7

	@property
	def terminal_bits(self) -> int:
		"""How many bits the last permitted byte carries.

		The bytes before it carry seven each, so the last carries whatever is
		left. Usually that is seven or fewer and the byte looks like any other;
		where it is exactly eight there is no spare bit for a continuation
		flag, and the byte is read whole. That is SQLite's ninth byte, and it
		falls out of the arithmetic rather than being a second flag to declare.
		"""
		if self.encoding is VarintEncoding.QUIC:
			return 0
		if self.encoding in MARKED:
			return MARKED[self.encoding].code
		if self.encoding in VARINT_CODE:
			return VARINT_CODE[self.encoding]
		if self.encoding is VarintEncoding.HPACK:
			assert self.prefix is not None
			return 210 + self.prefix
		if self.encoding is VarintEncoding.LEBPREFIX:
			assert self.prefix is not None
			return 220 + self.prefix
		if self.encoding is VarintEncoding.LACING:
			return LACING_CODE + self.max_bits
		return self.max_bits - 7 * (self.max_bytes - 1)

	@property
	def terminal_is_whole(self) -> bool:
		"""Whether the last permitted byte carries all eight of its bits."""
		return self.terminal_bits == 8


class Seekable(Enum):
	"""The class of a codec's output-position function (section 13.2)."""

	LINEAR    = "linear"		# position is monotone in the input position
	PERMUTED  = "permuted"		# a bijection, but not monotone: interleavers
	BLOCKWISE = "blockwise"		# positions hold within a block
	NONE      = "none"


class Granularity(Enum):
	"""The minimum independently transformable unit."""

	BIT    = "bit"
	SYMBOL = "symbol"
	BYTE   = "byte"
	BLOCK  = "block"
	STREAM = "stream"


class Expansion(Enum):
	"""How output extent follows input extent."""

	PRESERVING     = "length_preserving"
	FIXED_ADD      = "add"			# expansion = +N
	RATIO_EXACT    = "ratio_exact"		# a:b exactly, so offsets stay linear
	RATIO_PADDED   = "ratio_padded"		# a:b, rounded up to a whole group
	RATIO_BOUNDED  = "ratio_bounded"	# worst case known, actual data-dependent
	UNBOUNDED      = "unbounded"


class KernelFamily(Enum):
	"""The section 13.4 families.

	The reassuring result of that survey: essentially every line code, FEC,
	scrambler and framing code in practical use is one of these or a pipeline
	of them, which is what bounds the tier-2 design.
	"""

	TABLE       = "table"
	POLYNOMIAL  = "polynomial"
	#: One's-complement addition with end-around carry: RFC 1071, which is
	#: the checksum IPv4, ICMP, UDP and TCP all carry. It is not a
	#: polynomial -- there is no generator and no division -- so it had no
	#: family here, and situ could describe every CRC in use while having
	#: nothing to say about the sum on almost every packet (26.245).
	ONES_COMPLEMENT = "ones_complement"
	#: The bytes added up and truncated, and negated where the format wants
	#: them to sum to zero: ACPI, SMBIOS, Intel HEX, a firmware image's
	#: header (26.893). No end-around carry, which is the whole difference
	#: from the family above, and no word order: a sum of bytes has none.
	BYTE_SUM    = "byte_sum"
	#: Two sums, of the bytes and of the first sum after each byte, modulo
	#: the same number: Fletcher's, Adler-32, a u-blox message's (26.2067).
	#: The second knows where a byte stood, which a plain sum does not.
	FLETCHER    = "fletcher"
	LINEAR      = "linear_block"
	SHIFT       = "shift_register"
	PERMUTATION = "permutation"
	STUFFING    = "stuffing"
	#: A copy from what is already decoded, with or without Huffman codes
	#: over it: deflate, zlib, LZ4 (26.1532). A decoder and no encoder, and
	#: on the tier-1 ABI, since what it produces says nothing of its input.
	LZ77        = "lz77"


@dataclass(frozen=True)
class Kernel(Node):
	"""A description an implementation and a signature are both derived from.

	Held as the arguments the author wrote. What each family means is
	`situc/kernels.py`'s to decide, and what it implies about capabilities is
	derived there rather than declared here -- a kernel the compiler generates
	the code for is a kernel whose properties it can compute, which is the
	entire difference between tier 1 and tier 2 (section 13.1).
	"""

	span: Span
	family: KernelFamily
	args: tuple[Attr, ...] = ()

	def argument(self, name: str) -> Expr | None:
		for arg in self.args:
			if arg.name == name:
				return arg.value
		return None

	def flag(self, name: str) -> bool:
		return any(arg.name == name and arg.value is None for arg in self.args)


@dataclass(frozen=True)
class CodecDecl(Decl):
	"""A transform's property signature (section 13.2).

	The signature is the interface between both codec tiers and everything
	downstream: the capability lattice consumes property signatures and nothing
	else. That is what makes adding derived codecs in phase 12 purely additive,
	and what lets an implementation be swapped without the schema changing.

	A tier-1 signature is trusted and unverified, so it can lie. The capability
	map marks it `trusted` for exactly that reason, and `gen-codec-tests` emits
	the tests that would catch a lying one.
	"""

	span: Span
	name: str
	expansion: Expansion		= Expansion.PRESERVING
	#: How many BITS a code adds beyond its ratio, or by itself for the
	#: `+N` form. Bits rather than bytes since 0046: a five-bit CRC adds
	#: five, and `width // 8` for one is zero -- a codec publishing no
	#: growth at all, which is 0048's defect in a new place.
	#:
	#: The surface stays in bytes where it can be: `+2` is sixteen here and
	#: renders back as `+2`. `+N bits` is the spelling for a width that is
	#: not a whole number of bytes, and nothing but a sub-byte code writes
	#: one.
	expansion_add: int		= 0
	ratio: tuple[int, int] | None	= None
	seekable: Seekable		= Seekable.NONE
	#: `blockwise(N)`'s N, in bytes: every position stays inside its own
	#: N-byte block (26.1065). None for the other three, and for
	#: `blockwise(any)`, which promises the locality without its extent.
	seekable_size: int | None	= None
	granularity: Granularity	= Granularity.STREAM
	granularity_size: int | None	= None
	systematic: bool		= False
	authenticated: bool		= False
	invertible: bool		= False
	deterministic: bool		= False
	error_propagating: bool		= False
	has_kernel: bool		= False
	# The tier-2 description, when there is one. A codec with a kernel has its
	# properties derived rather than declared, and anything the author also
	# wrote must agree with what the kernel implies.
	kernel: Kernel | None		= None
	# `a |> b |> c`: the stages, in order. Properties compose pointwise and
	# conservatively (section 13.4).
	pipeline: tuple[str, ...]	= ()
	# The sizes the primitive produces and requires, in bytes (decision 0038).
	# `None` is "not stated" rather than zero: an extern codec's implementation
	# belongs to somebody else, and an author who does not know its tag width
	# must still be able to declare the codec. Where one is stated it is
	# checked against the field the schema declares, and where it is not,
	# nothing is checked and the schema is no worse off than before.
	#
	# Not derivable from `expansion`, which answers a different question. Where
	# a codec appends its overhead the two coincide; where the tag is a
	# separate field the codec is length-preserving, expansion is zero, and it
	# says nothing about the tag beside it.
	tag_bytes: int | None		= None
	nonce_bytes: int | None		= None
	#: Held against a `key =` that names key material, which is a byte-run
	#: parameter. A selector -- `key = epoch` -- says which key and not what
	#: it is, so its width is not the key's (26.887).
	key_bytes: int | None		= None
	#: The DERIVED properties the author actually wrote, by property name
	#: (26.493). Recorded rather than inferred, because it cannot be
	#: inferred: `kernels._check_derived` REPLACES these fields with the
	#: derived values, so by the time anybody holds a parsed `CodecDecl` the
	#: author's text is gone -- and the check that compares them ran before
	#: that, on a guess.
	#:
	#: The guess was "a property differing from the bare default was
	#: written", and it is wrong in exactly the cases that matter: a
	#: declaration EQUAL to the default is indistinguishable from silence,
	#: so `not deterministic` (the decl default is False, the derived value
	#: True), `seekable = none` and `granularity = stream` were dropped, and
	#: so was `length_preserving` over a kernel that adds 32 bits -- a
	#: load-bearing claim about offsets.
	written: frozenset[str]		= frozenset()


class ImplKind(Enum):
	DERIVED = "derived"
	EXTERN  = "extern"


@dataclass(frozen=True)
class ImplDecl(Decl):
	"""Binds an implementation to a signature (section 13.1).

	Separate from the signature so a hand-tuned assembly routine, a DMA-driven
	hardware unit or a vendor library can replace the default without changing
	one byte of the capability map.
	"""

	span: Span
	codec: str
	kind: ImplKind
	symbol: str | None = None


@dataclass(frozen=True)
class EndianMarkerDecl(Decl):
	"""A byte-order marker: the TIFF `II`/`MM` pattern (section 8.3).

	Distinct from `endian native`, and deliberately so. Host order with no
	marker is non-canonical because the encoding depends on the machine.
	A marker travels with the data, so exactly one encoding is valid once the
	marker is known -- and endianness never changes extent, so this costs
	nothing on the offset or size axes.
	"""

	span: Span
	name: str
	backing: TypeRef
	little: Expr
	big: Expr
	#: Further literals for the same orders, where a format writes more
	#: than one: pcap's nanosecond magic is a second pair (26.975). `little`
	#: and `big` stay the first, which a writer emits.
	little_also: tuple[Expr, ...] = ()
	big_also: tuple[Expr, ...] = ()

	def literals(self, order: str) -> tuple[Expr, ...]:
		"""Every literal that says `order`, the one a writer emits first."""
		return ((self.little, *self.little_also) if order == "little"
		        else (self.big, *self.big_also))


@dataclass(frozen=True)
class MarkerField(Member):
	"""`endian_marker byte_order;` -- the marker's own storage in a struct."""

	span: Span
	name: str
	attrs: tuple[Attr, ...] = ()


class AccessMode(Enum):
	"""SystemRDL's vocabulary, borrowed rather than reinvented (section 15.2)."""

	RW       = "rw"
	RO       = "ro"
	WO       = "wo"
	W1C      = "w1c"
	W0C      = "w0c"
	W1S      = "w1s"
	W0S      = "w0s"
	RC       = "rc"		# read-to-clear
	RS       = "rs"		# read-to-set
	WO_ONCE  = "wo_once"
	RSVD     = "rsvd"

	@property
	def readable(self) -> bool:
		return self not in (AccessMode.WO, AccessMode.WO_ONCE, AccessMode.RSVD)

	@property
	def writable(self) -> bool:
		"""Whether the bus offers a write for this field at all.

		`rc` and `rs` are *read*-triggered: reading clears or sets, and there
		is no write side. They were writable here because the test was "not
		read-only", so both generated a setter that wrote a whole word of
		ones with one bit cleared -- an operation the hardware does not have,
		aimed at a field nobody can write.
		"""
		return self not in (AccessMode.RO, AccessMode.RSVD,
		                    AccessMode.RC, AccessMode.RS)

	@property
	def reading_has_an_effect(self) -> bool:
		"""Whether *reading* changes the field, from the mode alone.

		`rc` and `rs` say the same thing `on_read = clear` says; SystemRDL
		spells it two ways and situ understood only one, so a register that
		declared read-to-clear in the vocabulary rather than in the
		side-effect clause came out `effect = Pure` -- the axis reporting a
		destructive read as a pure one.
		"""
		return self in (AccessMode.RC, AccessMode.RS)

	@property
	def is_assignment(self) -> bool:
		"""Whether a write means "store this value".

		A `w1c` field is written with a 1 to clear it, so `set(false)` would be
		a lie about what the bus does. Section 15.3 asks for `clear_error()`
		instead, and this is what decides that.
		"""
		return self in (AccessMode.RW, AccessMode.WO, AccessMode.WO_ONCE)


class SideEffect(Enum):
	NONE    = "none"
	CLEAR   = "clear"
	POP     = "pop"
	TRIGGER = "trigger"
	#: A read that sets the field and returns what it held: a test-and-set
	#: semaphore, `[rw, on_read = set]` -- read 0 and the lock is yours,
	#: write 0 to release it. SystemRDL's `onread = rset` (26.1258).
	SET     = "set"


@dataclass(frozen=True)
class RegisterInfo:
	"""What makes a struct a register rather than a buffer layout (15.2).

	A register is a struct: a fixed-width container of fields at an offset, and
	the same solver places it and the same lattice costs it. What it adds is an
	address, a bus access width, and the fact that reaching it is a
	transaction rather than a memory access.
	"""

	address: int | None
	width: int
	access_width: int
	volatile: bool = True		# implicit under `target mmio` (15.1)
	no_rmw: bool   = False
	#: `reset = 0x0000_30D0;`: what the register holds after reset, as
	#: SVD's and SystemRDL's descriptions give it (26.1268). None where the
	#: schema does not say, which is not zero.
	reset: int | None = None


@dataclass(frozen=True)
class Let(Node):
	"""`let u64 data_offset = data_offset_high << 32 | data_offset_low;`

	A value the struct's fields assemble, named (26.1056). It occupies no
	bytes: every reader gets a getter for it, and every expression after it
	in the struct may name it, which reads as its definition -- substituted
	at parse time, so nothing downstream of the parser meets the name.
	openmlx4's `.mfa` table of contents keeps one 48-bit offset in two
	fields twenty bytes apart; the assembly was a shift in each caller.
	"""

	span: Span
	name: str
	type_ref: TypeRef
	expr: Expr
	#: How many of the struct's members precede it, so a use before it is
	#: refused rather than reading a value its fields may not reach.
	after: int = 0
	#: `let u64 t [time = s / (1 << 32), epoch = ntp] = ...`: what time
	#: the value holds (26.1165), the one thing a value may say of itself.
	attrs: tuple[Attr, ...] = ()
	#: `expr` as the schema has it, where `let_plain` said it otherwise
	#: (26.1982): what is shown, `expr` being what is read.
	written: Expr | None = None

	@property
	def shown(self) -> Expr:
		return self.expr if self.written is None else self.written


def let_plain(expr: Expr) -> Expr:
	"""`expr` in the operators a named value's readers have (26.1982).

	`a && b` is `(a != 0) & (b != 0)`, `!a` is `a == 0`, and `min(a, b)` is
	`a * (a < b) + b * (a >= b)`, which no step takes below zero, as a
	`switch` on the value asks: nothing in a named value has an effect or
	can fail, so both sides may be read."""
	def number(value: int) -> IntLiteral:
		return IntLiteral(expr.span, value, str(value))

	def truth(one: Expr) -> Expr:
		return one if isinstance(one, Binary) and one.op in _TRUTHS \
			else Binary(one.span, "!=", one, number(0))

	if isinstance(expr, Unary):
		held = let_plain(expr.operand)
		if expr.op == "!":
			return Binary(expr.span, "==", held, number(0))
		return expr if held is expr.operand \
			else replace(expr, operand=held)
	if isinstance(expr, Binary):
		left, right = let_plain(expr.left), let_plain(expr.right)
		if expr.op in ("&&", "||"):
			return Binary(expr.span, "&" if expr.op == "&&" else "|",
			              truth(left), truth(right))
		return expr if left is expr.left and right is expr.right \
			else replace(expr, left=left, right=right)
	if isinstance(expr, Call) and expr.name in ("min", "max") \
			and len(expr.args) == 2:
		one, two = let_plain(expr.args[0]), let_plain(expr.args[1])
		first, second = ("<", ">=") if expr.name == "min" else (">", "<=")
		return Binary(
			expr.span, "+",
			Binary(expr.span, "*", one, Binary(expr.span, first, one, two)),
			Binary(expr.span, "*", two, Binary(expr.span, second, one, two)))
	if isinstance(expr, Call) and expr.name == LOOKUP:
		index = let_plain(expr.args[0])
		return expr if index is expr.args[0] \
			else replace(expr, args=(index, *expr.args[1:]))
	return expr


def let_extreme(expr: Binary) -> Call | None:
	"""The `max` or `min` `let_plain` wrote as arithmetic, whose range is
	narrower than its steps': `max(n, 1)` is a divisor (26.2039)."""
	one, two = expr.left, expr.right
	if expr.op != "+" or not all(
			isinstance(side, Binary) and side.op == "*"
			and isinstance(side.right, Binary) for side in (one, two)):
		return None
	assert isinstance(one, Binary) and isinstance(two, Binary)
	first, second = one.right, two.right
	assert isinstance(first, Binary) and isinstance(second, Binary)
	name = {("<", ">="): "min", (">", "<="): "max"}.get((first.op, second.op))
	if name is None or first.left != one.left or first.right != two.left \
			or second.left != one.left or second.right != two.left:
		return None
	return Call(expr.span, name, (one.left, two.left))


#: What compares, and so is 1 or 0 as it stands.
_TRUTHS = ("==", "!=", "<", "<=", ">", ">=")


@dataclass(frozen=True)
class StructDecl(Decl):
	span: Span
	name: str
	members: tuple[Member, ...]
	attrs: tuple[Attr, ...] = ()
	# Set when this was written as a `register`. Everything else about a struct
	# holds; codegen reads this to decide it is emitting bus transactions
	# rather than buffer accessors.
	register: RegisterInfo | None = None
	#: The struct's named values (26.1056). Beside the members rather than
	#: among them: they occupy nothing, and every pass that walks members
	#: would otherwise have to learn to skip them.
	lets: tuple[Let, ...] = ()


class RequirementKind(Enum):
	REQUIRE	= "require"	# build-time gate; failure is an error
	ASSERT	= "assert"	# same check; failure is a warning


@dataclass(frozen=True)
class Requirement(Decl):
	span: Span
	kind: RequirementKind
	expr: Expr


@dataclass(frozen=True)
class Invariant(Decl):
	"""`invariant s.total == size(s.hdr) + size(s.body);` (open question 3).

	A derived field and what it derives from. The left side names one field,
	which stops being the author's to write; the right side is an expression
	over the same struct, which every field in it now has an obligation to.

	That is deliberately the shape a tag already has (14.2). Writing a field a
	tag covers leaves the tag stale; writing a field an invariant reads leaves
	the invariant stale, and the same dirty bit, the same refusal to transmit
	and the same explicit recompute serve both. The machinery was not built for
	this and did not need changing to carry it.
	"""

	span: Span
	derived: str			# the field the invariant maintains
	expr: Expr			# what it equals


class Severity(Enum):
	"""What a `when` says about the message it fires on (0051).

	Three, and no fourth. `refuse` contributes to `validate` and the other
	two do not; all three are reported by the `messages` sibling. Wireshark
	has four levels and the editor has three, and adding one to match a
	consumer would put situ in the business of somebody else's presentation
	model.
	"""

	REFUSE = "refuse"
	WARN   = "warn"
	NOTE   = "note"


@dataclass(frozen=True)
class Follow(Decl):
	"""`follow name.labels when (form == 3) at ((rest << 8) | pointer_low)
	[hops = 127, total = 255];` (26.1475, plan B of 26.1464).

	A run whose last element is a pointer: where that element meets
	`condition`, the struct holding the run continues at message offset
	`offset`, both read over the element. Strictly backward, at most `hops`
	pointers and `total` bytes of elements, so the chain ends and its cost
	is a number the schema states. `validate` refuses a chain that breaks
	any of the three, and each backend copies the whole of it out.
	"""

	span: Span
	run: Expr
	condition: Expr
	offset: Expr
	attrs: tuple["Attr", ...]


@dataclass(frozen=True)
class Join(Decl):
	"""`join png_file.chunks when (kind == chunk_type.idat) take (body.data)
	[max = 268435456];` (26.1508, plan C step 2 of 26.1464).

	One byte run of each element of a run that meets `condition`, joined in
	order into the caller's buffer: PNG's IDAT bodies, one zlib stream cut
	over many chunks. `max` bounds the joined bytes, so a buffer that large
	always suffices and the caller allocates nothing more."""

	span: Span
	run: Expr
	condition: Expr
	take: Expr
	attrs: tuple["Attr", ...]


@dataclass(frozen=True)
class When(Decl):
	"""`when p.mode == 3 note legacy_framing "the length counts the header";`

	A predicate over one message, a severity, an identity and a default
	rendering (0051). The IDENTITY is the contract and the text is a
	default: a consumer with its own catalogue keys on the name and ignores
	the string, and one without it renders what the schema said.

	Evaluated once, in `validate`, and at no other point. No `when` may read
	another, so there is no order to define and no fixed point to reach --
	the flat model falls out of there being one execution point rather than
	out of a rule forbidding others.

	A predicate over members of TWO structs is not a `when`: it is a
	relation, and 0030 owns that.
	"""

	span: Span
	severity: Severity
	name: str
	text: str
	expr: Expr


def _readable(expr: Expr, schema: "Schema") -> bool:
	"""Whether a reader can evaluate an invariant's right side.

	Sizes of members, how many elements a run has where a `when` may ask it
	(26.2128), and arithmetic over them. `offset` has no evaluation here, and
	16.1 says what happens then: no recompute where the data place the member,
	and the field cannot be written. Nothing to refuse over.
	"""
	from situc.wellformed import counts_a_rule_run

	if isinstance(expr, IntLiteral):
		return True
	if isinstance(expr, Binary):
		return _readable(expr.left, schema) and _readable(expr.right, schema)
	return (isinstance(expr, Call) and len(expr.args) == 1
	        and isinstance(expr.args[0], (NameRef, Access))
	        and (expr.name == "size" or expr.name == "count"
	             and counts_a_rule_run(schema, expr.args[0])))


def refusal_named(decl: Invariant) -> str:
	"""What the refusal an invariant implies is called."""
	return decl.derived.replace(".", "_", 1) + "_contradicted"


def _refusal_of(decl: Invariant) -> When:
	"""`when s.total != <what it derives from> refuse ...`, for an invariant."""
	holder, _, field = decl.derived.partition(".")
	stated = Access(decl.span, NameRef(decl.span, holder), field)
	return When(decl.span, Severity.REFUSE, refusal_named(decl),
	            f"`{decl.derived}` does not say what it is derived from",
	            Binary(decl.span, "!=", stated, decl.expr))


def _bytes_after(decl: StructDecl) -> When:
	"""`when size(s) < remaining refuse s_bytes_after`, for `[fills_frame]`.

	A struct that fills its frame has nothing after it, and the frame's
	length is `remaining` read from the struct's start (26.980), so the
	statement is one every reader already holds (26.981).

	`<` and not `!=`: a frame too SHORT for the struct is a bounds refusal
	`validate` makes first, and `messages` -- which does not stop at the
	first -- would otherwise say bytes follow a struct that is cut off.
	"""
	span = next(attr.span for attr in decl.attrs if attr.name == "fills_frame")
	return When(span, Severity.REFUSE, f"{decl.name}_bytes_after",
	            f"bytes follow `{decl.name}` in its frame",
	            Binary(span, "<",
	                   Call(span, "size", (NameRef(span, decl.name),)),
	                   Remaining(span)))


@dataclass(frozen=True)
class Must(Node):
	"""One run-time constraint in a relation body (26.95, decision 0030).

	`must` rather than `require`, and the distinction is load-bearing. Section
	16 fixes `require` as a *build-time* capability gate whose failure is a
	compile error; this is a check over two values at run time. Reusing the
	word would give it two meanings in a language whose stated rule is one
	word per concept, and the run-time vocabulary already has a root:
	`must_eq` and `must_be_zero`, whose failures are `SITU_ERR_CONSTRAINT`
	exactly as this one's is.
	"""

	span: Span
	expr: Expr


@dataclass(frozen=True)
class RelationParam(Node):
	"""One message a relation is stated over: `request: fzn_frame`."""

	span: Span
	name: str			# the name the body refers to it by
	type_name: str			# the struct, possibly `outer::Header`


@dataclass(frozen=True)
class Reassemble(Decl):
	"""`reassemble pieces(f: frame) by same_message [index = f.head.index,
	count = f.head.chunks, piece = f.body, messages = 8, bytes = 65536,
	timeout = 30000, unit = ms];`

	One message from many datagrams (26.1123). The relation's equalities
	are the key that says which pieces belong together; `index` and
	`count` place a piece; `piece` is the bytes it carries; `messages` and
	`bytes` bound what is in flight; `timeout` drops a message whose pieces
	stopped coming. Every piece but the last is one stride long, the last
	no longer, and the stride is set by the first non-last piece to
	arrive (fuzznet's review, inbox 20261121T1000Z).
	"""

	span: Span
	name: str
	param: "RelationParam"
	relation: str
	attrs: tuple[Attr, ...] = ()


@dataclass(frozen=True)
class Evidence(Node):
	"""One line of an `identify`: `sufficient f.signature;`,
	`required f.first.kind == ihdr;`, `supporting extension "png";`.

	`expr` is a bare path -- the member's own constraint holds -- or a
	comparison over one; `extensions` is set instead for an `extension`
	item. The role decides what holding is worth (26.1124)."""

	span: Span
	role: str
	expr: Expr | None = None
	extensions: tuple[str, ...] = ()
	#: `text csv`: a heuristic named rather than written (26.1124).
	text: str | None = None


@dataclass(frozen=True)
class FieldValue:
	"""`busy = 1`, or `data[24] = 0` -- a field's bits, or some of them,
	held to a value by a `sequence` step (26.1265, 26.1273). `bits` is the
	(high, low) slice, the datasheet's numbering; None is the whole field."""

	name: str
	value: int
	#: A bound may name a `const` (26.1316): `addr[SLOT_BIT] -> slot`,
	#: resolved by the trace check once `--define` has had its say.
	bits: tuple[int | str, int | str] | None = None
	#: `addr -> slot`: the bits are bound to `slot` rather than held to a
	#: value, and where `slot` is already bound in the instance, held to
	#: what it holds (26.1314). `value` is unused then.
	bind: str | None = None

	def __str__(self) -> str:
		if self.bind is not None:
			if self.bits is None:
				return f"{self.name} -> {self.bind}"
			high, low = self.bits
			where = f"{high}" if high == low else f"{high}:{low}"
			return f"{self.name}[{where}] -> {self.bind}"
		if self.bits is None:
			return f"{self.name} = {self.value:#x}" if self.value > 9 \
				else f"{self.name} = {self.value}"
		high, low = self.bits
		where = f"{high}" if high == low else f"{high}:{low}"
		shown = f"{self.value:#x}" if self.value > 9 else str(self.value)
		return f"{self.name}[{where}] = {shown}"


@dataclass(frozen=True)
class SequenceStep(Node):
	"""One step of a `sequence`: an access, or a run of accesses, to a
	register.

	`lock` reads until the register reads 0 (a test-and-set semaphore,
	26.1258); `unlock` writes 0; `write` writes, with `fields` held to the
	values given; `read` reads once; `poll` reads until `fields` hold the
	values given, `bound` reads at most."""

	span: Span
	action: str
	register: str
	fields: tuple[FieldValue, ...] = ()
	bound: int | None = None
	#: `where (expr)`: true of the access that finishes the step, over its
	#: register's fields, the instance's bindings and the schema's
	#: constants (26.1314).
	where: "Expr | None" = None


#: The accesses a `sequence` step may be.
SEQUENCE_ACTIONS = ("lock", "unlock", "write", "read", "poll")


@dataclass(frozen=True)
class SequenceAny(Node):
	"""`any { write flash_data0; write flash_addr; }`: each access at most
	once, in any order, all optional (26.1272) -- the gateway's data and
	address writes, which openmlx4 makes in either order or not at all."""

	span: Span
	steps: tuple[SequenceStep, ...]


@dataclass(frozen=True)
class SequenceRepeat(Node):
	"""`repeat { gateway_tx; }`: the items, zero or more times (26.1272)."""

	span: Span
	items: tuple["SequenceItem", ...]


@dataclass(frozen=True)
class SequenceEither(Node):
	"""`either { ... } or { ... }`: one of the branches (26.1272)."""

	span: Span
	branches: tuple[tuple["SequenceItem", ...], ...]


@dataclass(frozen=True)
class UseCondition(Node):
	"""`flash_addr [addr[19] -> slot] where (addr != base)` at a sequence's
	use: field values, bindings and a condition added to every access to
	that register inside the sequence named, at any depth (26.1315). A
	part shared by reads and programs is constrained where it is used,
	not where it is written."""

	span: Span
	register: str
	fields: tuple[FieldValue, ...] = ()
	where: "Expr | None" = None


@dataclass(frozen=True)
class SequenceUse(Node):
	"""`gateway_tx;`: another sequence's items, here (26.1272). A sequence
	named this way is a part, not a root a trace is split into."""

	span: Span
	name: str
	conditions: tuple[UseCondition, ...] = ()


SequenceItem = (SequenceStep | SequenceAny | SequenceRepeat | SequenceEither
                | SequenceUse)


def sequence_steps(items: "tuple[SequenceItem, ...]") -> list[SequenceStep]:
	"""Every step written in `items`, at any depth, not through a use."""
	found: list[SequenceStep] = []
	for item in items:
		if isinstance(item, SequenceStep):
			found.append(item)
		elif isinstance(item, SequenceAny):
			found.extend(item.steps)
		elif isinstance(item, SequenceRepeat):
			found.extend(sequence_steps(item.items))
		elif isinstance(item, SequenceEither):
			for branch in item.branches:
				found.extend(sequence_steps(branch))
	return found


def sequence_uses(items: "tuple[SequenceItem, ...]") -> list[SequenceUse]:
	"""Every other sequence `items` names, at any depth."""
	found: list[SequenceUse] = []
	for item in items:
		if isinstance(item, SequenceUse):
			found.append(item)
		elif isinstance(item, SequenceRepeat):
			found.extend(sequence_uses(item.items))
		elif isinstance(item, SequenceEither):
			for branch in item.branches:
				found.extend(sequence_uses(branch))
	return found


@dataclass(frozen=True)
class Sequence(Decl):
	"""`sequence gateway_read { lock semap63; write flash_addr; ... }`

	The order a driver must access a `target mmio` schema's registers in
	(26.1265): what keeps openmlx4's card from being bricked, which no
	register describes. `situc verify --trace` holds a recorded trace of
	accesses to every sequence the schema declares."""

	span: Span
	name: str
	steps: tuple[SequenceItem, ...]


@dataclass(frozen=True)
class Identify(Decl):
	"""`identify png(f: png_head) [media = "image/png"] { ... }`

	How a file is recognised as this format (26.1124): evidence over a
	struct laid at the start of the file, naming the format's own members
	rather than restating them, each item `sufficient`, `required` or
	`supporting`, and the verdict a named level -- certain, likely,
	possible -- never a score."""

	span: Span
	name: str
	#: None for a text format, which has no struct at its start.
	param: "RelationParam | None"
	attrs: tuple[Attr, ...] = ()
	evidence: tuple[Evidence, ...] = ()


@dataclass(frozen=True)
class Replay(Decl):
	"""`replay session_window(f: frame) [counter = f.head.seq, window = 64];`

	Which messages a receiver accepts once (26.1120), in one of two forms
	the attributes decide: a COUNTER window -- the last `window` counters,
	DTLS's and IPsec's bitmap -- or a NONCE set with expiries, `capacity`
	of them, none further ahead than `ahead` in the caller's `unit`. Both
	peers must agree on either, which is why it is schema. The state is
	the caller's, handed to a `check` asked before the tag and a `record`
	asked after it: a replay costs no AEAD work and a forgery records
	nothing (fuzznet's review of the design).
	"""

	span: Span
	name: str
	param: "RelationParam"
	attrs: tuple[Attr, ...] = ()


@dataclass(frozen=True)
class Relation(Decl):
	"""`relation response_to(request: frame, response: frame) { ... }`

	A pure predicate over two views. It holds no state, allocates nothing, and
	does not know which messages exist -- the caller owns the pairing, and this
	answers only whether a pairing is well formed.

	**Parameter order is temporal**: the first is the message seen first. A
	dissector needs to say "response to frame N" and a fuzz harness needs to
	know which message to copy bytes *from*, so making order carry it means
	neither needs a second declaration and no relation can omit the fact.
	"""

	span: Span
	name: str
	params: tuple[RelationParam, ...]
	body: tuple[Must, ...]
	#: The exchange's retransmission and timing contract, where it states one
	#: (26.98). On the relation because the relation already identifies the
	#: exchange -- its equality constraints are the conversation key -- and
	#: both endpoints must agree on the policy, which is what makes it schema
	#: rather than a flag (0032).
	attrs: tuple[Attr, ...] = ()


_Kind = TypeVar("_Kind")


@dataclass
class Schema(Node):
	"""One parsed source file."""

	span: Span
	decls: list[Decl] = field(default_factory=list)

	def __post_init__(self) -> None:
		# What `_of` remembers, and the declarations it was read from: no
		# fields, so no walk over a node's fields or its dump meets them.
		self._seen: list[Decl] = []
		self._kinds: dict[type, list[Any]] = {}
		#: The declarations before `holders.hand_down` threaded each `at E
		#: from a` through the structs between: what the author wrote, which
		#: the unparser prints so that `from` survives a round trip
		#: (26.1608). None where nothing was handed down.
		self.as_written: list[Decl] | None = None

	@property
	def root(self) -> str:
		"""The file this compilation was invoked on.

		`import` splices another file's declarations into `decls`, ahead of
		this file's own, so position no longer says whose claim a
		declaration is -- `decl.span.source.path` does. A directive is a
		statement about the file it is written in, and this is what the
		whole-compilation ones are compared against.
		"""
		return self.span.source.path

	def _of(self, kind: type[_Kind]) -> list[_Kind]:
		"""The declarations of one kind, in order: a list the caller may keep.

		Remembered while `decls` holds the same objects. Scanned at each of
		the thousands of times a build asks, they were a seventh of what it
		costs (26.1590); compared by identity, since `kernels` puts a filled
		declaration in place of one that may equal it."""
		if len(self._seen) != len(self.decls) \
				or not all(map(operator.is_, self._seen, self.decls)):
			self._seen  = list(self.decls)
			self._kinds = {}
		held = self._kinds.get(kind)
		if held is None:
			held = self._kinds[kind] = [
				decl for decl in self.decls if isinstance(decl, kind)]
		return list(held)

	def structs(self) -> list[StructDecl]:
		return self._of(StructDecl)

	def enums(self) -> list[EnumDecl]:
		return self._of(EnumDecl)

	def token_sets(self) -> list[TokensDecl]:
		return self._of(TokensDecl)

	def policies(self) -> list[PolicyDecl]:
		return self._of(PolicyDecl)

	def registries(self) -> list[RegistryDecl]:
		return self._of(RegistryDecl)

	def consts(self) -> list[ConstDecl]:
		return self._of(ConstDecl)

	def follows(self) -> list[Follow]:
		return self._of(Follow)

	def joins(self) -> list[Join]:
		return self._of(Join)

	def grammars(self) -> list[GrammarDecl]:
		return self._of(GrammarDecl)

	def invariants(self) -> list[Invariant]:
		return self._of(Invariant)

	def whens(self) -> list[When]:
		"""What the schema says of a message, and what its invariants imply.

		An invariant was only ever written: `validate` passed a `total`
		contradicting its parts, so the schema stated what no reader held a
		sender to. It is a refusal as well, and being one here is what brings
		it to all four backends, both walkers and the signature (26.897).
		"""
		opened = {id(when) for when, _, _ in self.opened_whens()}
		return [*(decl for decl in self.decls if isinstance(decl, When)
		          and id(decl) not in opened),
		        *(_refusal_of(decl) for decl in self.invariants()
		          if _readable(decl.expr, self)),
		        *(_bytes_after(decl) for decl in self.structs()
		          if any(attr.name == "fills_frame" for attr in decl.attrs))]

	def opened_whens(self) -> list[tuple[When, str, str]]:
		"""The rules reading into a sealed region, with its struct and its
		name: asked when the region is opened, since until then its bytes are
		ciphertext, and by no `validate` (26.1533)."""
		from situc.invariant import paths_in

		sealed = {f"{decl.name}.{member.name}" for decl in self.structs()
		          for member in decl.members if isinstance(member, Sealed)}
		found: list[tuple[When, str, str]] = []
		if not sealed:
			return found
		for decl in self.decls:
			if not isinstance(decl, When):
				continue
			for path in paths_in(decl.expr):
				owner, _, rest = path.partition(".")
				region, dot, _ = rest.partition(".")
				if dot and f"{owner}.{region}" in sealed:
					found.append((decl, owner, region))
					break
		return found

	def relations(self) -> list[Relation]:
		return self._of(Relation)

	def identifies(self) -> list[Identify]:
		return self._of(Identify)

	def sequences(self) -> list[Sequence]:
		return self._of(Sequence)

	def replays(self) -> list[Replay]:
		return self._of(Replay)

	def reassemblies(self) -> list[Reassemble]:
		return self._of(Reassemble)

	def requirements(self) -> list[Requirement]:
		return self._of(Requirement)

	def markers(self) -> list[EndianMarkerDecl]:
		return self._of(EndianMarkerDecl)

	def varints(self) -> list[VarintDecl]:
		return self._of(VarintDecl)

	def codecs(self) -> list[CodecDecl]:
		return self._of(CodecDecl)

	def impls(self) -> list[ImplDecl]:
		return self._of(ImplDecl)

	@property
	def strictness(self) -> Strictness:
		"""Strict unless THIS schema says otherwise (section 14.5).

		The root file's, because strictness is a property of what is being
		compiled rather than of one struct: an imported file saying
		`strictness = lenient` used to make the importer lenient, from a
		line the importer never wrote. `wellformed` refuses an imported
		directive that disagrees, so the only one that can reach here is
		one the root file also holds.
		"""
		for decl in self.decls:
			if isinstance(decl, StrictnessDirective) \
					and decl.span.source.path == self.root:
				return decl.strictness
		return Strictness.STRICT
