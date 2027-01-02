"""Recursive-descent parser producing a well-formed AST.

Scope is the phase 1 static subset (project.md section 26.1). Every construct
belonging to a later phase is recognised by keyword and rejected with a
diagnostic naming the phase that will accept it, so a user meeting one knows
whether to wait or to rewrite the schema.

Hand-written rather than generated: no dependency (decision 0001), and the
diagnostics are the product.
"""

from __future__ import annotations

import dataclasses

from dataclasses import dataclass, field, replace
from enum import Enum
from collections.abc import Callable, Mapping
from typing import Any, TypeVar, cast

from situc import ast, guesses, kernels, namespaces, wellformed
from situc import tally as tallies
from situc.expr import (Env, evaluate, let_field_intervals, let_interval,
                        scalar_interval)
from situc.invariant import paths_in
from situc.types import BITS_PER_BYTE, ScalarKind, is_scalar_name
from situc.diagnostics import (SituError, Source, Span, error,
                               not_yet_implemented)
from situc.lexer import Token, TokenKind, tokenize
from situc.types import TEXT_ENCODINGS, WidthError, lookup, literal_bytes


EnumT = TypeVar("EnumT", bound=Enum)


@dataclass
class _CodecProperties:
	"""Accumulator for a codec body.

	Every default is the conservative one: a signature that says nothing claims
	nothing, which is the only safe reading of silence in a declaration the
	compiler cannot verify.
	"""

	expansion: ast.Expansion	= ast.Expansion.PRESERVING
	expansion_add: int		= 0	# BITS, per 0046
	ratio: tuple[int, int] | None	= None
	seekable: ast.Seekable		= ast.Seekable.NONE
	seekable_size: int | None	= None
	granularity: ast.Granularity	= ast.Granularity.STREAM
	granularity_size: int | None	= None
	systematic: bool		= False
	authenticated: bool		= False
	invertible: bool		= False
	deterministic: bool		= False
	error_propagating: bool		= False
	has_kernel: bool		= False
	kernel: ast.Kernel | None	= None
	pipeline: tuple[str, ...]	= ()
	tag_bytes: int | None		= None
	nonce_bytes: int | None		= None
	key_bytes: int | None		= None
	#: Which DERIVED property names the author wrote, accumulated as each
	#: branch assigns one. Names and not the words the author typed: one
	#: word can set more than one property -- `expansion = ratio_exact(8, 9)`
	#: sets `expansion` and `ratio`, `expansion = +5 bits` sets `expansion`
	#: and `expansion_add` -- and a map from words to properties would have
	#: to claim all of them for every form, which turns a `+N` form into a
	#: declaration that `ratio` is None and invents a disagreement.
	written: set[str]		= field(default_factory=set)

	def build(self, span: Span, name: str) -> ast.CodecDecl:
		return ast.CodecDecl(
			span              = span,
			name              = name,
			expansion         = self.expansion,
			expansion_add     = self.expansion_add,
			ratio             = self.ratio,
			seekable          = self.seekable,
			seekable_size     = self.seekable_size,
			granularity       = self.granularity,
			granularity_size  = self.granularity_size,
			systematic        = self.systematic,
			authenticated     = self.authenticated,
			invertible        = self.invertible,
			deterministic     = self.deterministic,
			error_propagating = self.error_propagating,
			has_kernel        = self.has_kernel,
			kernel            = self.kernel,
			pipeline          = self.pipeline,
			tag_bytes         = self.tag_bytes,
			nonce_bytes       = self.nonce_bytes,
			key_bytes         = self.key_bytes,
			written           = frozenset(self.written),
		)


def _spelled(text: str, quote: str) -> str:
	"""A literal as the schema wrote it, quotes and escapes included.

	Kept so the unparser can print `','` for a schema that wrote `','`
	rather than the `","` the bytes alone would give. The same idea as
	`IntLiteral.text`: a spelling that means the identical thing is still
	the author's, and a round trip that loses it has lost something nobody
	can get back.
	"""
	out = []
	for char in text:
		if char == "\\" or char == quote:
			out.append("\\" + char)
		elif char == "\n":
			out.append("\\n")
		elif char == "\t":
			out.append("\\t")
		elif char == "\r":
			out.append("\\r")
		elif char == "\0":
			out.append("\\0")
		elif " " <= char <= "~":
			out.append(char)
		else:
			# Escaped, including a character that IS a character: a
			# delimiter's bytes come from latin-1, so 0xC0 is `A` with a
			# grave accent and printing it raw would put a non-ASCII byte in
			# a `.situ` file AND change what the literal means under any
			# other encoding. `\xE9` re-parses to the same byte and says
			# which byte it is, which is what a binary delimiter needs.
			out.append(f"\\x{ord(char):02X}")
	return quote + "".join(out) + quote


def evaluate_literal(expr: ast.Expr) -> int | None:
	"""An integer literal, or None. Used where a property must be a constant
	the parser can see, rather than an expression a later pass folds."""
	return expr.value if isinstance(expr, ast.IntLiteral) else None

# Constructs recognised but not yet accepted, mapped to the phase that adds
# them (project.md section 26). Keyed by the keyword that introduces one.
FUTURE_CONSTRUCTS: dict[str, tuple[int, str]] = {}

#: Every word that opens a declaration. `parse_decl`'s own dispatch table is
#: the implementation and this is the name of the population, so a reader --
#: or a test that quantifies over the keywords -- has something to ask.
#:
#: 26.215 made the "unknown declaration" diagnostic spell its list from the
#: table rather than beside it, after the hand-written version went nine
#: declarations stale. The lesson had not reached the test that quantifies
#: over them: it carried 22 of the 23 and was missing `when`, so a keyword
#: could be added and the test named `every declaration keyword` would pass
#: without it (26.567).
#:
#: `register_block` is here and not in the table because it is dispatched
#: above it: a block contributes several declarations and the parser holds the
#: rest pending.
DECLARATION_KEYWORDS = frozenset({
	"namespace", "register", "register_block", "target", "endian",
	"bit_order", "encoding", "whitespace", "strictness", "import", "const",
	"enum", "tokens", "struct", "endian_marker", "varint_type", "codec",
	"impl", "require", "assert", "invariant", "when", "relation", "replay",
	"reassemble",
	"identify",
	"policy", "registry", "sequence", "grammar", "follow", "join",
})

# The settings a register or a register block may declare, from section 15.2.
REGISTER_SETTINGS = frozenset({"width", "access_width", "volatile", "no_rmw",
                               "reset"})


@dataclass
class _RegisterDefaults:
	"""Scoped defaults, which a `register_block` sets once for what it holds."""

	width: int | None        = None
	access_width: int | None = None
	volatile: bool           = True		# implicit under `target mmio` (15.1)
	no_rmw: bool             = False
	#: The value the register holds after reset (26.1268).
	reset: int | None        = None

	def copy(self) -> _RegisterDefaults:
		return _RegisterDefaults(self.width, self.access_width,
		                        self.volatile, self.no_rmw, self.reset)

# The attribute vocabulary is closed and fixed by the language, which is what
# makes `[` decidable: see disambiguate_bracket and
# doc/decision/0006-bracket-disambiguation.md. Names for later phases are
# listed now so the disambiguation does not change meaning as phases land.
#: A replay window's attributes (26.1120): the counter form's, the nonce
#: form's, and the clock's unit and the zero-expiry rule they share. Each
#: takes a value, so none is read as a bare attribute in brackets -- a
#: member called `capacity` still sizes an array.
REPLAY_ATTRIBUTES = frozenset({
	"counter", "window", "nonce", "expires", "capacity", "ahead", "unit",
	"expiry",
})

#: A reassembly's attributes (26.1123): where a piece sits, its bytes, and
#: the bounds on what is in flight. Each takes a value.
REASSEMBLE_ATTRIBUTES = frozenset({
	"index", "count", "piece", "messages", "bytes", "timeout",
	# The cap one value of a key field holds (fuzznet, inbox
	# 20261122T1804Z): `per = f.head.sender, per_max = 1`.
	"per", "per_max",
	# A piece's own deadline: the first piece's bounds the slot it opens.
	"expires",
	# The most pieces a message has (fuzznet, 2026-11-23): the marks are
	# sized by it rather than one bit a byte of capacity.
	"count_max",
})

#: An `identify`'s attributes (26.1124): the media type it answers with.
IDENTIFY_ATTRIBUTES = frozenset({"media"})

#: What one line of evidence is worth, in an `identify` body (26.1124).
EVIDENCE_ROLES = ("sufficient", "required", "supporting")

#: The text heuristics an `identify` may name: written once in each
#: matcher, never in a schema, since describing them would mean inventing
#: a programming language (the holder, 2026-11-20). Most specific last.
TEXT_HEURISTICS = ("utf8", "ascii", "csv", "json")

ATTRIBUTE_NAMES = frozenset({
	# 26.1120: a replay window's form and its state's size
	*REPLAY_ATTRIBUTES,
	*REASSEMBLE_ATTRIBUTES,
	# 26.1124: the media type a recognised format answers with
	*IDENTIFY_ATTRIBUTES,
	# section 8.2 - 8.6: layout and representation
	"allow_straddle", "require_aligned", "encoding", "nul_terminated",
	"endian", "bit_order", "size",
	# 26.898: the struct a run of bytes holds
	"holds",
	# 26.1099: the bytes a run may hold; 26.1473: the grammar it is in
	"chars", "matches",
	# 26.1475: a `follow`'s bounds on the pointers and the bytes behind them
	"hops", "total",
	# doc/decision/0054: what makes a recursive type describable. `depth` is
	# the format's own limit and `limit` is this build's cap, and they are two
	# names because a message deeper than the first is malformed while one
	# deeper than the second is well formed and refused anyway.
	"depth", "limit",
	# section 8.1: a packed-decimal field narrower than its digits, which is
	# what a register holding a control bit above the decimal is
	"bits",
	# section 8.6.1: how a delimiter is made inert inside the content
	"quoted", "escape",
	# section 8.6.2: one spelling per value for a text number
	"minimal",
	# 26.1166: the rules `[minimal]` ties together, one at a time, and the
	# two sign spellings situ refused whatever the schema said
	"leading_zeros", "hex_case", "plus_sign", "negative_zero",
	# 26.948: a fixed-width text number whose digits stop at a NUL or a
	# space, the rest of the width being padding -- ustar's numbers
	"padded",
	# section 8.6.4: what a delimited value ignores
	"trim", "case_insensitive",
	# 26.1165: what time a member holds -- an instant counted from an
	# epoch, or a duration -- in a unit both peers read off the schema
	"time", "duration", "epoch",
	# section 19.4: one file, more than one version of the protocol
	"since", "version",
	# 26.981: a struct its frame holds exactly, nothing after it
	"fills_frame",
	# 26.985: a run whose keys ascend, each above the one before
	"ascending",
	# decision 0050: a `parameter` fixed for a stream rather than varying
	# per message, which is what lets it reach an expression that moves a
	# member -- a dissector can carry a per-stream fact as a preference and
	# cannot carry a per-message one at all.
	"stream",
	# section 11.5: a weakening the lattice cannot derive
	"non_canonical",
	# section 8.3: host-dependent byte order
	"allow_host_dependent",
	# 26.889: where a member starts, from the struct that holds it
	"align",
	# section 8.8: reserved behaviour
	"must_be_zero", "must_be_one", "preserve", "unknown",
	# section 5.1 and 18.2: constraints
	"must_eq", "max", "min",
	# section 17.0: variant arm padding
	"equalize",
	# 26.98: the retransmission and timing contract of an exchange, on the
	# relation that already identifies one. Both endpoints must agree on
	# these, which is why they are schema rather than a command-line flag
	# (decision 0032).
	"timeout_ms", "retries",
	# 26.1039: a resend interval beside them, which makes `timeout_ms` the
	# exchange's total wait rather than each attempt's.
	"resend_ms",
	# and a second schedule for once part of the reply is held (fuzznet's
	# sec 1168).
	"resend_part_ms", "retries_part",
	# 26.1122: the sealed region a reply is matched behind, after its tag
	# verifies.
	"after",
	# section 14: cryptographic model
	"secret", "nonce", "covers", "allow_unverified_read", "trusted",
	# section 14.2: a checksum that covers its own bytes, taken as this
	"self_as",
	# Whether a `coded` region's transform runs before or after the tag that
	# covers it. `resolve._check_transform_tag_order` reads it and raises
	# three diagnostics of its own, and it was MISSING from this set --
	# found by widening the unknown-attribute walk, which then refused the
	# construct seven tests exercise (26.544). It survived because 0006
	# disambiguates a bracket holding `=` without consulting this list, and
	# `tag_order` always carries a value; a bare `[tag_order]` would not
	# have been read as an attribute at all.
	"tag_order",
	# decision 0038: a tag deliberately narrower than the one its codec
	# produces, which OSCORE does on constrained links
	"truncated",
	# section 15.2: register access modes and side effects (phase 10)
	"rw", "ro", "wo", "w1c", "w0c", "w1s", "w0s", "rc", "rs", "wo_once", "rsvd",
	"on_read", "on_write", "volatile", "no_rmw",
})

#: Attributes that always take a value, so a lone `[size]` can never be one
#: that says anything: each was asked for bare and refused (26.877). That is
#: what lets 0006's rule read such a name as a size (26.886) and still decide
#: from the vocabulary alone. `escape`, `nonce` and the flags are not here: a
#: lone `[escape]` means something, and so does a lone `[secret]`.
VALUE_ATTRIBUTES = frozenset({
	*REPLAY_ATTRIBUTES,
	*REASSEMBLE_ATTRIBUTES,
	*IDENTIFY_ATTRIBUTES,
	"size", "version", "since", "max", "min", "limit", "depth", "bits", "align",
	"retries", "timeout_ms", "resend_ms", "resend_part_ms", "retries_part", "after", "must_eq", "encoding", "endian", "bit_order",
	"self_as", "tag_order", "on_read", "on_write", "holds", "chars", "matches",
	"hops", "total",
	"time", "duration", "epoch", "leading_zeros", "hex_case",
})

def _alignment_of(member: ast.Member | None) -> int | None:
	"""`[align = n]`'s n, or None where the member carries none."""
	attr = next((one for one in getattr(member, "attrs", ())
	             if one.name == "align"), None)
	if attr is None:
		return None
	value = None if attr.value is None else evaluate_literal(attr.value)
	if value is None or value <= 0:
		raise error("`[align = n]` needs a positive literal alignment",
		            attr.span, label = "not a positive integer literal")
	return value


def _alignment_pad(span: Span, unit: int) -> ast.Pad:
	"""A pad no reader holds a sender to: what fills it is the sender's."""
	return ast.Pad(span, unit, (ast.Attr(span, "preserve", None),))


def _without_alignment(member: ast.Field) -> ast.Field:
	return replace(member, attrs=tuple(one for one in member.attrs
	                                   if one.name != "align"))


def _substitute(node: object, names: dict[str, "ast.Expr"]) -> object:
	"""`node` with every bare name in `names` replaced by its definition.

	A walk over the frozen dataclasses rather than one per member kind, so
	a member kind added later is covered without anybody remembering this
	(26.1056). Types are `TypeRef`s, not `NameRef`s, so a struct named like
	a value is untouched."""
	if isinstance(node, ast.NameRef):
		return names.get(node.name, node)
	put = _rebuilt(node, lambda one: _substitute(one, names))
	if isinstance(node, ast.Variant) and isinstance(put, ast.Variant) \
			and isinstance(node.written or node.discriminant, ast.NameRef):
		switched = node.written or node.discriminant
		assert isinstance(switched, ast.NameRef)
		if switched.name in names:
			return dataclasses.replace(put, named = switched.name)
	return put


def _numbered(switched: ast.Expr, arms: list[ast.VariantArm]
		) -> tuple[ast.Expr, tuple[ast.VariantArm, ...]]:
	"""A switch of which a `case` has several values, as one that has none:
	the arms by their number, and the number the switched value gives.

	`case 1, 9: a; case 4 .. 7: b;` over `k` is `(k == 1 || k == 9) * 1 +
	(k >= 4 && k <= 7) * 2`, and 0 is no case: an expression every reader
	switches on already (26.1882), so none of them has to know (26.2029)."""
	chosen: ast.Expr | None = None
	done  = []
	count = 0
	for arm in arms:
		if arm.value is None:
			done.append(arm)
			continue
		held: ast.Expr | None = None
		for one in arm.stands:
			span = one.span
			here: ast.Expr = ast.Binary(span, "==", switched, one.lo) \
				if one.hi is None else ast.Binary(
					span, "&&", ast.Binary(span, ">=", switched, one.lo),
					ast.Binary(span, "<=", switched, one.hi))
			held = here if held is None else ast.Binary(span, "||", held, here)
		assert held is not None
		count += 1
		number = ast.IntLiteral(arm.span, count, str(count))
		term   = ast.Binary(arm.span, "*", held, number)
		chosen = term if chosen is None else \
			ast.Binary(arm.span, "+", chosen, term)
		done.append(replace(arm, value = number))
	assert chosen is not None
	return chosen, tuple(done)


def _rebuilt(node: object, change: Callable[[object], object]) -> object:
	"""`node` with each node directly under it put through `change`, and
	`node` itself where that changed nothing."""
	if isinstance(node, tuple):
		parts = tuple(change(one) for one in node)
		same  = all(new is old for new, old in zip(parts, node))
		return node if same else parts
	if dataclasses.is_dataclass(node) and not isinstance(node, type):
		changed = {}
		for field in dataclasses.fields(node):
			held = getattr(node, field.name)
			if isinstance(held, (ast.Node, tuple)):
				new = change(held)
				if new is not held:
					changed[field.name] = new
		return dataclasses.replace(node, **changed) if changed else node
	return node


def _lets_expanded(lets: tuple["ast.Let", ...],
		members: tuple["ast.Member", ...] = ()) -> tuple["ast.Let", ...]:
	"""Each value's definition with the values before it substituted, each
	held to its width where it is named (26.1426)."""
	done: list[ast.Let] = []
	names: dict[str, ast.Expr] = {}
	for let in lets:
		expr = _substitute(let.expr, names)
		assert isinstance(expr, ast.Expr)
		written = None if let.written is None \
			else cast(ast.Expr, _substitute(let.written, names))
		done.append(dataclasses.replace(let, expr=expr, written=written))
		names[let.name] = _held(let, expr, members[:let.after])
	return tuple(done)


def _held(let: "ast.Let", expr: "ast.Expr",
		before: tuple["ast.Member", ...]) -> "ast.Expr":
	"""`expr` as a use of `let` reads it: held to the declared width.

	A getter holds a value to its width (26.1056), and a use of the name
	substituted the definition bare -- so `let u8 n = a * b; u8 p[n];`
	gave `n` as 14 and `p` 270 bytes, in every reader alike, and a later
	`let` over `n` computed from 270 too. Where the definition's interval,
	over the integer fields ahead of it, fits the width, it is what a hold
	would give and is substituted as it stands: no schema that was right
	changes. Elsewhere unsigned is masked, and signed is masked and
	sign-extended, `((v & m) ^ s) - s`. A 64-bit value is the arithmetic's
	own width and is never held.
	"""
	scalar = let.type_ref.scalar
	if scalar is None or scalar.bits >= 64:
		return expr
	bits   = scalar.bits
	signed = scalar.kind is ScalarKind.SINT
	room = scalar_interval(bits, signed)
	got = let_interval(expr, let_field_intervals(before))
	if got is not None and got.lo_known and got.hi is not None \
			and room.hi is not None \
			and room.lo <= got.lo and got.hi <= room.hi:
		return expr
	span = expr.span

	def number(value: int) -> "ast.Expr":
		return ast.IntLiteral(span, value, str(value))

	masked = ast.Binary(span, "&", expr, number((1 << bits) - 1))
	if not signed:
		return masked
	sign = number(1 << (bits - 1))
	return ast.Binary(span, "-", ast.Binary(span, "^", masked, sign), sign)


def _regions_win(members: tuple["ast.Member", ...]
		) -> tuple["ast.Member", ...]:
	"""A region this struct names wins over a span keyword of that name.

	`covers(before)`, `covers(after)` and `covers(message)` name spans of
	the message (26.1050, 26.1117) -- and `example/icmp` declares
	`authenticated message { ... }` and covers it with `covers(message)`,
	which 26.1117 read as the whole message and so changed what ICMP's
	checksum sums. A word the schema already gave a region keeps meaning
	that region: the keyword is the spelling for a struct that has none."""
	names: set[str] = set()

	def collect(held: tuple["ast.Member", ...]) -> None:
		for one in held:
			if isinstance(one, (ast.Authenticated, ast.Sealed)):
				names.add(one.name)
			inner = getattr(one, "members", None)
			if isinstance(inner, tuple):
				collect(inner)

	collect(members)
	spans = {"before", "after", "message"} & names
	if not spans:
		return members

	def rebuild(held: tuple["ast.Member", ...]) -> tuple["ast.Member", ...]:
		out: list[ast.Member] = []
		for one in held:
			if isinstance(one, ast.TagField):
				said = ("before" if one.before else "after" if one.after
				        else "message" if one.message else None)
				if said in spans:
					one = replace(one, covers=(said,), before=False,
					              after=False, message=False)
			inner = getattr(one, "members", None)
			if isinstance(inner, tuple) and not isinstance(one, ast.TagField):
				# Every block holding members is a frozen dataclass; the
				# Member base type does not say so to the checker.
				one = replace(cast(Any, one), members=rebuild(inner))
			out.append(one)
		return tuple(out)

	return rebuild(members)


def _expand_lets(members: tuple["ast.Member", ...],
		lets: tuple["ast.Let", ...]) -> tuple["ast.Member", ...]:
	"""Every member's expressions with the struct's values substituted, and a
	use before the value's declaration refused (26.1056)."""
	expanded = _lets_expanded(lets, members)
	for let in lets:
		for member in members[:let.after]:
			if let.name in ast.names_in(member):
				raise error(
					f"`{let.name}` is used before its `let`",
					member.span,
					label = "declared further down",
					notes = ["a value reads the fields before it, so a member "
					         "ahead of it cannot name it; move the `let` up "
					         "(26.1056)"])
	names = {let.name: _held(let, let.expr, members[:let.after])
	         for let in expanded}
	out = _substitute(members, names)
	assert isinstance(out, tuple)
	return out


def _member_values(schema: ast.Schema) -> None:
	"""`h.length`, where `length` is a value the struct of `h` names, reads as
	its definition over `h`'s own fields, as a bare name does (26.1880).

	A struct's own values are gone by the time it is parsed; one behind a
	member waits for the member's type, which an import may bring."""
	structs = {decl.name: decl for decl in schema.structs()}
	named = {decl.name: {let.name: (let, _held(let, let.expr,
	                                           decl.members[:let.after]))
	                     for let in decl.lets}
	         for decl in structs.values() if decl.lets}
	if not named:
		return
	fields = {decl.name: {one.name: one
	                      for one in wellformed._walk_members(decl.members)
	                      if isinstance(one, ast.Field)}
	          for decl in structs.values()}
	variants = {decl.name: {one.name
	                        for one in wellformed._walk_members(decl.members)
	                        if isinstance(one, ast.Variant)}
	            for decl in structs.values()}

	def held_by(expr: ast.Expr, owner: str) -> str | None:
		"""The struct type `expr` names one of, read inside `owner`."""
		if isinstance(expr, ast.NameRef):
			member = fields[owner].get(expr.name)
		elif isinstance(expr, ast.Access):
			inside = held_by(expr.base, owner)
			member = None if inside is None else fields[inside].get(expr.name)
		else:
			return None
		if member is None or member.array is not None \
				or member.repeat is not None \
				or member.type_ref.name not in structs:
			return None
		return member.type_ref.name

	def within(node: object, base: ast.Expr, owner: str,
			at: ast.Access) -> object:
		"""`node`, written inside `owner`, as whoever holds `base` reads it."""
		if isinstance(node, ast.NameRef) and node.name in variants[owner]:
			return ast.Access(at.span, base, node.name)
		if isinstance(node, ast.NameRef) and node.name in fields[owner]:
			if fields[owner][node.name].parameter:
				raise error(
					f"`{at.name}` reads `{node.name}`, a parameter of "
					f"`{owner}`", at.span,
					label = "a value over a parameter is read inside the "
					"struct only",
					notes = ["what the member was handed is known where it is "
					         "handed: write the arithmetic over that "
					         "(26.1880)"])
			return ast.Access(at.span, base, node.name)
		return _rebuilt(node, lambda one: within(one, base, owner, at))

	def read(node: object, owner: str,
			through: tuple[tuple[str, str], ...] = ()) -> object:
		if isinstance(node, ast.Access):
			inside = held_by(node.base, owner)
			value = named.get(inside or "", {}).get(node.name)
			if inside is not None and value is not None \
					and (inside, node.name) not in through:
				# What it reads may be a named value too, of a struct the
				# member holds (26.2109).
				return read(within(value[1], node.base, inside, node), owner,
				            (*through, (inside, node.name)))
		return _rebuilt(node, lambda one: read(one, owner, through))

	# The structs a value can be reached from: most of a schema is not read.
	holding = set(named)
	grown   = True
	while grown:
		grown = False
		for name, held in fields.items():
			if name not in holding and any(one.type_ref.name in holding
			                               for one in held.values()):
				holding.add(name)
				grown = True

	for at, decl in enumerate(schema.decls):
		if isinstance(decl, ast.StructDecl) \
				and any(one.type_ref.name in holding
				        for one in fields[decl.name].values()):
			members = read(decl.members, decl.name)
			lets    = _lets_read(decl, read)
			if members is not decl.members or lets is not decl.lets:
				schema.decls[at] = replace(
					decl, members=cast("tuple[ast.Member, ...]", members),
					lets=lets)


def _lets_read(decl: ast.StructDecl,
		read: Callable[[object, str], object]) -> tuple[ast.Let, ...]:
	"""The named values of `decl` with their definitions read, or the very
	tuple where nothing in them is."""
	held = tuple(replace(let, expr=cast(ast.Expr, read(let.expr, decl.name)),
	                     written=let.written and cast(
		                     ast.Expr, read(let.written, decl.name)))
	             for let in decl.lets)
	return held if any(new.expr is not old.expr
	                   for new, old in zip(held, decl.lets)) else decl.lets


def _element_values(schema: ast.Schema) -> None:
	"""`r[1].w` and `v.a.w`, where `w` is a value the element's or the arm's
	struct names, as its definition over that one's own fields (26.2109).
	After `_arms_below`, which says which reads are an arm's.

	One of an arm that is not chosen is 0, as a field of it is: where the
	definition is not 0 of fields that are, it is asked behind the switch."""
	structs = {decl.name: decl for decl in schema.structs()}
	named = {decl.name: {let.name: _held(let, let.expr,
	                                     decl.members[:let.after])
	                     for let in decl.lets}
	         for decl in structs.values() if decl.lets}
	if not named:
		return
	members = {decl.name: {getattr(one, "name", ""): one
	                       for one in wellformed._walk_members(decl.members)}
	           for decl in structs.values()}

	def type_of(member: object) -> str | None:
		return member.type_ref.name if isinstance(member, ast.Field) \
			and member.type_ref.name in structs else None

	def reached(expr: ast.Expr, owner: str) -> object:
		"""The member a run or a variant is, named as `h.run` is."""
		if isinstance(expr, ast.NameRef):
			return members[owner].get(expr.name)
		if isinstance(expr, ast.Access):
			held = type_of(reached(expr.base, owner))
			return None if held is None else members[held].get(expr.name)
		return None

	def within(node: object, owner: str,
			reach: Callable[[str], ast.Expr]) -> object:
		if isinstance(node, ast.NameRef):
			held = members[owner].get(node.name)
			if isinstance(held, ast.Field) and held.parameter:
				raise error(
					f"`{node.name}` is a parameter of `{owner}`", node.span,
					label = "a value over a parameter is read inside the "
					"struct only")
			return node if held is None else reach(node.name)
		if isinstance(node, ast.Access):
			base = within(node.base, owner, reach)
			if not isinstance(base, ast.Call):
				return node if base is node.base else replace(
					node, base=cast(ast.Expr, base))
			held_path = base.args[2]
			assert isinstance(held_path, ast.StringLiteral)
			return replace(base, args=(*base.args[:2], replace(
				held_path, value=f"{held_path.value}.{node.name}")))
		return _rebuilt(node, lambda one: within(one, owner, reach))

	numbers = {(decl.name, one.name): one.value
	           for decl in schema.enums() if decl.width is None
	           for one in decl.members}

	def stated(value: ast.Expr) -> ast.Expr:
		"""A case as a number, which a named value reads and no enum's name."""
		held = numbers.get((value.base.name, value.name)) \
			if isinstance(value, ast.Access) \
			and isinstance(value.base, ast.NameRef) else None
		return value if held is None else held

	def chosen(variant: ast.Variant, arm: ast.VariantArm, base: ast.Expr,
			owner: str) -> ast.Expr:
		"""Whether `arm` is the one `variant`, which `base` names, holds."""
		span     = base.span
		switched = variant.discriminant
		if isinstance(base, ast.Access):
			holder   = type_of(reached(base.base, owner))
			assert holder is not None, "`reached` found the variant in it"
			switched = cast(ast.Expr, within(
				switched, holder, lambda name: replace(base, name=name)))
		asks = [ast.Binary(span, "==", switched, stated(arm.value))] \
			if arm.value else [
				ast.Binary(span, "!=", switched, stated(one.value))
				for one in variant.arms if one.value]
		held: ast.Expr = asks[0] if asks else ast.IntLiteral(span, 1, "1")
		for one in asks[1:]:
			held = ast.Binary(span, "&&", held, one)
		return held

	def read(node: object, owner: str,
			through: tuple[tuple[str, str], ...] = ()) -> object:
		if isinstance(node, ast.Call) and node.name == ast.ELEMENT \
				and len(node.args) == 3 \
				and isinstance(node.args[2], ast.StringLiteral):
			base, index, path = node.args
			assert isinstance(path, ast.StringLiteral)
			steps  = path.value.split(".")
			member = reached(base, owner)
			asked: ast.Expr | None = None
			inner  = steps[:-1]
			if isinstance(member, ast.Variant):
				arm = next((one for one in member.arms
				            if getattr(one.member, "name", "") == steps[0]),
				           None)
				if arm is not None:
					asked = chosen(member, arm, base, owner)
				member = None if arm is None else arm.member
				inner  = inner[1:]
			at = type_of(member)
			for step in inner:
				at = None if at is None else type_of(members[at].get(step))
			value = named.get(at or "", {}).get(steps[-1])
			if at is not None and value is not None \
					and (at, steps[-1]) not in through \
					and not _reads_an_element(value):
				put = cast(ast.Expr, within(value, at, lambda name: replace(
					node, args=(base, index, ast.StringLiteral(
						path.span, ".".join([*steps[:-1], name]))))))
				if asked is not None \
						and _of_nothing(value, members[at]) != 0:
					put = ast.Binary(node.span, "*", asked, put)
				return read(put, owner, (*through, (at, steps[-1])))
		return _rebuilt(node, lambda one: read(one, owner, through))

	for at, decl in enumerate(schema.decls):
		if isinstance(decl, ast.StructDecl):
			new  = read(decl.members, decl.name)
			lets = _lets_read(decl, read)
			if new is not decl.members or lets is not decl.lets:
				schema.decls[at] = replace(
					decl, members=cast("tuple[ast.Member, ...]", new),
					lets=lets)


def _of_nothing(value: ast.Expr, fields: Mapping[str, object]) -> int | None:
	"""What `value` is where each field it reads is 0."""
	span = value.span
	read = _substitute(value, {name: ast.IntLiteral(span, 0, "0")
	                           for name in fields})
	return evaluate_literal(cast(ast.Expr, read))


def _reads_an_element(node: object) -> bool:
	"""Whether `node` holds an `ELEMENT` call, which no other one takes for
	its run."""
	if isinstance(node, tuple):
		return any(_reads_an_element(one) for one in node)
	if not dataclasses.is_dataclass(node) or isinstance(node, type):
		return False
	return isinstance(node, ast.Call) and node.name == ast.ELEMENT or any(
		_reads_an_element(getattr(node, field.name))
		for field in dataclasses.fields(node))


#: Where a member's size, place and arguments stand in it: what reads an
#: element of a run or a number of an arm (26.1895).
_MEASURES = frozenset({"size", "located", "arguments"})


def _arms_below(schema: ast.Schema) -> None:
	"""`h.opt.len`, a number of an arm of a variant `h`'s struct holds, as the
	read of it: an arm's member is known where the holder's type is, which is
	after the parse and may be in another file (26.1939)."""
	structs = {decl.name: decl for decl in schema.structs()}
	members = {decl.name: {getattr(one, "name", ""): one
	                       for one in wellformed._walk_members(decl.members)}
	           for decl in structs.values()}
	arms = {(name, held.name): frozenset(
	            arm.member.name for arm in held.arms
	            if isinstance(arm.member, ast.Field))
	        for name, own in members.items() for held in own.values()
	        if isinstance(held, ast.Variant)}
	if not arms:
		return

	def read(node: object, owner: str) -> object:
		if isinstance(node, ast.Access):
			path: list[str] = []
			held: ast.Expr = node
			while isinstance(held, ast.Access):
				path.insert(0, held.name)
				held = held.base
			if isinstance(held, ast.NameRef):
				steps, at = [held.name, *path], owner
				for depth, step in enumerate(steps[:-1]):
					if steps[depth + 1] in arms.get((at, step), ()):
						base: ast.Expr = ast.NameRef(held.span, steps[0])
						for name in steps[1:depth + 1]:
							base = ast.Access(node.span, base, name)
						return ast.Call(node.span, ast.ELEMENT, (
							base, ast.OnlyOne(node.span, 0, "0"),
							ast.StringLiteral(node.span,
							                  ".".join(steps[depth + 1:]))))
					member = members[at].get(step)
					if not isinstance(member, ast.Field) \
							or member.type_ref.name not in structs:
						break
					at = member.type_ref.name
			return node
		return _rebuilt(node, lambda one: read(one, owner))

	def member_read(node: object, owner: str) -> object:
		"""A member with what measures and places it, and those it holds,
		read."""
		if isinstance(node, tuple):
			return _rebuilt(node, lambda one: member_read(one, owner))
		if not dataclasses.is_dataclass(node) or isinstance(node, type):
			return node
		changed = {}
		for field in dataclasses.fields(node):
			held = getattr(node, field.name)
			if not isinstance(held, (ast.Node, tuple)):
				continue
			new = read(held, owner) if field.name in _MEASURES \
				else member_read(held, owner)
			if new is not held:
				changed[field.name] = new
		return dataclasses.replace(node, **changed) if changed else node

	for at, decl in enumerate(schema.decls):
		if isinstance(decl, ast.StructDecl):
			new  = member_read(decl.members, decl.name)
			lets = _lets_read(decl, read)
			if new is not decl.members or lets is not decl.lets:
				schema.decls[at] = replace(
					decl, members=cast("tuple[ast.Member, ...]", new),
					lets=lets)


def _lower_alignment(member: ast.Member) -> tuple[ast.Member, ...]:
	"""`u64 v [align = 8];` is a pad and a member, in the holder's coordinates.

	On an arm the pad belongs to the arm alone, so it becomes a variant of
	pads on the same discriminant, in front of this one: an arm that does not
	ask aligns by one, which is nothing. Every reader then has the shape it
	already has and a builder folds the two back into one value (26.889).

	The struct's own coordinates and not the arm's: the member is where the
	struct says it is, so how long a struct is never depends on where it
	sits, and an arm value can be made before it is placed.
	"""
	unit = _alignment_of(member)
	if unit is not None and isinstance(member, ast.Field):
		return _alignment_pad(member.span, unit), _without_alignment(member)
	if not isinstance(member, ast.Variant):
		return (member,)

	pads: list[ast.VariantArm] = []
	kept: list[ast.VariantArm] = []
	for arm in member.arms:
		held = _alignment_of(arm.member)
		pads.append(arm if arm.is_error else ast.VariantArm(
			arm.span, arm.value, _alignment_pad(arm.span, held or 1)))
		kept.append(replace(arm, member=_without_alignment(arm.member))
		            if held and isinstance(arm.member, ast.Field) else arm)
	if pads == list(member.arms) or kept == list(member.arms):
		return (member,)
	return (ast.Variant(member.span, f"{member.name}_align",
	                    member.discriminant, tuple(pads), ()),
	        replace(member, arms=tuple(kept)))


#: What a lone identifier in brackets is read as an attribute for.
BARE_ATTRIBUTE_NAMES = ATTRIBUTE_NAMES - VALUE_ATTRIBUTES

#: Section 8.6.2. The base a text-encoded number is written in. Three, each
#: because a format this targets writes numbers that way; a fourth would need
#: a reason beyond being arithmetically possible. `octal` had one on
#: 2026-10-30: cpio's portable `odc` header and every number in a ustar
#: header are octal text, and hull reads tar from registries and
#: `docker export` (suggestion/hull.md section 19, 26.756).
RADIX_KEYWORDS = {"decimal": 10, "hex": 16, "octal": 8}

#: `number u32 offset[size];` -- an integer in as many bytes as a field says
#: (26.1983), each byte a digit in base 256, which is why it is here. A word a
#: schema may have used for a type or a member, so it is this only before a
#: scalar and a name.
NUMBER_KEYWORD = "number"

#: `scaled i64 v until ","` -- base ten, and a point and an exponent
#: allowed (0056). In the radix slot because that is what it is: a
#: number written as text, whose scalar names the value's domain.
SCALED_KEYWORD = "scaled"

KERNEL_FAMILIES	= {family.value: family for family in ast.KernelFamily}
TARGET_KINDS	= {kind.value: kind for kind in ast.TargetKind}
STRICTNESS	= {level.value: level for level in ast.Strictness}
ENDIANS		= {endian.value: endian for endian in ast.Endian}
BIT_ORDERS	= {order.value: order for order in ast.BitOrder}
ENUM_DEFAULTS	= {default.value: default for default in ast.EnumDefault}
SEVERITIES	= {level.value: level for level in ast.Severity}

# Binary operator precedence, loosest first. Section 10 permits arithmetic and
# bitwise operators everywhere, comparison and boolean operators in constraints
# only; that restriction is a later pass's to enforce, not the parser's.
PRECEDENCE: tuple[tuple[str, ...], ...] = (
	("||",),
	("&&",),
	("|",),
	("^",),
	("&",),
	("==", "!="),
	("<", ">", "<=", ">="),
	("<<", ">>"),
	("+", "-"),
	("*", "/", "%"),
)

#: The level of each operator of PRECEDENCE.
BINDS = {op: level for level, ops in enumerate(PRECEDENCE) for op in ops}

UNARY_OPS = ("-", "~", "!")

# The operators whose operands C's precedence makes a trap of: each binds
# looser than a comparison, so a bare comparison beside one is its operand.
BITWISE		= ("&", "|", "^")
COMPARISONS	= ("==", "!=", "<", ">", "<=", ">=")


def _meant(directive: str, token: Token) -> list[str] | None:
	"""What the word another language has there is in situ, where known."""
	known = guesses.DIRECTIVES[directive].get(token.text)
	return None if known is None else [known]


class Parser:
	def __init__(self, source: Source) -> None:
		self.source = source
		self.tokens = tokenize(source)
		#: Expressions written in parentheses, by identity, holding each so
		#: no id is reused while the parse runs.
		self._parenthesised: dict[int, ast.Expr] = {}
		#: What the `encoding` directive has said so far. A delimiter written
		#: as a character is resolved as the parser reads it, so this is
		#: state rather than a later pass -- and `check_encoding_place`
		#: refuses a directive that arrives after a struct, which is what
		#: keeps "so far" and "the file's" the same thing.
		self.encodings: tuple[str, ...] = ("ascii",)
		#: What `whitespace` has declared, for a bare `skip` to mean. Empty
		#: until a directive says otherwise, and a bare `skip` with nothing
		#: here is refused rather than given a set somebody guessed.
		self.whitespace: tuple[int, ...] = ()
		self.whitespace_shown: tuple[str, ...] = ()
		self.pos    = 0
		#: The variants of the struct being read, and what the arms of each
		#: are called: a size behind one may read `opt.len` (26.1896).
		self._arms: dict[str, frozenset[str]] = {}
		# Set by `codec X extern { ... }`, which implies its own binding. The
		# implied impl is appended after the declaration so both spellings of a
		# binding reach the same place.
		self._pending_extern: tuple[str, Span] | None = None
		# A tlv region's item grammar, filled in as its argument list is read
		# and collected when the region node is built.
		self._tag_decode: tuple[ast.TagPart, ...] = ()
		self._tag_running: tuple[ast.TagPart, ...] = ()
		self._tag_extend: tuple[ast.TagExtension, ...] = ()
		self._value_size: ast.ValueSize | None    = None
		self._known: tuple[ast.KnownTag, ...]     = ()
		# A `register_block` lowers to several declarations; the rest are
		# handed back one at a time here.
		self._pending_block: list[ast.Decl] = []
		# Whether this is a schema, rather than an expression a layout
		# carries, where a `LOOKUP` is a call like any other.
		self._whole = False

	# -- token access ---------------------------------------------------

	@property
	def current(self) -> Token:
		return self.tokens[self.pos]

	def peek(self, ahead: int = 1) -> Token:
		return self.tokens[min(self.pos + ahead, len(self.tokens) - 1)]

	def advance(self) -> Token:
		token = self.tokens[self.pos]
		if token.kind is not TokenKind.EOF:
			self.pos += 1
		return token

	def accept_symbol(self, *symbols: str) -> Token | None:
		if self.current.is_symbol(*symbols):
			return self.advance()
		return None

	def accept_ident(self, *names: str) -> Token | None:
		if self.current.is_ident(*names):
			return self.advance()
		return None

	def expect_symbol(self, symbol: str, context: str,
			hint: list[str] | None = None) -> Token:
		token = self.accept_symbol(symbol)
		if token is None:
			raise error(
				f"expected `{symbol}` {context}, found {self.current.describe()}",
				self.current.span,
				label = f"expected `{symbol}` here",
				notes = hint,
			)
		return token

	def expect_ident(self, context: str, hint: list[str] | None = None) -> Token:
		if self.current.kind is not TokenKind.IDENT:
			raise error(
				f"expected {context}, found {self.current.describe()}",
				self.current.span,
				label = f"expected {context} here",
				notes = hint,
			)
		return self.advance()

	def expect_keyword(self, name: str, context: str) -> Token:
		token = self.accept_ident(name)
		if token is None:
			raise error(
				f"expected `{name}` {context}, found {self.current.describe()}",
				self.current.span,
				label = f"expected `{name}` here",
			)
		return token

	def span_from(self, start: Token) -> Span:
		return Span(self.source, start.span.start, self.tokens[self.pos - 1].span.end)

	# -- schema ---------------------------------------------------------

	def parse(self) -> ast.Schema:
		schema = ast.Schema(Span(self.source, 0, len(self.source.text)))
		self._whole = True

		while self.current.kind is not TokenKind.EOF or self._pending_block:
			if self._pending_block:
				schema.decls.append(self._pending_block.pop(0))
				continue
			schema.decls.append(self.parse_decl())
			if self._pending_extern is not None:
				name, span = self._pending_extern
				schema.decls.append(
					ast.ImplDecl(span, name, ast.ImplKind.EXTERN, None))
				self._pending_extern = None

		return schema

	def finish(self, schema: ast.Schema) -> ast.Schema:
		"""The passes that need a *whole* schema.

		Separated from reading declarations so that `import` can splice in
		another file's before any of them run: `wellformed.check` over a file
		whose imported types have not arrived yet would refuse names that are
		about to exist, and `namespaces.flatten` would flatten half a schema.
		"""
		namespaces.flatten(schema)
		_read_tables(schema)
		_number_arms_in_lets(schema)
		kernels.resolve_signatures(schema)
		_widen_byte_enum_fields(schema)
		_qualify_own_enum_arms(schema)
		_type_marker_parameters(schema)
		_fold_relation_constants(schema)
		_member_values(schema)
		_arms_below(schema)
		_element_values(schema)
		written = list(schema.decls)
		if tallies.exact_rules(schema) and schema.as_written is None:
			schema.as_written = written
		# Before the checks, so a start it hands down is held to every rule
		# a parameter written by hand is (26.1601).
		from situc import holders
		written = list(schema.decls)
		holders.hand_down(schema)
		if schema.decls != written and schema.as_written is None:
			schema.as_written = written
		wellformed.check(schema)
		# After the checks, so that a refusal is about what was written; and
		# checked again, as what the readers are handed.
		from situc import versions
		written = list(schema.decls)
		if versions.carry(schema):
			if schema.as_written is None:
				schema.as_written = written
			wellformed.check(schema)
		_number_enum_parameters(schema)
		return schema

	def parse_decl(self) -> ast.Decl:
		token = self.current

		if token.kind is not TokenKind.IDENT:
			raise error(
				f"expected a declaration, found {token.describe()}",
				token.span,
				label = "expected `struct`, `enum`, `const`, a directive or a requirement",
				notes = ["a `}` ends its declaration, with no `;` behind it"]
				if token.is_symbol(";") else
				["an attribute of the whole struct stands before its `{`: "
				 "`struct header [endian = little] { u16 a; }`"]
				if token.is_symbol("[") else
				["each `{` above has its `}` already"]
				if token.is_symbol("}") else None,
			)

		future = FUTURE_CONSTRUCTS.get(token.text)
		if future is not None:
			phase, described = future
			raise not_yet_implemented(described, token.span, phase)

		if token.text == "register_block":
			# The one declaration that lowers to several, so it cannot go in
			# the table below.
			self._pending_block = self.parse_register_block()
			return self._pending_block.pop(0)

		handlers: dict[str, Callable[[], ast.Decl]] = {
			"namespace":	self.parse_namespace,
			"register":	self.parse_register,
			"target":	self.parse_target,
			"endian":	self.parse_endian,
			"bit_order":	self.parse_bit_order,
			"encoding":	self.parse_encoding,
			"whitespace":	self.parse_whitespace,
			"strictness":	self.parse_strictness,
			"import":	self.parse_import,
			"const":	self.parse_const,
			"enum":		self.parse_enum,
			"tokens":	self.parse_tokens,
			"struct":	self.parse_struct,
			"endian_marker": self.parse_endian_marker,
			"varint_type":	self.parse_varint,
			"codec":	self.parse_codec,
			"impl":		self.parse_impl,
			"require":	self.parse_requirement,
			"assert":	self.parse_requirement,
			"invariant":	self.parse_invariant,
			"when":		self.parse_when,
			"relation":	self.parse_relation,
			"replay":	self.parse_replay,
			"reassemble":	self.parse_reassemble,
			"identify":	self.parse_identify,
			"policy":	self.parse_policy,
			"registry":	self.parse_registry,
			"sequence":	self.parse_sequence,
			"grammar":	self.parse_grammar,
			"follow":	self.parse_follow,
			"join":		self.parse_join,
		}

		handler = handlers.get(token.text)
		if handler is None:
			# Spelled from the table rather than written out beside it. The
			# hand-written list had gone nine declarations stale -- it named
			# neither `codec` nor `impl` nor `register`, so an author asking
			# the compiler what it takes was told a subset of it, which is
			# what an unproduced diagnostic loses (26.215).
			# From the named population rather than from the table, which
			# `test_the_keyword_set_is_the_dispatch_table` holds to it. The
			# two were one expression here and the set now has a name a test
			# can quantify over (26.567).
			spelled = ", ".join(f"`{name}`"
			                    for name in sorted(DECLARATION_KEYWORDS))
			raise error(
				f"unknown declaration `{token.text}`",
				token.span,
				label = "not a declaration keyword",
				notes = [*([guesses.DECLARATIONS[token.text]]
				           if token.text in guesses.DECLARATIONS else []),
				         f"expected one of {spelled}"],
			)

		return handler()

	# -- directives -----------------------------------------------------

	def parse_target(self) -> ast.TargetDirective:
		start = self.advance()
		token = self.expect_ident("a target kind")
		kind  = TARGET_KINDS.get(token.text)
		if kind is None:
			raise error(
				f"unknown target `{token.text}`",
				token.span,
				label = "expected `buffer`, `mmio` or `file`",
				notes = _meant("target", token),
			)

		append = False
		if self.current.is_ident("append"):
			flag = self.advance()
			if kind is not ast.TargetKind.FILE:
				raise error(
					f"`append` means nothing under `target {kind.value}`",
					flag.span,
					label = "only a file grows",
					notes = ["`append` makes the top-level extent growable and "
					         "every address `Unstable`; a buffer's extent is "
					         "the caller's and a register's is fixed by the bus"],
				)
			append = True

		self.expect_symbol(";", "after the target directive")
		return ast.TargetDirective(self.span_from(start), kind, append)

	def parse_endian(self) -> ast.EndianDirective:
		start  = self.advance()
		token  = self.expect_ident("an endianness")
		endian = ENDIANS.get(token.text)
		if endian is None:
			raise error(
				f"unknown endianness `{token.text}`",
				token.span,
				label = "expected `big`, `little` or `native`",
				notes = _meant("endian", token),
			)
		self.expect_symbol(";", "after the endian directive")
		return ast.EndianDirective(self.span_from(start), endian)

	def parse_register(self, defaults: _RegisterDefaults | None = None
			) -> ast.StructDecl:
		"""`register ctrl @ 0x00 { width = 32; ... bit enable [rw]; }`

		Lowered straight to a `StructDecl` carrying a `RegisterInfo`. A register
		*is* a struct -- a fixed-width container of fields at an offset -- so
		the layout solver, the lattice and the capability map all work on one
		unchanged, and only the backend needs to know it is emitting bus
		transactions (section 15.1).
		"""
		start   = self.advance()
		name    = self.expect_ident("a register name")
		address = None

		if self.accept_symbol("@") is not None:
			token   = self.current
			address = evaluate_literal(self.parse_expr())
			# `address < 0` cannot fire: `evaluate_literal` folds nothing,
			# so `@ -4` is a unary expression and arrives as None like any
			# other non-literal. The message is right for every input that
			# reaches it, which is why producing it is what settled this
			# and reading it was not (26.366).
			if address is None or address < 0:
				raise error("a register address must be a literal", token.span,
				            label="expected a number such as `0x00`")

		self.expect_symbol("{", "to open the register body")

		settings = _RegisterDefaults() if defaults is None else defaults.copy()
		members: list[ast.Member] = []

		while not self.current.is_symbol("}"):
			if self.current.kind is TokenKind.EOF:
				raise error("unexpected end of file inside a register",
				            self.current.span, label="expected `}`")
			if self._is_register_setting():
				self.parse_register_setting(settings)
				continue
			members.append(self.parse_member())

		self.expect_symbol("}", "to close the register body")
		span = self.span_from(start)

		if settings.width is None:
			raise error(f"register `{name.text}` declares no `width`", span,
			            label="expected `width = N;` in the body",
			            notes=["a register's width is the size of the object on "
			                   "the bus, and nothing else implies it"])
		if settings.access_width is None:
			raise error(f"register `{name.text}` declares no `access_width`", span,
			            label="expected `access_width = N;` in the body",
			            notes=["`target mmio` makes it mandatory (section 15.1): "
			                   "it decides whether a narrow field can be written "
			                   "without touching its neighbours",
			                   f"`access_width = {settings.width};` forbids partial "
			                   "access, which is the common case"])

		return ast.StructDecl(
			span     = span,
			name     = name.text,
			members  = tuple(members),
			register = ast.RegisterInfo(
				address      = address,
				width        = settings.width,
				access_width = settings.access_width,
				volatile     = settings.volatile,
				no_rmw       = settings.no_rmw,
				reset        = settings.reset,
			),
		)

	def parse_register_block(self) -> list[ast.Decl]:
		"""`register_block dma { width = 32; register a @ 0 { ... } }`

		Scoped defaults and nothing else (section 15.2): the block declares
		`width`, `access_width` and the flags once, and the registers inside
		inherit them. It is not a namespace and not a layout -- it disappears
		here, leaving the registers it contained.
		"""
		start = self.advance()
		self.expect_ident("a register block name")
		self.expect_symbol("{", "to open the register block")

		settings = _RegisterDefaults()
		found: list[ast.Decl] = []

		while not self.current.is_symbol("}"):
			if self.current.kind is TokenKind.EOF:
				raise error("unexpected end of file inside a register block",
				            self.current.span, label="expected `}`")
			if self._is_register_setting():
				self.parse_register_setting(settings)
			elif self.current.is_ident("register"):
				found.append(self.parse_register(settings))
			else:
				raise error(
					f"expected a register or a default, found "
					f"{self.current.describe()}",
					self.current.span,
					label = "a register block holds registers and scoped defaults",
					notes = ["`width`, `access_width`, `volatile`, `no_rmw` and "
					         "`reset` may "
					         "be declared once for every register in the block "
					         "(project.md section 15.2)"],
				)

		self.expect_symbol("}", "to close the register block")

		if not found:
			raise error("a register block declares no registers",
			            self.span_from(start), label="nothing to scope")
		return found

	def _is_register_setting(self) -> bool:
		return (self.current.kind is TokenKind.IDENT
		        and self.current.text in REGISTER_SETTINGS)

	def parse_register_setting(self, settings: _RegisterDefaults) -> None:
		token = self.advance()

		if token.text in ("volatile", "no_rmw"):
			setattr(settings, token.text, True)
		else:
			self.expect_symbol("=", f"after `{token.text}`")
			where = self.current
			value = evaluate_literal(self.parse_expr())
			if token.text == "reset":
				if value is None or value < 0:
					raise error("`reset` needs a literal, 0 or more",
					            where.span)
			elif value is None or value <= 0:
				raise error(f"`{token.text}` needs a positive literal", where.span)
			setattr(settings, token.text, value)

		self.expect_symbol(";", f"after `{token.text}`")

	def parse_namespace(self) -> ast.NamespaceDecl:
		"""`namespace outer { struct Header { ... } }`

		A block rather than a positional directive, deliberately. A repeated
		positional form would have to answer what a second one does to the
		declarations before it, and `endian` already answers that question the
		other way -- the last one wins, file-wide. Braces make the scope visible
		instead of arguable, and they are what the word means to anyone who has
		met C++. See doc/decision/0012-namespaces.md.
		"""
		start = self.advance()
		name  = self.expect_ident("a namespace name")
		self.expect_symbol("{", "to open the namespace", [
			"what a namespace holds stands in its braces: `namespace wire "
			"{ struct a { u8 b; } }`"] if self.current.is_symbol(";") else None)

		decls: list[ast.Decl] = []
		while not self.current.is_symbol("}"):
			if self.current.kind is TokenKind.EOF:
				raise error(
					"unexpected end of file inside a namespace",
					self.current.span,
					label = "expected `}`",
				)
			if self.current.is_ident("namespace"):
				raise not_yet_implemented(
					"a nested `namespace`", self.current.span, 12,
					notes = ["one level is supported; nesting needs the path "
					         "resolution rules of a later phase",
					         "a qualified name is written `outer::Header`"])
			decls.append(self.parse_decl())

		self.expect_symbol("}", "to close the namespace")
		return ast.NamespaceDecl(self.span_from(start), name.text, decls)

	def parse_strictness(self) -> ast.StrictnessDirective:
		"""`strictness = lenient;` (section 14.5).

		Spelled with `=` because it is a policy rather than a property of the
		data: `endian big` describes the bytes, `strictness = lenient` describes
		what the parser will put up with.
		"""
		start = self.advance()
		self.expect_symbol("=", "after `strictness`")
		token = self.expect_ident("a strictness")
		level = STRICTNESS.get(token.text)
		if level is None:
			raise error(
				f"unknown strictness `{token.text}`",
				token.span,
				label = "expected `strict` or `lenient`",
				notes = ["`strict` is the default and needs no directive; "
				         "`lenient` sets `canonical = NonCanonical` for the schema "
				         "(project.md section 14.5)"],
			)
		self.expect_symbol(";", "after the strictness directive")
		return ast.StrictnessDirective(self.span_from(start), level)

	def parse_bit_order(self) -> ast.BitOrderDirective:
		start = self.advance()
		token = self.expect_ident("a bit order")
		order = BIT_ORDERS.get(token.text)
		if order is None:
			raise error(
				f"unknown bit order `{token.text}`",
				token.span,
				label = "expected `msb_first` or `lsb_first`",
				notes = _meant("bit_order", token),
			)
		self.expect_symbol(";", "after the bit_order directive")
		return ast.BitOrderDirective(self.span_from(start), order)

	def parse_encoding(self) -> ast.EncodingDirective:
		"""`encoding utf8;` or `encoding ascii | iso8859_1;`.

		The `|` is the same alternation `[must_eq]` already takes and that
		`until` takes below: one spelling for "any of these", so a reader who
		has met it once has met all three.
		"""
		start = self.advance()
		names: list[str] = []
		while True:
			token = self.expect_ident("an encoding")
			if token.text not in TEXT_ENCODINGS:
				raise error(
					f"unknown encoding `{token.text}`",
					token.span,
					label = "not an encoding this compiler knows",
					notes = ["the encodings are "
					         + ", ".join(f"`{name}`"
					                     for name in sorted(TEXT_ENCODINGS)),
					         "a character literal is accepted only where every "
					         "one of them gives it the same single code unit, "
					         "so declaring several is a check rather than a "
					         "hedge"],
				)
			if token.text in names:
				raise error(
					f"`{token.text}` is listed twice",
					token.span,
					label = "already named",
				)
			names.append(token.text)
			if self.accept_symbol("|") is None:
				break

		self.expect_symbol(";", "after the encoding directive")
		self.encodings = tuple(names)
		return ast.EncodingDirective(self.span_from(start), self.encodings)

	def parse_whitespace(self) -> ast.WhitespaceDirective:
		"""`whitespace ' ' | '\\t' | '\\r' | '\\n';`

		The same alternation `encoding` and `until` take, and two refusals
		of its own: a repeat says nothing twice, and an alternative wider
		than a byte is a construct `skip` does not have.
		"""
		start = self.advance()
		values, shown = self._byte_set("the whitespace set")
		self.expect_symbol(";", "after the whitespace directive")
		self.whitespace       = values
		self.whitespace_shown = shown
		return ast.WhitespaceDirective(self.span_from(start), values, shown)

	def _byte_set(self, what: str) -> tuple[tuple[int, ...], tuple[str, ...]]:
		"""`' ' | '\\t'` -- single bytes, alternated, each written once.

		Bytes rather than strings, which is what separates this from
		`parse_until`. A skip is a membership test repeated -- while the
		next byte is one of these -- so a two-byte alternative would be a
		repeated match of a SEQUENCE, and situ has no such construct. Saying
		so at the literal is what makes the refusal readable: the character
		is named, and so is the encoding that gave it two bytes.
		"""
		values: list[int] = []
		shown: list[str]  = []
		seen: dict[int, Span] = {}

		while True:
			token = self.current

			if token.kind is TokenKind.CHAR:
				self.advance()
				raw = self._character_bytes(token)
				spelling = _spelled(token.text, "'")
			elif token.kind is TokenKind.STRING:
				self.advance()
				raw = token.text.encode("latin-1")
				spelling = _spelled(token.text, '"')
			else:
				raise error(
					f"{what} is written as characters",
					token.span,
					label = "expected a character",
					notes = ["`whitespace ' ' | '\\t' | '\\r' | '\\n';` -- "
					         "the bytes that may stand between tokens",
					         "one byte per alternative: this is a set a byte "
					         "is tested against, not a sequence to match"],
				)

			if len(raw) != 1:
				raise error(
					f"{spelling} is {len(raw)} bytes, and a skip tests one",
					token.span,
					label = f"{len(raw)} byte(s) under this file's encodings",
					notes = ["a skip runs while the NEXT BYTE is in the set, "
					         "so an alternative wider than a byte would be a "
					         "sequence to match rather than a set to test",
					         "the encodings are "
					         + " | ".join(self.encodings)],
				)
			byte = raw[0]
			if byte in seen:
				raise error(
					f"{spelling} is listed twice",
					token.span,
					label = "already in the set",
					notes = ["a byte is in the set or it is not, so a repeat "
					         "changes nothing and is more likely a typo"],
				)
			seen[byte] = token.span
			values.append(byte)
			shown.append(spelling)

			if self.accept_symbol("|") is None:
				break

		return tuple(values), tuple(shown)

	def parse_skip(self) -> ast.Skip | None:
		"""`skip`, or `skip ' ' | '\\t'`.

		A soft keyword in this one position, read the way `before` and `at`
		are, so no schema that used the word as a name stops parsing. The
		bare form means the file's `whitespace` set and is refused where
		there is none -- a default nobody declared is exactly the assumption
		the directive exists to remove.
		"""
		if not self.current.is_ident("skip"):
			return None

		start = self.advance()

		if self.current.kind in (TokenKind.CHAR, TokenKind.STRING):
			values, shown = self._byte_set("a skip set")
			return ast.Skip(self.span_from(start), values, shown)

		if not self.whitespace:
			raise error(
				"`skip` with no whitespace declared",
				self.span_from(start),
				label = "there is no set to skip",
				notes = ["`whitespace ' ' | '\\t' | '\\r' | '\\n';` above "
				         "the structs says what this format calls whitespace",
				         "or name the bytes here: `skip ' ' | '\\t'`",
				         "situ does not supply a set, because which bytes may "
				         "stand between tokens is the format's answer and the "
				         "formats disagree"],
			)

		return ast.Skip(self.span_from(start), self.whitespace,
		                self.whitespace_shown, declared = True)

	def parse_import(self) -> ast.ImportDirective:
		"""`import "path";` or `import std "path";`.

		`std` is a soft keyword, read the way `at` is: an identifier in this
		one position, so no schema that used it as a name stops parsing.

		A word rather than angle brackets, which decision 0006 settles for
		this tree generally -- and here it also avoids making the lexer
		context-sensitive, since `<kernels.situ>` lexes as five tokens and
		reassembling them is a rule the LSP and the unparser would both have
		to learn.
		"""
		start = self.advance()
		library = self.current.is_ident("std")
		if library:
			self.advance()
		if self.current.kind is not TokenKind.STRING:
			raise error(
				f"expected a quoted path, found {self.current.describe()}",
				self.current.span,
				label = "expected a string literal here",
				notes = ["another file is `import \"other.situ\";`, and one "
				         "that comes with situ `import std "
				         "\"std/kernels.situ\";`"],
			)
		path = self.advance()
		self.expect_symbol(";", "after the import directive")
		return ast.ImportDirective(self.span_from(start), path.text, library)

	# -- declarations ---------------------------------------------------

	def parse_const(self) -> ast.ConstDecl:
		start = self.advance()
		name  = self.expect_ident("a constant name")
		self.expect_symbol("=", "after the constant name", [
			"a constant has no type: `const limit = 3;`"]
			if self.current.kind is TokenKind.IDENT else None)
		value = (self.parse_table() if self.current.is_symbol("{")
		         else self.parse_expr())
		self.expect_symbol(";", "after the constant value")
		return ast.ConstDecl(self.span_from(start), name.text, value)

	def parse_table(self) -> ast.Expr:
		"""`{ 0, 32, 40, }`: what `const kbps` is, where it is read by an
		index (26.2038)."""
		start = self.advance()
		held: list[ast.Expr] = []
		while not self.current.is_symbol("}"):
			held.append(self.parse_expr())
			if not self.current.is_symbol(","):
				break
			self.advance()
		self.expect_symbol("}", "after the numbers of a table")
		return ast.Call(self.span_from(start), ast.TABLE, tuple(held))

	def parse_follow(self) -> ast.Follow:
		"""`follow s.run when (cond) at (offset) [hops = N, total = M];`
		(26.1475). The condition and the offset are read over the run's
		element, as a rule over a run reads its element."""
		start = self.advance()
		run = self.parse_expr()
		if not self.current.is_ident("when"):
			raise error("expected `when` after the run a `follow` follows",
			            self.current.span, label = "here",
			            notes = ["`follow name.labels when (form == 3) at "
			                     "((rest << 8) | pointer_low) [hops = 127, "
			                     "total = 255];`"])
		self.advance()
		self.expect_symbol("(", "before the pointer's condition")
		condition = self.parse_expr()
		self.expect_symbol(")", "after the pointer's condition")
		if not self.current.is_ident("at"):
			raise error("expected `at` and the offset the pointer names",
			            self.current.span, label = "here")
		self.advance()
		self.expect_symbol("(", "before the pointer's offset")
		offset = self.parse_expr()
		self.expect_symbol(")", "after the pointer's offset")
		attrs = tuple(self.parse_attrs())
		self.expect_symbol(";", "after the `follow`")
		return ast.Follow(self.span_from(start), run, condition, offset, attrs)

	def parse_join(self) -> ast.Join:
		"""`join s.run when (cond) take (member) [max = N];` (26.1508). The
		condition and the member are read over the run's element, as a
		`follow`'s are."""
		start = self.advance()
		run = self.parse_expr()
		if not self.current.is_ident("when"):
			raise error("expected `when` after the run a `join` reads",
			            self.current.span, label = "here",
			            notes = ["`join png_file.chunks when (kind =="
			                     " chunk_type.idat) take (body.data)"
			                     " [max = 268435456];`"])
		self.advance()
		self.expect_symbol("(", "before the elements' condition")
		condition = self.parse_expr()
		self.expect_symbol(")", "after the elements' condition")
		if not self.current.is_ident("take"):
			raise error("expected `take` and the member each element gives",
			            self.current.span, label = "here")
		self.advance()
		self.expect_symbol("(", "before the member taken")
		take = self.parse_expr()
		self.expect_symbol(")", "after the member taken")
		attrs = tuple(self.parse_attrs())
		self.expect_symbol(";", "after the `join`")
		return ast.Join(self.span_from(start), run, condition, take, attrs)

	def parse_grammar(self) -> ast.GrammarDecl:
		"""`grammar NAME = "pattern";` -- a regular language over bytes
		(26.1473). The pattern is compiled with the schema's environment,
		where a `<name>` it names is found."""
		start = self.advance()
		name  = self.expect_ident("a grammar name")
		self.expect_symbol("=", "after the grammar name")
		value = self.parse_expr()
		if not isinstance(value, ast.StringLiteral):
			raise error("a grammar is a pattern in a string literal",
			            value.span, label = "expected a string here",
			            notes = ['`grammar label = "[a-z]([a-z0-9-]*[a-z0-9])?";`'])
		self.expect_symbol(";", "after the grammar's pattern")
		return ast.GrammarDecl(self.span_from(start), name.text, value)

	def parse_enum(self) -> ast.EnumDecl:
		start = self.advance()
		name  = self.expect_ident("an enum name")
		self.expect_symbol(":", "after the enum name", [
			"an enum's type says how wide it is: `enum kind : u8 { a = 1 }`"])

		backing = self.parse_type_ref()
		if not backing.is_scalar:
			raise error(
				f"enum backing type must be a scalar, found `{backing.name}`",
				backing.span,
				label = "not a scalar type",
				notes = ["the backing type is mandatory and fixes the enum's width "
				         "(project.md section 8.7)"],
			)

		# `enum format : u8[2] { bmp = "BM" }` -- a byte run rather than a
		# scalar (0052). The brackets sit on the backing type because that
		# is what they describe: how wide one value of this enum is.
		width: int | None = None
		if self.current.is_symbol("["):
			span = self.current.span
			self.advance()
			size = self.parse_expr()
			self.expect_symbol("]", "after the enum's element count")
			if not isinstance(size, ast.IntLiteral) or size.value < 1:
				raise error(
					"an enum's element count is a positive literal",
					span,
					label = (f"a count of {size.value}"
					         if isinstance(size, ast.IntLiteral)
					         else "not a literal number"),
					notes = ["the count fixes how wide one value of this "
					         "enum is, so it cannot be computed"])
			if backing.name != "u8":
				raise error(
					f"a byte-run enum is backed by `u8`, found "
					f"`{backing.name}`",
					backing.span,
					label = "not `u8`",
					notes = ["the arms are literals, and a literal has no "
					         "byte order to give a wider element",
					         "an enum over wider values needs no brackets"])
			width = size.value

		self.expect_symbol("{", "to open the enum body")

		members: list[ast.EnumMember] = []
		default: ast.EnumDefault | None = None

		while not self.current.is_symbol("}"):
			if self.current.is_ident("default") and self.peek().is_symbol("="):
				default = self.parse_enum_default()
			else:
				members.append(self.parse_enum_member())

			if self.accept_symbol(",") is None:
				break

		self.expect_symbol("}", "to close the enum body", [
			"a comma stands between values: `a = 1, b = 2`"]
			if self.current.is_symbol(";") else None)
		return ast.EnumDecl(self.span_from(start), name.text, backing,
		                    tuple(members), default, width)

	def parse_enum_member(self) -> ast.EnumMember:
		name = self.expect_ident("an enum member name")
		self.expect_symbol("=", "after the enum member name", [
			"each value is written out, as the message has it: `a = 0, b = 1`"])
		value = self.parse_expr()
		return ast.EnumMember(self.span_from(name), name.text, value)

	def parse_enum_default(self) -> ast.EnumDefault:
		self.advance()
		self.advance()
		token   = self.expect_ident("`error` or `pass`")
		default = ENUM_DEFAULTS.get(token.text)
		if default is None:
			raise error(
				f"unknown enum default `{token.text}`",
				token.span,
				label = "expected `error` or `pass`",
				notes = ["`default = pass` accepts unknown values and sets "
				         "canonical = NonCanonical (project.md section 8.7)"],
			)
		return default

	def parse_tokens(self) -> ast.TokensDecl:
		"""`tokens verb [case_insensitive] { helo = "HELO", ... }` (0055).

		No backing type, and that absence is the construct. An enum names a
		scalar because the scalar says how wide one value is; a token set
		takes its extent from the member's delimiter, so there is nothing
		here for a backing type to decide and asking for one would invite
		the width rule this construct exists to be free of.
		"""
		start = self.advance()
		name  = self.expect_ident("a token set name")

		insensitive = False
		for attr in self.parse_attrs():
			if attr.name == "case_insensitive" and attr.value is None:
				insensitive = True
				continue
			raise error(
				f"`{attr.name}` is not a token set attribute",
				attr.span,
				label = "not read here",
				notes = ["a token set takes `[case_insensitive]` and nothing "
				         "else",
				         "an attribute nothing reads is worse than none "
				         "(project.md section 14.5)"])

		self.expect_symbol("{", "to open the token set body")

		members: list[ast.EnumMember] = []
		default: ast.EnumDefault | None = None

		while not self.current.is_symbol("}"):
			if self.current.is_ident("default") and self.peek().is_symbol("="):
				default = self.parse_enum_default()
			else:
				members.append(self.parse_enum_member())

			if self.accept_symbol(",") is None:
				break

		self.expect_symbol("}", "to close the token set body")
		return ast.TokensDecl(self.span_from(start), name.text,
		                      tuple(members), default, insensitive)

	def parse_policy(self) -> ast.PolicyDecl:
		"""`policy scope { estate, host }` (0070)."""
		start = self.advance()
		name  = self.expect_ident("a policy name")
		self.expect_symbol("{", "to open the policy's words")
		words: list[str] = []
		while not self.current.is_symbol("}"):
			words.append(self.expect_ident("a policy word").text)
			if self.accept_symbol(",") is None:
				break
		self.expect_symbol("}", "to close the policy's words")
		return ast.PolicyDecl(self.span_from(start), name.text, tuple(words))

	def parse_registry(self) -> ast.RegistryDecl:
		"""`registry name { "key" : type [attrs] "summary"; ... }` (0070).

		The key comes first because it is what a reader looks a cell up by;
		the type is a struct the cell's bytes are a message of; the summary
		last, being what a client shows rather than anything it checks."""
		start = self.advance()
		name  = self.expect_ident("a registry name")
		self.expect_symbol("{", "to open the registry")
		entries: list[ast.RegistryEntry] = []
		while not self.current.is_symbol("}"):
			if self.current.kind is not TokenKind.STRING:
				raise error(
					f"expected a key, found {self.current.describe()}",
					self.current.span,
					label = "a registry entry opens with its key, quoted")
			key = self.advance()
			self.expect_symbol(":", "between the key and its type")
			kind  = self.expect_ident("the cell's type")
			attrs = self.parse_attrs()
			summary: str | None = None
			if self.current.kind is TokenKind.STRING:
				summary = self.advance().text
			self.expect_symbol(";", "after the registry entry")
			entries.append(ast.RegistryEntry(
				self.span_from(key), key.text,
				ast.TypeRef(kind.span, kind.text), attrs, summary))
		self.expect_symbol("}", "to close the registry")
		return ast.RegistryDecl(self.span_from(start), name.text,
		                        tuple(entries))

	def parse_codec(self) -> ast.CodecDecl:
		"""`codec aes_ctr_128 { length_preserving; seekable = linear; ... }`

		Every property is optional and every default is the conservative one:
		not seekable, stream granularity, not systematic, not invertible. A
		signature that says nothing therefore claims nothing, which is the only
		safe reading of silence in a declaration the compiler cannot verify.
		"""
		start = self.advance()
		name  = self.expect_ident("a codec name")

		# `codec framed = rs |> interleave |> manchester;` -- a pipeline, whose
		# properties compose from its stages rather than being declared
		# (section 13.4).
		if self.accept_symbol("=") is not None:
			return self.parse_pipeline(start, name)

		# `codec X extern { ... }` is the section 13.2 spelling; the binding it
		# implies is recorded as a separate impl so both spellings converge.
		external = self.accept_ident("extern") is not None

		self.expect_symbol("{", "to open the codec body")

		properties     = _CodecProperties()
		seen: set[str] = set()

		while not self.current.is_symbol("}"):
			self.parse_codec_property(properties, seen)
			self.expect_symbol(";", "after the codec property")

		self.expect_symbol("}", "to close the codec body")
		span = self.span_from(start)

		self._pending_extern = (name.text, span) if external else None
		return properties.build(span, name.text)

	def parse_pipeline(self, start: Token, name: Token) -> ast.CodecDecl:
		"""`codec framed = rs_255_223 |> interleave(16) |> manchester;`

		The stages are named here and resolved later: a pipeline may name a
		codec declared below it, and requiring otherwise would make the order
		of a file carry meaning it does not have.
		"""
		stages = [self.expect_codec().text]
		self._skip_stage_arguments()

		while self.accept_symbol("|>") is not None:
			stages.append(self.expect_codec().text)
			self._skip_stage_arguments()

		self.expect_symbol(";", "after the pipeline")

		if len(stages) < 2:
			raise error(
				f"`{name.text}` is a pipeline of one stage",
				self.span_from(start),
				label = "expected `a |> b`",
				notes = ["a pipeline of one is the codec it names; say that "
				         "instead"],
			)

		return ast.CodecDecl(self.span_from(start), name.text,
		                     pipeline=tuple(stages))

	def _skip_stage_arguments(self) -> None:
		"""`interleave(16)`: a stage may be parameterised.

		The arguments belong to the stage's own kernel, which already has them;
		what a pipeline needs is the order of the stages.
		"""
		if self.current.is_symbol("("):
			self._skip_balanced("(", ")")

	def parse_codec_property(self, properties: _CodecProperties,
			seen: set[str]) -> None:
		negated = self.accept_ident("not") is not None
		token   = self.expect_ident("a codec property")

		if token.text in seen:
			raise error(f"`{token.text}` is given twice", token.span)
		seen.add(token.text)

		if token.text == "length_preserving":
			properties.expansion = ast.Expansion.PRESERVING
			properties.written.add("expansion")
		elif token.text == "expansion":
			self.expect_symbol("=", "after `expansion`")
			self.parse_expansion(properties)
		elif token.text == "seekable":
			properties.written.add("seekable")
			if negated:
				properties.seekable = ast.Seekable.NONE
			elif self.accept_symbol("=") is not None:
				properties.seekable = self._named(
					ast.Seekable, "seekability", properties,
					size="seekable_size")
			else:
				# Bare `seekable;` is the linear case, as in example 5.3.
				properties.seekable = ast.Seekable.LINEAR
		elif token.text == "granularity":
			self.expect_symbol("=", "after `granularity`")
			properties.written.add("granularity")
			properties.granularity = self._named(
				ast.Granularity, "granularity", properties,
				size="granularity_size")
		elif token.text == "kernel":
			self.expect_symbol("=", "after `kernel`")
			properties.kernel = self.parse_kernel()
			properties.has_kernel = True
		elif token.text in ("tag_bytes", "nonce_bytes", "key_bytes"):
			# A size the primitive produces or requires (0038). Bytes, and the
			# unit is in the name, so it cannot drift from a comment.
			self.expect_symbol("=", f"after `{token.text}`")
			where = self.current
			value = evaluate_literal(self.parse_expr())
			if value is None or value <= 0:
				raise error(
					f"`{token.text} = N` needs a literal byte count",
					where.span,
					label = "not a positive integer literal",
					notes = ["a size the compiler cannot see is one it cannot "
					         "check a field against (decision 0038)"],
				)
			setattr(properties, token.text, value)
		elif token.text in ("systematic", "authenticated", "invertible",
		                    "deterministic", "error_propagating"):
			setattr(properties, token.text, not negated)
			properties.written.add(token.text)
		else:
			raise error(
				f"unknown codec property `{token.text}`",
				token.span,
				label = "not a property of a transform",
				notes = ["the property set is fixed by section 13.2; a codec "
				         "cannot declare a property the lattice does not read"],
			)

	def parse_expansion(self, properties: _CodecProperties) -> None:
		if self.accept_symbol("+") is not None:
			token = self.current
			value = evaluate_literal(self.parse_expr())
			if value is None or value < 0:
				raise error("`expansion = +N` needs a literal byte count", token.span)
			properties.expansion = ast.Expansion.FIXED_ADD
			properties.written.update(("expansion", "expansion_add"))
			# `+5 bits` for a code whose growth is not a whole number of
			# them (0046): a five-bit CRC adds five, and there is no byte
			# count that says so. Bytes stay the default because every code
			# written before this one adds a whole number of them.
			if self.current.is_ident("bits"):
				self.advance()
				properties.expansion_add = value
			else:
				properties.expansion_add = value * BITS_PER_BYTE
			return

		token = self.expect_ident("an expansion form")

		if token.text == "unbounded":
			properties.expansion = ast.Expansion.UNBOUNDED
			properties.written.add("expansion")
			return

		if token.text in ("ratio_exact", "ratio_padded", "ratio_bounded"):
			self.expect_symbol("(", "before the ratio")
			first = evaluate_literal(self.parse_expr())
			self.expect_symbol(",", "between the ratio terms")
			second = evaluate_literal(self.parse_expr())
			self.expect_symbol(")", "after the ratio")

			if first is None or second is None or first <= 0 or second <= 0:
				raise error("a ratio needs two positive literals", token.span)

			properties.expansion = {
				"ratio_exact":   ast.Expansion.RATIO_EXACT,
				"ratio_padded":  ast.Expansion.RATIO_PADDED,
				"ratio_bounded": ast.Expansion.RATIO_BOUNDED,
			}[token.text]
			properties.ratio = (first, second)
			properties.written.update(("expansion", "ratio"))

			# `ratio_bounded(255, 254) + 1`: a code that expands by a ratio
			# and then appends a constant number of bytes (0048). COBS, SLIP
			# and PPP each append a frame delimiter, so a consumer sizing
			# from the ratio alone overruns by one on every encode -- and
			# the arithmetic for it was already here, `_expand` applying
			# `expansion_add` beside a ratio for a composed pipeline (0016).
			# What was missing was a way to SAY it.
			#
			# Spelled as the sum rather than as a third argument, because
			# the sum is what a consumer computes: `len * a / b + k`. A
			# third term inside something called a ratio would read as part
			# of the ratio.
			if self.current.is_symbol("+"):
				self.advance()
				where = self.current
				added = evaluate_literal(self.parse_expr())
				if added is None or added < 0:
					raise error(
						"an expansion addend needs a literal byte count",
						where.span,
						label = "not a non-negative integer literal",
						notes = ["`ratio_bounded(255, 254) + 1` is a ratio "
						         "and then a constant: a consumer sizes a "
						         "buffer as `len * 255 / 254 + 1` (0048)"],
					)
				properties.expansion_add = added * BITS_PER_BYTE
				properties.written.add("expansion_add")
			return

		raise error(
			f"unknown expansion form `{token.text}`",
			token.span,
			label = "expected `+N`, `+N bits`, `unbounded`, "
			        "`ratio_exact(a, b)`, `ratio_padded(a, b)` or "
			        "`ratio_bounded(a, b)`",
			notes = ["a ratio may carry an addend -- "
			         "`ratio_bounded(255, 254) + 1` is a code that expands "
			         "and then appends a constant (0048)",
			         "`+N bits` is for a growth no byte count says, which "
			         "is a code narrower than a byte (0046)"],
		)

	def _named(self, enum: type[EnumT], described: str,
			properties: _CodecProperties, size: str) -> EnumT:
		"""A property value that may carry a size: `block(16)`, `symbol(5)`,
		`blockwise(16)`, kept in the property `size` names.

		`blockwise`'s was parsed and dropped until 26.1065, so a schema could
		say how far a position moves and nothing could read it."""
		token = self.expect_ident(f"a {described}")

		for candidate in enum:
			if candidate.value != token.text:
				continue
			if self.current.is_symbol("("):
				self.advance()
				inner = self.current
				value = evaluate_literal(self.parse_expr())
				self.expect_symbol(")", "after the size")
				if value is None and not inner.is_ident("any"):
					raise error(f"`{token.text}` needs a literal size or `any`",
					            inner.span)
				setattr(properties, size, value)
				properties.written.add(size)
			return candidate

		options = ", ".join(f"`{item.value}`" for item in enum)
		raise error(f"unknown {described} `{token.text}`", token.span,
		            label = f"expected one of {options}")

	def parse_kernel(self) -> ast.Kernel:
		"""`kernel = polynomial(width = 32, poly = 0x04C11DB7, reflect);`

		The family decides which arguments mean what; this only reads them.
		What a kernel implies about capabilities is derived in
		`situc/kernels.py`, because a description the compiler can generate an
		implementation from is one whose properties it can compute rather than
		take on trust (section 13.1).
		"""
		start  = self.current
		token  = self.expect_ident("a kernel family")
		family = KERNEL_FAMILIES.get(token.text)

		if family is None:
			options = ", ".join(f"`{name}`" for name in sorted(KERNEL_FAMILIES))
			raise error(
				f"unknown kernel family `{token.text}`",
				token.span,
				label = "not one of the section 13.4 families",
				notes = [f"expected one of {options}",
				         "essentially every line code, FEC, scrambler and "
				         "framing code in practical use is one of these or a "
				         "pipeline of them"],
			)

		args: list[ast.Attr] = []
		if self.accept_symbol("(") is not None:
			while not self.current.is_symbol(")"):
				args.append(self.parse_attr())
				if self.accept_symbol(",") is None:
					break
			self.expect_symbol(")", "after the kernel arguments")

		return ast.Kernel(self.span_from(start), family, tuple(args))

	def parse_impl(self) -> ast.ImplDecl:
		"""`impl crc32 derived;` or `impl crc32 extern "my_fast_crc32";`"""
		start = self.advance()
		codec = self.expect_codec()
		kind  = self.expect_ident("`derived` or `extern`")

		if kind.text == "derived":
			self.expect_symbol(";", "after the impl binding")
			return ast.ImplDecl(self.span_from(start), codec.text,
			                    ast.ImplKind.DERIVED)

		if kind.text != "extern":
			raise error(f"unknown impl kind `{kind.text}`", kind.span,
			            label = "expected `derived` or `extern`")

		if self.current.kind is not TokenKind.STRING:
			raise error(
				"`extern` needs a quoted symbol name",
				self.current.span,
				label = "expected a string literal",
				notes = ['for example: impl crc32 extern "my_fast_crc32";'],
			)

		symbol = self.advance()
		self.expect_symbol(";", "after the impl binding")
		return ast.ImplDecl(self.span_from(start), codec.text,
		                    ast.ImplKind.EXTERN, symbol.text)

	def parse_varint(self) -> ast.VarintDecl:
		"""`varint_type leb128 { encoding = leb128; max_bits = 64; minimal; }`

		`minimal` is present or absent, never defaulted: section 17.0 lists
		non-minimal varint acceptance as an ambiguity that has to be resolved
		explicitly, because it decides whether the format can be canonical and
		the wrong answer is undetectable at runtime.
		"""
		start = self.advance()
		name  = self.expect_ident("a varint type name")
		self.expect_symbol("{", "to open the varint body")

		encoding: ast.VarintEncoding | None  = None
		transform: ast.VarintTransform | None = None
		max_bits: int | None                  = None
		max_bytes: int | None                 = None
		prefix: int | None                    = None
		minimal                               = False
		seen: set[str] = set()

		while not self.current.is_symbol("}"):
			prop = self.expect_ident("a varint property")
			if prop.text in seen:
				raise error(f"`{prop.text}` is given twice", prop.span)
			seen.add(prop.text)

			if prop.text == "minimal":
				minimal = True
			elif prop.text == "encoding":
				self.expect_symbol("=", "after `encoding`")
				encoding = self._varint_enum(ast.VarintEncoding, "encoding")
			elif prop.text == "transform":
				self.expect_symbol("=", "after `transform`")
				transform = self._varint_enum(ast.VarintTransform, "transform")
			elif prop.text == "max_bytes":
				self.expect_symbol("=", "after `max_bytes`")
				token = self.current
				max_bytes = evaluate_literal(self.parse_expr())
				if max_bytes is None or not 1 <= max_bytes <= 10:
					raise error(
						"`max_bytes` must be a literal from 1 to 10",
						token.span,
						label = ("out of range" if max_bytes is not None
						         else "not a literal"),
					)
			elif prop.text == "prefix":
				self.expect_symbol("=", "after `prefix`")
				token = self.current
				prefix = evaluate_literal(self.parse_expr())
				if prefix is None or not 1 <= prefix <= 8:
					raise error(
						"`prefix` must be a literal from 1 to 8",
						token.span,
						label = ("out of range" if prefix is not None
						         else "not a literal"),
					)
			elif prop.text == "max_bits":
				self.expect_symbol("=", "after `max_bits`")
				token = self.current
				max_bits = evaluate_literal(self.parse_expr())
				if max_bits is None or not 1 <= max_bits <= 64:
					raise error(
						"`max_bits` must be a literal from 1 to 64",
						token.span,
						label = ("out of range" if max_bits is not None
						         else "not a literal"),
					)
			else:
				raise error(
					f"unknown varint property `{prop.text}`",
					prop.span,
					label = "expected `encoding`, `transform`, `max_bits`,"
					        " `max_bytes`, `prefix` or `minimal`",
				)

			self.expect_symbol(";", "after the varint property")

		self.expect_symbol("}", "to close the varint body")

		if encoding is None:
			raise error(
				f"varint type `{name.text}` does not declare an encoding",
				self.span_from(start),
				label = "expected `encoding = leb128;`, or another a varint"
				        " can be",
			)
		if max_bits is None:
			raise error(
				f"varint type `{name.text}` does not declare `max_bits`",
				self.span_from(start),
				label = "expected `max_bits = N;`",
				notes = ["without it the worst-case encoded length is unknown, so "
				         "nothing downstream can be bounded"],
			)

		if (encoding in ast.PREFIXED) != (prefix is not None):
			raise error(
				f"`{name.text}` needs `prefix` if and only if it is `hpack` or"
				f" `lebprefix`",
				self.span_from(start),
				label = ("expected `prefix = N;`"
				         if prefix is None else "only those have a choice"),
				notes = ["it is how many bits of the first byte are the number's,"
				         " and the rest are the fields' before it"],
			)
		if encoding is ast.VarintEncoding.LEBPREFIX and not (
				prefix is not None and prefix <= 6):
			raise error(
				f"`{name.text}` cannot have {prefix} bits of its first byte",
				self.span_from(start),
				label = "expected 1 to 6",
				notes = ["the top bit is the continuation, and at seven nothing"
				         " is left of the byte for a field: that is `leb128`"],
			)
		if encoding is ast.VarintEncoding.SLEB128:
			if transform is not None:
				raise error(
					f"`{name.text}` is already signed",
					self.span_from(start),
					label = "`sleb128` has its sign in its last group",
				)
			# Not a claim about the bytes: the zigzag form is how a signed
			# value reaches an accessor, and `unparse` says nothing of it.
			transform = ast.VarintTransform.ZIGZAG

		decl = ast.VarintDecl(self.span_from(start), name.text, encoding,
		                      max_bits, minimal, transform, max_bytes, prefix)
		self._check_varint_width(decl, name)
		return decl

	def _check_varint_width(self, decl: ast.VarintDecl, name: Token) -> None:
		"""A declared `max_bytes` has to be able to hold `max_bits`.

		The bytes before the last carry seven bits each and the last carries
		what is left, so too few bytes is a type that cannot represent its own
		range. Too many is a type with a byte that can never be reached.

		`quic` has four widths and no groups: a length of one, two, four or
		eight bytes less the two bits that say which.
		"""
		if decl.encoding is ast.VarintEncoding.QUIC:
			if decl.declared_max_bytes is not None:
				raise error(
					f"`{name.text}` declares `max_bytes` on a `quic` encoding",
					decl.span,
					label = "`max_bits` decides it",
					notes = ["the first byte says the length, so the widest"
					         " value is the longest encoding"],
				)
			if decl.max_bits not in (6, 14, 30, 62):
				raise error(
					f"`{name.text}` cannot be {decl.max_bits} bits in a"
					f" `quic` encoding",
					decl.span,
					label = "expected 6, 14, 30 or 62",
					notes = ["one, two, four or eight bytes, less the two bits"
					         " that say which"],
				)
			return

		widest = {ast.VarintEncoding.EBML: 56, ast.VarintEncoding.EBML_ID: 64,
		          ast.VarintEncoding.UTF8: 36}.get(decl.encoding)
		if widest is not None and decl.max_bits > widest:
			raise error(
				f"`{name.text}` cannot be {decl.max_bits} bits in a"
				f" `{decl.encoding.value}` encoding",
				decl.span,
				label = f"expected at most {widest}",
				notes = ["the first byte runs out of bits to say a width with"],
			)
		if decl.encoding is ast.VarintEncoding.EBML_ID and decl.max_bits % 8:
			raise error(
				f"`{name.text}` cannot be {decl.max_bits} bits in an `ebml_id`"
				f" encoding",
				decl.span,
				label = "expected a multiple of eight",
				notes = ["an ID is its bytes, the width's marker with them"],
			)

		if decl.encoding is ast.VarintEncoding.LACING \
				and not 8 <= decl.max_bits <= 32:
			raise error(
				f"`{name.text}` cannot be {decl.max_bits} bits in a `lacing`"
				f" encoding",
				decl.span,
				label = "expected 8 to 32",
				notes = ["a byte adds 255 at most, so a number of more bits"
				         " is longer than a message"],
			)

		if decl.encoding is ast.VarintEncoding.BERTAG and decl.max_bits % 7:
			raise error(
				f"`{name.text}` cannot be {decl.max_bits} bits in a `bertag`"
				f" encoding",
				decl.span,
				label = "expected a multiple of seven",
				notes = ["each following octet holds seven bits, and no reader"
				         " here stops part way through one"],
			)

		if decl.encoding in ast.MARKED or decl.encoding in ast.PREFIXED \
				or decl.encoding in ast.VARINT_CODE \
				or decl.encoding is ast.VarintEncoding.LACING:
			if decl.declared_max_bytes is not None:
				raise error(
					f"`{name.text}` declares `max_bytes` on a"
					f" `{decl.encoding.value}` encoding",
					decl.span,
					label = "`max_bits` decides it",
					notes = ["its own form says the length, so the widest value"
					         " is the longest encoding"],
				)
			return

		if decl.declared_max_bytes is None:
			return

		left = decl.terminal_bits
		if left > 8:
			raise error(
				f"`{name.text}` cannot hold {decl.max_bits} bits in"
				f" {decl.max_bytes} bytes",
				decl.span,
				label = f"the last byte would have to carry {left}",
				notes = [f"the first {decl.max_bytes - 1} carry seven bits each,"
				         f" and the last carries what is left",
				         f"{decl.max_bits} bits needs at least"
				         f" {(decl.max_bits + 6) // 7} bytes"],
			)
		if left < 1:
			raise error(
				f"`{name.text}` declares more bytes than {decl.max_bits} bits"
				f" can fill",
				decl.span,
				label = f"{decl.max_bytes} bytes is at least"
				        f" {7 * (decl.max_bytes - 1) + 1} bits",
				notes = ["a byte that can never be reached is a byte a decoder"
				         " would have to refuse, which is a rule nobody wrote"],
			)

	def _varint_enum(self, enum: type[EnumT], described: str) -> EnumT:
		token = self.expect_ident(f"a varint {described}")
		for candidate in enum:
			if candidate.value == token.text:
				return candidate

		options = ", ".join(f"`{item.value}`" for item in enum)
		raise error(f"unknown {described} `{token.text}`", token.span,
		            label = f"expected one of {options}")

	def parse_endian_marker(self) -> ast.EndianMarkerDecl:
		"""`endian_marker byte_order : u16 { little = 0x4949, big = 0x4D4D, }`

		Exactly two members, named for the orders they select. Naming them
		anything else would leave the compiler guessing which is which, and a
		wrong guess here is undetectable at runtime.
		"""
		start = self.advance()
		name  = self.expect_ident("a marker name")
		self.expect_symbol(":", "after the marker name")

		backing = self.parse_type_ref()
		if not backing.is_scalar or backing.scalar is None:
			raise error(
				f"marker backing type must be a scalar, found `{backing.name}`",
				backing.span,
				label = "not a scalar type",
			)
		if backing.scalar.is_bit_packed:
			raise error(
				f"marker backing type `{backing.name}` is not a whole number of bytes",
				backing.span,
				label = "must be byte-sized",
				notes = ["the marker is read before its own byte order is known, "
				         "so it has to be a plain byte sequence"],
			)

		self.expect_symbol("{", "to open the marker body")

		# An order may be named more than once: a format that writes two
		# values for one order -- pcap's microsecond and nanosecond magics
		# -- states both, and the first is what a writer emits (26.975).
		seen: dict[str, ast.Expr] = {}
		also: dict[str, list[ast.Expr]] = {"little": [], "big": []}
		while not self.current.is_symbol("}"):
			member = self.expect_ident("`little` or `big`")
			if member.text not in ("little", "big"):
				raise error(
					f"unknown marker member `{member.text}`",
					member.span,
					label = "expected `little` or `big`",
				)

			self.expect_symbol("=", "after the marker member name")
			if member.text in seen:
				also[member.text].append(self.parse_expr())
			else:
				seen[member.text] = self.parse_expr()

			if self.accept_symbol(",") is None:
				break

		self.expect_symbol("}", "to close the marker body")

		missing = sorted({"little", "big"} - set(seen))
		if missing:
			raise error(
				f"marker `{name.text}` does not declare {' or '.join(missing)}",
				self.span_from(start),
				label = "both orders must be given",
				notes = ["a marker that names only one order cannot select the other"],
			)

		# A value can say one order. Named for both, every reader would
		# have to pick, and a wrong pick reads the whole message swapped.
		values = {order: [getattr(one, "value", None)
		                  for one in (seen[order], *also[order])]
		          for order in ("little", "big")}
		both = sorted({one for one in values["little"] if one is not None}
		              & {one for one in values["big"] if one is not None})
		if both:
			raise error(
				f"marker `{name.text}` names 0x{both[0]:X} for both orders",
				self.span_from(start),
				label = "a value says one byte order",
				notes = ["every reader compares the marker against the "
				         "`little` values, so one also given for `big` would "
				         "be read as little and validate as either"])
		return ast.EndianMarkerDecl(self.span_from(start), name.text, backing,
		                            seen["little"], seen["big"],
		                            tuple(also["little"]), tuple(also["big"]))

	def parse_marker_field(self) -> ast.MarkerField:
		start = self.advance()
		name  = self.expect_ident("the marker's name")
		attrs = self.parse_attrs()
		self.expect_symbol(";", "after the marker field")
		return ast.MarkerField(self.span_from(start), name.text, attrs)

	def parse_struct(self) -> ast.StructDecl:
		start = self.advance()
		name  = self.expect_ident("a struct name")
		attrs = self.parse_attrs()
		# What C++, a function and Kaitai write, and situ does not (26.2120).
		self.expect_symbol("{", "to open the struct body", [
			"what a struct is handed is declared in its body: "
			"`struct s { parameter u16 n [stream]; u8 text[n]; }`, held as "
			"`s(n = length) m;`"] if self.current.is_symbol("(") else None)

		lets: list[ast.Let] = []
		self._arms = {}
		members = self.parse_members(lets)

		self.expect_symbol("}", "to close the struct body")
		written = members
		if lets:
			members = _expand_lets(members, tuple(lets))
		members = _regions_win(members)
		return ast.StructDecl(self.span_from(start), name.text, members, attrs,
		                      lets=_lets_expanded(tuple(lets), written))

	def parse_members(self, lets: list[ast.Let] | None = None
			) -> tuple[ast.Member, ...]:
		members: list[ast.Member] = []
		while not self.current.is_symbol("}"):
			if self.current.kind is TokenKind.EOF:
				raise error(
					"unexpected end of file inside a struct body",
					self.current.span,
					label = "expected `}`",
				)
			if self.current.is_ident("let"):
				if lets is None:
					raise error(
						"`let` inside a block",
						self.current.span,
						label = "a struct's named value is the struct's",
						notes = ["write it at the struct's top level, after "
						         "the fields it reads (26.1056)"])
				lets.append(self.parse_let(len(members)))
				continue
			members.extend(_lower_alignment(self.parse_member()))
		return tuple(members)

	def parse_let(self, after: int) -> ast.Let:
		"""`let u64 offset = high << 32 | low;` (26.1056)."""
		start = self.advance()
		type_ref = self.parse_type_ref()
		name = self.expect_ident("the value's name", [
			f"its type stands first: `let u32 {type_ref.name} = ...;`"]
			if self.current.is_symbol("=") else None)
		attrs = self.parse_attrs()
		self.expect_symbol("=", "before the value's definition")
		expr = ast.with_elements(self.parse_expr(), self._arms)
		self.expect_symbol(";", "after the value's definition")
		if type_ref.scalar is None or type_ref.scalar.kind.name not in (
				"UINT", "SINT"):
			raise error(
				f"`let {type_ref.name}` is not an integer",
				type_ref.span,
				label = "a named value is a number its fields assemble",
				notes = ["say its width as an integer type: u8 to u64, i8 "
				         "to i64 (26.1056)"])
		plain = ast.let_plain(expr)
		return ast.Let(self.span_from(start), name.text, type_ref, plain, after,
		               attrs, None if plain is expr else expr)

	def _refuse_a_statement(self) -> None:
		"""`if (flag) { ... }` and its like, which read as a type's name. A
		type may have the name, so what follows it has to be a statement's."""
		token = self.current
		meant = guesses.IN_A_STRUCT.get(token.text)
		after = self.peek()
		if meant is None:
			return
		if token.text in ("struct", "union"):
			told = after.is_symbol("{") or (after.kind is TokenKind.IDENT
			                                and self.peek(2).is_symbol("{"))
		elif after.is_symbol("("):
			# `t(n = 3) m;` hands a struct its arguments.
			told = not (self.peek(2).kind is TokenKind.IDENT
			            and self.peek(3).is_symbol("="))
		elif token.text in ("repeat", "loop", "foreach"):
			told = after.kind in (TokenKind.IDENT, TokenKind.INT) \
				and self.peek(2).is_symbol("{") or after.is_symbol("(")
		elif token.text in ("align", "pad", "skip", "padding"):
			told = after.kind is TokenKind.INT
		elif token.text in ("optional",):	# no word of situ's grammar
			told = after.kind is TokenKind.IDENT and is_scalar_name(after.text)
		else:
			told = after.kind is TokenKind.IDENT and self.peek(2).is_symbol(
				"<", ">", "<=", ">=", "==", "!=", "&&", "||", ".", "+", "-")
		if told:
			raise error(f"situ has no `{token.text}` in a struct", token.span,
			            label = "expected a member here", notes = [meant])

	def parse_member(self) -> ast.Member:
		token = self.current
		if token.kind is TokenKind.IDENT:
			self._refuse_a_statement()

		if token.kind is TokenKind.IDENT:
			future = FUTURE_CONSTRUCTS.get(token.text)
			if future is not None:
				phase, described = future
				raise not_yet_implemented(described, token.span, phase)

			if token.text in RADIX_KEYWORDS \
					or token.text == SCALED_KEYWORD:
				return self.parse_text_field()
			if token.text == NUMBER_KEYWORD and self._opens_a_number():
				return self.parse_sized_number()
			if token.text == "endian_marker":
				return self.parse_marker_field()
			if token.text == "peek":
				return self.parse_peek()
			if token.text == "parameter":
				return self.parse_parameter()
			if token.text == "reserved":
				return self.parse_reserved()
			if token.text == "preamble":
				return self.parse_preamble()
			if token.text == "pad_to":
				return self.parse_pad()
			if token.text == "pad_random":
				return self.parse_pad_random()
			if token.text == "positional":
				return self.parse_positional()
			if token.text == "variant":
				return self.parse_variant()
			if token.text == "opaque":
				return self.parse_opaque()
			if token.text == "indexed":
				return self.parse_indexed()
			if token.text == "tlv":
				return self.parse_tlv()
			if token.text == "coded":
				return self.parse_coded()
			if token.text == "authenticated":
				return self.parse_authenticated()
			if token.text == "sealed":
				return self.parse_sealed()
			if token.text in ("tag", "checksum"):
				return self.parse_tag_field()

		return self.parse_field()

	def parse_positional(self) -> ast.PositionalBlock:
		start = self.advance()
		self.expect_symbol("{", "to open the positional block")
		members = self.parse_members()
		self.expect_symbol("}", "to close the positional block")
		return ast.PositionalBlock(self.span_from(start), members)

	def parse_opaque(self) -> ast.Opaque:
		"""`opaque ciphertext [hdr.length];`"""
		start = self.advance()
		name  = self.expect_ident("a region name")
		self.expect_symbol("[", "before the region size")
		size = ast.with_elements(self.parse_expr(), self._arms)
		self.expect_symbol("]", "after the region size")
		attrs = self.parse_attrs()
		self.expect_symbol(";", "after the opaque region")
		return ast.Opaque(self.span_from(start), name.text, size, attrs)

	def parse_indexed(self) -> ast.Indexed:
		"""`indexed(offset_type = u16, count = hdr.n) { Record entries[]; }`"""
		start = self.advance()
		self.expect_symbol("(", "before the index arguments")

		args: list[ast.Attr] = []
		while not self.current.is_symbol(")"):
			args.append(self.parse_attr())
			if self.accept_symbol(",") is None:
				break

		self.expect_symbol(")", "after the index arguments")
		self.expect_symbol("{", "to open the indexed block")
		members = self.parse_members()
		self.expect_symbol("}", "to close the indexed block")

		if len(members) != 1:
			raise error(
				"an `indexed` region holds exactly one element declaration",
				self.span_from(start),
				label = f"found {len(members)}",
				notes = ["the offset table indexes one array; several would need "
				         "several tables"],
			)

		name = members[0].name if isinstance(members[0], ast.Field) else "entries"
		base, holder = self._index_base(args)
		return ast.Indexed(self.span_from(start), name, tuple(args), members,
		                   base, holder)

	def _index_base(self, args: list[ast.Attr]) -> tuple[ast.IndexBase, str | None]:
		"""`base = region`, `base = message`, or `base = <member>` (0024).

		Absent means the region, which is the one answer that cannot name a
		byte outside it. Section 9.3 has written `base = table_start` since
		before there was a parser for it, and nothing read the argument at all.
		"""
		for arg in args:
			if arg.name != "base":
				continue
			if not isinstance(arg.value, ast.NameRef):
				raise error(
					"`base` names what the offsets are measured from",
					arg.span,
					label = "expected a name here",
					notes = ["one of `region`, `message`, or a member declared"
					         " before this one"],
				)
			if arg.value.name == "region":
				return ast.IndexBase.REGION, None
			if arg.value.name == "message":
				return ast.IndexBase.MESSAGE, None
			return ast.IndexBase.MEMBER, arg.value.name

		return ast.IndexBase.REGION, None

	def parse_coded(self) -> ast.Coded:
		"""`coded body(aes_ctr_128) { u16 kind; u8 rest[remaining]; }`

		The codec's properties decide what the interior keeps: a
		length-preserving, byte-granular, linearly seekable transform leaves
		fixed offsets and single-field mutation intact, while a stream cipher
		with no seekability does not. None of that is decided here.
		"""
		start = self.advance()
		name  = self.expect_ident("a region name")
		self.expect_symbol("(", "before the codec name")
		codec = self.expect_codec()

		args: list[ast.Attr] = []
		while self.accept_symbol(",") is not None:
			args.append(self.parse_attr())

		self.expect_symbol(")", "after the codec arguments")
		until  = self.parse_until()
		# Before the attributes, matching `tag u8[16] covers(a, b) [attrs]`.
		# The clause says what the transform runs over, which is nearer to the
		# codec than to a knob, so it reads next to it.
		covers = self.parse_covers()
		attrs  = self.parse_attrs()
		self.expect_symbol("{", "to open the coded region")
		members = self.parse_members()
		self.expect_symbol("}", "to close the coded region")

		return ast.Coded(self.span_from(start), name.text, codec.text,
		                 tuple(args), members, attrs, covers, until)

	def parse_authenticated(self) -> ast.Authenticated:
		"""`authenticated { ... }`, or `authenticated header { ... }`.

		The name is optional and defaults to the keyword, which is what makes
		`covers(authenticated)` and the map entry addressable in the common case
		of one such region per struct. See
		doc/decision/0010-region-and-tag-names.md.
		"""
		start = self.advance()
		name  = self.optional_region_name("authenticated")
		attrs = self.parse_attrs()
		self.expect_symbol("{", "to open the authenticated block")
		members = self.parse_members()
		self.expect_symbol("}", "to close the authenticated block")

		return ast.Authenticated(self.span_from(start), name, members, attrs)

	def parse_sealed(self) -> ast.Sealed:
		"""`sealed(aes_gcm_128, nonce = nonce) { u16 inner_kind; }`

		The same shape as `coded`, because it is `coded` plus authentication
		(decision 0009). The region name is optional here as it is not for
		`coded`: 5.3 writes `sealed(...)` with no name and then addresses the
		region as `Packet.sealed`.
		"""
		start = self.advance()
		name  = self.optional_region_name("sealed")
		self.expect_symbol("(", "before the codec name")
		codec = self.expect_codec()

		args: list[ast.Attr] = []
		while self.accept_symbol(",") is not None:
			args.append(self.parse_attr())

		self.expect_symbol(")", "after the codec arguments")
		# Where `coded` takes it, and for the same reason: the clause says
		# where the encoded bytes stop, which belongs next to the codec
		# rather than among the knobs. `coded` reads `until` then `covers`
		# then the attributes; `sealed` has no `covers`, so it is `until`
		# then the attributes (26.535).
		until = self.parse_until()
		attrs = self.parse_attrs()
		self.expect_symbol("{", "to open the sealed region")
		members = self.parse_members()
		self.expect_symbol("}", "to close the sealed region")

		return ast.Sealed(self.span_from(start), name, codec.text,
		                  tuple(args), members, attrs, until)

	def parse_tag_field(self) -> ast.TagField:
		"""`tag u8[16] covers(hdr, body);` and the same for `checksum`.

		`covers` is a bare clause rather than an attribute because the grammar
		of section 7 puts it there, and because a coverage list is not a flag on
		the field -- it is the thing the field is for.
		"""
		start = self.advance()
		kind  = (ast.TagKind.TAG if start.text == "tag" else ast.TagKind.CHECKSUM)

		type_ref = self.parse_type_ref()
		name     = self.optional_region_name(start.text)
		array    = self.parse_array_spec()

		# A sub-byte checksum IS its scalar: `checksum u5 crc covers(token)`.
		# USB's token packet carries a five-bit CRC over eleven bits, and a
		# run of five-bit checksums is not something anybody writes -- so a
		# length is required exactly where it says something, which is a byte
		# string, and refused where it would be noise (0046).
		# A CHECKSUM only. A sub-byte `tag` is not a narrow spelling of
		# anything -- it is illegal, because 14.3 hands a region's interior
		# out on that tag and no AEAD produces five bits -- and `place_tag`
		# says so in those terms. Keying this on the scalar alone answered
		# `tag u3[16]` with "a sub-byte tag is one value, not a run", which
		# is true of the length and silent about the real fault (0046).
		narrow = (kind is ast.TagKind.CHECKSUM
		          and type_ref.scalar is not None
		          and type_ref.scalar.is_bit_packed)

		if array is None and not narrow:
			raise error(
				f"`{start.text}` needs a length",
				self.current.span,
				label = f"expected `[N]` after the type",
				notes = [f"a {start.text} is a byte string, so its width is part of "
				         "the declaration: `tag u8[16];`",
				         "a sub-byte one is written without a length, the type "
				         "being the width: `checksum u5 crc covers(token)` (0046)"],
			)

		if array is not None and narrow:
			assert type_ref.scalar is not None
			raise error(
				f"a sub-byte {start.text} is one value, not a run",
				array.span,
				label = "remove the length",
				notes = [f"`{type_ref.name}` is {type_ref.scalar.bits} bits, "
				         "which is the whole of it (0046)"],
			)

		covers = self.parse_covers()
		# `covers(before)`: every byte of the message ahead of the tag
		# (26.1050). Alone, since what it covers is the message's and not a
		# region of this struct's, so it cannot share a list with regions.
		# `after` and `message` are its twins (26.1117): every byte of the
		# message from the end of the tag's own struct, and every byte of
		# it, the tag's own read as `[self_as]`.
		spans = [one for one in ("before", "after", "message")
		         if one in covers]
		if spans and len(covers) > 1:
			said = spans[0]
			raise error(
				f"`{said}` covers bytes of the message rather than regions "
				f"of this struct, and cannot be listed with regions or "
				f"with another span",
				self.span_from(start),
				label = "here",
				notes = [f"write `covers({said})` alone; it already includes "
				         f"every region it reaches"],
			)
		before  = spans == ["before"]
		after   = spans == ["after"]
		message = spans == ["message"]
		if spans:
			covers = ()
		# After `covers`, because it names bytes the algorithm reaches before
		# this message's and reads as the same question continued (14.2a).
		prefix = self.parse_prefix()
		# And after `prefix`, because the codec runs over both: the prefix
		# is bytes it reaches before this message's (0053).
		codec  = self.parse_checksum_codec(start.text)
		attrs  = self.parse_attrs()
		self.expect_symbol(";", f"after the {start.text} declaration")

		if spans and prefix is not None:
			raise error(
				f"`covers({spans[0]})` with a `prefix`",
				self.span_from(start),
				label = "here",
				notes = ["a prefix is bytes ahead of the message, and `before` "
				         "is the message ahead of the tag; no format sums "
				         "both, so neither is guessed at"],
			)
		return ast.TagField(self.span_from(start), name, type_ref, array,
		                    covers, kind, attrs, prefix, codec, before,
		                    after, message)

	def parse_checksum_codec(self, keyword: str) -> str | None:
		"""`is crc32`, naming the codec that computes this checksum (0053).

		Refused on a `tag` here rather than in `wellformed`, because the
		word is only meaningful on the one construct: situ does not
		implement AEAD, and 14.1 is right about that. What it does implement
		is every `derived` codec, which is the case 14.1 was not written
		about.
		"""
		if not (self.current.kind is TokenKind.IDENT
				and self.current.text == "is"):
			return None

		span = self.advance().span
		name = self.expect_codec()
		if keyword != "checksum":
			raise error(
				"a `tag` does not name the codec that computes it",
				span,
				label = "only a `checksum` may",
				notes = ["situ does not implement authenticated encryption: "
				         "constant-time behaviour and key handling are not a "
				         "layout compiler's to own (section 14.1)",
				         "a checksum over a `derived` codec is the other "
				         "case -- no key, and situ already generates the "
				         "algorithm from its kernel description"])
		return name.text

	def parse_prefix(self) -> str | None:
		"""`prefix(udp_pseudo)`, or nothing.

		One struct rather than a list: it is a layout the caller builds and
		hands over whole, and two of them would raise an ordering question the
		protocols that need this do not have.
		"""
		if not (self.current.kind is TokenKind.IDENT
				and self.current.text == "prefix"):
			return None

		self.advance()
		self.expect_symbol("(", "before the prefix struct")
		name = self.expect_ident("a struct name")
		self.expect_symbol(")", "after the prefix struct")
		return name.text

	def parse_covers(self) -> tuple[str, ...]:
		"""`covers(a, b)`, or nothing at all, which means inference."""
		if not (self.current.kind is TokenKind.IDENT
				and self.current.text == "covers"):
			return ()

		self.advance()
		self.expect_symbol("(", "before the covered regions")

		names: list[str] = []
		while not self.current.is_symbol(")"):
			names.append(self.expect_ident("a region name").text)
			if self.accept_symbol(",") is None:
				break

		self.expect_symbol(")", "after the covered regions")

		if not names:
			raise error(
				"`covers()` covers nothing",
				self.span_from(self.tokens[self.pos - 1]),
				label = "expected at least one region name",
				notes = ["omit the clause entirely to cover every authenticated "
				         "and sealed region in the struct (project.md section 14.1)"],
			)

		return tuple(names)

	def optional_region_name(self, default: str) -> str:
		"""A name where the grammar allows one to be left out.

		Unambiguous by construction: what follows an unnamed region is `(` or
		`{` or `[`, never an identifier.
		"""
		if self.current.kind is TokenKind.IDENT and self.current.text != "covers":
			return self.advance().text
		return default

	def parse_tlv(self) -> ast.Tlv:
		"""`tlv options (tag_type = u8, known = { ... }, unknown = error);`

		Both the simple and the general form of section 9.5 parse here: the
		general form is the same argument list with `tag_decode`, `value_size`
		and `duplicate_tags` present. Nothing about the shape differs, so
		nothing about the parse does either.
		"""
		start = self.advance()
		name  = self.expect_ident("a region name")
		self.expect_symbol("(", "before the tlv arguments")

		self._tag_decode  = ()
		self._tag_running = ()
		self._tag_extend  = ()
		self._value_size  = None
		self._known       = ()
		args: list[ast.Attr] = []
		while not self.current.is_symbol(")"):
			args.append(self.parse_tlv_argument())
			if self.accept_symbol(",") is None:
				break

		self.expect_symbol(")", "after the tlv arguments")
		attrs = self.parse_attrs()
		self.expect_symbol(";", "after the tlv region")

		span  = self.span_from(start)
		sizes = self._value_size
		return ast.Tlv(
			span       = span,
			name       = name.text,
			args       = tuple(args),
			unknown    = self._tlv_policy(args, "unknown", ast.UnknownPolicy, span),
			duplicates = self._tlv_policy(args, "duplicate_tags",
			                              ast.DuplicatePolicy, span),
			ordered    = self._tlv_ordering(args),
			attrs      = attrs,
			wire_types = tuple(case.label for case in sizes.cases
			                   if case.label is not None) if sizes else (),
			tag_decode = self._tag_decode,
			tag_running = self._tag_running,
			tag_extend = self._tag_extend,
			value_size = sizes,
			known      = self._known,
			identity   = self._tlv_identity(args),
		)

	def _tlv_identity(self, args: list[ast.Attr]) -> str | None:
		"""`tag_identity = field`, which names a part and nothing else."""
		for arg in args:
			if arg.name != "tag_identity":
				continue
			if not isinstance(arg.value, ast.NameRef):
				raise error(
					"`tag_identity` names a decoded tag part",
					arg.span,
					label = "expected a part name here",
					notes = ["it says which part a `known` key matches"],
				)
			return arg.value.name
		return None

	def parse_tlv_argument(self) -> ast.Attr:
		"""One `key = value` of a tlv argument list.

		Three of the arguments carry the region's item grammar -- how a tag
		decodes, how a value is sized, which tags are named -- and each is
		parsed into the nodes section 9.5 describes. They used to be captured
		as verbatim text for "the pass that needs them", which meant the one
		thing read out of a dispatch was its `case` labels and the walk itself
		was hand-written somewhere else.

		The text is still kept alongside, because `unparse` prints what the
		author wrote and a `switch` reconstructed from nodes would come back
		reformatted.
		"""
		name = self.expect_ident("a tlv argument name")
		if self.accept_symbol("=") is None:
			return ast.Attr(self.span_from(name), name.text, None)

		start = self.current

		if name.text == "tag_decode":
			self._tag_decode = self.parse_tag_decode()
			return ast.Attr(self.span_from(name), name.text, None,
			                raw=self._verbatim(start))

		if name.text == "tag_running":
			# The same `{ name = expr }` shape as `tag_decode`, because it
			# is the same thing one step on: a value named here and computed
			# from what is in scope. What differs is the scope, and that is
			# `wellformed`'s to say.
			self._tag_running = self.parse_tag_decode(what="tag running")
			return ast.Attr(self.span_from(name), name.text, None,
			                raw=self._verbatim(start))

		if name.text == "tag_extend":
			self._tag_extend = self.parse_tag_extend()
			return ast.Attr(self.span_from(name), name.text, None,
			                raw=self._verbatim(start))

		if name.text == "value_size":
			self._value_size = self.parse_value_size()
			return ast.Attr(self.span_from(name), name.text, None,
			                raw=self._verbatim(start))

		if name.text == "known":
			self._known = self.parse_known_tags()
			return ast.Attr(self.span_from(name), name.text, None,
			                raw=self._verbatim(start))

		# An argument whose value is a group and whose meaning is not the item
		# grammar -- an `ordering` rule, say. Kept as written.
		if self.current.is_symbol("{"):
			self._skip_balanced("{", "}")
			return ast.Attr(self.span_from(name), name.text, None,
			                raw=self._verbatim(start))

		return ast.Attr(self.span_from(name), name.text, self.parse_expr())

	def _verbatim(self, start: Token) -> str:
		"""The source text from `start` to the cursor, as written."""
		return self.source.text[start.span.start : self.tokens[self.pos - 1].span.end]

	def parse_tag_decode(self, what: str = "tag decode"
			) -> tuple[ast.TagPart, ...]:
		"""`{ field = tag >> 3, wire = tag & 0x7 }`

		Each part is an expression over the raw tag. Nothing checks here that
		it names only `tag` -- that is `wellformed`'s, which can say what else
		was in scope.

		`what` is the thing being opened, because `tag_running` has the same
		shape and a refusal naming the wrong one sends the reader to the
		wrong line.
		"""
		self.expect_symbol("{", f"to open the {what}")

		parts: list[ast.TagPart] = []
		while not self.current.is_symbol("}"):
			name = self.expect_ident(f"a {what} name")
			self.expect_symbol("=", f"after the {what} name")
			parts.append(ast.TagPart(self.span_from(name), name.text,
			                         self.parse_expr()))
			if self.accept_symbol(",") is None:
				break

		self.expect_symbol("}", f"to close the {what}")
		return tuple(parts)

	def parse_tag_extend(self) -> tuple[ast.TagExtension, ...]:
		"""`{ delta = switch (delta) { case 13: u8 + 13, case 14: u16 + 269 } }`

		The `value_size` shape on purpose, a dispatch over a decoded part:
		each arm names the scalar read after the tag and what is added to
		it (26.1262)."""
		self.expect_symbol("{", "to open the tag extensions")
		found: list[ast.TagExtension] = []
		while not self.current.is_symbol("}"):
			part = self.expect_ident("the tag part an extension extends")
			self.expect_symbol("=", "after the extended part")
			start = self.expect_keyword("switch", "to open the extension")
			self.expect_symbol("(", "before the part an extension selects on")
			selector = self.expect_ident("the part the extension selects on")
			self.expect_symbol(")", "after the selected part")
			if selector.text != part.text:
				raise error(
					f"`{part.text}` is extended by a switch over `{selector.text}`",
					selector.span,
					label = "expected the extended part itself",
					notes = ["an extension says where the part's own value is "
					         "when the tag holds one of the values named"],
				)
			self.expect_symbol("{", "to open the extension's arms")
			cases: list[ast.ExtensionCase] = []
			while not self.current.is_symbol("}"):
				arm = self.expect_keyword("case", "to open an extension arm")
				label = self.current
				if label.kind is not TokenKind.INT:
					raise error(
						f"expected a part value, found {label.describe()}",
						label.span, label = "expected an integer literal here")
				self.advance()
				self.expect_symbol(":", "after the part value")
				type_name = self.expect_ident("the scalar read after the tag")
				bias = 0
				if self.accept_symbol("+") is not None:
					held = self.current
					if held.kind is not TokenKind.INT:
						raise error(
							f"expected a bias, found {held.describe()}",
							held.span, label = "expected an integer literal")
					self.advance()
					bias = held.value
				cases.append(ast.ExtensionCase(self.span_from(arm),
				                               label.value, type_name.text,
				                               bias))
				if self.accept_symbol(",") is None:
					break
			self.expect_symbol("}", "to close the extension's arms")
			found.append(ast.TagExtension(self.span_from(start), part.text,
			                              tuple(cases)))
			if self.accept_symbol(",") is None:
				break
		self.expect_symbol("}", "to close the tag extensions")
		return tuple(found)

	def parse_value_size(self) -> ast.ValueSize:
		"""`switch (wire) { case 0: self_delimiting, ..., default: error }`"""
		start    = self.expect_keyword("switch", "to open the value size dispatch")
		self.expect_symbol("(", "before the dispatch selector")
		selector = self.expect_ident("the tag part the dispatch selects on")
		self.expect_symbol(")", "after the dispatch selector")
		self.expect_symbol("{", "to open the dispatch")

		cases: list[ast.ValueCase] = []
		while not self.current.is_symbol("}"):
			cases.append(self.parse_value_case())
			if self.accept_symbol(",") is None:
				break

		self.expect_symbol("}", "to close the dispatch")
		return ast.ValueSize(self.span_from(start), selector.text, tuple(cases))

	def parse_value_case(self) -> ast.ValueCase:
		"""One arm: `case 2: prefixed(pb_varint)` or `default: error`."""
		if self.current.is_ident("default"):
			start = self.advance()
			self.expect_symbol(":", "after `default`")
			return ast.ValueCase(self.span_from(start), None,
			                     self.parse_value_rule())

		start = self.expect_keyword("case", "to open a dispatch arm")
		label = self.current
		if label.kind is not TokenKind.INT:
			raise error(
				f"expected a wire type, found {label.describe()}",
				label.span,
				label = "expected an integer literal here",
				notes = ["a `value_size` dispatch selects on a decoded tag part,"
				         " whose values are numbers"],
			)
		self.advance()
		self.expect_symbol(":", "after the wire type")
		return ast.ValueCase(self.span_from(start), label.value,
		                     self.parse_value_rule())

	def parse_value_rule(self) -> ast.ValueRule:
		"""How the value is sized, once this arm is selected (section 9.5).

		The three keywords first, then an expression -- which is how a bare
		count still reaches `FixedValue`: `8` folds to one, and so does
		`4 * 2`, which the literal-only form used to refuse at the operator.
		An expression naming a tag part is the computed form, and anything
		else is a name `wellformed` refuses by name.
		"""
		token = self.current

		if token.is_ident("self_delimiting"):
			self.advance()
			return ast.SelfDelimiting(self.span_from(token))

		if token.is_ident("error"):
			self.advance()
			return ast.RejectValue(self.span_from(token))

		if token.is_ident("prefixed"):
			self.advance()
			self.expect_symbol("(", "before the length type")
			length = self.expect_ident("a length type")
			self.expect_symbol(")", "after the length type")
			return ast.PrefixedValue(self.span_from(token), length.text)

		if token.kind is not TokenKind.INT \
				and token.kind is not TokenKind.IDENT \
				and not token.is_symbol("("):
			raise error(
				f"expected a value size, found {token.describe()}",
				token.span,
				label = "expected a value size here",
				notes = ["one of: a byte count, an expression over the tag's"
				         " own parts, `self_delimiting`,"
				         " `prefixed(<length type>)`, or `error`"],
			)

		expr = self.parse_expr()

		# A count the schema wrote as arithmetic over nothing is a count:
		# fold it, so `8` and `4 * 2` arrive as the same node and every pass
		# that reads a `FixedValue` goes on seeing one.
		if not paths_in(expr):
			return ast.FixedValue(self.span_from(token),
			                      evaluate(expr, Env()))

		return ast.ComputedValue(self.span_from(token), expr)

	def parse_known_tags(self) -> tuple[ast.KnownTag, ...]:
		"""`{ 1 : { name = user_id, wire = 0, type = pb_varint }, ... }`"""
		self.expect_symbol("{", "to open the known tag map")

		known: list[ast.KnownTag] = []
		while not self.current.is_symbol("}"):
			known.append(self.parse_known_tag())
			if self.accept_symbol(",") is None:
				break

		self.expect_symbol("}", "to close the known tag map")
		return tuple(known)

	def parse_known_tag(self) -> ast.KnownTag:
		"""One entry of the map, in either of section 9.5's two forms."""
		tag = self.current
		if tag.kind is not TokenKind.INT:
			raise error(
				f"expected a tag number, found {tag.describe()}",
				tag.span,
				label = "expected an integer literal here",
			)
		self.advance()
		self.expect_symbol(":", "after the tag number")

		# The simple form names the item and says nothing else about it: its
		# extent comes from `length_type`, which is the same for every tag.
		if not self.current.is_symbol("{"):
			name = self.expect_ident("a name for this tag")
			return ast.KnownTag(self.span_from(tag), tag.value, name.text)

		self.advance()
		name_text = ""
		wire: int | None = None
		type_name: str | None = None
		repeated = False
		form: str | None = None

		while not self.current.is_symbol("}"):
			key = self.expect_ident("a known tag attribute")
			self.expect_symbol("=", "after the attribute name")

			if key.text == "name":
				name_text = self.expect_ident("the item's name").text
			elif key.text == "wire":
				value = self.current
				if value.kind is not TokenKind.INT:
					raise error(
						f"expected a wire type, found {value.describe()}",
						value.span, label="expected an integer literal here")
				self.advance()
				wire = value.value
			elif key.text == "type":
				type_name = self.expect_ident("the item's type").text
				if self.accept_symbol("[") is not None:
					self.expect_symbol("]", "after `[` in a known tag type")
					repeated = True
			elif key.text == "form":
				held = self.expect_ident("`run` or `number`")
				if held.text not in ("run", "number"):
					raise error(f"`form` is `run` or `number`, not "
					            f"`{held.text}`", held.span, label = "here",
					            notes = ["`run`: a whole number of the type; "
					                     "`number`: one integer of at most "
					                     "its width (26.1167)"])
				form = held.text
			else:
				raise error(
					f"unknown attribute `{key.text}` on a known tag",
					key.span,
					label = "not one of `name`, `wire`, `type`, `form`",
				)

			if self.accept_symbol(",") is None:
				break

		self.expect_symbol("}", "to close the known tag entry")
		span = self.span_from(tag)

		if not name_text:
			raise error(
				"a known tag needs a `name`",
				span,
				label = "no `name` here",
				notes = ["the name is what the generated accessor is called;"
				         " a tag without one cannot be reached by name"],
			)

		return ast.KnownTag(span, tag.value, name_text, wire, type_name,
		                    repeated, form)

	def _skip_balanced(self, opener: str, closer: str) -> None:
		"""Consume a balanced group, keeping its span but not its structure."""
		self.expect_symbol(opener, "to open the group")
		depth = 1
		while depth > 0:
			if self.current.kind is TokenKind.EOF:
				raise error(f"unterminated `{opener}` group", self.current.span)
			if self.current.is_symbol(opener):
				depth += 1
			elif self.current.is_symbol(closer):
				depth -= 1
			self.advance()

	def _tlv_policy(self, args: list[ast.Attr], name: str, enum: type[EnumT],
			span: Span) -> EnumT:
		"""Read a policy argument, defaulting to the safe option.

		Section 14.5: unknown tags are rejected by default and duplicates are
		too. A schema that wants the permissive behaviour has to say so, and
		saying so appears in the capability map.
		"""
		for arg in args:
			if arg.name != name:
				continue
			if not isinstance(arg.value, ast.NameRef):
				raise error(f"`{name}` needs a policy name", arg.span)
			for candidate in enum:
				if candidate.value == arg.value.name:
					return candidate
			options = ", ".join(f"`{item.value}`" for item in enum)
			raise error(f"unknown `{name}` policy `{arg.value.name}`",
			            arg.value.span, label=f"expected one of {options}")

		return next(iter(enum))		# ERROR is first in both policies

	def _tlv_ordering(self, args: list[ast.Attr]) -> bool:
		"""`ordering = ascending`: items in non-decreasing identity order.

		The only ordering with a meaning, and it is a decision rather than a
		reading (26.741). `ordering` was accepted with ANY value -- `ordering
		= banana` parsed -- and its presence alone lifted the region to
		Canonical in the capability map, so `require canonical(...)` passed
		for an order nobody had defined and no backend checked. The advisor
		recommended adding one. A value with no meaning is refused now,
		naming the one that has.
		"""
		for arg in args:
			if arg.name != "ordering":
				continue
			if not isinstance(arg.value, ast.NameRef) \
					or arg.value.name != "ascending":
				raise error(
					"`ordering` has one defined value, `ascending`",
					arg.span,
					label="items in non-decreasing order of the part "
					      "`tag_identity` names, or of the raw tag")
			return True
		return False

	def parse_variant(self) -> ast.Variant:
		"""`variant body switch (hdr.type) { case A: X a; default: error; }`"""
		start = self.advance()
		name  = self.expect_ident("a variant name")
		# `variant body[length] switch (...)`: the brackets say what they
		# say on an array, the bytes the member occupies (26.1040).
		size: ast.Expr | None = None
		if self.accept_symbol("["):
			size = ast.with_elements(self.parse_expr(), self._arms)
			self.expect_symbol("]", "to close the variant's size")
		if self.current.is_symbol("("):
			raise error("expected `switch` after the variant name, found `(`",
			            self.current.span, label = "expected `switch`",
			            notes = [guesses.IN_A_STRUCT["switch"]])
		self.expect_keyword("switch", "after the variant name")
		self.expect_symbol("(", "before the discriminant")
		discriminant = self.parse_expr()
		self.expect_symbol(")", "after the discriminant")
		attrs = self.parse_attrs()
		self.expect_symbol("{", "to open the variant body")

		arms: list[ast.VariantArm] = []
		while not self.current.is_symbol("}"):
			arms.append(self.parse_variant_arm())

		self.expect_symbol("}", "to close the variant body")

		if not arms:
			raise error(
				f"variant `{name.text}` has no arms",
				self.span_from(start),
				label = "expected at least one `case`",
			)

		defaults = [arm for arm in arms if arm.is_default]
		if len(defaults) > 1:
			raise error("a variant has at most one `default` arm", defaults[1].span)

		self._arms[name.text] = frozenset(
			str(called) for arm in arms
			if (called := getattr(arm.member, "name", None)) is not None)
		span = self.span_from(start)
		if not any(len(arm.stands) > 1 or arm.stands and arm.stands[0].hi
		           for arm in arms):
			return ast.Variant(span, name.text, discriminant, tuple(
				replace(arm, stands = ()) for arm in arms), attrs, size)
		return ast.Variant(span, name.text, *_numbered(discriminant, arms),
		                   attrs, size, written = discriminant)

	def parse_variant_arm(self) -> ast.VariantArm:
		start = self.current

		if self.accept_ident("default") is not None:
			self.expect_symbol(":", "after `default`")
			return self._arm_body(start, value=None)

		if not self.current.is_ident("case") \
				and not self.current.is_symbol("}"):
			raise error("expected `case` to open a variant arm, found "
			            f"{self.current.describe()}", self.current.span,
			            label = "expected `case`",
			            notes = ["an arm is `case 1: u8 a;`, and the one for "
			                     "every other value `default: error;`"])
		self.expect_keyword("case", "to open a variant arm")
		stands = [self._case_range()]
		while self.accept_symbol(","):
			stands.append(self._case_range())
		self.expect_symbol(":", "after the case value")
		return replace(self._arm_body(start, stands[0].lo),
		               stands = tuple(stands))

	def _case_range(self) -> ast.CaseRange:
		"""`3`, or `0x80 .. 0x8f` (26.2029)."""
		start = self.current
		lo    = self.parse_expr()
		hi    = self.parse_expr() if self.accept_symbol("..") else None
		return ast.CaseRange(self.span_from(start), lo, hi)

	def _arm_body(self, start: Token, value: ast.Expr | None) -> ast.VariantArm:
		"""An arm is a member, or one of the two policies for an unknown value."""
		if self.accept_ident("error") is not None:
			self.expect_symbol(";", "after `error`")
			return ast.VariantArm(self.span_from(start), value, None, is_error=True)

		if self.current.is_ident("opaque") and self.peek().is_symbol(";"):
			self.advance()
			self.expect_symbol(";", "after `opaque`")
			return ast.VariantArm(self.span_from(start), value, None, is_opaque=True)

		member = self.parse_member()
		return ast.VariantArm(self.span_from(start), value, member)

	def parse_pad(self) -> ast.Pad:
		"""`pad_to(4);` -- padding to the next multiple of four bytes (0043).

		The count is a literal: the padding is computed from it at layout
		time, and a value the compiler cannot see is one no offset after the
		pad can be computed from.
		"""
		start = self.advance()
		self.expect_symbol("(", "before the alignment")
		where = self.current
		value = evaluate_literal(self.parse_expr())
		self.expect_symbol(")", "after the alignment")
		attrs = self.parse_attrs()
		self.expect_symbol(";", "after `pad_to`")
		if value is None or value <= 0:
			raise error(
				"`pad_to(n)` needs a positive literal alignment",
				where.span,
				label = "not a positive integer literal",
				notes = ["`pad_to(4)` pads to the next multiple of four bytes "
				         "(section 8.4)"],
			)
		return ast.Pad(self.span_from(start), value, attrs)

	def parse_pad_random(self) -> ast.Reserved:
		"""`pad_random(0, 64) u8[remaining];` -- a bounded pad (0045).

		A reserved run with length bounds and a name, which is all situ can
		make of 14.7's construct: a random pad LENGTH is a sender's choice
		made at send time, and this compiler generates readers. It has no
		random source and 14.6 puts the caller's primitives outside it on
		purpose, so `pad_random` cannot mean "emit a padder". What it can
		mean is a claim checked on parse, and the claim is the bounds.

		It carries its own run rather than inventing a way to size one: the
		length comes from where a reserved run's already comes from, the
		remainder of the frame or a field. So `pad_random(a, b)` reads as
		`reserved` with bounds, which is what it is.
		"""
		start = self.advance()
		self.expect_symbol("(", "before the bounds")
		low_at = self.current
		low    = evaluate_literal(self.parse_expr())
		self.expect_symbol(",", "between the bounds")
		high_at = self.current
		high    = evaluate_literal(self.parse_expr())
		self.expect_symbol(")", "after the bounds")

		if low is None or low < 0:
			raise error(
				"`pad_random(min, max)` needs a literal minimum of zero or "
				"more",
				low_at.span,
				label = "not a non-negative integer literal",
				notes = ["the bounds are what a reader checks a pad's length "
				         "against, so both have to be numbers the compiler "
				         "can see (section 14.7)"],
			)
		if high is None or high < 0:
			raise error(
				"`pad_random(min, max)` needs a literal maximum of zero or "
				"more",
				high_at.span,
				label = "not a non-negative integer literal",
				notes = ["a pad that hides length must still be bounded, or "
				         "a peer can claim a megabyte of padding inside a "
				         "frame and a reader has no ceiling to check"],
			)
		if low > high:
			raise error(
				f"`pad_random({low}, {high})` has a minimum above its maximum",
				self.span_from(start),
				label = "no length satisfies both",
				notes = ["the bounds are inclusive, so `pad_random(0, 64)` "
				         "admits an empty pad and one of sixty-four bytes"],
			)

		type_ref = self.parse_type_ref()
		if not type_ref.is_scalar:
			raise error(
				f"`pad_random` needs a scalar type, found `{type_ref.name}`",
				type_ref.span,
				label = "not a scalar type",
				notes = ["a pad is a reserved run and takes the same shape: "
				         "`pad_random(0, 64) u8[remaining];`"],
			)

		array = self.parse_array_spec()
		attrs = self.parse_attrs()
		self.expect_symbol(";", "after the pad declaration")
		return ast.Reserved(self.span_from(start), type_ref, array, attrs,
		                    bounds = (low, high))

	def parse_reserved(self) -> ast.Reserved:
		start    = self.advance()
		type_ref = self.parse_type_ref()
		if not type_ref.is_scalar:
			raise error(
				f"`reserved` needs a scalar type, found `{type_ref.name}`",
				type_ref.span,
				label = "not a scalar type",
			)

		array = self.parse_array_spec()
		attrs = self.parse_attrs()
		self.expect_symbol(";", "after the reserved declaration", [
			f"reserved bytes have no name: `reserved {type_ref.name};`, or "
			f"`reserved {type_ref.name}[4];` for four"]
			if self.current.kind is TokenKind.IDENT else None)
		return ast.Reserved(self.span_from(start), type_ref, array, attrs)

	def parse_preamble(self) -> ast.Reserved:
		"""`preamble u8[4] = "WOZ2";` -- fixed bytes nobody may read (0052).

		A reserved run whose content is stated rather than governed by a
		policy. Anonymous like `reserved`, which is what makes it
		inaccessible: there is no name for an accessor to be called.

		`u8` only, and for the reason the byte-run `[must_eq]` is: a span of
		wider scalars has an endianness the literal does not (0024).
		"""
		start    = self.advance()
		type_ref = self.parse_type_ref()
		if type_ref.name != "u8":
			raise error(
				f"`preamble` is a run of bytes, found `{type_ref.name}`",
				type_ref.span,
				label = "not `u8`",
				notes = ["a preamble is stated as a literal, and a literal "
				         "has no byte order to give a wider element",
				         "spell it `u8[n]` and write the bytes out"])

		array = self.parse_array_spec()
		self.expect_symbol("=", "after the preamble's type")
		literal = self.parse_expr()
		if not isinstance(literal, ast.StringLiteral):
			raise error(
				"`preamble` is pinned to a literal",
				literal.span,
				label = "expected a byte string here",
				notes = ["the bytes are the member -- there is no value to "
				         "compute, and nothing may read it afterwards"])

		held = literal_bytes(literal.value)
		if held is None:
			raise error(
				"`preamble` takes bytes",
				literal.span,
				label = "not writable as bytes",
				notes = ["a preamble is bytes: write them as `\\xNN` escapes "
				         "rather than as text an encoding would have to turn "
				         "into bytes"])

		size = getattr(array, "size", None)
		if array is None:
			array = ast.ArraySpec(literal.span,
			                      ast.IntLiteral(literal.span, len(held),
			                                     str(len(held))))
		elif not isinstance(size, ast.IntLiteral):
			raise error(
				"`preamble` needs a fixed length",
				array.span,
				label = "the run's length is not a constant",
				notes = ["a literal pins exactly as many bytes as it holds"])
		elif size.value != len(held):
			raise error(
				f"`preamble` pins {len(held)} byte(s) of a "
				f"{size.value}-byte run",
				literal.span,
				label = f"{len(held)} byte(s) here",
				notes = [f"the run is declared `[{size.value}]`, so the "
				         f"literal has to be {size.value} bytes long"])

		attrs = self.parse_attrs()
		self.expect_symbol(";", "after the preamble declaration")
		return ast.Reserved(self.span_from(start), type_ref, array, attrs,
		                    pinned = held)

	def _opens_a_number(self) -> bool:
		"""Whether `number` here is the keyword: a scalar's name and the
		member's follow it, where a type of that name has one word after."""
		after = self.tokens[self.pos + 1:self.pos + 3]
		return len(after) == 2 and after[1].kind is TokenKind.IDENT \
			and after[0].kind is TokenKind.IDENT and is_scalar_name(after[0].text)

	def parse_sized_number(self) -> ast.Field:
		"""`number u32 offset[size];` -- one integer in `size` bytes.

		`u32` says which values it may hold, as it does of a text number: the
		bytes are the message's to count, in the scope's byte order, and an
		`i32` is two's complement at whatever width it came in."""
		start = self.advance()
		field = self.parse_field()
		width = field.array.size if field.array is not None else None
		if width is None or field.until is not None \
				or field.repeat is not None or field.tally is not None:
			raise error(
				f"`number {field.name}` says no count of bytes",
				field.span,
				label = "expected `[size]`",
				notes = [f"`number {field.type_ref.name} {field.name}[n]` is "
				         "one integer in as many bytes as `n` says"])
		return dataclasses.replace(field, span=self.span_from(start),
		                           radix=ast.BYTES)

	def parse_text_field(self) -> ast.Field:
		"""`decimal u32 n until ":"` -- a number written as digits.

		The scalar names the value's *domain*, not its width in the buffer:
		"7" and "1234567" are the same kind of field at different widths, so a
		text number has no width to declare. What `u32` says is which values
		are representable, which is what a caller needs and what the range
		check is written against.
		"""
		start  = self.advance()
		scaled = start.text == SCALED_KEYWORD
		radix  = 10 if scaled else RADIX_KEYWORDS[start.text]
		field  = self.parse_field()

		# Two ways to say where the digits stop, and SMTP needs the second.
		# A reply code is exactly three digits with nothing after them, and
		# requiring `until` made that unwriteable -- "a text number is as wide
		# as the number" is true of a delimited one and false of a padded
		# field, which is a common shape in every fixed-record format.
		framed = field.until is not None
		fixed  = field.array is not None and field.array.size is not None

		if not framed and not fixed:
			raise error(
				f"`{start.text} {field.name}` has no end",
				field.span,
				label = "neither a width nor a delimiter",
				notes = ["a text number is as wide as the number unless "
				         "something says otherwise, so one of two things has "
				         "to",
				         f'`{start.text} {field.type_ref.name} {field.name} '
				         f'until ":"` stops it at a delimiter',
				         f"`{start.text} {field.type_ref.name} {field.name}[3]` "
				         "gives it a fixed width, padded"],
			)

		if framed and fixed:
			raise error(
				f"`{field.name}` says twice how wide it is",
				field.span,
				label = "a width and a delimiter",
				notes = ["a fixed-width number does not need a delimiter, and "
				         "a delimited one has no width to declare"],
			)

		# Keywords, because this rebuilds a `Field` that another function
		# built and the positional form silently took `radix` for whatever
		# field was added most recently.
		return ast.Field(self.span_from(start), field.name, field.type_ref,
		                 array  = field.array,
		                 pin     = field.pin,
		                 attrs   = field.attrs,
		                 until   = field.until,
		                 repeat  = field.repeat,
		                 radix   = radix,
		                 scaled  = scaled,
		                 located = field.located,
		                 located_from = field.located_from,
		                 located_handed = field.located_handed,
		                 skip    = field.skip)

	def parse_peek(self) -> ast.Field:
		"""`peek u8 kind;` -- a member read at the cursor and not spent.

		A prefix rather than a modifier after the name, because it says
		what KIND of member this is, which is the slot `reserved`,
		`preamble` and the radix keywords already occupy. What follows is
		an ordinary field in every other respect.
		"""
		start = self.advance()
		field = self.parse_field()

		# `at end` is not `at expr`: that one is measured from the message
		# and this from the frame, so the word is read here and goes no
		# further than the member it places (26.905).
		located: ast.Expr | None  = field.located
		from_end: ast.Expr | None = None
		if isinstance(located, ast.NameRef) and located.name == "end":
			from_end = ast.IntLiteral(located.span, 0, "0")
			located  = None
		elif isinstance(located, ast.Binary) and located.op == "-" \
				and isinstance(located.left, ast.NameRef) \
				and located.left.name == "end":
			from_end = located.right
			located  = None

		# Keywords, for `parse_text_field`'s reason: the positional form
		# silently took an argument for whatever field was added most
		# recently.
		return ast.Field(self.span_from(start), field.name, field.type_ref,
		                 array    = field.array,
		                 pin      = field.pin,
		                 attrs    = field.attrs,
		                 until    = field.until,
		                 repeat   = field.repeat,
		                 radix    = field.radix,
		                 scaled   = field.scaled,
		                 peek     = True,
		                 from_end = from_end,
		                 located  = located,
		                 skip     = field.skip)

	def parse_parameter(self) -> ast.Field:
		"""`parameter u8 block_size;` -- an argument the caller supplies.

		A prefix, like `peek` and for the same reason: it says what KIND of
		member this is. What follows is an ordinary field declaration, and
		reusing one is the point of 0050's design -- every expression that
		reads a field reads this without learning anything new.

		The forms that make no sense for something with no bytes are refused
		here rather than later, because each is a question about the
		declaration rather than about the schema: an argument has no
		delimiter to stop at, no offset to be pinned to and no earlier bytes
		to skip. An array is a byte run the caller holds (26.887), and what
		it may be is `wellformed.check_parameters`'.
		"""
		start = self.advance()
		field = self.parse_field()

		for held, what in ((field.until, "a delimiter"),
		                   (field.pin, "a pinned offset"),
		                   (field.located, "an `at` offset"),
		                   (field.skip, "a skip")):
			if held is None:
				continue
			raise error(
				f"a `parameter` cannot have {what}", field.span,
				"this is an argument the caller supplies, not bytes in "
				"the message",
				[
					"a parameter is a member of zero width: it has no "
					"position in the buffer and nothing to read a "
					"delimiter or a count from",
					"declare it as a plain scalar -- `parameter u16 "
					f"{field.name};` -- and let the expressions that read "
					"it do the rest (decision 0050)",
				])

		return ast.Field(self.span_from(start), field.name, field.type_ref,
		                 array     = field.array,
		                 attrs     = field.attrs,
		                 radix     = field.radix,
		                 scaled    = field.scaled,
		                 parameter = True)

	def parse_field(self) -> ast.Field:
		start     = self.current
		type_ref  = self.parse_type_ref()
		arguments = self.parse_member_arguments()
		name      = self.expect_ident("a field name", [
			"a number of so many bits is `u4 name`, or `i4` with a sign"]
			if type_ref.name == "bit" and self.current.is_symbol("<") else [
			"how many there are stands behind the name: "
			f"`{type_ref.name} name[4];`"] if self.current.is_symbol("[") else [
			f"the type stands first: `u8 {type_ref.name};`"]
			if self.current.is_symbol(":") else [
			"every member has a name; bytes nobody reads are "
			f"`reserved {type_ref.name};`" if type_ref.is_scalar else
			"an arm of no bytes holds a struct of none: `nothing none;`, "
			"with `struct nothing { }`, and bytes of no known meaning are "
			"`u8 rest[remaining];`"]
			if self.current.is_symbol(";") else None)
		array     = self.parse_array_spec()
		# Before `until`, because it is read in the order the bytes are: a
		# skip says where the member begins and a delimiter where it ends.
		skip     = self.parse_skip()
		array, tally = self.parse_tally(array, name.text)
		until    = self.parse_until()
		repeat   = self.parse_while()
		located  = self.parse_located()
		counted  = getattr(self, "_located_from", None) if located else None
		pin      = self.parse_pin()
		attrs    = self.parse_attrs()
		self._expect_field_terminator(array)
		return ast.Field(self.span_from(start), name.text, type_ref, array, pin,
		                 attrs, until, repeat, tally, located=located, skip=skip,
		                 arguments=arguments, located_from=counted)

	def parse_tally(self, array: ast.ArraySpec | None, name: str
			) -> tuple[ast.ArraySpec | None, ast.Tally | None]:
		"""`until sum(slots) == count - 1`: where a run's elements add up to a
		number (26.1979). The sum reads the element, the number the struct."""
		if not self.current.is_ident("until") \
				or not self.peek().is_ident("sum") \
				or not self.peek(2).is_symbol("("):
			return array, None
		start = self.advance()
		self.advance()
		self.advance()
		each = self.parse_expr()
		self.expect_symbol(")", "after what each element adds")
		how = self.accept_symbol("==", ">=")
		if how is None:
			raise error(
				"`until sum(...)` is compared with the number it ends at",
				self.current.span,
				label = "expected `==` or `>=`",
				notes = ["`until sum(slots) == count - 1` ends the run where "
				         "its elements add up to that, and refuses one that "
				         "goes past",
				         "`>=` lets the last element go past"])
		goal = ast.with_elements(self.parse_expr(), self._arms)
		if array is None or array.size is not None:
			raise error(
				"a run that ends at a sum is written `name[] until sum(...)`",
				self.span_from(start),
				label = "it says twice how many there are" if array is not None
				        else "no `[]` before it",
				notes = ["the elements are counted by what they add up to"])
		size = ast.Call(goal.span, tallies.TERM + name, (goal,))
		return replace(array, size = size), \
			ast.Tally(self.span_from(start), each, how.text == "==")

	def parse_member_arguments(self) -> tuple[ast.Attr, ...]:
		"""`entry(block = hdr.block)`: what a parent hands its child (0068).

		Nothing else opens a member's type with `(` -- the members that do
		(`pad_to`, `indexed`) are keywords, read before any type -- so this
		is new grammar rather than a second reading of old. Every argument
		is `name = expr`: named, as `indexed(...)` takes its own, so that
		reordering a child's parameters cannot rebind a call.
		"""
		if not self.current.is_symbol("("):
			return ()
		self.advance()

		found: list[ast.Attr] = []
		while not self.current.is_symbol(")"):
			name = self.expect_ident("a parameter name")
			if self.accept_symbol("=") is None:
				raise error(
					f"an argument is written `{name.text} = <expression>`",
					self.current.span,
					label = "expected `=`",
					notes = ["arguments are named, so the call still means "
					         "the same when the child's parameters are "
					         "reordered (decision 0068)"])
			value = ast.with_elements(self.parse_expr(), self._arms)
			found.append(ast.Attr(self.span_from(name), name.text, value))
			if self.accept_symbol(",") is None:
				break

		self.expect_symbol(")", "after the arguments")
		return tuple(found)

	#: The words a newcomer reaches for to size a run, none of which situ
	#: uses: the length goes inside the brackets. `suggestion/hydra.md` -- the
	#: first schema written against situ tripped on exactly this, and the
	#: bare "expected `;`" said where without saying what.
	_SIZING_GUESSES = frozenset({"count", "len", "length", "size"})

	def _expect_field_terminator(self, array: ast.ArraySpec | None) -> None:
		"""`;`, with a nudge when the next token is a guessed run-length word.

		`u8 body[] count (n)` is the shape: an empty `[]` followed by one of
		the words other languages spell a counted run with. Situ puts the
		length in the brackets -- `u8 body[n]` -- so the fix is to move it,
		and the diagnostic says so rather than only naming the semicolon.
		"""
		if self.current.is_symbol(";"):
			self.advance()
			return
		if self.current.kind is TokenKind.IDENT \
				and self.current.text in self._SIZING_GUESSES:
			empty = array is not None and array.size is None
			hint  = ("a run's length goes inside the brackets: `name[expr]`"
			         if empty else
			         "a run's length goes inside the brackets, and this field "
			         "already has some: write `name[expr]`")
			raise error(
				f"a run is sized inside its brackets, not with `"
				f"{self.current.text}`",
				self.current.span,
				label = f"situ has no `{self.current.text}` here",
				notes = [hint,
				         "`until` and `while` end a run by content; a length "
				         "is `name[expr]` (section 8.4)"],
			)
		meant = guesses.AFTER_A_MEMBER.get(self.current.text)
		self.expect_symbol(";", "after the field declaration",
		                   [meant] if meant is not None else None)

	def parse_located(self) -> ast.Expr | None:
		"""`at hdr.pixel_offset` -- where the data says this member sits.

		A word rather than reusing `@`, which is `pin` and means the opposite:
		an assertion about the offset the solver computed. Overloading the
		symbol would make two constructs that place nothing and place
		everything look identical, which is the mistake decision 0006 is
		about.
		"""
		if not self.current.is_ident("at"):
			return None

		self.advance()
		where = ast.with_elements(self.parse_expr(), self._arms)
		self._located_from = None
		if self.current.is_ident("from"):
			self.advance()
			self._located_from = self.expect_ident(
				"the struct the offset is counted from").text
		return where

	def parse_while(self) -> ast.While | None:
		"""`while (next_header == 43 || next_header == 44)`.

		Parenthesised, unlike `until`'s bare literal, because it is an
		expression and the parentheses are what stop `max` after it reading as
		part of the condition.
		"""
		if not self.current.is_ident("while"):
			return None

		start = self.advance()
		self.expect_symbol("(", "before the condition", [
			"the condition is asked of each element in turn, and stands in "
			"parentheses: `entry each[] while (kind != 0);`; a run to the "
			"end is `entry each[remaining];`"])
		predicate = self.parse_expr()
		self.expect_symbol(")", "after the condition")

		or_end = self.current.is_symbol("|")
		if or_end:
			self.advance()
			if not self.current.is_ident("end"):
				raise error("a `while` run may go on to `| end` and nothing else",
				            self.current.span, label = "expected `end`")
			self.advance()

		cap: ast.Expr | None = None
		if self.current.is_ident("max"):
			self.advance()
			cap = self.parse_expr()

		return ast.While(self.span_from(start), predicate, cap, or_end)

	def parse_until(self) -> ast.Until | None:
		"""`until "\\r\\n"`, optionally bounded and optionally relaxed.

		Between the array spec and the pin, because it says where the member
		*ends* and belongs beside the thing that says how many there are. The
		relaxations are attributes rather than more keywords: `[quoted = '"']`
		reads as a property of the field, which it is.
		"""
		if not self.current.is_ident("until", "before"):
			return None

		# `before` is a soft keyword, read the way `at` and `std` are: an
		# identifier in this one position, so no schema that used the word as
		# a name stops parsing.
		consumed = self.current.text == "until"
		start    = self.advance()
		found: list[bytes] = []
		shown: list[str]   = []
		seen: dict[bytes, Span] = {}
		or_end = False

		while True:
			token = self.current

			# The end of the frame as one more place to stop (26.895). A soft
			# word after a `|`, where only a delimiter could stand.
			if found and token.is_ident("end"):
				self.advance()
				or_end = True
				break

			if token.kind is TokenKind.CHAR:
				# A delimiter that is one character rather than one byte,
				# which is what a text format's delimiters actually are.
				# Its bytes are the encoding's, and the encoding is the
				# file's -- so a comma is a comma in ASCII, UTF-8 and every
				# ISO-8859 part, and a schema that named encodings which
				# disagree about it is refused rather than picking one.
				self.advance()
				raw = self._character_bytes(token)
				shown.append(_spelled(token.text, "'"))
			elif token.kind is TokenKind.STRING:
				self.advance()
				raw = token.text.encode("latin-1")
				shown.append(_spelled(token.text, '"'))
			else:
				raise error(
					"a delimiter must be a string or a character",
					token.span,
					label = "expected a string or a character",
					notes = [*(["a run to the end is `u8 rest[remaining];`"]
					           if token.text in guesses.ENDS else []),
					         '`until "\\r\\n"` or `until \'\\0\'`: the bytes a '
					         "member ends at",
					         "an expression would have to be evaluated against "
					         "the data the delimiter is being looked for in"],
				)

			if not raw:
				raise error(
					"an empty delimiter matches everywhere",
					token.span,
					label = "no bytes to look for",
					notes = ["a zero-length delimiter is found at offset 0 of "
					         "any buffer, so the member would always be empty"],
				)
			if raw in seen:
				raise error(
					"the same delimiter twice",
					token.span,
					label = "already an alternative",
					notes = ["a scan stops at the first occurrence of any of "
					         "them, so a repeat changes nothing and is more "
					         "likely a typo than a choice"],
				)
			seen[raw] = token.span
			found.append(raw)

			if self.accept_symbol("|") is None:
				break

		cap: ast.Expr | None = None
		if self.current.is_ident("max"):
			self.advance()
			cap = self.parse_expr()

		return ast.Until(self.span_from(start), tuple(found), cap = cap,
		                 consumed = consumed, shown = tuple(shown),
		                 or_end = or_end)

	def _character_bytes(self, token: Token) -> bytes:
		"""A character literal as the bytes the schema's encodings agree on.

		The encodings SEEN SO FAR, which is what makes `check_encoding_place`
		refuse a directive below a struct: a file-level claim that is only
		true of part of the file would be worse than none.
		"""
		from situc.types import EncodingError, character_value

		try:
			value = character_value(token.text, self.encodings)
		except EncodingError as why:
			raise error(
				f"`\'{token.text}\'` is not one value under this schema's "
				"encodings",
				token.span,
				label = str(why),
				notes = ["`encoding` names what a character literal may mean, "
				         "and a literal is accepted only where every encoding "
				         "named gives it the same single code unit"],
			) from None
		width = 2 if self.encodings[0].startswith("utf16") else 1
		return value.to_bytes(width, "little"
		                      if self.encodings[0] == "utf16le" else "big")

	def parse_qualification(self, head: Token) -> str:
		"""`outer::Header`, from the `::` at the cursor.

		One level, matching what `namespace` accepts. A second `::` gets the
		same diagnostic the nested declaration does, so the two halves of the
		restriction say the same thing.
		"""
		self.expect_symbol("::", "in a qualified name")
		tail = self.expect_ident("a name after `::`")

		if self.current.is_symbol("::"):
			raise not_yet_implemented(
				"a nested qualified name", self.current.span, 12,
				notes = ["one level is supported: `outer::Header`"])

		return f"{head.text}::{tail.text}"

	def expect_codec(self) -> Token:
		"""A codec named where it is used, one of a namespace by both names,
		`link::cobs` (26.2123). What `import std` reads has none."""
		token = self.expect_ident("a codec name")
		if not self.current.is_symbol("::"):
			return token
		if token.text == "std":
			raise error("`std` is no namespace", token.span,
			            label = "what `import std` reads needs no prefix",
			            notes = ["a codec of `std/kernels.situ` is named as it "
			                     "stands there: `crc32`"])
		name = self.parse_qualification(token)
		return Token(token.kind, name, self.span_from(token))

	def parse_type_ref(self) -> ast.TypeRef:
		token = self.expect_ident("a type name", [
			"what stands here is one member; several are a struct's, `struct "
			"pair { u8 a; u8 b; }` and then `pair both;`"]
			if self.current.is_symbol("{") else None)

		if self.current.is_symbol("::"):
			qualified = self.parse_qualification(token)
			return ast.TypeRef(self.span_from(token), qualified)

		try:
			scalar = lookup(token.text)
		except WidthError as exc:
			raise error(
				str(exc),
				token.span,
				label = "invalid scalar width",
				notes = ["integer widths run from 1 to 64 "
				         "(doc/decision/0005-integer-widths.md)"],
			) from exc

		return ast.TypeRef(token.span, token.text, scalar)

	def bracket_is_attrs(self) -> bool:
		"""Decide whether the `[` at the cursor opens attributes or an array.

		Both constructs open with `[` (project.md section 7), so the choice has
		to be made by looking inside. See
		doc/decision/0006-bracket-disambiguation.md.
		"""
		if not self.current.is_symbol("["):
			return False

		depth  = 0
		cursor = self.pos
		inner: list[Token] = []

		while cursor < len(self.tokens):
			token = self.tokens[cursor]
			if token.is_symbol("[", "("):
				depth += 1
			elif token.is_symbol("]", ")"):
				depth -= 1
				if depth == 0:
					break
			elif depth == 1:
				# `=` and `,` cannot occur at the top level of a size
				# expression: `==` is a separate token and an array has
				# exactly one size.
				if token.is_symbol("=", ","):
					return True
				inner.append(token)
			cursor += 1

		if len(inner) != 1 or not inner[0].is_ident(*BARE_ATTRIBUTE_NAMES):
			return False

		# ...unless it is being *called*. `min` and `max` are attribute names
		# and expression builtins both, so `x[min(a, b)]` came out as a lone
		# known attribute -- the arguments sat at depth 2 and never reached
		# `inner` -- and the parser then reported "expected `]`" at the open
		# bracket of a perfectly good size expression. No attribute takes
		# parentheses, so the following token settles it.
		after = self.tokens[self.pos + 1 + len(inner)] \
			if self.pos + 1 + len(inner) < len(self.tokens) else None
		return not (after is not None and after.is_symbol("("))

	def parse_array_spec(self) -> ast.ArraySpec | None:
		if self.bracket_is_attrs():
			return None

		start = self.accept_symbol("[")
		if start is None:
			return None

		size: ast.Expr | None = None
		if not self.current.is_symbol("]"):
			size = ast.with_elements(self.parse_expr(), self._arms)

		self.expect_symbol("]", "to close the array size", [
			f"an attribute's value is behind an `=`: `[{size.name} = ...]`"]
			if isinstance(size, ast.NameRef) and size.name in ATTRIBUTE_NAMES
			else ["how many there may be is a field's bound: `u8 n [min = 1, "
			      "max = 4]; u8 a[n];`"] if self.current.is_symbol("..")
			else None)

		# `max N` where `until D max N` puts it, because it is the same
		# word for the same thing: the largest this run may be (0059).
		# Read as a soft keyword, the way `until` reads its own cap, so no
		# schema using `max` as a name stops parsing.
		cap: ast.Expr | None = None
		if self.current.is_ident("max"):
			self.advance()
			cap = self.parse_expr()

		return ast.ArraySpec(self.span_from(start), size, cap)

	def parse_pin(self) -> ast.Expr | None:
		if self.accept_symbol("@") is None:
			return None
		return self.parse_expr()

	def parse_attrs(self) -> tuple[ast.Attr, ...]:
		if self.accept_symbol("[") is None:
			return ()

		attrs: list[ast.Attr] = []
		while not self.current.is_symbol("]"):
			attrs.append(self.parse_attr())
			if self.accept_symbol(",") is None:
				break

		self.expect_symbol("]", "to close the attribute list", [
			guesses.ATTRIBUTES["range"]] if self.current.is_symbol("..")
			else None)
		return tuple(attrs)

	def parse_attr(self) -> ast.Attr:
		name  = self.expect_ident("an attribute name")
		value = self.parse_expr() if self.accept_symbol("=") else None
		return ast.Attr(self.span_from(name), name.text, value)

	def parse_requirement(self) -> ast.Requirement:
		start = self.advance()
		kind  = (ast.RequirementKind.REQUIRE if start.text == "require"
		         else ast.RequirementKind.ASSERT)
		expr = self.parse_expr()
		self.expect_symbol(";", "after the requirement")
		return ast.Requirement(self.span_from(start), kind, expr)

	def parse_invariant(self) -> ast.Invariant:
		"""`invariant s.total == size(s.hdr) + size(s.body);`

		The left side is one field path and nothing else. An invariant whose
		left side were an expression would say what must be true without saying
		which field situ is to maintain, and maintaining it is the whole point
		-- a checked-but-unmaintained equality is what `require` already is.
		"""
		start   = self.advance()
		derived = self.parse_path("the field the invariant maintains")
		self.expect_symbol("==", "after the field an invariant maintains")
		expr = self.parse_expr()
		self.expect_symbol(";", "after the invariant")
		return ast.Invariant(self.span_from(start), derived, expr)

	def parse_when(self) -> ast.When:
		"""`when p.mode == 3 note legacy_framing "before v4 it counted";`

		A predicate, a severity, a name and a default rendering (0051). The
		name comes after the severity rather than before it so that the line
		reads as a sentence -- "when this, note that" -- and so that a reader
		scanning for the severities finds them in one column.

		The text is required. A `when` with no rendering is an identity with
		no default, which is the alternative that record rejected: the ask
		was to make a consumer helpful without callback code, and an id with
		no words does not.
		"""
		start = self.advance()
		self.in_when = True
		try:
			expr = self.parse_expr()
		finally:
			self.in_when = False

		meant = [guesses.AFTER_A_CONDITION[self.current.text]] \
			if self.current.text in guesses.AFTER_A_CONDITION else []
		if isinstance(expr, ast.NameRef) and expr.name == "not":
			meant = ["`not` is `!`: `when !(s.n == 3) refuse other \"only "
			         "three\";`"]
		token    = self.expect_ident("a severity", meant)
		severity = SEVERITIES.get(token.text)
		if severity is None:
			raise error(
				f"unknown severity `{token.text}`",
				token.span,
				label = "expected `refuse`, `warn` or `note`",
				notes = [*meant,
				         "`refuse` makes `validate` fail; `warn` and `note` "
				         "leave it alone, and all three are reported by the "
				         "`messages` sibling (0051)",
				         "three and no fourth: a fourth would be situ "
				         "adopting one consumer's presentation model"],
			)

		name = self.expect_ident("a name for this message")
		if self.current.kind is not TokenKind.STRING:
			raise error(
				f"`{name.text}` has no text",
				self.current.span,
				label = "expected a quoted sentence here",
				notes = ["the identity is the contract and the text is a "
				         "default rendering, which a consumer with its own "
				         "catalogue ignores (0051)",
				         "an identity with no default leaves the sentence in "
				         "hand-written code, which is what the construct "
				         "exists to remove"],
			)
		text = self.advance()
		self.expect_symbol(";", "after the message")

		return ast.When(self.span_from(start), severity, name.text,
		                text.text, expr)

	def parse_relation(self) -> ast.Relation:
		"""`relation response_to(request: frame, response: frame) { ... }`

		Two parameters, in temporal order: the first is the message seen
		first. Decision 0030 for what the construct is, 0032 for why it sits
		at rung 3 of the layer ladder.
		"""
		start = self.advance()
		name  = self.expect_ident("a relation name")
		self.expect_symbol("(", "after the relation's name")

		params = [self.parse_relation_param()]
		while self.accept_symbol(","):
			params.append(self.parse_relation_param())
		close = self.expect_symbol(")", "after the relation's parameters")

		self._check_relation_arity(params, name, close)

		attrs = self.parse_attrs()
		self.expect_symbol("{", "before the relation's body")
		body = []
		while not self.current.is_symbol("}"):
			body.append(self.parse_must())
		self.expect_symbol("}", "after the relation's body")

		return ast.Relation(self.span_from(start), name.text,
		                    tuple(params), tuple(body), attrs)

	def parse_replay(self) -> ast.Replay:
		"""`replay name(f: frame) [counter = f.head.seq, window = 64];`

		One parameter, the message whose fields the window reads; the
		attributes decide the form (26.1120)."""
		start = self.advance()
		name  = self.expect_ident("a replay window's name")
		self.expect_symbol("(", "after the replay window's name")
		param = self.parse_relation_param()
		self.expect_symbol(")", "after the replay window's parameter")
		attrs = self.parse_attrs()
		self.expect_symbol(";", "after the replay window")
		return ast.Replay(self.span_from(start), name.text, param, attrs)

	def parse_reassemble(self) -> ast.Reassemble:
		"""`reassemble pieces(f: frame) by same_message [index = ..., ...];`

		One parameter, the datagram a piece arrives in; `by` and the
		relation whose equalities key a message; the attributes place a
		piece and bound what is held (26.1123)."""
		start = self.advance()
		name  = self.expect_ident("a reassembly's name")
		self.expect_symbol("(", "after the reassembly's name")
		param = self.parse_relation_param()
		self.expect_symbol(")", "after the reassembly's parameter")
		if not self.current.is_ident("by"):
			raise error(
				"expected `by` and the relation that keys a message",
				self.current.span,
				label = "expected `by`",
				notes = ["`reassemble pieces(f: frame) by same_message [...]`:"
				         " the relation's equalities say which pieces are of "
				         "one message (26.1123)"],
			)
		self.advance()
		relation = self.expect_ident("the relation that keys a message")
		attrs = self.parse_attrs()
		self.expect_symbol(";", "after the reassembly")
		return ast.Reassemble(self.span_from(start), name.text, param,
		                      relation.text, attrs)

	def parse_sequence(self) -> ast.Sequence:
		"""`sequence gateway_read { lock semap63; write flash_cmd [busy = 1];
		poll flash_cmd [busy = 0] max 5000; read flash_data0; unlock
		semap63; }` (26.1265), with `any`, `repeat`, `either` and another
		sequence's name among its items (26.1272)."""
		start = self.advance()
		name  = self.expect_ident("the sequence's name")
		items = self._sequence_block("the sequence")
		return ast.Sequence(self.span_from(start), name.text, items)

	def _sequence_block(self, what: str) -> tuple[ast.SequenceItem, ...]:
		self.expect_symbol("{", f"to open {what}")
		items: list[ast.SequenceItem] = []
		while not self.current.is_symbol("}"):
			items.append(self._sequence_item())
		self.expect_symbol("}", f"to close {what}")
		return tuple(items)

	def _sequence_item(self) -> ast.SequenceItem:
		head = self.current
		if head.is_ident("any"):
			self.advance()
			self.expect_symbol("{", "to open `any`")
			steps: list[ast.SequenceStep] = []
			while not self.current.is_symbol("}"):
				steps.append(self._sequence_step())
			self.expect_symbol("}", "to close `any`")
			return ast.SequenceAny(self.span_from(head), tuple(steps))
		if head.is_ident("repeat"):
			self.advance()
			return ast.SequenceRepeat(self.span_from(head),
			                          self._sequence_block("`repeat`"))
		if head.is_ident("either"):
			self.advance()
			branches = [self._sequence_block("`either`")]
			while self.current.is_ident("or"):
				self.advance()
				branches.append(self._sequence_block("`or`"))
			return ast.SequenceEither(self.span_from(head), tuple(branches))
		if head.kind is TokenKind.IDENT \
				and not head.is_ident(*ast.SEQUENCE_ACTIONS):
			self.advance()
			conditions: list[ast.UseCondition] = []
			if self.accept_symbol("["):
				while not self.current.is_symbol("]"):
					start = self.current
					register = self.expect_ident("a register the condition is on")
					fields = self._step_fields()
					where = self._step_where()
					conditions.append(ast.UseCondition(
						self.span_from(start), register.text, fields, where))
					if self.accept_symbol(",") is None:
						break
				self.expect_symbol("]", "to close the conditions")
			self.expect_symbol(";", "after the sequence named")
			return ast.SequenceUse(self.span_from(head), head.text,
			                       tuple(conditions))
		return self._sequence_step()

	def _slice_bound(self, what: str) -> int | str:
		"""A slice's bit: a literal, or a `const`'s name (26.1316)."""
		if self.current.kind is TokenKind.IDENT:
			return self.expect_ident(what).text
		return self._sequence_int(what)

	def _sequence_int(self, what: str) -> int:
		token = self.current
		if token.kind is not TokenKind.INT:
			raise error(f"expected {what}, found {token.describe()}",
			            token.span, label = "expected an integer literal")
		self.advance()
		return int(token.value)

	def _sequence_step(self) -> ast.SequenceStep:
		action = self.current
		if not action.is_ident(*ast.SEQUENCE_ACTIONS):
			raise error(
				f"expected a register access, found {action.describe()}",
				action.span,
				label = "expected " + ", ".join(
					f"`{one}`" for one in ast.SEQUENCE_ACTIONS),
				notes = ["each step of a sequence is one access to a "
				         "register, or a bounded run of them; `any`, "
				         "`repeat`, `either` and a sequence's name group "
				         "them"])
		self.advance()
		register = self.expect_ident("the register accessed")
		fields = self._step_fields()
		where = self._step_where()
		bound = None
		if self.current.is_ident("max"):
			self.advance()
			held = self.current
			if held.kind is not TokenKind.INT:
				raise error(f"expected a bound, found {held.describe()}",
				            held.span, label = "expected an integer literal")
			self.advance()
			bound = held.value
		self.expect_symbol(";", "after the step")
		return ast.SequenceStep(self.span_from(action), action.text,
		                        register.text, fields, bound, where)

	def _step_where(self) -> ast.Expr | None:
		"""`where (expr)`, or nothing (26.1314)."""
		if not self.current.is_ident("where"):
			return None
		self.advance()
		self.expect_symbol("(", "around the condition")
		where = self.parse_expr()
		self.expect_symbol(")", "to close the condition")
		return where

	def _step_fields(self) -> tuple[ast.FieldValue, ...]:
		"""`[f = 1, g[7:0] = 2, h -> name]`, or nothing."""
		fields: list[ast.FieldValue] = []
		if self.accept_symbol("["):
			while not self.current.is_symbol("]"):
				field = self.expect_ident("a field of the register")
				bits = None
				if self.accept_symbol("["):
					high = self._slice_bound("the slice's high bit")
					low  = high
					if self.accept_symbol(":"):
						low = self._slice_bound("the slice's low bit")
					self.expect_symbol("]", "to close the slice")
					bits = (high, low)
				if self.accept_symbol("->"):
					bind = self.expect_ident("the name the value is bound to")
					fields.append(ast.FieldValue(field.text, 0, bits,
					                             bind.text))
				else:
					self.expect_symbol("=", "after the field")
					value = self._sequence_int("the field's value")
					fields.append(ast.FieldValue(field.text, value, bits))
				if self.accept_symbol(",") is None:
					break
			self.expect_symbol("]", "to close the fields")
		return tuple(fields)

	def parse_identify(self) -> ast.Identify:
		"""`identify png(f: png_head) [media = "image/png"] { ... }`

		One parameter, the struct laid at the start of the file; a body of
		evidence, each line a role and then a path, a comparison, or
		`extension` and its names (26.1124)."""
		start = self.advance()
		name  = self.expect_ident("the format's name")
		param = None
		if self.accept_symbol("("):
			param = self.parse_relation_param()
			self.expect_symbol(")", "after the struct the file starts with")
		attrs = self.parse_attrs()
		self.expect_symbol("{", "to open what recognises the format")
		evidence: list[ast.Evidence] = []
		while not self.current.is_symbol("}"):
			evidence.append(self.parse_evidence())
		self.expect_symbol("}", "to close what recognises the format")
		return ast.Identify(self.span_from(start), name.text, param, attrs,
		                    tuple(evidence))

	def parse_evidence(self) -> ast.Evidence:
		"""`sufficient f.signature;`, `required f.v <= 3;`, or
		`supporting extension "png", "apng";`."""
		role = self.current
		if not role.is_ident(*EVIDENCE_ROLES):
			raise error(
				f"expected what this evidence is worth, found "
				f"{role.describe()}", role.span,
				label = "expected `sufficient`, `required` or `supporting`",
				notes = ["`sufficient`: holding it alone is certain; "
				         "`required`: without it, never; `supporting`: "
				         "a hint that makes it likely (26.1124)"])
		self.advance()
		if self.current.is_ident("text"):
			self.advance()
			which = self.expect_ident("a text heuristic")
			if which.text not in TEXT_HEURISTICS:
				raise error(
					f"`{which.text}` is not a text heuristic", which.span,
					label = "expected one of "
					        + ", ".join(f"`{one}`" for one in TEXT_HEURISTICS),
					notes = ["a heuristic is named, never written: each "
					         "is defined once in each matcher (26.1124)"])
			self.expect_symbol(";", "after the text heuristic")
			return ast.Evidence(self.span_from(role), role.text,
			                    text=which.text)
		if self.current.is_ident("extension"):
			self.advance()
			names = [self._extension_name()]
			while self.accept_symbol(","):
				names.append(self._extension_name())
			self.expect_symbol(";", "after the extensions")
			return ast.Evidence(self.span_from(role), role.text,
			                    extensions=tuple(names))
		expr = self.parse_expr()
		self.expect_symbol(";", "after the evidence")
		return ast.Evidence(self.span_from(role), role.text, expr)

	def _extension_name(self) -> str:
		if self.current.kind is not TokenKind.STRING:
			raise error(
				f"expected an extension in quotes, found "
				f"{self.current.describe()}", self.current.span,
				label = "expected a string literal here, e.g. \"png\"")
		return self.advance().text

	def _check_relation_arity(self, params: list[ast.RelationParam],
			name: Token, close: Token) -> None:
		"""Exactly two, and each count is wrong for its own reason."""
		if len(params) == 2:
			return

		if len(params) < 2:
			raise error(
				f"`{name.text}` states a relation over one message",
				self.span_from(name),
				label = "expected a second parameter",
				notes = [
					"a constraint within one message is a `require`, or a "
					"`[must_eq]` on the member -- both of which already exist",
					"a relation exists to say what two messages must agree "
					"about: `relation r(request: a, response: b) { ... }`",
				],
			)

		raise error(
			f"`{name.text}` states a relation over {len(params)} messages",
			close.span,
			label = "expected exactly two",
			notes = [
				"a relation is a pure predicate the caller evaluates over two "
				"views it already holds, and takes no other state",
				"a rule over three or more messages is nearly always "
				"quantification over the set of messages seen -- which needs a "
				"store, and belongs in what `--layer converse` generates "
				"rather than in a schema construct (decisions 0030, 0032)",
			],
		)

	def parse_relation_param(self) -> ast.RelationParam:
		"""`request: fzn_frame`, or `request: outer::Header`."""
		name = self.expect_ident("a parameter name")
		self.expect_symbol(":", "after a relation parameter's name")
		type_token = self.expect_ident("the struct the parameter is a view of")

		type_name = (self.parse_qualification(type_token)
		             if self.current.is_symbol("::") else type_token.text)

		return ast.RelationParam(self.span_from(name), name.text, type_name)

	def parse_must(self) -> ast.Must:
		"""`must response.head.msg == request.head.msg;`

		`must` and not `require`: section 16 gives `require` to the
		build-time gate, and this is checked at run time against two views.
		"""
		start = self.expect_keyword("must", "to open a relation's constraint")
		# A rule over one message's run, asked against the other's fields,
		# is a `must` as a `when` holds one over its own (26.1511).
		self.in_when = True
		self.in_must = True
		try:
			expr = self.parse_expr()
		finally:
			self.in_when = False
			self.in_must = False
		self.expect_symbol(";", "after the constraint")
		return ast.Must(self.span_from(start), expr)

	def parse_path(self, context: str) -> str:
		"""A dotted field path, as text."""
		parts = [self.expect_ident(context).text]
		while self.accept_symbol("."):
			parts.append(self.expect_ident("a field name").text)
		return ".".join(parts)

	# -- expressions ----------------------------------------------------

	def parse_expr(self, level: int = 0) -> ast.Expr:
		"""What binds at `level` or tighter, by precedence climbing: a frame
		for each parenthesis and not one for each level in it (26.2083)."""
		left = self.parse_unary()
		while self.current.kind is TokenKind.SYMBOL:
			held = BINDS.get(self.current.text, -1)
			if held < level:
				break
			op    = self.advance()
			right = self.parse_expr(held + 1)
			if op.text in BITWISE:
				self._refuse_bare_comparison(op, left, right)
			left  = ast.Binary(left.span.to(right.span), op.text, left, right)

		return left

	def _refuse_bare_comparison(self, op: Token, left: ast.Expr,
			right: ast.Expr) -> None:
		"""C's precedence, which situ keeps, binds `==` tighter than `&`:
		`flags & 8 == 0` is `flags & (8 == 0)`, which is `flags & 0`, and
		a `when` written so never fires. gcc warns of it (`-Wparentheses`);
		in a schema it is a rule that silently guards nothing, so it is
		refused, and the author says which reading was meant. Found writing
		ZIP's local header rule (26.1501), and nothing else measured it.
		"""
		for side in (left, right):
			if not isinstance(side, ast.Binary) or side.op not in COMPARISONS \
					or id(side) in self._parenthesised:
				continue
			raise error(
				f"`{op.text}` beside a comparison it does not bind: `{side.op}`"
				f" binds tighter",
				op.span,
				label = f"this `{op.text}` takes the result of `{side.op}`,"
				        " 0 or 1",
				notes = ["`a & b == c` is `a & (b == c)`, as in C: write"
				         " `(a & b) == c` for the bits, or the parentheses"
				         " the other reading needs (26.1501)"],
			)

	def parse_unary(self) -> ast.Expr:
		op = self.accept_symbol(*UNARY_OPS)
		if op is None:
			return self.parse_postfix()

		operand = self.parse_unary()
		return ast.Unary(Span(self.source, op.span.start, operand.span.end),
		                 op.text, operand)

	def parse_postfix(self) -> ast.Expr:
		expr = self.parse_primary()

		while True:
			if self.accept_symbol("."):
				name = self.expect_ident("a member name after `.`")
				expr = ast.Access(Span(self.source, expr.span.start, name.span.end),
				                  expr, name.text)
			elif self.current.is_symbol("[") and not self.bracket_is_attrs():
				# Decision 0006's rule, which the expression parser did not
				# know. `until "," max 16 [encoding = ascii]` reaches here
				# with the cursor on the attribute list, and indexing `16` by
				# it is the same ambiguity that rule exists to settle -- one
				# level down, where nobody had looked for it.
				expr = self.parse_index(expr)
			else:
				return expr

	def parse_index(self, base: ast.Expr) -> ast.Expr:
		self.advance()
		index = None if self.current.is_symbol("]") else self.parse_expr()
		close = self.expect_symbol("]", "to close the index")
		return ast.Index(Span(self.source, base.span.start, close.span.end), base, index)

	def parse_primary(self) -> ast.Expr:
		token = self.current

		if token.kind is TokenKind.INT:
			self.advance()
			return ast.IntLiteral(token.span, token.value, token.text)

		if token.kind is TokenKind.STRING:
			self.advance()
			return ast.StringLiteral(token.span, token.text)

		if token.kind is TokenKind.CHAR:
			self.advance()
			return ast.CharLiteral(
				token.span, token.text,
				int.from_bytes(self._character_bytes(token), "big"))

		if self.accept_symbol("(") is not None:
			inner = self.parse_expr()
			# `(capability, grantee)`: a key of several members (26.985's
			# composite key). A call named `tuple`, so a pass that has no
			# use for one refuses it as it refuses any builtin it does not
			# know.
			if self.current.is_symbol(","):
				parts = [inner]
				while self.accept_symbol(",") is not None:
					parts.append(self.parse_expr())
				close = self.expect_symbol(")", "to close the list of members")
				return ast.Call(Span(self.source, token.span.start,
				                     close.span.end), "tuple", tuple(parts))
			self.expect_symbol(")", "to close the parenthesised expression")
			# The parentheses leave no node; this is what remembers them,
			# for the one check that asks (`_refuse_bare_comparison`).
			self._parenthesised[id(inner)] = inner
			return inner

		if token.kind is TokenKind.IDENT:
			self.advance()
			if token.text == "remaining":
				return ast.Remaining(token.span)
			if self.current.is_symbol("("):
				return self.parse_call(token)
			if self.current.is_symbol("::"):
				qualified = self.parse_qualification(token)
				return ast.NameRef(self.span_from(token), qualified)
			return ast.NameRef(token.span, token.text)

		raise error(
			f"expected an expression, found {token.describe()}",
			token.span,
			label = "expected an expression here",
		)

	def parse_call(self, name: Token) -> ast.Expr:
		self.expect_symbol("(", "to open the argument list")

		# `any(r in s.rules: r.right == none)`: a rule over a run's
		# elements, told from a call by the `in` after its first name.
		# Or of each beside the one before it, `all(a, b in s.rules: ...)`.
		paired = name.text in ast.QUANTIFIERS \
			and self.current.kind is TokenKind.IDENT \
			and self.peek().is_symbol(",") \
			and self.peek(2).kind is TokenKind.IDENT \
			and self.peek(3).kind is TokenKind.IDENT \
			and self.peek(3).text == "in"
		if paired or name.text in ast.QUANTIFIERS \
				and self.current.kind is TokenKind.IDENT \
				and self.peek().kind is TokenKind.IDENT and self.peek().text == "in":
			if not getattr(self, "in_when", False):
				raise error(
					f"`{name.text}` over a run is a rule, and a rule is a "
					"`when`", name.span, label = "here",
					notes = ["a size, a bound or a pin is arithmetic over "
					         "fields; a rule over a run's elements is "
					         "asked once, in `validate`, as a `when` is"])
			# A relation's walks are its relate predicate's alone, which nests
			# them; a `when`'s are every reader's, one pass (26.1562).
			if getattr(self, "in_quantifier", False) \
					and not getattr(self, "in_must", False):
				raise error(
					f"`{name.text}` inside another rule over a run",
					name.span, label = "here",
					notes = ["one run per rule: an element is compared with "
					         "its own members, and a rule pairing two runs' "
					         "elements is not one a reader walks in one pass"])
			prior = ""
			if paired:
				if name.text not in ast.OF_PAIRS:
					raise error(
						f"`{name.text}` asks one element at a time",
						name.span, label = "this names two",
						notes = ["`any`, `all` and `count` ask an element "
						         "beside the one before it (26.1571)"])
				prior = self.advance().text
				self.advance()
				if prior == self.current.text:
					raise error(f"both elements are called `{prior}`",
					            self.current.span, label = "the same name")
			var = self.advance()
			self.advance()
			run = self.parse_expr()
			self.expect_symbol(":", f"after the run `{name.text}` reads")
			outer = getattr(self, "in_quantifier", False)
			self.in_quantifier = True
			try:
				body  = self.parse_expr()
				parts = 1
				while name.text == "after" and (
						parts == 1 or self.current.is_symbol(",")):
					comma = self.expect_symbol(
						",", "and what the earlier element is: "
						"`after(x in s.run: later, earlier)`")
					if parts == ast.AFTER_MOST:
						raise error(
							f"`after` chains at most {ast.AFTER_MOST} elements",
							comma.span, label = "one more than that")
					body   = ast.Binary(body.span, "&&", body,
					                    self.parse_expr())
					parts += 1
			finally:
				self.in_quantifier = outer
			close = self.expect_symbol(")", f"to close `{name.text}`")
			return ast.Quantified(Span(self.source, name.span.start,
			                           close.span.end),
			                      name.text, var.text, run, body, parts,
			                      prior)

		args: list[ast.Expr] = []
		while not self.current.is_symbol(")"):
			args.append(self.parse_expr())
			if self.accept_symbol(",") is None:
				break

		close = self.expect_symbol(")", "to close the argument list")
		if name.text == ast.LOOKUP and self._whole:
			raise error(f"unknown function `{ast.LOOKUP}`", name.span,
			            label = "not a builtin",
			            notes = ["a number of a table is `table[i]`, of a"
			                     " `const table = { 0, 32, 40 };`"])
		return ast.Call(Span(self.source, name.span.start, close.span.end),
		                name.text, tuple(args))


def parse_decls(source: Source) -> ast.Schema:
	"""Declarations only: no whole-schema checks, and no imports expanded.

	What `imports.expand` reads an imported file with, and what `parse` runs
	before it finishes.
	"""
	return Parser(source).parse()


def parse(source: Source, read: set[str] | None = None) -> ast.Schema:
	"""Parse, expand the imports, and run the whole-schema checks.

	`read`, where a caller passes a set, gains every file this compilation
	read: the schema itself and each import, transitively, as resolved
	absolute paths. An out-parameter rather than a second return value
	because `parse` has callers all over this tree and one of them wants
	this -- `situc build --deps`, for a build system that must know when a
	generated header has gone stale behind an import (26.596).
	"""
	from situc import imports

	parser = Parser(source)
	schema = parser.parse()
	files  = imports.expand(schema, source)
	if read is not None:
		read.update(files)
	imports.once(schema)
	return parser.finish(schema)


def parse_text(text: str, path: str = "<input>") -> ast.Schema:
	return parse(Source(path, text))


#: The most numbers a table has, and the largest: as much as a size's leaf.
TABLE_MOST, TABLE_LARGEST = 512, 0x7FFFFFFF


def _number_arms_in_lets(schema: ast.Schema) -> None:
	"""`mode == channel_mode.mono` in a named value, with the arm as its
	number: no reader's arithmetic names one (26.2039)."""
	enums = {decl.name for decl in schema.enums()
	         if decl.backing.scalar is not None}
	if not enums or not any(decl.lets for decl in schema.structs()):
		return
	from situc.expr import build_env, path_text
	held: Env | None = None

	def read(node: object, hidden: set[str]) -> object:
		nonlocal held
		name = path_text(node.base) if isinstance(node, ast.Access) else None
		if name in enums and name not in hidden:
			assert isinstance(node, ast.Access)
			held  = held or build_env(schema)
			value = held.enums[name].get(node.name)
			if value is None:
				raise error(f"enum `{name}` has no member `{node.name}`",
				            node.span, label = "no such member")
			return ast.IntLiteral(node.span, value, str(value))
		return _rebuilt(node, lambda one: read(one, hidden))

	for at, decl in enumerate(schema.decls):
		if not isinstance(decl, ast.StructDecl) or not decl.lets:
			continue
		# A member that is a struct, whose own members are read so.
		hidden = {member.name for member in decl.members
		          if isinstance(member, ast.Field)
		          and member.type_ref.scalar is None
		          and member.type_ref.name not in enums}
		lets = tuple(
			one if new is one.expr else replace(
				one, expr=cast(ast.Expr, new), written=one.shown)
			for one in decl.lets for new in [read(one.expr, hidden)])
		if any(one is not was for one, was in zip(lets, decl.lets)):
			schema.decls[at] = replace(decl, lets=lets)


def _is_table(decl: ast.Decl) -> bool:
	return isinstance(decl, ast.ConstDecl) \
		and isinstance(decl.value, ast.Call) and decl.value.name == ast.TABLE


def _read_tables(schema: ast.Schema) -> None:
	"""`kbps[i]`, of a `const kbps = { 0, 32, 40 };`, as the look-up it is,
	with the numbers in it (26.2038). Nothing after this knows of a table:
	what reads an expression finds a call of an index and numbers, and a
	change of a number is a change of every signature that reads it.

	A struct's own member of that name is the member."""
	if not any(map(_is_table, schema.decls)):
		return
	from situc.expr import build_env, evaluate, path_text

	written = list(schema.decls)
	numbers: dict[str, tuple[ast.Expr, ...]] = {}

	def numbers_of(decl: ast.ConstDecl, given: tuple[ast.Expr, ...],
			ahead: list[ast.Decl]) -> tuple[ast.Expr, ...]:
		if not 1 <= len(given) <= TABLE_MOST:
			raise error(f"a table has 1 to {TABLE_MOST} numbers, and"
			            f" `{decl.name}` {len(given)}", decl.span,
			            label = "this table")
		env = build_env(ast.Schema(decl.span, [
			one for one in ahead if not _is_table(one)]))
		found: list[ast.Expr] = []
		for one in given:
			value = evaluate(one, env)
			if not 0 <= value <= TABLE_LARGEST:
				raise error(f"a table's numbers are 0 to {TABLE_LARGEST}",
				            one.span, label = f"this is {value}")
			found.append(ast.IntLiteral(one.span, value, str(value)))
		return tuple(found)

	def read(node: object, hidden: frozenset[str]) -> object:
		run: ast.Expr | None = None
		index: ast.Expr | None = None
		if isinstance(node, ast.Index):
			run, index = node.base, node.index
		elif isinstance(node, ast.Call) and node.name == ast.ELEMENT:
			run, index, below = ast.element_parts(node)
			if below and path_text(run) in numbers:
				raise error(f"`{path_text(run)}` is a table of numbers, which"
				            " have no members", node.span,
				            label = f"`.{below}` of a number")
		name = None if run is None else path_text(run)
		if name in numbers and name not in hidden:
			assert isinstance(node, ast.Expr)
			if index is None:
				raise error(f"`{name}[]` is no number of a table",
				            node.span, label = "which one?")
			assert name is not None
			return ast.Lookup(node.span, ast.LOOKUP, (
				cast(ast.Expr, read(index, hidden)), *numbers[name]), name)
		if isinstance(node, ast.NameRef) and node.name in numbers \
				and node.name not in hidden:
			raise error(f"`{node.name}` is a table, and not a number",
			            node.span, label = "a table of "
			            f"{len(numbers[node.name])}", notes = [
				            f"`{node.name}[i]` is one of them, and 0 past the"
				            " last"])
		return _rebuilt(node, lambda one: read(one, hidden))

	# The constants first, in their order, as a struct may come before one.
	known: dict[int, ast.Decl] = {}
	for decl in written:
		if isinstance(decl, (ast.ConstDecl, ast.EnumDecl)):
			known[id(decl)] = new = cast(ast.Decl, read(decl, frozenset()))
			if _is_table(new):
				assert isinstance(new, ast.ConstDecl) \
					and isinstance(new.value, ast.Call)
				numbers[new.name] = numbers_of(
					new, new.value.args, list(known.values())[:-1])
	schema.decls.clear()
	for decl in written:
		if _is_table(decl):
			continue
		if not isinstance(decl, ast.StructDecl):
			schema.decls.append(known.get(id(decl)) or cast(
				ast.Decl, read(decl, frozenset())))
			continue
		struct = cast(ast.StructDecl, read(decl, frozenset(
			namespaces._member_names(decl)) | {let.name for let in decl.lets}))
		# Said as it was written, and read in what a value's readers have.
		schema.decls.append(replace(struct, lets=tuple(
			one if one.expr is was.expr else replace(
				one, expr=ast.let_plain(one.expr), written=was.shown)
			for one, was in zip(struct.lets, decl.lets))))
	schema.as_written = written


def _number_enum_parameters(schema: ast.Schema) -> None:
	"""`parameter kind k` is the enum's number, once it has been checked as
	the enum: a `switch` over it names every member or says `default`, which a
	plain `u8` could not be held to (26.1547). What a reader is handed is the
	number, so from here on it is one and no backend learns anything."""
	from dataclasses import replace

	backing = {decl.name: decl.backing for decl in schema.enums()}
	for at, decl in enumerate(schema.decls):
		if not isinstance(decl, ast.StructDecl):
			continue
		members = tuple(
			replace(member, type_ref=backing[member.type_ref.name])
			if isinstance(member, ast.Field) and member.parameter
			and member.type_ref.scalar is None
			and member.type_ref.name in backing else member
			for member in decl.members)
		if members != decl.members:
			schema.decls[at] = replace(decl, members=members)


def _fold_relation_constants(schema: ast.Schema) -> None:
	"""A relation's `const` and enum member, as the numbers they are (26.984).

	`must reply.kind == kind.ack` was "`kind` is not a message this relation
	was given": every name in a relation was read as a path into one of its
	two messages, so a reply's kind could be compared with the request's and
	not with the constant naming it. A `when`, a bound and a size all fold
	both; folding here, before anything reads a relation, gives the 26
	readers of `relations()` numbers rather than teaching each of them.

	A name a parameter shadows stays the parameter's: `a.n` is a path when
	`a` is one, whatever else is called `a`. A schema whose constants do not
	fold is left for `wellformed`, which says why.
	"""
	from dataclasses import replace
	from situc.expr import build_env

	relations = [index for index, decl in enumerate(schema.decls)
	             if isinstance(decl, ast.Relation)]
	if not relations:
		return
	try:
		env = build_env(schema)
	except SituError:
		return

	def fold(expr: ast.Expr, params: set[str]) -> ast.Expr:
		if isinstance(expr, ast.NameRef) and expr.name not in params \
				and expr.name in env.consts:
			value = env.consts[expr.name]
			return ast.IntLiteral(expr.span, value, str(value))
		if isinstance(expr, ast.Access) and isinstance(expr.base, ast.NameRef) \
				and expr.base.name not in params \
				and expr.name in env.enums.get(expr.base.name, {}):
			value = env.enums[expr.base.name][expr.name]
			return ast.IntLiteral(expr.span, value, str(value))
		if isinstance(expr, ast.Binary):
			return replace(expr, left=fold(expr.left, params),
			               right=fold(expr.right, params))
		if isinstance(expr, ast.Unary):
			return replace(expr, operand=fold(expr.operand, params))
		return expr

	for index in relations:
		relation = schema.decls[index]
		assert isinstance(relation, ast.Relation)
		params = {param.name for param in relation.params}
		schema.decls[index] = replace(relation, body=tuple(
			replace(must, expr=fold(must.expr, params))
			for must in relation.body))


def _type_marker_parameters(schema: ast.Schema) -> None:
	"""A parameter typed by an `endian_marker` is its backing scalar.

	`parameter magic order;` hands a struct the byte order its caller's
	marker states, so `struct record [endian = from(order)]` can be read
	in a pcap file's order without a marker of its own. The argument is the
	marker as the caller read it -- big-endian, the way a marker is always
	compared -- so it is one number of the backing type, and every reader of
	a parameter already knows what one of those is.

	The type keeps the marker's NAME, so `from(order)` can find the two
	literals the argument is compared against; only `scalar` is filled in,
	which is what `check_parameters` and the solver ask of a parameter.
	Runs after `namespaces.flatten` for `_widen_byte_enum_fields`' reason.
	"""
	backing = {decl.name: decl.backing.scalar for decl in schema.markers()
	           if decl.backing.scalar is not None}
	if not backing:
		return
	for i, decl in enumerate(schema.decls):
		if not isinstance(decl, ast.StructDecl):
			continue
		members = tuple(
			replace(member, type_ref = replace(
				member.type_ref,
				scalar = backing[member.type_ref.name]))
			if isinstance(member, ast.Field) and member.parameter
			and member.type_ref.scalar is None
			and member.type_ref.name in backing
			else member
			for member in decl.members)
		if members != decl.members:
			schema.decls[i] = replace(decl, members = members)


def _qualify_own_enum_arms(schema: ast.Schema) -> None:
	"""A bound naming an arm of the member's own enum, bare, is that arm
	(26.1094): `kind type [must_eq = query]` is `[must_eq = kind.query]`.

	fuzznet writes it so, and the four backends refused it as "neither a
	constant nor a member" while `map` and `wire` let it pass -- the layout
	skips a bound it cannot fold. Unambiguous where nothing else has the
	name, so a sibling member or a `const` of that name keeps it: a bound
	may read a scalar sibling, and that reading came first. Rewritten here, as
	`_widen_byte_enum_fields` is, because every reader already knows what
	`kind.query` means.
	"""
	enums  = {decl.name: {member.name for member in decl.members}
	          for decl in schema.enums()}
	consts = {decl.name for decl in schema.consts()}
	if not enums:
		return

	def own(field: ast.Field, siblings: set[str]) -> ast.Field:
		arms = enums.get(field.type_ref.name)
		if arms is None:
			return field
		attrs = []
		for attr in field.attrs:
			value = attr.value
			if attr.name in ("must_eq", "min", "max") \
					and isinstance(value, ast.NameRef) \
					and value.name in arms and value.name not in siblings \
					and value.name not in consts:
				value = ast.Access(value.span, ast.NameRef(
					value.span, field.type_ref.name), value.name)
				attr = replace(attr, value = value)
			attrs.append(attr)
		return replace(field, attrs = tuple(attrs))

	def walk(members: tuple[ast.Member, ...],
			siblings: set[str]) -> tuple[ast.Member, ...]:
		out: list[ast.Member] = []
		for member in members:
			held = getattr(member, "members", None)
			if held is not None:
				member = replace(member, members = walk(held, siblings))  # type: ignore[type-var]
			if isinstance(member, ast.Variant):
				member = replace(member, arms = tuple(
					arm if arm.member is None
					else replace(arm, member = walk((arm.member,), siblings)[0])
					for arm in member.arms))
			if isinstance(member, ast.Field):
				member = own(member, siblings)
			out.append(member)
		return tuple(out)

	for i, decl in enumerate(schema.decls):
		if isinstance(decl, ast.StructDecl):
			# Only a SCALAR sibling can be what a bound reads, so only one
			# shadows an arm: fuzznet's `fzn_gather_lines` has a run named
			# `lines` beside `type [must_eq = lines]`, the arm.
			names = {one.name for one in decl.members
			         if isinstance(one, ast.Field)
			         and one.type_ref.scalar is not None
			         and one.array is None}
			schema.decls[i] = replace(decl, members = walk(decl.members,
			                                                names))


def _widen_byte_enum_fields(schema: ast.Schema) -> None:
	"""A field typed by a byte-run enum is the run it denotes (0052).

	`enum format : u8[2]` says how wide one value is, so `format kind;` is
	two bytes. Rewriting it here rather than teaching the solver is
	deliberate: every downstream reader -- layout, the four backends, the
	packer, the walkers -- already knows what `u8[2]` means, and the
	alternative was a second way for a member to have a count that half of
	them would have missed.

	Runs after `namespaces.flatten`, so the enum names are the flat ones a
	field's `type_ref` will actually carry.
	"""
	widths = {decl.name: decl.width for decl in schema.enums()
	          if decl.width is not None}
	if not widths:
		return

	def widen(members: tuple[ast.Member, ...]) -> tuple[ast.Member, ...]:
		out: list[ast.Member] = []
		for member in members:
			held = getattr(member, "members", None)
			if held is not None:
				member = replace(member, members = widen(held))  # type: ignore[type-var]
			# A variant holds its members under `arms`, not `members`, so
			# the line above walked past every one of them. Six Member
			# subclasses carry nested members -- `Authenticated`, `Coded`,
			# `Indexed`, `PositionalBlock` and `Sealed` under `members`,
			# and `Variant` alone under `arms` -- and a `getattr` keyed on
			# the common name reaches five of the six.
			#
			# So a byte-run enum AS a variant arm was never widened, and
			# every downstream reader was told it is one byte wide. That
			# is not a backend bug even though it looks like four: `situc
			# map` said `size=Fixed(1)` for a `u8[2]` enum, and the four
			# backends, both walkers and the packer all reported it
			# faithfully. **No cross-check here could catch it** -- the
			# four-way differential compares backends against each other
			# and the two-walker sweep compares walkers against each
			# other, and all six were wrong identically.
			if isinstance(member, ast.Variant):
				member = replace(member, arms = tuple(
					arm if arm.member is None
					else replace(arm, member = widen((arm.member,))[0])
					for arm in member.arms))
			if isinstance(member, ast.Field):
				width = widths.get(member.type_ref.name)
				if width is not None and member.array is None:
					span = member.type_ref.span
					member = replace(member, array = ast.ArraySpec(
						span, ast.IntLiteral(span, width, str(width))))
			out.append(member)
		return tuple(out)

	# `decls` is the mutable handle; a `StructDecl` is frozen, so the struct
	# is replaced rather than edited.
	for i, decl in enumerate(schema.decls):
		if isinstance(decl, ast.StructDecl):
			schema.decls[i] = replace(decl, members = widen(decl.members))
