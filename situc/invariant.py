"""What an invariant's right-hand side means, once, for every backend.

Section 16.1 says an invariant may use `size`, `count`, `offset` and
arithmetic over them, and that an expression the backend cannot evaluate gets
no recompute and says so. That sentence is the language, not a property of any
target: C, C++, Python and Rust must agree on which expressions are evaluable,
because a schema that derives a field in one of them and refuses in another is
a schema that means two things.

So the *walk* lives here and the *leaves* do not. A backend supplies `Terms`
-- how it spells a literal, an operator and the size of a member -- and gets
the same answer about which expressions are admissible as everybody else. The
alternative was four copies of a recursive descent over the same six node
types, which is the shape `traverse.py` already exists to prevent.
"""

from __future__ import annotations

from collections.abc import Callable, Collection

from dataclasses import replace
from typing import TYPE_CHECKING, Protocol

from situc import ast

# Under TYPE_CHECKING only. `layout` calls `paths_in` while solving, and an
# ordinary import here would close the cycle layout -> invariant -> layout.
if TYPE_CHECKING:
	from situc.layout import Placement
	from situc.resolve import ResolvedStruct

#: Arithmetic an invariant may use.
#:
#: No comparison, no bit twiddling, no calls beyond `BUILTINS`. Not because
#: they are hard to emit, but because an invariant states that a field *equals*
#: something, and the moment the right side can be a predicate the construct
#: has quietly become a second `require` with a worse syntax.
#:
#: `%` belongs with `/` and was missing rather than excluded -- the set was
#: written as the four characters anybody types, and `relation.OPERATORS`
#: has carried both all along. What its absence produced was `map` and
#: `wire` exiting 0 on `[must_eq = b0 % 256]` while `build` exited 1, since
#: an unrenderable bound reaches `bound_refusal` and a renderable one does
#: not. The sign hazard the two share is refused in the solver now, by
#: `LayoutBuilder.check_bound_arithmetic`, so adding this widens the
#: expressible set without widening what the descriptions can disagree
#: about.
OPERATORS = frozenset("+-*/%")

#: What an invariant may ask of a member. Each is a fact the layout solver
#: already knows, which is what makes them safe to derive from.
BUILTINS = frozenset({"offset", "size", "count"})


class Terms(Protocol):
	"""The leaves of an invariant, in whatever language the backend emits.

	Returning `None` from any of these means "this backend cannot evaluate
	that", and the whole expression collapses to `None`. That is a refusal, not
	a failure: the field keeps its `mutate = Immutable`, so the invariant
	cannot be broken -- only left unsatisfiable, which the generated code says
	out loud.
	"""

	def literal(self, value: int) -> str:
		"""A constant, spelled for this language."""

	def binary(self, op: str, left: str, right: str) -> str:
		"""Two evaluated operands, joined."""

	def offset(self, struct: "ResolvedStruct", placement: "Placement") -> str | None:
		"""Where the member starts, in bytes from the view's base."""

	def size(self, struct: "ResolvedStruct", placement: "Placement") -> str | None:
		"""How many bytes the member occupies."""

	def count(self, struct: "ResolvedStruct", placement: "Placement") -> str | None:
		"""How many elements it holds."""


class BoundTerms(Terms, Protocol):
	"""A `Terms` that can also read what a member *holds*."""

	def value(self, struct: "ResolvedStruct",
			placement: "Placement") -> str | None:
		"""The member's value, read from the view being validated."""

	def element_value(self, struct: "ResolvedStruct", run: "Placement",
			index: int, member: "Placement") -> str | None:
		"""One element's member, for a bound that names `n[0].f`.

		Separate from `value` because the receiver differs: that one reads a
		sibling through its own accessor, and this one reads at an offset
		computed from the run's start, the element stride and the member's
		place inside an element. A backend that cannot spell it answers
		None and the bound is refused, as an unrenderable bound always is.
		"""

	def bound_literal(self, value: int) -> str:
		"""A constant in a bound, which is not the same context as a constant
		in an invariant. `literal` spells one for the type the *invariant*
		assigns to -- `1u`, `1usize` -- and a bound is compared against a
		widened signed value, where those do not type-check."""


def element_target(struct: "ResolvedStruct", expr: ast.Expr
		) -> tuple["Placement", int, "Placement"] | None:
	"""The run, the index and the member that `n[0].f` names, or None.

	A bound may read a field of one element of a run -- `[max = n[0].n]` --
	and every part of the answer is already in this struct's own entry table.
	The resolver records `outer.n` for the run, carrying the element stride
	and the field that counts it, and `outer.n[].n` for the member, carrying
	its offset *within* an element. So resolving a subscript is a path rewrite
	rather than a walk into another struct's placements, which is the whole
	reason this is short.

	Deliberately narrow, and each refusal is a case a later change may open
	rather than a case that is wrong:

	- the index is a non-negative literal, because a computed one would have
	  to be bounds-checked against a count the check has not read yet;
	- the element's stride is a whole number of bytes and a constant, so
	  element `k` is at a computable offset and no walk is needed;
	- the member is a scalar, for the reason `bound_terms.value` already
	  gives -- a bound compares against one value, and an array is not one.

	Whether the run is long enough is NOT decided here. Element `k` of a run
	shorter than `k + 1` does not exist, and what that means for a message is
	the caller's to say: `validate` refuses it as malformed.
	"""
	if not isinstance(expr, ast.Access):
		return None
	inner = expr.base
	if not isinstance(inner, ast.Index) or inner.index is None:
		return None
	if not isinstance(inner.base, ast.NameRef):
		return None
	if not isinstance(inner.index, ast.IntLiteral) or inner.index.value < 0:
		return None

	run = next((entry.placement for entry in struct.entries
	            if entry.placement.path
	            == f"{struct.name}.{inner.base.name}"), None)
	if run is None or run.element_bits is None or run.element_bits % 8 != 0:
		return None

	member = next((entry.placement for entry in struct.entries
	               if entry.placement.path
	               == f"{struct.name}.{inner.base.name}[].{expr.name}"), None)
	if member is None or member.scalar is None:
		return None
	if member.offset_bits is None or member.array_count is not None:
		return None
	if member.offset_bits % 8 != 0 or member.scalar.bits % 8 != 0:
		return None

	return (run, inner.index.value, member)


def own_path(struct: "ResolvedStruct", path: str) -> str:
	"""What a bound's `path` names, from `struct` down.

	`b` and `s.b` are both the member `b` of `s`, and `h.t` is the `t` of
	the member `h`. Its first word was dropped whatever it was, so
	`[max = h.t]` compared the struct's own `t` where it had one, and was
	refused where it had none (26.1864).
	"""
	head, dot, rest = path.partition(".")
	if dot and head == struct.name and not any(
			entry.placement.path == f"{struct.name}.{path}"
			for entry in struct.entries):
		return rest
	return path


def bound(struct: "ResolvedStruct", expr: ast.Expr,
		terms: BoundTerms) -> str | None:
	"""A constraint's bound, in the backend's language, or None.

	A separate entry point from `expression` rather than a flag on it, because
	the two are asking different questions and the difference is worth keeping
	where a reader can see it. An invariant says what a field *equals*, and
	may read a layout fact -- offset, size, count -- which the solver knows
	without looking at any message. A `[max]` is checked against a message
	that is in front of you, so a sibling's *value* is available to it and is
	not available to an invariant. Sharing one function would have made
	invariants able to read values as a side effect of fixing bounds.
	"""
	if isinstance(expr, ast.IntLiteral):
		return terms.bound_literal(expr.value)

	if isinstance(expr, ast.Access) and isinstance(expr.base, ast.Index):
		# A bound may read one element of a run. Resolved here rather than in
		# each backend, so that what compiles does not depend on the target.
		target = element_target(struct, expr)
		if target is None:
			return None
		return terms.element_value(struct, *target)

	if isinstance(expr, (ast.NameRef, ast.Access)):
		# Not `member()`: it strips everything before the first dot, which is
		# right for `size(s.chunks)` and drops the whole name from a bare
		# `chunks`. A bound is written beside the member it constrains, so the
		# sibling is usually named without a qualifier.
		paths = paths_in(expr)
		if len(paths) != 1:
			return None
		field     = own_path(struct, paths[0])
		placement = next((entry.placement for entry in struct.entries
		                  if entry.placement.path == f"{struct.name}.{field}"),
		                 None)
		if placement is None or placement.scalar is None \
				and placement.varint is None:
			return None
		return terms.value(struct, placement)

	if isinstance(expr, ast.Binary):
		if expr.op not in OPERATORS:
			return None
		left  = bound(struct, expr.left, terms)
		right = bound(struct, expr.right, terms)
		if left is None or right is None:
			return None
		return terms.binary(expr.op, left, right)

	# `size(v)` beside the member it bounds, named as a value is: `member()`
	# reads past the struct's name and found nothing in a bare one, so
	# `[max = size(v)]` was refused where `size(s.v)` built, and the walkers
	# and the dissector read both (26.983).
	if isinstance(expr, ast.Call) and len(expr.args) == 1 \
			and isinstance(expr.args[0], ast.NameRef) \
			and "." not in expr.args[0].name:
		span = expr.args[0].span
		expr = replace(expr, args=(ast.Access(
			span, ast.NameRef(span, struct.name), expr.args[0].name),))

	return expression(struct, expr, terms)


def bound_widening(struct: "ResolvedStruct", against: "Placement",
		expr: ast.Expr, arms: Collection[str] = ()) -> Exception | None:
	"""Refuse a bound whose comparison has no correct spelling, or None.

	The same rule `relation._widen` applies, and for the same reason: every
	unsigned width below 64 fits in a signed 64-bit value unchanged, and a
	64-bit unsigned does not. The generated comparison casts both sides to a
	signed 64-bit type, so a `u64` above `INT64_MAX` arrives negative and the
	test silently answers the opposite of the truth -- `used = 2**63` against
	`cap = 1` validated as OK, which is a message accepted that should have
	been refused.

	Relations refused this from the start. Bounds widened without carrying the
	rule across, and a caveat written in a message is not a guard in the
	compiler.

	`arms` are the members of the bounded member's own enum. A bare name
	that is one of them AND a sibling reads the sibling (26.1094), and the
	refusal says so: fuzznet wrote `type [must_eq = base]` meaning the arm,
	met this refusal about a `u64` it never meant to compare, and found the
	qualified spelling by trial (inbox 20261122T0921Z, 26.1150).
	"""
	from situc.diagnostics import error
	from situc.traverse import is_float

	names = {entry.placement.path.partition(".")[2]: entry.placement
	         for entry in struct.entries}
	operands = [against]
	for path in paths_in(expr):
		found = names.get(own_path(struct, path))
		if found is not None:
			operands.append(found)

	wide = [one for one in operands
	        if one.scalar is not None and not is_float(one)
	        and not one.scalar.signed and one.scalar.bits >= 64
	        or one.varint_bits >= 64 and not one.varint_signed]
	if not wide:
		return None

	read = paths_in(expr)[0]
	if not read.startswith(f"{struct.name}."):
		read = f"{struct.name}.{read}"
	return error(
		f"this bound compares a 64-bit unsigned value, which has no correct "
		f"spelling as a comparison",
		expr.span,
		label = "cannot be widened",
		notes = ["the check widens both sides to a signed 64-bit type, and no "
		         "64-bit type holds both ranges -- a value above the signed "
		         "maximum would arrive negative and the test would answer the "
		         "opposite of the truth",
		         f"`{wide[0].path}` is the operand that does not fit",
		         "a rule is exact at any width: "
		         f"`when {against.path} > {read} refuse NAME "
		         "\"...\";`, its paths from the struct's name",
		         *(f"`{name}` reads the member `{name}` of `{struct.name}`, "
		           f"which shadows the arm of `{against.type_name}` of that "
		           f"name; write `{against.type_name}.{name}` for the arm"
		           for name in sorted({own_path(struct, path)
		                               for path in paths_in(expr)}
		                              & set(arms)))],
	)


def bound_refusal(struct: "ResolvedStruct", expr: ast.Expr,
		original: Exception) -> Exception:
	"""A better reason than the constant folder's, where there is one.

	Once a bound may name a sibling, "not a compile-time constant" stops being
	the whole story: the likeliest cause of an unresolvable name is a typo in
	a sibling's, and that note sends the author looking for a `const` they
	never meant to write. Only replaces the message where the expression is a
	bare name, which is the case it can speak to.
	"""
	from situc.diagnostics import error

	# The name is usually inside an expression rather than the whole of it:
	# `chunks - 1` is the shape a bound takes, so looking only at a bare name
	# would speak to almost none of them.
	known = {entry.placement.path.partition(".")[2] for entry in struct.entries}
	unresolved = [one for one in paths_in(expr)
	              if own_path(struct, one) not in known]
	if len(unresolved) != 1:
		return original

	paths = unresolved

	named = [entry.placement.path.partition(".")[2] for entry in struct.entries
	         if (entry.placement.scalar is not None
	             or entry.placement.varint is not None)
	         and entry.placement.array_count is None]
	return error(
		f"`{paths[0]}` is neither a constant nor a member of `{struct.name}`",
		expr.span,
		label = "not found",
		notes = ["a bound may be a `const`, an enum member, or the name of a "
		         "scalar member of this struct or of one it holds, read from "
		         "the message being validated",
		         f"this struct has: {', '.join(named) or 'no scalar members'}"],
	)


def paths_in(expr: ast.Expr) -> list[str]:
	"""Every dotted field path the expression mentions, in order.

	A dotted path is not one node. `s.hdr` parses as `Access(NameRef('s'),
	'hdr')`, and code that expected a `NameRef` carrying a dot found nothing
	and concluded the expression named no fields at all.

	**A subscript is part of the path, spelled as it was written.** `a[-1].v`
	parses as `Access(Index(NameRef('a'), -1), 'v')`, and with no case for
	`Index` the base fell through to the empty list below -- so the `Access`
	branch answered `["v"]` and `a` was not reported as unreachable, it was
	not reported at all. Sixteen call sites read this list to decide what an
	expression may name, and every one of them ran short (26.497).

	Reporting `a.v` instead was tried and is worse: `a` resolves, so a scope
	check that had been refusing starts accepting, and the backends crash
	where they had been given a diagnostic. **A path the author did not write
	is not a safer answer than no path** -- so the spelling is the schema's,
	via the one complete expression walker in the tree, and every caller
	refuses on a name its author will recognise.
	"""
	if isinstance(expr, ast.Access):
		base = paths_in(expr.base)
		return [f"{base[0]}.{expr.name}"] if base else [expr.name]
	if isinstance(expr, ast.Index):
		from situc.unparse import expr_to_source

		base  = paths_in(expr.base)
		inner = "" if expr.index is None else expr_to_source(expr.index)
		return [f"{base[0]}[{inner}]"] if base else []
	if isinstance(expr, ast.NameRef):
		return [expr.name]
	if isinstance(expr, ast.Call):
		# `matches(s.f, g)` names a grammar second, which is no path
		# (26.1493).
		args = expr.args[:1] if expr.name == "matches" else expr.args
		return [path for arg in args for path in paths_in(arg)]
	if isinstance(expr, ast.Quantified):
		# The run, and each element member the body reads, as the
		# flattened element path `s.rules[].right` -- the spelling a
		# run's own entries carry, so the scope checks find it. A name in
		# the body that is not the element is the struct's own.
		run = paths_in(expr.run)
		if len(run) != 1:
			return run
		element: list[str] = []
		for path in paths_in(expr.body):
			head, dot, rest = path.partition(".")
			if head == expr.var or expr.prior and head == expr.prior:
				element.append(f"{run[0]}[]{dot}{rest}")
			else:
				element.append(path)
		return run + element
	if isinstance(expr, ast.Binary):
		return paths_in(expr.left) + paths_in(expr.right)
	if isinstance(expr, ast.Unary):
		return paths_in(expr.operand)
	return []


def member(struct: "ResolvedStruct", expr: ast.Expr) -> "Placement | None":
	"""The one member an argument names, or None if it does not name exactly one.

	Exactly one on purpose. `size(a + b)` is not a member's size, and guessing
	which half was meant would put a number in generated code that nobody
	wrote.
	"""
	paths = paths_in(expr)
	if len(paths) != 1:
		return None

	field = paths[0].partition(".")[2]
	return next((entry.placement for entry in struct.entries
	             if entry.placement.path == f"{struct.name}.{field}"), None)


def measures_itself(struct: "ResolvedStruct", expr: ast.Call) -> bool:
	"""`size(s)` of the struct the invariant stands on: a length that counts
	the whole message, IPv4's and UDP's (26.2124)."""
	return expr.name == "size" and len(expr.args) == 1 \
		and isinstance(expr.args[0], ast.NameRef) \
		and expr.args[0].name == struct.name


def expression(struct: "ResolvedStruct", expr: ast.Expr, terms: Terms,
		whole: "Callable[[], str | None] | None" = None,
		reads: dict[str, str] | None = None) -> str | None:
	"""The right-hand side, in the backend's language, or None if it cannot be.

	Every backend gets the same answer about *which* expressions are evaluable,
	and its own answer about how to spell the ones that are. `whole` spells
	`size(s)` of the struct itself, as a rule that asks it does (26.2124), and
	`reads` what stands for a count that walks a run (26.2128).
	"""
	if isinstance(expr, ast.IntLiteral):
		return terms.literal(expr.value)

	if isinstance(expr, ast.NameRef) and reads is not None:
		return reads.get(expr.name)

	if isinstance(expr, ast.Binary):
		if expr.op not in OPERATORS:
			return None
		left  = expression(struct, expr.left, terms, whole, reads)
		right = expression(struct, expr.right, terms, whole, reads)
		if left is None or right is None:
			return None
		return terms.binary(expr.op, left, right)

	if isinstance(expr, ast.Call):
		if expr.name not in BUILTINS or len(expr.args) != 1:
			return None
		if whole is not None and measures_itself(struct, expr):
			return whole()
		placement = member(struct, expr.args[0])
		if placement is None:
			return None
		if expr.name == "offset":
			return terms.offset(struct, placement)
		if expr.name == "size":
			return terms.size(struct, placement)
		return terms.count(struct, placement)

	return None


def _range(struct: "ResolvedStruct",
		expr: ast.Expr) -> tuple[int | None, int | None] | None:
	"""What an invariant's expression can evaluate to, as `(low, high)`.

	Two kinds of "don't know", and keeping them apart is the whole of the
	care here. **`None` for the result** means this is not an invariant
	expression at all -- a comparison, a call that is not a builtin, an
	argument that is not a member. Those already have an answer: no
	recompute, and the generated code says so. Refusing them here would
	replace a good diagnostic with a worse one, which is what the first cut
	of this did to four existing tests.

	**`None` for the low end** means the expression is admissible and its
	floor cannot be established, which for these purposes is the same as
	negative: a bound nobody can produce cannot prove non-negativity.

	The node handling is `expression`'s, case for case, deliberately: the two
	must agree about which expressions exist or the check speaks about a
	different language from the one being emitted.
	"""
	if isinstance(expr, ast.IntLiteral):
		return expr.value, expr.value

	if isinstance(expr, ast.Binary):
		if expr.op not in OPERATORS:
			return None
		left  = _range(struct, expr.left)
		right = _range(struct, expr.right)
		if left is None or right is None:
			return None
		lo_l, hi_l = left
		lo_r, hi_r = right

		if expr.op == "+":
			return (None if lo_l is None or lo_r is None else lo_l + lo_r,
			        None if hi_l is None or hi_r is None else hi_l + hi_r)
		if expr.op == "*":
			return (None if lo_l is None or lo_r is None else lo_l * lo_r,
			        None if hi_l is None or hi_r is None else hi_l * hi_r)
		if expr.op == "-":
			# The only operator that can leave the non-negative range, and
			# so the only one whose low end needs the *other* side's high.
			return (None if lo_l is None or hi_r is None else lo_l - hi_r,
			        None if hi_l is None or lo_r is None else hi_l - lo_r)
		# `/`: every operand here is non-negative or already refused, and a
		# zero divisor is `expr.py`'s question rather than this one.
		return (0 if lo_l is not None else None,
		        None if hi_l is None or not lo_r else hi_l // lo_r)

	if isinstance(expr, ast.Call):
		# Lazily, as `error` is below: an ordinary import would close the
		# `layout -> invariant -> layout` cycle this module's header keeps
		# open.
		from situc.layout import BITS_PER_BYTE

		if expr.name not in BUILTINS or len(expr.args) != 1:
			return None
		if measures_itself(struct, expr):
			most = struct.layout.size_max_bits
			return (struct.layout.size_bytes,
			        None if most is None else most // BITS_PER_BYTE)
		placement = member(struct, expr.args[0])
		if placement is None:
			return None
		if expr.name == "offset":
			if placement.offset_bits is None:
				return 0, None
			return placement.offset_bytes, placement.offset_bytes
		if expr.name == "size":
			if not placement.is_fixed_size:
				return 0, None
			whole = placement.size_bits // BITS_PER_BYTE
			return whole, whole
		count = placement.array_count
		return (0, None) if count is None else (count, count)

	return None


def never_stored(placement: "Placement") -> str | None:
	"""Why no build recomputes this derived field, or None (26.2126)."""
	if placement.radix is not None:
		return "is digits, and a recompute stores a number"
	if placement.since is not None:
		return f"is in no message before version {placement.since}"
	return None


def most_it_holds(struct: "ResolvedStruct", decl: ast.Invariant,
		placement: "Placement") -> int | None:
	"""The greatest number the derived field holds, where its right side may
	come to more; None where it cannot, and a recompute need not ask.

	One that does not fit is not stored: cut to the field it would be a
	length nobody stated, in a message that says it may be sent (26.2125).
	"""
	scalar = placement.scalar
	if scalar is None or scalar.bits >= 64 and not scalar.signed \
			and not scalar.is_bcd:
		return None
	most = int(scalar.decimal_max if scalar.is_bcd else
	           (1 << (scalar.bits - (1 if scalar.signed else 0))) - 1)
	# One number whatever the message: a `[max]` on a count bounds the message
	# `validate` takes, and a recompute is of any (26.2126).
	found = _range(struct, decl.expr)
	if found is not None and found[0] is not None and found[0] == found[1] \
			and found[0] <= most:
		return None
	return most


def value_past_the_field(struct: "ResolvedStruct",
		decl: ast.Invariant) -> Exception | None:
	"""Refuse an invariant whose least value its field cannot hold, or None:
	no message says it, and `recompute` never stored one (26.2126)."""
	from situc.diagnostics import error

	placement = next((entry.placement for entry in struct.entries
	                  if entry.placement.path == decl.derived), None)
	if placement is None or placement.scalar is None \
			or placement.radix is not None:
		return None
	most  = most_it_holds(struct, decl, placement)
	found = _range(struct, decl.expr)
	if most is None or found is None or found[0] is None or found[0] <= most:
		return None
	return error(
		f"`{decl.derived}` holds {most} at most, and this is {found[0]} at least",
		decl.expr.span,
		label = "no message says it",
		notes = ["give the field a type that holds it"],
	)


def negative_value(struct: "ResolvedStruct",
		decl: ast.Invariant) -> Exception | None:
	"""Refuse an invariant whose value can go negative, or None.

	**The three backends disagree about what that even means**, and this was
	found by asking them rather than by reading. For
	`invariant s.total == size(s.a) - size(s.b)` with a one-byte `a` and a
	four-byte `b`, C writes 65533, Python raises `OverflowError`, and Rust
	does not compile at all -- `attempt to compute 1_usize - 4_usize, which
	would overflow`, denied by default. One schema, three meanings, and two
	of them silent.

	This module's whole purpose is that they agree: "a schema that derives a
	field in one of them and refuses in another is a schema that means two
	things". So the refusal belongs here, next to `bound_widening`, which
	exists for the same reason one construct over.

	**And it takes nothing away.** situ was accepting a schema for which it
	cannot generate valid Rust -- the strictest of the four already refuses
	it, at compile time. Saying so in the compiler makes it tell the truth
	about what it can emit, rather than emitting three different programs.

	Nothing in the corpus reached this: the committed schemas hold one
	invariant between them, using `size` and `+` (26.213).
	"""
	from situc.diagnostics import error

	found = _range(struct, decl.expr)
	if found is None:
		# Not an invariant expression. `expression` returns None for it too,
		# the field keeps `mutate = Immutable`, and the generated code says
		# which right-hand side it could not evaluate. A better message than
		# this one, and already written.
		return None
	low, _ = found
	if low is not None and low >= 0:
		return None

	return error(
		"this invariant can evaluate to a negative value, which the backends "
		"do not agree about",
		decl.expr.span,
		label = "may be negative"
		        if low is None else f"can be as low as {low}",
		notes = ["C and C++ compute it in unsigned arithmetic and store what "
		         "it wraps to, Python raises `OverflowError` writing it to an "
		         "unsigned field, and Rust refuses to compile the subtraction "
		         "at all",
		         "an invariant says what a field *equals*, and every term it "
		         "may use -- `offset`, `size`, `count` -- is non-negative, so "
		         "only a subtraction can leave that range",
		         "remedy: order the operands so the result cannot go "
		         "negative, or add the constant that keeps it non-negative"],
	)


def derived(schema: ast.Schema, struct: "ResolvedStruct") -> list[ast.Invariant]:
	"""The invariants this struct maintains, in declaration order."""
	return [decl for decl in schema.invariants()
	        if decl.derived.partition(".")[0] == struct.name]


class Linear:
	"""A size expression as `scale * path + offset`, solved for `path`.

	A writer knows a run's LENGTH and has to put down the field the schema
	measures it with, which means running the schema's arithmetic
	backwards. That is only possible for some expressions, and the
	boundary is worth stating in one place rather than per backend:
	affine in exactly one field, with a positive integer scale.

	`path` is the field to write, and the value is
	`(length - offset) / scale` where that division is exact. A length
	that leaves a remainder is not one this format can express, which is
	a refusal rather than something to round -- the message would claim a
	length the field cannot say.

	`each` is how many bytes one of what the caller counts takes, where the
	length is in bytes and the caller hands over values: a run of words in a
	variant whose size the field states (26.2033).
	"""

	def __init__(self, path: str, scale: int, offset: int,
			each: int = 1) -> None:
		self.path   = path
		self.scale  = scale
		self.offset = offset
		self.each   = each

	def __repr__(self) -> str:		# pragma: no cover - diagnostics
		return f"Linear({self.path!r}, {self.scale}, {self.offset})"


#: What a term contributes to a linear form: a constant, and a coefficient
#: per path. Two paths, or a path with a coefficient of zero, are not
#: solvable and say so through `_linear`'s second return value.
_Form = tuple[int, dict[str, int]]


def _linear(expr: ast.Expr) -> tuple[_Form | None, str | None]:
	"""Fold an expression into `constant + sum(coefficient * path)`.

	One walk answering both questions -- the form, and why there is none
	-- because `invertible` and `inversion_refusal` must not disagree
	about a case. The reasons are written for a schema author: each names
	the operator or the shape that stopped it, not the node type.
	"""
	if isinstance(expr, ast.IntLiteral):
		return (expr.value, {}), None

	paths = paths_in(expr)
	if isinstance(expr, (ast.NameRef, ast.Access)) and len(paths) == 1:
		return (0, {paths[0]: 1}), None

	if isinstance(expr, ast.Unary):
		if expr.op != "-":
			return None, f"applies the unary `{expr.op}`"
		inner, why = _linear(expr.operand)
		if inner is None:
			return None, why
		constant, terms = inner
		return (-constant, {path: -by for path, by in terms.items()}), None

	if isinstance(expr, ast.Binary):
		left,  why = _linear(expr.left)
		if left is None:
			return None, why
		right, why = _linear(expr.right)
		if right is None:
			return None, why
		return _combine(expr.op, left, right)

	if isinstance(expr, ast.Call):
		# `align_up(x, 4) - x` is the padding shape, which is linear in
		# nothing: the whole point of it is that the result depends on
		# where `x` lands rather than on how big it is.
		if expr.name == ast.ELEMENT:
			return None, ("reads one element of a run, so it cannot be run "
			              "backwards")
		if isinstance(expr, ast.Lookup):
			return None, (f"reads the table `{expr.table}`, so it cannot be run "
			              "backwards")
		return None, f"calls `{expr.name}`, so it cannot be run backwards"

	return None, "is not arithmetic over one field and constants"


def _combine(op: str, left: _Form, right: _Form
		) -> tuple[_Form | None, str | None]:
	"""Apply one operator to two linear forms, where the result is one."""
	(lc, lt), (rc, rt) = left, right

	if op in ("+", "-"):
		sign  = 1 if op == "+" else -1
		terms = dict(lt)
		for path, by in rt.items():
			terms[path] = terms.get(path, 0) + sign * by
		return (lc + sign * rc, {path: by for path, by in terms.items()
		                         if by}), None

	if op in ("*", "<<"):
		# A product is linear only where one side is constant, and a shift
		# only where the amount is: `size_0 << 21` is a multiply by a
		# power of two, which is how ID3 spells a synchsafe integer.
		if rt:
			if op == "<<":
				return None, "shifts by a field rather than a constant"
			if lt:
				return None, "multiplies two fields together"
			lc, lt, rc, rt = rc, rt, lc, lt
		by = (1 << rc) if op == "<<" else rc
		if by == 0:
			return None, f"multiplies by zero, so no length names one field"
		return (lc * by, {path: coeff * by
		                  for path, coeff in lt.items()}), None

	if op in ("/", "%"):
		# Floor division loses the remainder, so two different field
		# values give the same length and there is nothing to invert
		# back to. `(units / 2) + 1` is the measured case.
		return None, (f"divides by {op == '/' and 'a value' or 'a modulus'}, "
		              "so two field values give the same length")

	return None, f"is not arithmetic this can invert: it uses `{op}`"


def invertible(expr: ast.Expr) -> Linear | None:
	"""The field a length determines, and how, or None where it does not.

	`length - 8` solves to `length = len + 8`; `(ihl - 5) * 4` to
	`ihl = len / 4 + 5`, with the division exact or refused. The
	arithmetic itself is the writer's to emit -- this says what it is.
	"""
	form, _ = _linear(expr)
	if form is None:
		return None
	constant, terms = form
	if len(terms) != 1:
		return None
	path, scale = next(iter(terms.items()))
	if scale <= 0:
		# A negative coefficient means a longer run writes a smaller
		# field, which no format here does and which would need the
		# bound to be checked from the other end.
		return None
	return Linear(path, scale, constant)


def inversion_refusal(expr: ast.Expr) -> str:
	"""Why this size expression cannot be run backwards, for a message.

	Phrased to follow the expression in a sentence -- "`X` is sized by
	`E`, which <this>" -- and never empty: a caller who asked for a
	builder and was told only that it could not be made would have
	nowhere to go.
	"""
	form, why = _linear(expr)
	if form is None:
		return why or "is not arithmetic over one field and constants"
	constant, terms = form
	if not terms:
		return "names no field, so no field records the length"
	if len(terms) > 1:
		return ("names " + " and ".join(f"`{path}`" for path in sorted(terms))
		        + ", and one length cannot say what two fields hold")
	path, scale = next(iter(terms.items()))
	if scale < 0:
		return f"shrinks as the run grows, which leaves `{path}` unbounded"
	return f"does not determine `{path}`"
