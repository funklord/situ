"""Evaluation of compile-time constant expressions.

The expression language must stay total and decidable (project.md section 10):
no function calls beyond a fixed builtin set, no recursion, no iteration, no
forward references, no floating point. Everything here therefore terminates,
and an expression that cannot be folded is an error rather than a deferral.

Every expression carries a symbolic interval derived from the declared bounds of
its inputs. That interval is what the solver uses to compute worst-case sizes
and to decide whether an offset is statically known. An expression whose
interval is a single point is a compile-time constant **even when it textually
references a field** -- `x[hdr.n]` where `hdr.n [must_eq = 4]` is a fixed array,
not a dynamic one.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import TYPE_CHECKING
from dataclasses import dataclass, field

from situc import ast, guesses
from situc.tally import TERM as TALLY
from situc.types import literal_bytes

if TYPE_CHECKING:
	from situc.grammar import Dfa, Node as GrammarNode
from situc.diagnostics import SituError, Span, error

# Builtins whose arguments are values rather than paths.
VALUE_BUILTINS = {"min": 2, "max": 2, "align_up": 2, "popcount": 1}

# Builtins taking a path to a declaration and answering from the layout.
LAYOUT_BUILTINS = {"size": 1, "offset": 1, "count": 1}


UNBOUNDED = None


@dataclass(frozen=True)
class Interval:
	"""The range of values an expression can take.

	`hi` of None means unbounded above, which is what an unconstrained field
	reference through an unbounded construct produces.

	`lo_known` is False where the rules below could not derive a lower bound
	at all, and then `lo` is a placeholder rather than a fact. It used to be
	neither: every widening returned `Interval(0, None)`, and the zero was
	read as "this cannot be negative" by the one check that asks. So
	`x[align_up(n, 4) - n - 10]`, which is negative for every `n`, was
	accepted -- the widening had *granted* the property the check was looking
	for. A conservative approximation that happens to satisfy the predicate
	you are about to test is not conservative.
	"""

	lo: int
	hi: int | None = UNBOUNDED
	lo_known: bool = True

	@staticmethod
	def point(value: int) -> Interval:
		return Interval(value, value)

	@staticmethod
	def unknown() -> Interval:
		"""Nothing derivable, and saying so. Both ends, deliberately: an
		interval with an unknown lower bound and a known upper one has no
		consumer here, and pretending `lo <= hi` for it invites the same
		confusion the placeholder zero caused."""
		return Interval(0, UNBOUNDED, lo_known = False)

	@property
	def is_point(self) -> bool:
		return self.hi is not None and self.lo == self.hi and self.lo_known

	@property
	def is_bounded(self) -> bool:
		return self.hi is not None

	def value(self) -> int:
		assert self.is_point, "not a single-point interval"
		return self.lo

	def render(self) -> str:
		if self.is_point:
			return str(self.lo)
		low = str(self.lo) if self.lo_known else "unknown"
		return f"[{low}, {'inf' if self.hi is None else self.hi}]"


#: The width every operand of a layout expression is computed at. The
#: generated C widens with `situ_leaf_u64` before it does anything else, so a
#: shift amount at or above this is undefined there whatever the field's own
#: width is (0049).
SHIFT_WIDTH = 64


def scalar_interval(bits: int, signed: bool) -> Interval:
	"""What a field of this width can hold before any constraint narrows it."""
	if signed:
		return Interval(-(1 << (bits - 1)), (1 << (bits - 1)) - 1)
	return Interval(0, (1 << bits) - 1)


def _span(lo: int | None, hi: int | None) -> Interval:
	"""An interval from bounds either of which may be unknown."""
	if lo is None:
		return Interval.unknown()
	return Interval(lo, hi)


def _nonneg(x: Interval) -> bool:
	return x.lo_known and x.lo >= 0


def _mask(value: int) -> int:
	"""The largest integer with no more bits set than `value` has."""
	return (1 << value.bit_length()) - 1


def _corners(a: Interval, b: Interval, op: Callable[[int, int], int]) -> Interval:
	"""Interval arithmetic by corner enumeration.

	Sound only where `op` is monotone in each argument separately -- then the
	extremes over a box lie at its corners. **That is a property of the
	operator, and this language has operators that do not have it.** `%`, `&`,
	`|` and `^` were all put through this function, and `(4 - n % 4) % 4` came
	out `[0, 1]` for an expression whose range is `0..3`: the corners `1 % 4`
	and `4 % 4` are 1 and 0, and the values in between are not. The map then
	*understated* a member's size, which is the direction that grants a
	capability rather than costing one.

	Each of those four has its own rule below. This one is for the operators
	whose docstring claim was true.
	"""
	if a.hi is None or b.hi is None or not (a.lo_known and b.lo_known):
		return Interval.unknown()

	corners = []
	for left in (a.lo, a.hi):
		for right in (b.lo, b.hi):
			try:
				corners.append(op(left, right))
			except (ValueError, ZeroDivisionError):
				return Interval.unknown()

	return Interval(min(corners), max(corners))


def _add_interval(a: Interval, b: Interval) -> Interval:
	lo = a.lo + b.lo if a.lo_known and b.lo_known else None
	hi = None if a.hi is None or b.hi is None else a.hi + b.hi
	return _span(lo, hi)


def _sub_interval(a: Interval, b: Interval) -> Interval:
	"""Where the placeholder zero did its damage: `x - y` with `y` unbounded
	above has no lower bound at all, and returning zero for it said the
	subtraction could not go negative."""
	lo = a.lo - b.hi if a.lo_known and b.hi is not None else None
	hi = None if a.hi is None or not b.lo_known else a.hi - b.lo
	return _span(lo, hi)


def _mul_interval(a: Interval, b: Interval) -> Interval:
	if _nonneg(a) and _nonneg(b):
		hi = None if a.hi is None or b.hi is None else a.hi * b.hi
		return Interval(a.lo * b.lo, hi)
	return _corners(a, b, BINARY_OPS["*"])


def _div_interval(a: Interval, b: Interval) -> Interval:
	"""The divisor cannot span zero -- `interval_of` refuses that first."""
	if _nonneg(a) and b.lo_known and b.lo > 0:
		lo = 0 if b.hi is None else a.lo // b.hi
		hi = None if a.hi is None else a.hi // b.lo
		return Interval(lo, hi)
	return _corners(a, b, BINARY_OPS["/"])


def _mod_interval(a: Interval, b: Interval) -> Interval:
	"""`a % b` is not monotone in `a`, which is what corner enumeration
	assumed. For a non-negative dividend and a positive divisor the range is
	`0 .. min(a.hi, b.hi - 1)`, and where the dividend cannot reach the
	divisor the modulo is the identity."""
	if not (_nonneg(a) and b.lo_known and b.lo > 0):
		return Interval.unknown()
	if a.hi is not None and a.hi < b.lo:
		return a

	limits = [limit for limit in (a.hi, None if b.hi is None else b.hi - 1)
	          if limit is not None]
	return Interval(0, min(limits) if limits else UNBOUNDED)


def _and_interval(a: Interval, b: Interval) -> Interval:
	"""No bit survives that both operands do not have, so neither operand's
	maximum is exceeded. Not monotone: `5 & 3` is 1 and `4 & 3` is 0.

	One operand of no sign bit takes the other's away, so `(n - 12) & 7` is
	0 to 7 whatever `n - 12` is (26.1982)."""
	known = [one for one in (a, b) if _nonneg(one)]
	if not known:
		return Interval.unknown()
	limits = [one.hi for one in known if one.hi is not None]
	return Interval(0, min(limits) if limits else UNBOUNDED)


def _or_interval(a: Interval, b: Interval) -> Interval:
	"""At least each operand, and no wider than the widest of them."""
	if not (_nonneg(a) and _nonneg(b)):
		return Interval.unknown()
	lo = max(a.lo, b.lo)
	if a.hi is None or b.hi is None:
		return Interval(lo, UNBOUNDED)
	return Interval(lo, _mask(max(a.hi, b.hi)))


def _xor_interval(a: Interval, b: Interval) -> Interval:
	if not (_nonneg(a) and _nonneg(b)):
		return Interval.unknown()
	if a.hi is None or b.hi is None:
		return Interval(0, UNBOUNDED)
	return Interval(0, _mask(max(a.hi, b.hi)))


def _shl_interval(a: Interval, b: Interval) -> Interval:
	if _nonneg(a) and _nonneg(b):
		hi = None if a.hi is None or b.hi is None else a.hi << b.hi
		return Interval(a.lo << b.lo, hi)
	return _corners(a, b, BINARY_OPS["<<"])


def _shr_interval(a: Interval, b: Interval) -> Interval:
	if _nonneg(a) and _nonneg(b):
		lo = 0 if b.hi is None else a.lo >> b.hi
		hi = None if a.hi is None else a.hi >> b.lo
		return Interval(lo, hi)
	return _corners(a, b, BINARY_OPS[">>"])


def _predicate_interval(a: Interval, b: Interval) -> Interval:
	"""A comparison answers 0 or 1 whatever its operands are."""
	del a, b
	return Interval(0, 1)


#: One rule per operator, because soundness is a property of the operator.
#: Section 8's sizes and section 11's `size` axis are read off these, so a
#: rule that is merely plausible shows up as a capability the map does not
#: have or a bound the generated code does not hold to.
INTERVAL_RULES: dict[str, Callable[[Interval, Interval], Interval]] = {
	"+":  _add_interval,
	"-":  _sub_interval,
	"*":  _mul_interval,
	"/":  _div_interval,
	"%":  _mod_interval,
	"&":  _and_interval,
	"|":  _or_interval,
	"^":  _xor_interval,
	"<<": _shl_interval,
	">>": _shr_interval,
	"==": _predicate_interval,
	"!=": _predicate_interval,
	"<":  _predicate_interval,
	">":  _predicate_interval,
	"<=": _predicate_interval,
	">=": _predicate_interval,
	"&&": _predicate_interval,
	"||": _predicate_interval,
}


def _subtracts_a_max_argument(expr: ast.Binary) -> bool:
	"""Whether `expr` is `max(A, S) - s1 - s2 ...` with S the sum s1 + s2 ...

	Terms are compared as source text, in any order, so `max(n, 1 + p) - 1
	- p` and `max(n, p + 1) - p - 1` both qualify and `max(n, p) - q` does
	not."""
	from situc.unparse import expr_to_source

	taken: list[str] = []
	head: ast.Expr = expr
	while isinstance(head, ast.Binary) and head.op == "-":
		taken.append(expr_to_source(head.right))
		head = head.left
	if not isinstance(head, ast.Call) or head.name != "max":
		return False

	def addends(one: ast.Expr) -> list[str]:
		if isinstance(one, ast.Binary) and one.op == "+":
			return addends(one.left) + addends(one.right)
		return [expr_to_source(one)]

	return any(sorted(addends(arg)) == sorted(taken) for arg in head.args)


def interval_of(expr: ast.Expr, env: Env) -> Interval:
	"""The range an expression can take, given what is known about its inputs.

	This is the decision procedure behind "static or dynamic". A size expression
	whose interval is a single point places a fixed array however it is written,
	so `x[hdr.n]` with `hdr.n [must_eq = 4]` is exactly as static as `x[4]`.
	"""
	if isinstance(expr, ast.IntLiteral):
		return Interval.point(expr.value)

	if isinstance(expr, ast.NameRef):
		constant = env.consts.get(expr.name)
		if constant is not None:
			return Interval.point(constant)

		known = env.fields.get(expr.name)
		if known is not None:
			return known

		return _not_resolvable(expr, expr.name, env)

	if isinstance(expr, ast.Access):
		path = path_text(expr)
		if path is not None:
			known = env.fields.get(path)
			if known is not None:
				return known

		if _through_an_element(expr):
			raise _no_element(expr.span)

		# An enum member is still a constant here.
		try:
			return Interval.point(_access(expr, env))
		except SituError:
			return _not_resolvable(expr, path or "that path", env)

	if isinstance(expr, ast.Unary):
		operand = interval_of(expr.operand, env)
		if expr.op == "-":
			if operand.hi is None or not operand.lo_known:
				return Interval.unknown()
			return Interval(-operand.hi, -operand.lo)
		if operand.is_point:
			return Interval.point(UNARY_OPS[expr.op](operand.value()))
		if expr.op == "!":
			return Interval(0, 1)
		if operand.hi is None or not operand.lo_known:
			return Interval.unknown()
		return Interval(-operand.hi - 1, -operand.lo - 1)	# `~x`, -x - 1

	if isinstance(expr, ast.Binary):
		extreme = ast.let_extreme(expr)
		if extreme is not None:
			return interval_of(extreme, env)
		left      = interval_of(expr.left, env)
		right     = interval_of(expr.right, env)
		operation = BINARY_OPS.get(expr.op)

		if operation is None:
			raise error(f"unknown operator `{expr.op}`", expr.span)

		# Points are folded through the same operator table rather than through
		# `evaluate`, which does not know about field references. A field with
		# a single-point interval is a constant here, and that is the whole
		# reason intervals exist.
		if left.is_point and right.is_point:
			_guard(expr, right.value())
			return Interval.point(operation(left.value(), right.value()))

		padding = _padding_interval(expr, env)
		if padding is not None:
			return padding

		if expr.op in ("/", "%") and (not right.lo_known
				or right.lo <= 0 <= (right.hi if right.hi is not None else 1)):
			raise error(
				"divisor may be zero",
				expr.right.span,
				label = f"range is {right.render()}",
				notes = ["constrain the field with `[min = 1]` so the solver can "
				         "rule zero out"],
			)

		# And the dividend, for a reason that is about the backends rather
		# than about arithmetic. `BINARY_OPS` below defines `/` and `%` as C
		# does -- truncating toward zero -- "because these expressions
		# describe layouts a C backend will reproduce". C, C++ and Rust
		# reproduce it. Python's `//` and `%` *floor*, and Lua's do too, and
		# the two answers differ exactly when the operands have opposite
		# signs: `(n - 10) / 3 + 5` at n = 5 is 4 in C and 3 in Python, which
		# is a one-byte difference in an array length.
		#
		# Refused rather than papered over, because the expression reaches a
		# host compiler as text and making two of the four spell a call
		# instead of an operator needs the tree this layout has already
		# turned into source. Where the solver can prove the dividend
		# non-negative the four agree, which is every committed schema.
		if expr.op in ("/", "%") and (not left.lo_known or left.lo < 0):
			raise error(
				f"the left operand of `{expr.op}` may be negative",
				expr.left.span,
				label = f"range is {left.render()}",
				notes = ["`/` and `%` truncate toward zero here, as in C -- "
				         "and Python and Lua floor, so the backends would "
				         "disagree about a negative dividend",
				         "give it a lower bound: `[min = N]` on the fields it "
				         "reads, or reorder so the subtraction cannot go "
				         "below zero"],
			)

		# A right shift of a negative value is implementation-defined in C
		# and in C++17, where Rust and Python shift arithmetically -- so the
		# four agree only by the grace of the compiler. Refused for the
		# reason `/` above is (26.956): cppcheck found the same shift in the
		# runtime's zigzag and in the walker's evaluator, which are mended,
		# and generated code copies this operator as written.
		if expr.op == ">>" and (not left.lo_known or left.lo < 0):
			raise error(
				"the left operand of `>>` may be negative",
				expr.left.span,
				label = f"range is {left.render()}",
				notes = ["a right shift of a negative value is "
				         "implementation-defined in C and C++17, and "
				         "arithmetic in Rust and Python",
				         "give it a lower bound -- `[min = 0]` on the fields "
				         "it reads -- or divide by a power of two after "
				         "making it non-negative"],
			)

		# And the shift amount, for the reason 0049 gives. The generated C
		# widens every operand of a layout expression to 64 bits before
		# shifting -- `situ_leaf_u64(...) >> 2` -- so the amount has to land
		# in [0, 64). At or above the width it is undefined in C, a
		# deny-by-default `arithmetic_overflow` in Rust, a panic in a debug
		# build, and an ordinary answer in Python: four descriptions, three
		# behaviours, none of them the schema's.
		#
		# `[max]` is what makes an amount provable, and the interval reaching
		# here has already been narrowed by it -- `layout.constrain` folds
		# `[max]`, `[min]` and `[must_eq]` into a field's range while
		# solving -- so the remedy the note names is one the solver can act
		# on.
		if expr.op in ("<<", ">>") and (
				not right.lo_known or right.lo < 0
				or right.hi is None or right.hi >= SHIFT_WIDTH):
			raise error(
				f"the shift amount of `{expr.op}` is not provably below "
				f"{SHIFT_WIDTH}",
				expr.right.span,
				label = f"range is {right.render()}",
				notes = [f"a shift by {SHIFT_WIDTH} or more is undefined in C, "
				         "refused outright by rustc, and an ordinary answer in "
				         "Python, so the backends would not agree",
				         "bound it with `[max = 63]` on the field it reads, or "
				         "write a literal amount"],
			)

		rule = INTERVAL_RULES.get(expr.op)
		if rule is None:
			return Interval.unknown()
		found = rule(left, right)
		# `max(A, S) - S` is never below zero, whatever A and S are, and an
		# interval read term by term cannot see it: HTTP/2's padded payload
		# and pcapng's options both spelt `max(x - s, 0)` around a refusal
		# of `max(n, 1 + p) - 1 - p` (26.1182, 26.1184). A proof, not a
		# widening: it is granted only where the subtracted terms are the
		# terms of one of `max`'s arguments, compared as written.
		if expr.op == "-" and _subtracts_a_max_argument(expr):
			found = Interval(max(found.lo, 0) if found.lo_known else 0,
			                 None if found.hi is None else max(found.hi, 0))
		return found

	if isinstance(expr, ast.Call):
		return _call_interval(expr, env)

	if isinstance(expr, ast.Remaining):
		# Resolved by the solver against the enclosing frame, not here --
		# unbounded, unless the caller knows the frame is a 32-bit view.
		return Interval(0, UNBOUNDED if env.remaining_max is None
		                else env.remaining_max)

	if isinstance(expr, ast.Index):
		raise _no_element(expr.span)
	raise error("expression is not usable as a size or bound", expr.span)


def element_key(call: ast.Call) -> str:
	"""What the solver keeps an element's range under, whatever its index. No
	member's name, a bracket not being in one."""
	run, _, path = ast.element_parts(call)
	return f"{path_text(run)}[]" + (f".{path}" if path else "")


def _no_element(span: Span) -> SituError:
	return error(
		"an element of a run is not read here", span,
		label = "only a size, a count, an `at` and an argument read one",
		notes = ["`u8 a[lens[k]];`, `u8 b[n] at table[k].offset;` and "
		         "`t x(v = lens[k]);` read one element (26.1895)",
		         "a `when` reads one by a literal position, "
		         "`s.table[0].offset`"])


#: A field's bound by another: `u8 pad [max = len - 1]` is `len - 1` under
#: "max". Keyed by the path an expression names the field by.
Relations = dict[str, list[tuple[str, ast.Expr]]]


def _linear(expr: ast.Expr, env: Env) -> tuple[dict[str, int], int] | None:
	"""An expression as a sum of fields and a constant, or None.

	Only what the sum can say exactly: a field whose range is one number is
	that number, and a product wants one side constant.
	"""
	if isinstance(expr, ast.IntLiteral):
		return {}, expr.value
	if isinstance(expr, (ast.NameRef, ast.Access)):
		path = path_text(expr)
		held = env.fields.get(path) if path is not None else None
		if held is None or path is None:
			try:
				return {}, interval_of(expr, env).value()
			except (SituError, ValueError):
				return None
		return ({}, held.value()) if held.is_point else ({path: 1}, 0)
	if isinstance(expr, ast.Unary) and expr.op == "-":
		inner = _linear(expr.operand, env)
		if inner is None:
			return None
		return {path: -by for path, by in inner[0].items()}, -inner[1]
	if isinstance(expr, ast.Binary) and expr.op in ("+", "-", "*"):
		left  = _linear(expr.left, env)
		right = _linear(expr.right, env)
		if left is None or right is None:
			return None
		if expr.op == "*":
			if left[0] and right[0]:
				return None
			terms, by = (left[0], right[1]) if left[0] else (right[0], left[1])
			constant  = left[1] * right[1]
			return {path: n * by for path, n in terms.items()}, constant
		sign  = 1 if expr.op == "+" else -1
		terms = dict(left[0])
		for path, by in right[0].items():
			terms[path] = terms.get(path, 0) + sign * by
		return terms, left[1] + sign * right[1]
	return None


def _floor_of(terms: dict[str, int], constant: int, env: Env) -> int | None:
	"""The least a sum can be, each field at its own worst, or None."""
	floor = constant
	for path, by in terms.items():
		if by == 0:
			continue
		held  = env.fields[path]
		worst = held.lo if by > 0 else held.hi
		if worst is None or not held.lo_known:
			return None
		floor += by * worst
	return floor


def relational_floor(expr: ast.Expr, env: Env,
		relations: Relations) -> int | None:
	"""The least `expr` can be, given bounds one field states by another.

	An interval holds one field at a time, so `a - b - 1` with `b` at most
	`a - 1` reads as negative though it never is: the two are held apart. A
	sum can put them together. A field subtracted is replaced by what bounds
	it from above, a field added by what bounds it from below; each step is a
	lower bound, so the best of them is one too.

	Sound only because the bound is a check: `validate` refuses a message
	that breaks it before the length is read as a length, and a view asked
	without `validate` has the frame to answer, as for `[min = N]`.
	"""
	linear = _linear(expr, env)
	if linear is None:
		return None
	terms, constant = linear
	best = _floor_of(terms, constant, env)
	spent: set[str] = set()
	while True:
		step = None
		for path, by in terms.items():
			wanted = "max" if by < 0 else "min"
			if by == 0 or path in spent:
				continue
			for name, bound in relations.get(path, ()):
				if name in (wanted, "must_eq"):
					step = path, by, bound
					break
			if step is not None:
				break
		if step is None:
			return best
		path, by, bound = step
		spent.add(path)
		other = _linear(bound, env)
		if other is None:
			continue
		del terms[path]
		for inner, times in other[0].items():
			terms[inner] = terms.get(inner, 0) + by * times
		constant += by * other[1]
		floor = _floor_of(terms, constant, env)
		if floor is not None and (best is None or floor > best):
			best = floor


def _padding_interval(expr: ast.Binary, env: Env) -> Interval | None:
	"""`align_up(x, k) - x`: how many bytes of padding follow `x`.

	Interval arithmetic has no memory of which ranges came from the same
	value, so it reads this as an unrelated `[k, x.hi + k] - [x.lo, x.hi]` and
	answers "may be negative" for an expression that is between 0 and `k - 1`
	always. That refusal falls on the one thing anybody writes `align_up` for:
	the kernel spells it `NLA_ALIGN(len) - len` and calls it `nla_padlen`
	(include/net/netlink.h), and a builtin whose only real use the solver
	rejects is a builtin that does not work.

	Recognised rather than inferred, and narrowly: the same *expression* on
	both sides, and a constant alignment. The answer is exact rather than
	conservative, which is why it is worth the special case -- correlation is
	not something a wider rule would recover.

	The two sides are compared structurally rather than by path. A cpio
	header pads its name to a four-byte boundary counted from the start of
	the entry, which is `align_up(110 + namesize, 4) - (110 + namesize)`:
	the same value twice, and neither occurrence is a bare field.
	"""
	if expr.op != "-" or not isinstance(expr.left, ast.Call):
		return None
	call = expr.left
	if call.name != "align_up" or len(call.args) != 2:
		return None

	if not same_expression(call.args[0], expr.right):
		return None

	alignment = interval_of(call.args[1], env)
	if not alignment.is_point or alignment.value() <= 0:
		return None
	return Interval(0, alignment.value() - 1)


def same_expression(left: ast.Expr, right: ast.Expr) -> bool:
	"""Whether two expressions are the same one, structurally.

	Not an evaluation: two expressions that happen to be equal for every
	input are not the same expression, and nothing here needs them to be.
	What this answers is "is this the same value written twice", which is the
	question correlation turns on.
	"""
	if type(left) is not type(right):
		return False

	if isinstance(left, ast.IntLiteral) and isinstance(right, ast.IntLiteral):
		return left.value == right.value
	if isinstance(left, ast.NameRef) and isinstance(right, ast.NameRef):
		return left.name == right.name
	if isinstance(left, ast.Access) and isinstance(right, ast.Access):
		return (left.name == right.name
		        and same_expression(left.base, right.base))
	if isinstance(left, ast.Unary) and isinstance(right, ast.Unary):
		return (left.op == right.op
		        and same_expression(left.operand, right.operand))
	if isinstance(left, ast.Binary) and isinstance(right, ast.Binary):
		return (left.op == right.op
		        and same_expression(left.left, right.left)
		        and same_expression(left.right, right.right))
	if isinstance(left, ast.Call) and isinstance(right, ast.Call):
		return (left.name == right.name
		        and len(left.args) == len(right.args)
		        and all(same_expression(one, two)
		                for one, two in zip(left.args, right.args)))
	return False


def _through_an_element(expr: ast.Expr) -> bool:
	while isinstance(expr, ast.Access):
		expr = expr.base
	return isinstance(expr, ast.Index)


def bits_key(name: str) -> str:
	"""What the solver keeps `bit name[4]` under, for `bits_note` alone."""
	return f"bit[]{name}"


def bits_note(name: str, fields: dict[str, Interval]) -> list[str]:
	"""`bit len[4]` is four bits and no number, as C's `len[4]` is four of
	them, and what was meant is `u4 len`."""
	held = fields.get(bits_key(name))
	if held is None:
		return []
	short = name.rpartition(".")[2]
	said  = (f"`u{held.lo} {short}` is a number of {held.lo} bits"
	         if 2 <= held.lo <= 64 else "a number of up to 64 bits is one `uN`")
	return [f"`bit {short}[{held.lo}]` is {held.lo} bits, each by itself: {said}"]


def _not_resolvable(expr: ast.Expr, name: str, env: Env) -> Interval:
	notes = ["a size may refer to a `const`, an enum member, or a field declared "
	         "earlier in the same struct"]
	notes[:0] = bits_note(name, env.fields)
	named = [one for one in env.fields if "[" not in one]
	if named:
		listed = ", ".join(sorted(named)[:6])
		notes.append(f"fields in scope here: {listed}")
	else:
		notes.append("no fields are in scope at this point")
	if name in guesses.IN_BRACKETS:
		notes.insert(0, guesses.IN_BRACKETS[name])
	if "." in name:
		notes.append(
			"a member of a variant's arm, `opt.len`, is read by a size, a "
			"count, an `at` and an argument behind the variant, in the struct "
			"that holds it (26.1896)")
		notes.append(
			"a `switch` or a rule on one is written in a struct handed it: "
			"`struct t { parameter u16 n [stream]; variant v switch (n) "
			"{ ... } }` and `t(n = opt.len) rest;`")

	raise error(
		f"`{name}` is not in scope here",
		expr.span,
		label = "cannot be resolved",
		notes = notes,
	)


def _call_interval(expr: ast.Call, env: Env) -> Interval:
	if expr.name == "sum":
		# A size only, and a number the message chose: nothing here can say
		# how large until it is read (26.896).
		_check_arity(expr, 1)
		return Interval(0, UNBOUNDED)

	if expr.name.startswith(TALLY):
		# How many elements add up to a number: none at least, and no more
		# can be said until they are read (26.1979).
		_check_arity(expr, 1)
		interval_of(expr.args[0], env)
		return Interval(0, UNBOUNDED)

	if expr.name == ast.ELEMENT:
		# The solver's, which has found the run and what its element holds
		# (`Solver.admit_elements`, 26.1895).
		held = env.fields.get(element_key(expr))
		if held is not None:
			return held
		raise _no_element(expr.span)

	if expr.name == ast.EACH and not expr.args:
		# Which element of the run is handed this (26.1897).
		held = env.fields.get(ast.EACH_TEXT)
		if held is not None:
			return held

	if expr.name == ast.LOOKUP:
		# One of them, or 0 past the last (26.2038): of those an index in
		# its range reaches.
		index  = interval_of(expr.args[0], env)
		values = looked_up(expr)
		low    = max(index.lo, 0) if index.lo_known else 0
		high   = len(values) if index.hi is None else index.hi + 1
		reached = [*values[low:max(high, low)]]
		if not reached or not index.lo_known or index.lo < 0 \
				or high > len(values):
			reached.append(0)
		return Interval(min(reached), max(reached))

	if expr.name in VALUE_BUILTINS:
		_check_arity(expr, VALUE_BUILTINS[expr.name])
		args = [interval_of(arg, env) for arg in expr.args]
		if all(arg.is_point for arg in args):
			# Over the points in hand, not evaluated again: an argument
			# whose interval is a point may still name a field -- section
			# 7's `x[hdr.n]` where `hdr.n` is pinned -- and `evaluate`
			# reads no field. `max(c.len_header - size(c), 0)` with
			# `len_header [must_eq = 18]` refused as "not a constant" what
			# its own interval said was one (26.1354).
			return Interval.point(_applied(expr, [arg.lo for arg in args]))

		if not all(arg.lo_known for arg in args):
			return Interval.unknown()

		if expr.name == "min":
			hi = None if any(a.hi is None for a in args) else min(
				a.hi for a in args if a.hi is not None)
			return Interval(min(a.lo for a in args), hi)
		if expr.name == "max":
			hi = None if any(a.hi is None for a in args) else max(
				a.hi for a in args if a.hi is not None)
			# `max(n, -n)` is how far `n` is from zero: two numbers that add
			# up to `k` are not both below half of it (26.1997).
			low = max(a.lo for a in args)
			for one, other in (expr.args, expr.args[::-1]):
				total = _taken_from(one, other, env)
				if total is not None:
					low = max(low, -(-total // 2))
			return Interval(low, hi)

		# How many bits are set, for a presence bitmap counting what follows
		# it (26.899). A set bit of a negative number has no meaning a
		# width-free reader shares, so it is unsigned or nothing.
		if expr.name == "popcount":
			value = args[0]
			if value.lo < 0 or value.hi is None:
				raise error("`popcount` counts the bits of an unsigned value",
				            expr.span, label = f"this is {value}")
			return Interval(0 if value.lo == 0 else 1, value.hi.bit_length())

		# `align_up` had no rule and widened to "nothing known", which is how
		# a padding member -- the one construct that needs it -- came out
		# `size=Unbounded` for a range of three bytes. It is monotone
		# non-decreasing in its first argument, so where the alignment is a
		# constant the bounds are just the rounded ends.
		value, alignment = args
		if alignment.is_point and alignment.value() > 0 and _nonneg(value):
			unit = alignment.value()
			hi = None if value.hi is None else _round_up(value.hi, unit)
			return Interval(_round_up(value.lo, unit), hi)
		return Interval.unknown()

	# size(), offset() and count() answer from a solved layout, so they are
	# always single points when they answer at all.
	return Interval.point(_call(expr, env))


def _taken_from(one: ast.Expr, other: ast.Expr, env: Env) -> int | None:
	"""The constant `other` takes `one` from, `-n` being `0 - n`, or None."""
	from situc.unparse import expr_to_source
	if isinstance(other, ast.Unary) and other.op == "-":
		total, taken = 0, other.operand
	elif isinstance(other, ast.Binary) and other.op == "-":
		held = interval_of(other.left, env)
		if not held.is_point:
			return None
		total, taken = held.lo, other.right
	else:
		return None
	return total if expr_to_source(taken, explicit=True) \
		== expr_to_source(one, explicit=True) else None


@dataclass
class Env:
	"""What names an expression may refer to.

	`layout` is supplied by the solver once it can answer `size(X)`; while the
	layout is still being computed it is absent, which is what stops a struct's
	own size from being referenced during its own layout.
	"""

	consts: dict[str, int]			= field(default_factory=dict)
	enums: dict[str, dict[str, int]]	= field(default_factory=dict)
	#: `enum format : u8[2] { bmp = "BM" }` -- arms that are spans rather
	#: than numbers (0052). Kept apart from `enums` so that nothing can get
	#: an integer out of one: there is no correct integer to get.
	byte_enums: dict[str, dict[str, bytes]]	= field(default_factory=dict)
	#: `tokens verb { helo = "HELO" }` -- arms that are spans of differing
	#: length (0055). Kept apart from `byte_enums` because the two answer
	#: different questions: a byte-run enum's arms all size the member, and
	#: these are compared against a span the delimiter sized.
	token_sets: dict[str, dict[str, bytes]]	= field(default_factory=dict)
	#: `grammar label = "..."` -- each compiled to its minimal DFA, in
	#: declaration order, which `[matches = label]` holds a run to (26.1473).
	grammars: "dict[str, Dfa]"		= field(default_factory=dict)
	layout: Callable[[str, str], int | None] | None = None
	# Fields whose interval is known, keyed by the path an expression would use
	# to name them. Populated by the solver as it walks a struct, so a size
	# expression can only ever see fields declared before it -- which is the
	# no-forward-reference rule of section 10, enforced by construction.
	fields: dict[str, Interval]		= field(default_factory=dict)
	#: Why a `lookup` came back empty, for the diagnostic. Optional because
	#: only the solver has it and every other caller wants the value alone.
	explain: Callable[[str, str], tuple[str, str]] | None = None
	#: The most `remaining` can be, where a caller says. None is unbounded,
	#: which is what a capability is measured against; an argument's range
	#: check bounds it by the 32-bit view every runtime has (26.993).
	remaining_max: int | None = None

	@property
	def named_constants(self) -> dict[str, int]:
		"""Every name an expression may use as a compile-time CONSTANT.

		`consts` and the enum members together. Section 10 permits both --
		"integer literals, `const` references" and an enum member is one of
		the two things `_access` below folds -- and they are separate fields
		here because they are declared separately, not because an expression
		tells them apart.

		A renderer needs them joined. The evaluator folds `kv.alpha` through
		`_access`, so `u8 a[kv.alpha]` built in all four backends: the whole
		expression is constant and never reaches a renderer. `u8 a[kv.alpha +
		n]` does reach one, because a field in it means the expression is
		emitted rather than folded -- and the renderers were given `consts`
		alone, so the name was left over. C raised `UnknownName` out of the
		emitter and the other three declined the member with a note (26.484).
		"""
		named = dict(self.consts)
		for enum, members in self.enums.items():
			for member, value in members.items():
				named[f"{enum}.{member}"] = value
		# A byte-run enum's member too, folded as a variant's case is
		# (26.1468): `wellformed.check_when_fourccs` admits one only
		# compared with a field of its enum, which every reader reads as
		# the same word (26.1471).
		for enum, runs in self.byte_enums.items():
			for member, run in runs.items():
				if len(run) <= 8:
					named[f"{enum}.{member}"] = int.from_bytes(run, "big")
		return named

	def with_layout(self, resolver: Callable[[str, str], int | None],
			explain: Callable[[str, str], tuple[str, str]] | None = None) -> Env:
		# Keyword rather than positional: a field added to `Env` shifted
		# these silently, and a dataclass with six of them is a shape
		# nobody should have to count.
		return Env(consts = self.consts, enums = self.enums,
		           byte_enums = self.byte_enums, grammars = self.grammars, layout = resolver,
		           fields = self.fields, explain = explain,
		           remaining_max = self.remaining_max)

	def with_fields(self, fields: dict[str, Interval]) -> Env:
		return Env(consts = self.consts, enums = self.enums,
		           byte_enums = self.byte_enums, grammars = self.grammars, layout = self.layout,
		           fields = fields, explain = self.explain,
		           remaining_max = self.remaining_max)


def evaluate(expr: ast.Expr, env: Env) -> int:
	"""Fold an expression to a single integer, or raise."""
	if isinstance(expr, ast.IntLiteral):
		return expr.value

	if isinstance(expr, ast.NameRef):
		return _name(expr, env)

	if isinstance(expr, ast.Access):
		return _access(expr, env)

	if isinstance(expr, ast.Unary):
		return _unary(expr, env)

	if isinstance(expr, ast.Binary):
		return _binary(expr, env)

	if isinstance(expr, ast.Call):
		return _call(expr, env)

	if isinstance(expr, ast.Remaining):
		raise error(
			"`remaining` is not a compile-time constant",
			expr.span,
			label = "depends on the enclosing frame's extent",
			notes = ["it is read in a struct, by a member's size or a "
			         "variant: `u8 rest[remaining];`, `switch (remaining)`"],
		)

	if isinstance(expr, ast.CharLiteral):
		# Resolved at the literal, where the encodings that disagreed can be
		# named. By the time an expression is folded there is nothing left
		# to decide.
		return expr.code

	if isinstance(expr, ast.StringLiteral):
		raise error("a string is not an integer expression", expr.span,
		            notes = ["a single character is `\'a\'`, whose value the "
		                     "schema's `encoding` decides",
		                     "a run of bytes is a `[must_eq]` or an `until` "
		                     "delimiter, not an integer"])

	raise error("expression is not a compile-time constant", expr.span)


def _name(expr: ast.NameRef, env: Env) -> int:
	value = env.consts.get(expr.name)
	if value is not None:
		return value

	notes = ["only `const` values and enum members are compile-time constants"]
	if expr.name in env.enums:
		notes = [f"`{expr.name}` is an enum; write `{expr.name}.<member>` to name a value"]
	notes[:0] = [f"`{enum}.{expr.name}` is one: a value is named with its enum"
	             for enum, held in env.enums.items() if expr.name in held]

	raise error(
		f"`{expr.name}` is not a compile-time constant",
		expr.span,
		label = "not a constant",
		notes = notes,
	)


def _access(expr: ast.Access, env: Env) -> int:
	base = expr.base
	if isinstance(base, ast.NameRef):
		members = env.enums.get(base.name)
		if members is not None:
			value = members.get(expr.name)
			if value is None:
				known = ", ".join(sorted(members)) or "none"
				raise error(
					f"enum `{base.name}` has no member `{expr.name}`",
					expr.span,
					label = "unknown enum member",
					notes = [f"members: {known}"],
				)
			return value

	raise error(
		"field references are not compile-time constants",
		expr.span,
		label = "not a constant",
		notes = ["a value of the message is read in the struct that holds "
		         "it: a member's size, or a `let`",
		         "what a message has to say is a rule: `when s.n != 3 refuse "
		         "not_three \"three, always\";`"],
	)


UNARY_OPS: dict[str, Callable[[int], int]] = {
	"-": lambda a: -a,
	"~": lambda a: ~a,
	"!": lambda a: 0 if a else 1,
}


def _unary(expr: ast.Unary, env: Env) -> int:
	operation = UNARY_OPS.get(expr.op)
	if operation is None:
		raise error(f"unknown unary operator `{expr.op}`", expr.span)
	return operation(evaluate(expr.operand, env))


def _guard(expr: ast.Binary, right: int) -> None:
	"""Operand checks that apply however the operands were obtained."""
	if expr.op in ("/", "%") and right == 0:
		raise error(
			"division by zero",
			expr.span,
			label = "the right operand evaluates to zero",
		)

	if expr.op in ("<<", ">>"):
		if right < 0:
			raise error("negative shift count", expr.right.span)
		if right > 64:
			raise error(
				f"shift count {right} exceeds the widest scalar",
				expr.right.span,
				label = "at most 64",
			)


def _binary(expr: ast.Binary, env: Env) -> int:
	left  = evaluate(expr.left, env)
	right = evaluate(expr.right, env)

	_guard(expr, right)

	operation = BINARY_OPS.get(expr.op)
	if operation is None:
		raise error(f"unknown operator `{expr.op}`", expr.span)
	return operation(left, right)


# Integer division truncates toward zero, matching C rather than Python, because
# these expressions describe layouts a C backend will reproduce.
BINARY_OPS: dict[str, Callable[[int, int], int]] = {
	"+":  lambda a, b: a + b,
	"-":  lambda a, b: a - b,
	"*":  lambda a, b: a * b,
	"/":  lambda a, b: abs(a) // abs(b) * (1 if (a < 0) == (b < 0) else -1),
	"%":  lambda a, b: a - (abs(a) // abs(b) * (1 if (a < 0) == (b < 0) else -1)) * b,
	"&":  lambda a, b: a & b,
	"|":  lambda a, b: a | b,
	"^":  lambda a, b: a ^ b,
	"<<": lambda a, b: a << b,
	">>": lambda a, b: a >> b,
	"==": lambda a, b: int(a == b),
	"!=": lambda a, b: int(a != b),
	"<":  lambda a, b: int(a < b),
	">":  lambda a, b: int(a > b),
	"<=": lambda a, b: int(a <= b),
	">=": lambda a, b: int(a >= b),
	"&&": lambda a, b: int(bool(a) and bool(b)),
	"||": lambda a, b: int(bool(a) or bool(b)),
}


def _applied(expr: ast.Call, args: list[int]) -> int:
	"""A value builtin over numbers already in hand."""
	if expr.name == "min":
		return min(args)
	if expr.name == "max":
		return max(args)
	if expr.name == "popcount":
		return args[0].bit_count()
	return _align_up(expr, args[0], args[1])


def looked_up(expr: ast.Call) -> tuple[int, ...]:
	"""The numbers of the table a `LOOKUP` reads, which the parser wrote."""
	return tuple(one.value for one in expr.args[1:]
	             if isinstance(one, ast.IntLiteral))


def _call(expr: ast.Call, env: Env) -> int:
	if expr.name == ast.LOOKUP:
		values = looked_up(expr)
		index  = evaluate(expr.args[0], env)
		return values[index] if 0 <= index < len(values) else 0

	if expr.name in VALUE_BUILTINS:
		_check_arity(expr, VALUE_BUILTINS[expr.name])
		return _applied(expr, [evaluate(arg, env) for arg in expr.args])

	if expr.name in LAYOUT_BUILTINS:
		_check_arity(expr, LAYOUT_BUILTINS[expr.name])
		return _layout_call(expr, env)

	# A CAPABILITY PREDICATE in expression position, which is the mistake
	# the documents invited: both `project.md` and the README wrote
	# `require max_size(X) <= N`, where `max_size` is a predicate taking
	# its bound as an argument rather than a function yielding a number.
	# A reader who copied the documented form was told only that it is
	# "not a builtin", with the six builtins listed and no mention of the
	# thing that does exist under that name.
	#
	# The documents are corrected (holder, 2026-10-25: `max_size(X, n)`
	# is right), and this stays: the old form is in every copy of the
	# README anybody has already read, and a name that is a predicate is
	# worth saying so about whatever the documents happen to say today.
	#
	# Imported here rather than at module scope: `requirements` reads the
	# capability lattice and this module is one of its dependencies.
	from situc.requirements import PREDICATES		# noqa: PLC0415

	predicate = PREDICATES.get(expr.name)
	if predicate is not None:
		form = (f"{expr.name}(X, n)" if predicate.takes_argument
		        else f"{expr.name}(X)")
		raise error(
			f"`{expr.name}` is a capability predicate, not a function",
			expr.span,
			label = "a predicate, used as a function",
			notes = [f"write it as a requirement of its own: "
			         f"`require {form}`",
			         f"`{expr.name}` asks that {predicate.summary}",
			         "a predicate answers yes or no about one axis, so it "
			         "has no value to compare -- and its bound, where it "
			         "takes one, is an argument rather than a comparison"],
		)

	raise error(
		f"unknown function `{expr.name}`",
		expr.span,
		label = "not a builtin",
		notes = [*([guesses.FUNCTIONS[expr.name]]
		           if expr.name in guesses.FUNCTIONS else []),
		         "the expression language has no user-defined functions "
		         "(project.md section 10)",
		         "builtins: " + ", ".join(sorted(
		             {**VALUE_BUILTINS, **LAYOUT_BUILTINS, "sum": 1}))],
	)


def _round_up(value: int, alignment: int) -> int:
	"""The arithmetic `align_up` names, with no diagnostics attached.

	Shared with the interval rule and with what the backends emit, so the
	three cannot drift: a generated `align_up` that rounds differently from
	the one that folded a constant is a schema whose meaning depends on
	whether the alignment was written as a literal.
	"""
	return ((value + alignment - 1) // alignment) * alignment


def _align_up(expr: ast.Call, value: int, alignment: int) -> int:
	if alignment <= 0:
		raise error(
			"alignment must be positive",
			expr.args[1].span,
			label = f"evaluates to {alignment}",
		)
	return _round_up(value, alignment)


def _layout_call(expr: ast.Call, env: Env) -> int:
	path = path_text(expr.args[0])
	if path is None:
		raise error(
			f"`{expr.name}` takes a declaration path",
			expr.args[0].span,
			label = "expected a name such as `Header` or `Header.seq`",
		)

	if env.layout is None:
		raise error(
			f"`{expr.name}` cannot be used here",
			expr.span,
			label = "the layout is not resolved yet",
			notes = ["a struct's own layout cannot depend on its size"],
		)

	value = env.layout(expr.name, path)
	if value is None:
		# Four reasons, one of which was reported for all of them. See
		# `SchemaLayout.explain`.
		message, label = (
			env.explain(expr.name, path) if env.explain is not None
			else (f"unknown path `{path}`", "not a declared struct or field"))
		# Inside a struct the name is likely one of its members, which was
		# then said not to be declared (26.2093).
		notes = []
		if "." not in path and env.fields:
			label = "not the name of a struct"
			notes = [f"`{expr.name}` takes a struct here, or a member as "
			         "`s.m`. What a member of this struct takes is what its "
			         "length says: `n` for `u8 m[n]`"]
		raise error(message, expr.args[0].span, label = label, notes = notes)
	return value


def _check_arity(expr: ast.Call, expected: int) -> None:
	if len(expr.args) != expected:
		word = "argument" if expected == 1 else "arguments"
		raise error(
			f"`{expr.name}` takes {expected} {word}, found {len(expr.args)}",
			expr.span,
			label = f"expected {expected} {word}",
		)


def path_text(expr: ast.Expr) -> str | None:
	"""Render a dotted path expression, or None if it is not one.

	`Message.recs[].value` renders with the empty index, because that is how the
	capability predicates of section 16 name an element.
	"""
	if isinstance(expr, ast.NameRef):
		return expr.name

	if isinstance(expr, ast.Access):
		base = path_text(expr.base)
		return None if base is None else f"{base}.{expr.name}"

	if isinstance(expr, ast.Index):
		base = path_text(expr.base)
		if base is None:
			return None
		if expr.index is None:
			return f"{base}[]"
		if isinstance(expr.index, ast.IntLiteral):
			return f"{base}[{expr.index.text}]"
		return None

	return None


def build_env(schema: ast.Schema) -> Env:
	"""Fold every `const` and enum member in a schema.

	Resolution walks declarations in source order, so a declaration may refer to
	an earlier one but never a later one. That is the same no-forward-reference
	rule section 10 applies to fields, and it keeps this a single pass.

	Order matters across kinds as well as within them: an enum member may be
	defined in terms of a constant and a constant in terms of an enum member, so
	the two cannot be resolved in separate passes.
	"""
	env = Env()
	nodes: "dict[str, GrammarNode]" = {}

	for decl in schema.decls:
		if isinstance(decl, ast.EnumDecl):
			# A byte-run enum's arms are literals rather than numbers, and
			# there is deliberately no integer to fall back on: `"BM"` as a
			# `u16` is 0x424D or 0x4D42 depending on endianness, and a
			# signature has no byte order (0052). They live in `byte_enums`
			# so that nothing reading `env.enums` can get a number out of
			# one by accident.
			if decl.width is not None:
				env.byte_enums[decl.name] = {
					member.name: _enum_bytes(member, decl.width)
					for member in decl.members}
				continue
			members: dict[str, int] = {}
			for member in decl.members:
				value = evaluate(member.value, env)
				_hold_an_enum_value(decl, member, value, members)
				members[member.name] = value
			env.enums[decl.name] = members
		elif isinstance(decl, ast.TokensDecl):
			# No `evaluate`: a token is bytes and has no numeric value, and
			# giving it one would be the byte-order mistake 0052 refuses one
			# construct along.
			env.token_sets[decl.name] = {
				member.name: _token_literal(member)
				for member in decl.members}
		elif isinstance(decl, ast.ConstDecl):
			env.consts[decl.name] = _const_value(decl, env)
		elif isinstance(decl, ast.GrammarDecl):
			nodes[decl.name] = _grammar(decl, nodes, env)

	return env


def _hold_an_enum_value(decl: ast.EnumDecl, member: ast.EnumMember,
		value: int, before: dict[str, int]) -> None:
	"""Each value one its type holds, and with one name (26.2122). 300 in a
	`u8` was C++ and Rust that did not compile and a byte cut short in C; a
	second name for one value compiled in none of the three."""
	from situc.types import ScalarKind

	scalar = decl.backing.scalar
	if scalar is not None and scalar.kind in (ScalarKind.UINT, ScalarKind.SINT):
		room = 1 << scalar.bits
		low, high = (-(room >> 1), (room >> 1) - 1) if scalar.signed \
			else (0, room - 1)
		if not low <= value <= high:
			raise error(
				f"`{decl.name}.{member.name}` is {value}, which no "
				f"`{decl.backing.name}` holds", member.value.span,
				label = f"`{decl.backing.name}` holds {low} to {high}",
				notes = ["no message says it: widen the enum's type, or "
				         "mend the value"])
	same = next((name for name, held in before.items() if held == value), None)
	if same is not None:
		raise error(
			f"`{decl.name}.{member.name}` and `{decl.name}.{same}` are both "
			f"{value}", member.value.span,
			label = f"already named `{same}`",
			notes = ["a value read from a message has one name to print; a "
			         "second one is a constant, `const "
			         f"{member.name} = {decl.name}.{same};`"])


def _grammar(decl: ast.GrammarDecl, nodes: "dict[str, GrammarNode]",
		env: Env) -> "GrammarNode":
	"""One `grammar`, compiled into `env.grammars`; its tree, for a later
	grammar's `<name>` (26.1473)."""
	from situc import grammar

	span = decl.pattern.span
	text = literal_bytes(decl.pattern.value)
	if text is None:
		raise error(f"grammar `{decl.name}` is not bytes", span,
		            label = "a character past 0xFF",
		            notes = ["a pattern names bytes: write a UTF-8 "
		                     "character as its bytes, `\\xC3\\xA9`"])
	if decl.name in nodes:
		raise error(f"grammar `{decl.name}` is declared twice", decl.span,
		            label = "a second declaration")
	try:
		node = grammar.parse(text, nodes)
		env.grammars[decl.name] = grammar.compile_node(node)
	except grammar.GrammarError as why:
		raise error(f"grammar `{decl.name}`: {why}", span,
		            label = f"at byte {why.at} of the pattern",
		            notes = ["the syntax: `a|b`, `(a)`, `a? a* a+ a{m,n}`, "
		                     "`[a-z]`, `[^...]`, `.`, `<earlier>` and "
		                     "`\\c` for a metacharacter (26.1473)"]) from None
	except grammar.TooManyStates as why:
		raise error(f"grammar `{decl.name}` needs more than "
		            f"{grammar.STATES_MOST} states", span,
		            label = f"{why.states} states",
		            notes = ["a regular language hides its cost in its "
		                     "table, and situc states the bound rather than "
		                     "emitting it: `(a|b)*a(a|b){n}` needs 2^n "
		                     "(26.1473)"]) from None
	return node


def _enum_bytes(member: ast.EnumMember, width: int) -> bytes:
	"""One arm of a byte-run enum, checked against the declared width."""
	if not isinstance(member.value, ast.StringLiteral):
		raise error(
			f"`{member.name}` is not a byte string",
			member.value.span,
			label = "expected a literal here",
			notes = ["a byte-run enum names spans of bytes, so every arm is "
			         "written out as one"])

	# `wellformed.check_byte_enums` has already refused a non-byte literal
	# and a width mismatch; this is the fold, and it repeats both checks
	# rather than assuming, because `build_env` is reachable from tests that
	# do not run the front end.
	held = literal_bytes(member.value.value)
	if held is None:
		raise error(
			f"`{member.name}` is not writable as bytes",
			member.value.span,
			label = "not bytes",
			notes = ["a byte-run enum names spans of bytes, so an arm is "
			         "written with `\\xNN` escapes where it is not printable"])

	if len(held) != width:
		raise error(
			f"`{member.name}` is {len(held)} byte(s) of a {width}-byte enum",
			member.value.span,
			label = f"{len(held)} byte(s) here",
			notes = [f"every arm of this enum is {width} bytes, because that "
			         f"is how wide one value of it is",
			         "an enum whose arms differ in length is a grammar, not "
			         "a value"])
	return held


def _token_literal(member: ast.EnumMember) -> bytes:
	"""One token set arm's bytes.

	`wellformed.check_token_sets` has already refused a non-literal, an
	unrepresentable literal and an empty one, so this re-asks rather than
	decides -- for the reason `pinned_runs` states, that a `None` reaching
	four backends arrives as a crash rather than as a diagnostic.
	"""
	assert isinstance(member.value, ast.StringLiteral), "wellformed refuses"
	held = literal_bytes(member.value.value)
	assert held, "wellformed refuses an empty or unrepresentable token"
	return held


def _const_value(decl: ast.ConstDecl, env: Env) -> int:
	try:
		return evaluate(decl.value, env)
	except SituError as exc:
		exc.diagnostic.notes.append(
			f"while evaluating the constant `{decl.name}`")
		raise


#: What a named value's interval is asked with in place of a comparison or a
#: logical operator, each of which is 1 or 0 whatever its operands are.
LET_TRUTH = ("==", "!=", "<", "<=", ">", ">=", "&&", "||")

#: The least value a 64-bit order cannot hold as a signed one.
SIGNED_LIMIT = 1 << 63


def let_field_intervals(members: "tuple[ast.Member, ...]") -> dict[str, Interval]:
	"""Each integer field a named value may read, as the range its type
	holds: the one derivation the parser's hold (26.1426) and a comparison's
	order (26.1431) are both asked over, so the two cannot disagree."""
	from situc.types import ScalarKind
	fields: dict[str, Interval] = {}
	for member in members:
		if isinstance(member, ast.Field) and member.array is None \
				and member.type_ref.scalar is not None \
				and member.type_ref.scalar.kind in (
					ScalarKind.UINT, ScalarKind.SINT, ScalarKind.BIT):
			held = member.type_ref.scalar
			fields[member.name] = scalar_interval(
				held.bits, held.kind is ScalarKind.SINT)
	return fields


def let_interval(expr: ast.Expr, fields: dict[str, Interval],
		consts: dict[str, int] | None = None) -> Interval | None:
	"""The range a named value's expression takes, or None where a name in
	it is not an integer field or constant. A comparison or a logical
	operator inside it is 0 or 1."""
	known = dict(fields)
	truths = 0

	def asked(node: ast.Expr) -> ast.Expr:
		nonlocal truths
		if isinstance(node, ast.Binary) and node.op in LET_TRUTH \
				or isinstance(node, ast.Unary) and node.op == "!":
			truths += 1
			name = f" truth{truths}"
			known[name] = Interval(0, 1)
			return ast.NameRef(node.span, name)
		if isinstance(node, ast.Binary):
			return ast.Binary(node.span, node.op, asked(node.left),
			                  asked(node.right))
		if isinstance(node, ast.Unary):
			return ast.Unary(node.span, node.op, asked(node.operand))
		if isinstance(node, ast.Call) and node.name == ast.LOOKUP:
			return ast.Call(node.span, node.name,
			                (asked(node.args[0]), *node.args[1:]))
		return node

	try:
		return interval_of(asked(expr), Env(consts=dict(consts or {}),
		                                    fields=known))
	except SituError:
		return None


def comparison_order(left: ast.Expr, right: ast.Expr,
		fields: dict[str, Interval],
		consts: dict[str, int] | None = None) -> str | None:
	"""How a named value's `<`, `<=`, `>` or `>=` orders its operands
	(26.1431): `"unsigned"`, `"signed"`, or None where no 64-bit order holds
	both.

	A named value computes modulo 2^64, so an operand is 64 bits whatever
	it means, and every reader compared those bits unsigned: `i32 x; let
	u8 neg = x < 0;` was 0 for x = -1, in all four languages, both walkers
	and the dissector. The order now follows what the operands can be.
	Neither negative: unsigned, as before. One may be negative and neither
	may reach 2^63: signed -- C's `int64_t`, Rust's `i64`, a sign bit
	flipped where a language has no such cast. One may be negative and the
	other may reach 2^63: refused, since one is a negative number and the
	other a number past every signed one, and the bits say neither. An
	operand whose range is unknown -- a name that is no integer field --
	is taken as unsigned, which is what it was."""
	one = let_interval(left, fields, consts)
	two = let_interval(right, fields, consts)
	if one is None or two is None:
		return "unsigned"
	negative = any(side.lo < 0 or not side.lo_known for side in (one, two))
	if not negative:
		return "unsigned"
	huge = any(side.hi is None or side.hi >= SIGNED_LIMIT for side in (one, two))
	return None if huge else "signed"


def signed_operation(op: str, left: ast.Expr, right: ast.Expr,
		fields: dict[str, Interval],
		consts: dict[str, int] | None = None) -> str | None:
	"""How a named value's `/`, `%` or `>>` treats its operands (26.1433):
	`"unsigned"`, `"signed"`, or None where no 64-bit reading holds them.

	The same rule as `comparison_order`, for the same reason: a named value
	is 64 bits, and every reader divided and shifted those bits unsigned, so
	`i8 a; let i16 q = a / 3;` was 21843 for a = -6. Signed where an operand
	-- for `>>`, the shifted one -- may be negative and none may reach 2^63:
	`/` and `%` truncate as C's do and `>>` keeps the sign."""
	if op == ">>":
		held = let_interval(left, fields, consts)
		if held is None or (held.lo >= 0 and held.lo_known):
			return "unsigned"
		return None if held.hi is None or held.hi >= SIGNED_LIMIT else "signed"
	return comparison_order(left, right, fields, consts)


def signed_formula(op: str, left: object, right: object,
		binary: "Callable[[str, object, object], object]",
		literal: "Callable[[int], object]") -> object:
	"""A signed `/`, `%` or `>>` over 64-bit values, built from the unsigned
	operators every reader has (26.1433): `binary` and `literal` make the
	reader's own terms, an AST for the packer or text for a backend.

	`s = 0 - (x >> 63)` is all ones for a negative x and zero otherwise, and
	`(x ^ s) - s` is x's magnitude. The quotient is the magnitudes' with
	the sign of `s(a) ^ s(b)` put back, truncating as C does; the remainder
	the magnitudes' with a's sign. Both by zero are 0, as the unsigned ones
	are, and the most negative value divided by -1 wraps to itself, as
	Rust's `wrapping_div` does. `>>` is `((a ^ s) >> n) ^ s`, which fills
	with the sign, and by 64 or more is the sign itself, 0 or -1."""
	zero = literal(0)

	def sign(x: object) -> object:
		return binary("-", zero, binary(">>", x, literal(63)))

	def flipped(x: object, mask: object) -> object:
		return binary("-", binary("^", x, mask), mask)

	sign_left = sign(left)
	if op == ">>":
		return binary("^", binary(">>", binary("^", left, sign_left), right),
		              sign_left)
	sign_right = sign(right)
	magnitude_left  = flipped(left, sign_left)
	magnitude_right = flipped(right, sign_right)
	if op == "/":
		return flipped(binary("/", magnitude_left, magnitude_right),
		               binary("^", sign_left, sign_right))
	return flipped(binary("%", magnitude_left, magnitude_right), sign_left)


def ordered_unsigned(expr: ast.Expr, fields: dict[str, Interval],
		consts: dict[str, int] | None = None) -> ast.Expr:
	"""`expr` with each signed comparison spelled as an unsigned one, both
	operands' sign bit flipped -- the same order over 64-bit values -- and
	each signed `/`, `%` and `>>` as `signed_formula`, for a reader that has
	only the unsigned operators: the walkers' programs (26.1431, 26.1433).
	Each decision is made on the node as written; the formulas it builds are
	not visited again."""
	if isinstance(expr, ast.Unary):
		return ast.Unary(expr.span, expr.op,
		                 ordered_unsigned(expr.operand, fields, consts))
	if not isinstance(expr, ast.Binary):
		return expr
	left  = ordered_unsigned(expr.left, fields, consts)
	right = ordered_unsigned(expr.right, fields, consts)
	span = expr.span

	def number(value: int) -> ast.Expr:
		return ast.IntLiteral(span, value, str(value))

	def binary(op: str, one: object, two: object) -> object:
		assert isinstance(one, ast.Expr) and isinstance(two, ast.Expr)
		return ast.Binary(span, op, one, two)

	if expr.op in ("<", "<=", ">", ">=") and comparison_order(
			expr.left, expr.right, fields, consts) == "signed":
		sign = number(SIGNED_LIMIT)
		left  = ast.Binary(span, "^", left, sign)
		right = ast.Binary(span, "^", right, sign)
	elif expr.op in ("/", "%", ">>") and signed_operation(
			expr.op, expr.left, expr.right, fields, consts) == "signed":
		built = signed_formula(expr.op, left, right, binary, number)
		assert isinstance(built, ast.Expr)
		return built
	return ast.Binary(span, expr.op, left, right)
