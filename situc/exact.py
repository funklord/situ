"""A `when`'s arithmetic, exact in a language whose integers have widths
(26.1490).

A rule is written over whole numbers, and Python and both walkers read it
so. C and C++ were handed its text: `t.offset + t.size <= p.size` over three
`u32`s wrapped, and a tag at 0xFFFFFFF0 lay inside its profile. `a - b > 5`
wrapped the same way below zero, and a `u64` beside an `i32` was compared
unsigned, or not compiled at all under `-Wsign-compare`.

So each node is rendered from the bottom up with two facts beside its text:
what C's own conversions make of it, and the range its value can take. Where
the type C would compute in holds both operands and the result, the text is
what it always was. Where it does not, the operands are cast to a 64-bit type
that does; and where no such type does -- two `u64`s added, one beside a
negative number -- the node is computed by the runtime's `situ_int128_t`, two's
complement in two words, since `__int128` is neither ISO C nor on a 32-bit
target.

Ranges are the types', not what a `[max]` states, because `messages` reads
frames `validate` has not passed. A shift's amount and a divisor are the
exceptions: the stated range decides whether the schema is accepted at all
(26.1488), so an amount the type alone admits is masked, and a zero divisor
answers zero.
"""

from __future__ import annotations

import dataclasses
import operator
import re
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass
from typing import TYPE_CHECKING

from situc import ast, element, traverse
from situc.expr import Interval, let_interval, looked_up
from situc.names import (
	c_spelling, low_bits, parsed, read_whole, rust_spelling, unwrap_parens,
)
from situc.resolve import ResolvedSchema, ResolvedStruct
from situc.unparse import expr_to_source

if TYPE_CHECKING:
	from situc.layout import Placement
	from situc.relation import Constraint

INT32  = (-(1 << 31), (1 << 31) - 1)
UINT32 = (0, (1 << 32) - 1)
INT64  = (-(1 << 63), (1 << 63) - 1)
UINT64 = (0, (1 << 64) - 1)
WIDE   = (-(1 << 127), (1 << 127) - 1)

#: What each type holds, in the order C's usual conversions climb.
KINDS = {"int": INT32, "u32": UINT32, "i64": INT64, "u64": UINT64}
ORDER = ("int", "u32", "i64", "u64")

COMPARISONS = ("==", "!=", "<", "<=", ">", ">=")
LOGICAL     = ("&&", "||")
WIDE_OPS    = {"+": "add", "-": "sub", "*": "mul", "/": "div", "%": "mod",
               "&": "and", "|": "or", "^": "xor", "<<": "shl", ">>": "shr"}


#: Two constants are one: C computes them in `int`, and wraps. `/` and `%`
#: of nonnegative ones only, as the rule is held to.
_FOLDED: dict[str, Callable[[int, int], int]] = {
	"+": operator.add, "-": operator.sub, "*": operator.mul,
	"&": operator.and_, "|": operator.or_, "^": operator.xor,
}


@dataclass(frozen=True)
class Value:
	"""A rendered node: its text, the type C gives it -- None where only its
	range is known, "wide" for a `situ_int128_t` -- and its least and most.
	`bare` is a read itself: C converts a promoted `u8` to an unsigned type
	without a word, and a sum of two with a warning."""

	text: str
	kind: str | None
	low: int
	high: int
	literal: bool = False
	bare: bool = False

	def within(self, span: tuple[int, int]) -> bool:
		return span[0] <= self.low and self.high <= span[1]


def span_of(bits: int, signed: bool) -> tuple[int, int]:
	"""The range a scalar of `bits` bits holds."""
	return ((-(1 << (bits - 1)), (1 << (bits - 1)) - 1) if signed
	        else (0, (1 << bits) - 1))


def kind_of(bits: int, signed: bool) -> str:
	"""What a getter's return is once C has promoted it."""
	if bits <= 16 or (bits <= 32 and signed):
		return "int"
	if bits <= 32:
		return "u32"
	return "i64" if signed else "u64"


def _bits_span(*values: Value) -> tuple[int, int]:
	"""What `|`, `^` or `&` of two's complement numbers stays inside."""
	most = max(max(one.high, -one.low - 1, 0).bit_length() for one in values)
	least = 0 if all(one.low >= 0 for one in values) else -(1 << most)
	return (least, (1 << most) - 1)


def result_span(op: str, left: Value, right: Value) -> tuple[int, int]:
	"""The range of `left op right` over whole numbers."""
	if op in COMPARISONS or op in LOGICAL:
		return (0, 1)
	if op == "+":
		return (left.low + right.low, left.high + right.high)
	if op == "-":
		return (left.low - right.high, left.high - right.low)
	if op == "&" and (left.low >= 0 or right.low >= 0):
		return (0, min(one.high for one in (left, right) if one.low >= 0))
	if op in ("&", "|", "^"):
		return _bits_span(left, right)
	if op == "/":
		most = max(abs(left.low), abs(left.high))
		return (0 if left.low >= 0 and right.low >= 0 else -most, most)
	if op == "%":
		most = max(abs(right.low), abs(right.high), 1) - 1
		most = min(most, max(abs(left.low), abs(left.high)))
		return (0 if left.low >= 0 else -most, most)
	if op == ">>":
		return (min(left.low, 0), max(left.high, 0))
	corners = [(one * two if op == "*" else one << min(max(two, 0), 127))
	           for one in (left.low, left.high)
	           for two in (right.low, right.high)]
	return (min(corners), max(corners))


#: How far a size's own arithmetic may go and still be 64-bit in every target.
_FITS = 3 << 61

#: The most a leaf of a size is held to (`SITU_LEAF_MAX`).
_LEAF = (1 << 31) - 1


def sized(resolved: ResolvedSchema, struct: ResolvedStruct,
		source: str) -> str:
	"""A size's `source`, marked where its reads are to be taken whole.

	A size's leaves are held to `_LEAF`, so that no sum or product of them
	overflows, and a place past that is past every message (14.2b). That is
	true of what only grows. `a % 5`, `(a + b) / 4` and `a > 3000000000` are
	other numbers over a held `a`, and the walkers hold nothing. So where one
	of those reads a number that may pass `_LEAF`, and the whole of it stays
	in 64 bits whatever the message holds, nothing is held (26.1996). Masks
	and quotients of plain reads have had their own rule (`names.read_whole`,
	`names.low_bits`), which a `u64`'s needs."""
	if MARKED.search(source):
		return source
	return _marked(resolved, struct, source, place = True)


def counted(resolved: ResolvedSchema, struct: ResolvedStruct,
		placement: Placement) -> str:
	"""A run's count as `sized` marks it, where `traverse.run_bytes` goes on
	to multiply it: held, if so many elements of this width may pass 64 bits.

	`u64 d[w * h]` is two reads held to 2^31 - 1 and an 8, and that was
	zero and a little of 2^65: what follows was read from inside the run
	(26.2023)."""
	assert placement.size_expr is not None
	unit = placement.scalar.bits if traverse.bit_run(placement) \
		and placement.scalar is not None else traverse.element_bytes(placement)
	return _marked(resolved, struct, placement.size_expr, place = True,
	               unit = unit or 1)


def handed(resolved: ResolvedSchema, struct: ResolvedStruct,
		source: str) -> str:
	"""An argument's `source`, marked as `sized` marks a size's, by another
	question: it is a number and not a place, and `k = h.token` is not
	2147483647 because the token is more. So any read that may pass `_LEAF`
	is taken whole where the whole of it stays in 64 bits (26.2020)."""
	return _marked(resolved, struct, source, place = False)


#: A source one of these has marked.
MARKED = re.compile(r"\bsitu_(?:exact|whole|upto|held)\(")


def _marked(resolved: ResolvedSchema, struct: ResolvedStruct, source: str,
		place: bool, unit: int = 1) -> str:
	try:
		expr = parsed(source)
	except Exception:
		return source
	constants = resolved.layout.env.named_constants
	how = taken_whole(expr, struct, resolved.structs, constants, place) \
		if not place or re.search(r"[-/%&|^~<>=]", source) else None
	most = _LEAF if how is None else (1 << (how[1] or 64)) - 1
	kept, whole = held_products(expr, struct, constants, most)
	if kept is not expr:
		source = expr_to_source(kept, explicit = True)
	if how is not None:
		source = f"{how[0]}({source}, {how[1]})" if how[1] \
			else f"{how[0]}({source})"
	return source if unit == 1 or whole * unit < _FITS \
		else f"situ_held({source}, {62 - unit.bit_length()})"


def held_products(expr: ast.Expr, struct: ResolvedStruct,
		constants: Mapping[str, int], most: int) -> tuple[ast.Expr, int]:
	"""A size with each operand held whose product or sum might pass 64 bits
	otherwise, to as many as leave it in them, its reads being no more than
	`most`; and the most it comes to then, below zero or above.

	`w * h * depth` of three `u32`s passes them with every read held, and
	wrapped to a size the frame has (26.2023). Held, it is past every
	message, as it ought to be."""
	local = traverse.readable_by_name(struct)

	def read(node: ast.Expr) -> int:
		if isinstance(node, ast.NameRef) and node.name not in local \
				and node.name in constants:
			return abs(constants[node.name])
		name = (node.name if isinstance(node, ast.NameRef)
		        else expr_to_source(node) if isinstance(node, ast.Access) else "")
		held = local.get(name)
		if isinstance(node, ast.Remaining):
			return _LEAF
		if held is None or held.scalar is None or held.varint is not None:
			return most
		return min(most, (1 << held.scalar.bits) - 1)

	def fitting(op: str, left: int, right: int) -> int:
		return (left * right if op == "*" else
		        left << min(right, 64) if op == "<<" else left + right)

	def held_to(node: ast.Expr, bits: int) -> tuple[ast.Expr, int]:
		return ast.Call(node.span, "situ_held", (
			node, ast.IntLiteral(node.span, bits, str(bits)))), (1 << bits) - 1

	def walk(node: ast.Expr) -> tuple[ast.Expr, int]:
		if isinstance(node, ast.IntLiteral):
			return node, abs(node.value)
		if isinstance(node, ast.Unary):
			inner, size = walk(node.operand)
			return (node if inner is node.operand else
			        ast.Unary(node.span, node.op, inner)), size + 1
		if isinstance(node, ast.Call):
			args = [walk(arg) for arg in node.args]
			kept = tuple(one for one, _ in args)
			sizes = [size for _, size in args]
			same = all(one is arg for one, arg in zip(kept, node.args))
			size = (max(sizes) if node.name in ("min", "max") else
			        sum(sizes) if node.name == "align_up" else
			        64 if node.name == "popcount" else
			        max(looked_up(node)) if node.name == ast.LOOKUP else
			        _LEAF if node.name in ("size", "offset") else
			        # Of bytes or of 16-bit numbers, as sizes are summed.
			        1 << 47 if node.name == "sum" else most)
			return (node if same else
			        ast.Call(node.span, node.name, kept)), size
		if not isinstance(node, ast.Binary):
			return node, read(node)
		(left, lsize), (right, rsize) = walk(node.left), walk(node.right)
		fixed = isinstance(node.right, ast.IntLiteral)
		if node.op in ("*", "+", "-") or node.op == "<<" and fixed:
			if fitting(node.op, lsize, rsize) >= 1 << 63:
				# Two that are both wide share what there is; beside a
				# narrow one, or a number of the schema's, the other has
				# all it leaves.
				both = not fixed and min(lsize, rsize) > _LEAF
				bits = (61 if node.op in "+-" else 31 if both else
				        62 - (rsize if node.op == "<<"
				              else rsize.bit_length()))
				if fixed or lsize > _LEAF:
					left, lsize = held_to(left, max(bits, 0))
				if not fixed and rsize > _LEAF:
					right, rsize = held_to(right, (
						61 if node.op in "+-" else
						31 if both else 62 - lsize.bit_length()))
			size = fitting(node.op, lsize, rsize)
		elif node.op == "/":
			size = lsize // rsize if fixed and rsize else lsize
		elif node.op == ">>":
			size = lsize >> min(rsize, 64) if fixed else lsize
		elif node.op == "%":
			size = min(lsize, rsize)
		elif node.op == "<<":
			size = _LEAF		# `situ_shl0` holds what it makes.
		elif node.op in ("&", "|", "^"):
			size = (1 << max(lsize, rsize).bit_length()) - 1
			if node.op == "&" and (fixed or isinstance(node.left, ast.IntLiteral)):
				size = min(lsize, rsize)
		else:
			size = 1
		if left is node.left and right is node.right:
			return node, size
		return ast.Binary(node.span, node.op, left, right), size

	return walk(expr)


def taken_whole(expr: ast.Expr, struct: ResolvedStruct,
		structs: dict[str, ResolvedStruct],
		constants: Mapping[str, int],
		place: bool = True) -> tuple[str, int] | None:
	"""How this size is to be marked, None where its reads are held to
	`_LEAF`: whether that changes what it says, and not holding them cannot
	pass 64 bits. Not a `place`, it is any number.

	`situ_whole` is `situ_exact` with bits taken out of a `u64` in it, worked
	out unsigned. `situ_upto` holds each read to so many bits, as many as
	leave the whole in 64: squashfs's `(size + block_size - 1) / block_size`
	over a `u64 size` can pass them, and held to 2^31 - 1 the blocks of a file
	of 3 GiB were those of one of 2 (26.2020)."""
	local  = traverse.readable_by_name(struct)
	worst  = 0
	cap: int | None = None
	marked = "situ_exact"

	def read(node: ast.Expr) -> tuple[int, int] | None:
		"""What a read may hold, None where it is no read or nobody knows."""
		held = whole(node)
		return held if held is None or cap is None \
			or isinstance(node, ast.NameRef) and node.name not in local \
			else (max(held[0], -cap), min(held[1], cap))

	def whole(node: ast.Expr) -> tuple[int, int] | None:
		if isinstance(node, ast.Remaining):
			return 0, _LEAF
		if isinstance(node, ast.Call) and node.name in ("size", "offset",
				"count", ast.EACH):
			return 0, _LEAF
		name = expr_to_source(node)
		if "[" in name:
			try:
				one = element.of_text(name, struct.name, structs)
			except Exception:
				return None
			return span_of(one.bits, one.signed)
		if isinstance(node, ast.Call) and node.name == "sum":
			return UINT32		# where every reader stops adding (26.896)
		held = local.get(name)
		if held is None:
			return (constants[name],) * 2 if name in constants else None
		if held.scalar is None:
			return None
		return span_of(held.scalar.bits, held.varint_signed
		               or held.scalar.signed)

	def bits(node: ast.Expr) -> int | None:
		"""The most a subexpression `read_whole` can come to, where nothing
		in it is signed: `token % 4294967296` is below that however large a
		`token` is."""
		if not isinstance(node, ast.Binary):
			held = read(node) if not isinstance(node, ast.IntLiteral) \
				else (node.value, node.value)
			return None if held is None or held[0] < 0 else held[1]
		left, right = bits(node.left), bits(node.right)
		if left is None or right is None:
			return None
		if node.op in ("|", "^"):
			return (1 << max(left, right).bit_length()) - 1
		if node.op == "&":
			return min(left, right)
		fixed = isinstance(node.right, ast.IntLiteral) and right > 0
		return {"/": left // right, "%": min(left, right - 1),
		        ">>": left >> right}.get(node.op) if fixed else None

	def beyond(node: ast.Expr) -> bool:
		"""Whether a read in it may pass what a signed number holds."""
		if isinstance(node, ast.Binary):
			return beyond(node.left) or beyond(node.right)
		held = None if isinstance(node, ast.IntLiteral) else read(node)
		return held is not None and held[1] >= 1 << 63

	def span(node: ast.Expr) -> tuple[int, int] | None:
		nonlocal worst, marked
		found: tuple[int, int] | None
		if isinstance(node, ast.IntLiteral):
			found = node.value, node.value
		elif isinstance(node, ast.Binary):
			most = bits(node) if beyond(node) \
				and read_whole(node, constants) else None
			if most is not None and most < _FITS:
				worst, marked = max(worst, most), "situ_whole"
				return 0, most
			left, right = span(node.left), span(node.right)
			if left is None or right is None:
				return None
			if node.op == "<<" and right[1] > 62:
				return None
			found = result_span(node.op, Value("", None, *left),
			                    Value("", None, *right))
		elif isinstance(node, ast.Unary):
			inner = span(node.operand)
			if inner is None:
				return None
			found = ((0, 1) if node.op == "!" else
			         (-inner[1] - 1, -inner[0] + 1))
		elif isinstance(node, ast.Call) and node.name == ast.LOOKUP:
			if span(node.args[0]) is None:
				return None
			found = (0, max(looked_up(node)))
		elif isinstance(node, ast.Call) and node.name in (
				"min", "max", "align_up", "popcount"):
			held = [span(arg) for arg in node.args]
			if None in held:
				return None
			each = [one for one in held if one is not None]
			total = sum(max(abs(one[0]), abs(one[1])) for one in each)
			found = ((0, 64) if node.name == "popcount" else
			         (min(0, *(one[0] for one in each)), total))
		else:
			found = read(node)
		if found is not None:
			worst = max(worst, abs(found[0]), abs(found[1]))
		return found

	def wide(node: ast.Expr) -> bool:
		"""Whether a read in `node` may be changed by being held."""
		if isinstance(node, ast.Binary):
			return wide(node.left) or wide(node.right)
		if isinstance(node, ast.Unary):
			return wide(node.operand)
		if isinstance(node, ast.Call) and node.name in (
				"min", "max", "align_up"):
			return any(map(wide, node.args))
		if isinstance(node, ast.IntLiteral):
			return False
		found = read(node)
		return found is not None and (found[1] > _LEAF or found[0] < -_LEAF)

	def small(node: ast.Expr) -> bool:
		return isinstance(node, ast.IntLiteral) and node.value < _LEAF \
			or isinstance(node, ast.NameRef) and node.name not in local \
			and abs(constants.get(node.name, _LEAF)) < _LEAF

	def changed(node: ast.Expr) -> bool:
		if isinstance(node, ast.Binary):
			if node.op in COMPARISONS:
				# One read beside a small number is on the same side of it.
				plain = (ast.NameRef, ast.Access)
				if isinstance(node.left, plain) and small(node.right) \
						or isinstance(node.right, plain) and small(node.left):
					return False
				return wide(node)
			if read_whole(node, constants):
				return False
			if node.op in ("/", "%", ">>", "&", "|", "^") \
					or node.op == "-" and not small(node.right):
				return wide(node)
			return changed(node.left) or changed(node.right)
		if isinstance(node, ast.Unary):
			return changed(node.operand) if node.op == "!" \
				else wide(node.operand)
		if isinstance(node, ast.Call) and node.name in (
				"min", "max", "align_up"):
			return any(map(changed, node.args))
		return False

	if not (changed if place else wide)(expr) or span(expr) is None:
		return None
	if worst < _FITS:
		return marked, 0
	for held in range(61, 31, -1):
		worst, cap = 0, (1 << held) - 1
		if span(expr) is not None and worst < _FITS:
			return "situ_upto", held
	return None


class Exact:
	"""Renders one `when`, or one rule's body, for C or C++."""

	def __init__(self, leaf: Callable[[ast.Expr], Value],
			stated: Callable[[ast.Expr], Interval | None],
			cast: Callable[[str, str], str]) -> None:
		self._leaf   = leaf
		self._stated = stated
		self._cast   = cast

	def condition(self, expr: ast.Expr) -> str:
		"""`expr` as an `if`'s condition, its outer parentheses off."""
		text = self._truth(self.value(expr), expr)
		return text[1:-1] if wrapped(text) else text

	def unsigned(self, expr: ast.Expr) -> str:
		return self._as(self.value(expr), "u64")

	def value(self, expr: ast.Expr) -> Value:
		"""`expr` rendered, and brought back to 64 bits where they hold it."""
		held = self._value(expr)
		if held.kind == "wide" and held.within(INT64):
			return dataclasses.replace(held, kind="i64", text=self._cast(
				"i64", f"situ_int128_low({held.text})"))
		if held.kind == "wide" and held.within(UINT64):
			return dataclasses.replace(
				held, kind="u64", text=f"situ_int128_low({held.text})")
		return held

	def _value(self, expr: ast.Expr) -> Value:
		if isinstance(expr, ast.IntLiteral):
			return literal(expr.value, expr.text)
		if isinstance(expr, ast.CharLiteral):
			return literal(expr.code)
		if isinstance(expr, ast.Binary):
			return self._binary(expr)
		if isinstance(expr, ast.Unary):
			return self._unary(expr)
		if isinstance(expr, ast.Call) and expr.name in (
				"min", "max", "align_up", "popcount", ast.LOOKUP):
			return self._call(expr)
		return self._leaf(expr)

	def _truth(self, held: Value, expr: ast.Expr) -> str:
		if held.kind == "wide":
			return f"(situ_int128_cmp({held.text}, situ_int128_i64(0)) != 0)"
		if isinstance(expr, ast.Binary) and expr.op in ("*", "<<") \
				or isinstance(expr, ast.Call) \
				and expr.name in ("align_up", "min", "max"):
			# A number asked as a truth, which gcc takes for a mistyped
			# `&&`, `==` or `<` and refuses under `-Wall -Werror` (26.1907).
			return f"({held.text} != 0)"
		return held.text

	def _as(self, held: Value, kind: str) -> str:
		"""`held`'s text converted to one of the 64-bit kinds, or the wide."""
		if kind == "wide":
			if held.kind == "wide":
				return held.text
			if held.within(INT64):
				return f"situ_int128_i64({self._inner(held, 'i64')})"
			return f"situ_int128_u64({self._inner(held, 'u64')})"
		if held.kind == kind or held.literal and held.within(INT32):
			return held.text
		return self._cast(kind, held.text)

	def _inner(self, held: Value, kind: str) -> str:
		text = self._as(held, kind)
		return text[1:-1] if wrapped(text) else text

	def _common(self, left: Value, right: Value,
			span: tuple[int, int] | None, arithmetic: bool) -> str | None:
		"""The type both are brought to and computed in: "plain" where C's
		own conversions are already right, None where no 64 bits hold it."""
		def holds(kind: str) -> bool:
			held = KINDS[kind]
			return left.within(held) and right.within(held) and (
				span is None or held[0] <= span[0] and span[1] <= held[1])

		kinds = [one.kind for one in (left, right)]
		if "wide" in kinds:
			return None
		if None in kinds:
			# A number of no stated type beside one that cannot be
			# negative either: an enum beside its member, as ever.
			if not arithmetic and left.low >= 0 and right.low >= 0 \
					and (left.literal or right.literal or kinds == [None, None]):
				return "plain"
		else:
			most = max((one for one in kinds if one is not None),
			           key=ORDER.index)
			mixed = most in ("u32", "u64") and any(
				one.kind in ("int", "i64") and not one.literal
				and not _narrow(one) for one in (left, right))
			if not mixed and holds(most):
				return "plain"
		return next((kind for kind in ("i64", "u64") if holds(kind)), None)

	def _binary(self, expr: ast.Binary) -> Value:
		op = expr.op
		left, right = self.value(expr.left), self.value(expr.right)
		if op in LOGICAL:
			held = self._truth(left, expr.left)
			if _chained(expr):
				held = held[1:-1]
			return Value(f"({held} {op} {self._truth(right, expr.right)})",
			             "int", 0, 1)
		if op in COMPARISONS:
			return self._compared(op, left, right)
		if op in ("<<", ">>"):
			return self._shifted(expr, left, right)
		if left.literal and right.literal and op in _FOLDED:
			return literal(_FOLDED[op](left.low, right.low))
		if op == "&":
			left, right = _masked(left, right), _masked(right, left)
		span = result_span(op, left, right)
		kind = self._common(left, right, span, arithmetic=True)
		if kind is None:
			guarded = (f"situ_int128_{WIDE_OPS[op]}({self._as(left, 'wide')}, "
			           f"{self._as(right, 'wide')})")
			return Value(guarded, "wide", *_held(span))
		if kind == "plain":
			kind = max((one.kind for one in (left, right)
			            if one.kind is not None), key=ORDER.index)
			texts = left.text, right.text
		else:
			texts = self._as(left, kind), self._as(right, kind)
		text = f"({texts[0]} {op} {texts[1]})"
		if op in ("/", "%") and right.low <= 0 <= right.high:
			text = f"({texts[1]} == 0 ? 0 : {text})"
		return Value(text, kind, *span)

	def _compared(self, op: str, left: Value, right: Value) -> Value:
		kind = self._common(left, right, None, arithmetic=False)
		if kind is None:
			return Value(f"(situ_int128_cmp({self._as(left, 'wide')}, "
			             f"{self._as(right, 'wide')}) {op} 0)", "int", 0, 1)
		texts = ((left.text, right.text) if kind == "plain"
		         else (self._as(left, kind), self._as(right, kind)))
		return Value(f"({texts[0]} {op} {texts[1]})", "int", 0, 1)

	def _shifted(self, expr: ast.Binary, left: Value, right: Value) -> Value:
		"""A shift is typed by its left operand alone, and undefined by an
		amount of that type's width or more: in 64 bits, then, and unsigned,
		unless the plain one is right for every amount."""
		most = min(_stated_most(self._stated(expr.right), right), 63)
		amount = dataclasses.replace(right, low=max(right.low, 0), high=most)
		span   = result_span(expr.op, left, amount)
		count  = (f"situ_int128_low({right.text})" if right.kind == "wide"
		          else self._cast("u64", right.text))
		within = 0 <= right.low and right.high <= 63
		width  = {"int": 31, "u32": 32}.get(left.kind or "", 64)
		if within and left.low >= 0 and most < width \
				and left.kind in KINDS and left.kind != "i64" \
				and right.kind != "wide" \
				and most == right.high and span[1] <= KINDS[left.kind][1]:
			return Value(f"({left.text} {expr.op} {right.text})", left.kind,
			             *span)
		if left.low >= 0 and left.within(UINT64) and span[1] <= UINT64[1]:
			text = (f"({self._cast('u64', left.text)} {expr.op}"
			        f" {right.text if within else count})")
			if not within:
				text = f"({count} > 63u ? 0u : {text})"
			return Value(text, "u64", *span)
		return Value(f"situ_int128_{WIDE_OPS[expr.op]}({self._as(left, 'wide')},"
		             f" {count})", "wide", *_held(span))

	def _unary(self, expr: ast.Unary) -> Value:
		held = self.value(expr.operand)
		if expr.op == "!":
			return Value(f"(!{self._truth(held, expr.operand)})", "int", 0, 1)
		span = ((-held.high, -held.low) if expr.op == "-"
		        else (-held.high - 1, -held.low - 1))
		one = Value("0" if expr.op == "-" else "-1", "int",
		            0 if expr.op == "-" else -1, 0)
		if held.kind in ("int", "i64") and KINDS[held.kind][0] <= span[0] \
				and span[1] <= KINDS[held.kind][1]:
			return Value(f"({expr.op}{held.text})", held.kind, *span)
		if held.kind != "wide" and held.within(INT64) \
				and INT64[0] <= span[0] and span[1] <= INT64[1]:
			return Value(f"({expr.op}{self._as(held, 'i64')})", "i64", *span)
		return Value(f"situ_int128_sub({self._as(one, 'wide')}, "
		             f"{self._as(held, 'wide')})", "wide", *_held(span))

	def _call(self, expr: ast.Call) -> Value:
		if expr.name == ast.LOOKUP:
			index = self.value(expr.args[0])
			most  = len(expr.args) - 1
			if index.kind == "wide":
				# Past every table or in 64 bits: -1 is past it too.
				wide = (f"(situ_int128_cmp({index.text}, situ_int128_i64({most}))"
				        f" < 0 && situ_int128_cmp({index.text},"
				        " situ_int128_i64(0)) >= 0"
				        f" ? (int64_t)situ_int128_low({index.text}) : -1)")
			elif index.within(INT64):
				wide = self._cast("i64", index.text)
			else:
				# Unsigned past 2^63 is a number below zero, and as absent.
				wide = self._cast("i64", self._as(index, "u64"))
			values = looked_up(expr)
			return Value(c_spelling(ast.LOOKUP, [wide, *map(str, values)]),
			             "i64", 0, max(values))
		args = [self.value(arg) for arg in expr.args]
		if expr.name == "popcount":
			text = (f"situ_int128_low({args[0].text})" if args[0].kind == "wide"
			        else self._cast("u64", args[0].text))
			return Value(f"situ_popcount_i64({self._cast('i64', text)})",
			             "i64", 0, 64)
		left, right = args
		if expr.name in ("min", "max"):
			pick = min if expr.name == "min" else max
			span = pick(left.low, right.low), pick(left.high, right.high)
			kind = self._common(left, right, span, arithmetic=True)
			if kind is None:
				one, two = self._as(left, "wide"), self._as(right, "wide")
				order = "<" if expr.name == "min" else ">"
				return Value(f"(situ_int128_cmp({one}, {two}) {order} 0"
				             f" ? {one} : {two})", "wide", *_held(span))
			if kind == "plain":
				kind = max((one.kind for one in args if one.kind is not None),
				           key=ORDER.index)
				texts = [one.text for one in args]
			else:
				texts = [self._as(one, kind) for one in args]
			return Value(c_spelling(expr.name, texts), kind, *span)
		# `align_up(v, n)` is `(v + n - 1) / n * n`, whose sum is what may
		# not fit: as the operators it is made of, each in its own type.
		step = ast.IntLiteral(expr.span, 1, "1")
		amount, unit = expr.args
		built = ast.Binary(expr.span, "*", ast.Binary(
			expr.span, "/", ast.Binary(expr.span, "+", amount, ast.Binary(
				expr.span, "-", unit, step)), unit), unit)
		return dataclasses.replace(
			self.value(built), low=left.low, high=left.high + right.high)


def enumerated(value: int) -> str:
	"""An enum member's value in C and C++. Past `INT64_MAX` a decimal is
	unsigned only where it says so, and drew a warning."""
	return f"{value}u" if value > INT64[1] else str(value)


def literal(value: int, text: str | None = None) -> Value:
	"""A constant. An unsuffixed decimal past `int` is signed in C and one in
	hex is not; past `INT64_MAX` a decimal is no constant at all."""
	if not -INT64[1] <= value <= UINT64[1]:
		# The constant of a rule no 64 bits hold, as its halves.
		high, low = divmod(value, 1 << 64)
		return Value("situ_int128_add(situ_int128_shl(situ_int128_shl("
		             f"situ_int128_i64({high}), 32u), 32u), "
		             f"situ_int128_u64(UINT64_C({low})))", "wide", value, value)
	if value < 0:
		return Value(f"({value})", "int" if value >= INT32[0] else "i64",
		             value, value, literal=True)
	if value > INT64[1]:
		return Value(f"UINT64_C({value})", "u64", value, value, literal=True)
	kind = "int" if value <= INT32[1] else (
		"u32" if value <= UINT32[1] and text is not None
		and text[:2].lower() in ("0x", "0b", "0o") else "i64")
	spelled = text if text is not None and "_" not in text else str(value)
	return Value(spelled, kind, value, value, literal=True)


def _narrow(held: Value) -> bool:
	"""A `u8` or `u16` is an `int` to C and converts to an unsigned type with
	no warning and no change."""
	return held.bare and held.kind == "int" and held.low >= 0


def _masked(held: Value, other: Value) -> Value:
	"""A negative constant of an `&` -- `~3` -- as the bits of it the other
	side can have, which is the same answer without the sign."""
	if held.low != held.high or held.low >= 0 or other.low < 0:
		return held
	return literal(held.low & ((1 << other.high.bit_length()) - 1))


def _held(span: tuple[int, int]) -> tuple[int, int]:
	return (max(span[0], WIDE[0]), min(span[1], WIDE[1]))


def _reader(schema: ast.Schema, resolved: ResolvedSchema,
		struct: ResolvedStruct, read: Callable[[str], str],
		same: "Mapping[str, object] | None" = None,
		rule: "traverse.RunRule | None" = None,
		outer_of: ResolvedStruct | None = None
		) -> "tuple[Callable[[ast.Expr], Value], Callable[[ast.Expr], Interval | None]]":
	"""What renders a leaf of a rule, with its range, and what says the
	range the schema states for it."""
	by_name = traverse.readable_by_name(struct)
	consts  = {name: value for name, value
	           in resolved.layout.env.named_constants.items()
	           if name not in by_name}
	lets = {one.name: one for decl in schema.structs()
	        if decl.name == struct.name for one in decl.lets}
	ranges = {} if not lets else next(
		traverse.let_ranges(struct, decl) for decl in schema.structs()
		if decl.name == struct.name)

	def local(node: ast.Expr) -> str:
		return re.sub(rf"\b{re.escape(struct.name)}\.", "",
		              expr_to_source(node, explicit=True))

	def leaf(node: ast.Expr) -> Value:
		name = local(node)
		if name in consts:
			return literal(consts[name])
		text = read(name)
		if " " in text and not wrapped(text) and not _called(text):
			text = f"({text})"
		if name in lets and name not in by_name:
			scalar = lets[name].type_ref.scalar
			assert scalar is not None
			low, high = span_of(scalar.bits, scalar.signed)
			# What its own arithmetic comes to, where that is less: three
			# bytes of a size in a `u32` add up over a message (26.2027).
			got = let_interval(lets[name].expr, ranges, consts)
			if got is not None and got.lo_known and got.hi is not None \
					and low <= got.lo and got.hi <= high:
				low, high = got.lo, got.hi
			return Value(text, kind_of(scalar.bits, scalar.signed),
			             low, high, bare=True)
		return leaf_value(resolved, struct, name, text, same or {}, rule,
		                  outer_of)

	def stated(node: ast.Expr) -> Interval | None:
		return struct.layout.value_ranges.get(local(node))

	return leaf, stated


def condition(schema: ast.Schema, resolved: ResolvedSchema,
		struct: ResolvedStruct, expr: ast.Expr, read: Callable[[str], str],
		cast: Callable[[str, str], str],
		same: "Mapping[str, object] | None" = None,
		rule: "traverse.RunRule | None" = None,
		outer_of: ResolvedStruct | None = None) -> str:
	"""`expr`, a `when` over `struct` or a rule's body over its element, as
	a C or C++ condition. `read` renders a leaf's source as the backend
	reads it, and `cast` converts a text to "i64", "u64" or "u32"."""
	leaf, stated = _reader(schema, resolved, struct, read, same, rule, outer_of)
	return Exact(leaf, stated, cast).condition(expr)


def amount(schema: ast.Schema, resolved: ResolvedSchema,
		struct: ResolvedStruct, expr: ast.Expr, read: Callable[[str], str],
		cast: Callable[[str, str], str],
		rule: "traverse.RunRule", outer_of: ResolvedStruct) -> str:
	"""`condition` for what a `sum` adds (26.1571): a `u64`."""
	leaf, stated = _reader(schema, resolved, struct, read, None, rule, outer_of)
	made = Exact(leaf, stated, cast)
	return made.unsigned(expr)


class Spans:
	"""The least and most any node of an expression takes, for a language
	that computes the whole of it in one type."""

	def __init__(self, leaf: Callable[[ast.Expr], Value],
			stated: Callable[[ast.Expr], Interval | None]) -> None:
		self._leaf   = leaf
		self._stated = stated
		self.low     = 0
		self.high    = 0
		self.leaves: list[Value] = []
		#: The first node past what any of them computes in.
		self.wide: ast.Expr | None = None

	def of(self, expr: ast.Expr) -> Value:
		held = self._of(expr)
		if self.wide is None and not held.within(WIDE):
			self.wide = expr
		self.low, self.high = min(self.low, held.low), max(self.high, held.high)
		return held

	def _of(self, expr: ast.Expr) -> Value:
		if isinstance(expr, ast.IntLiteral):
			return Value("", None, expr.value, expr.value)
		if isinstance(expr, ast.CharLiteral):
			return Value("", None, expr.code, expr.code)
		if isinstance(expr, ast.Binary):
			left, right = self.of(expr.left), self.of(expr.right)
			if expr.op in ("<<", ">>"):
				most = min(_stated_most(self._stated(expr.right), right), 63)
				right = dataclasses.replace(right, low=max(right.low, 0),
				                            high=most)
			return Value("", None, *result_span(expr.op, left, right))
		if isinstance(expr, ast.Unary):
			held = self.of(expr.operand)
			return Value("", None, *(
				(0, 1) if expr.op == "!" else (-held.high, -held.low)
				if expr.op == "-" else (-held.high - 1, -held.low - 1)))
		if isinstance(expr, ast.Call) and expr.name in (
				"min", "max", "align_up", "popcount", ast.LOOKUP):
			args = [self.of(arg) for arg in expr.args]
			if expr.name == ast.LOOKUP:
				return Value("", None, 0, max(looked_up(expr)))
			if expr.name == "popcount":
				return Value("", None, 0, 64)
			if expr.name == "align_up":
				return Value("", None, args[0].low, args[0].high + args[1].high)
			pick = min if expr.name == "min" else max
			return Value("", None, pick(one.low for one in args),
			             pick(one.high for one in args))
		found = self._leaf(expr)
		self.leaves.append(found)
		return found


def rule_spans(schema: ast.Schema, resolved: ResolvedSchema,
		struct: ResolvedStruct, expr: ast.Expr,
		same: "Mapping[str, object] | None" = None,
		rule: "traverse.RunRule | None" = None,
		outer_of: ResolvedStruct | None = None) -> Spans:
	"""What every node of a rule over `struct` can be, asked."""
	spans = Spans(*_reader(schema, resolved, struct, lambda name: name, same,
	                       rule, outer_of))
	spans.of(expr)
	return spans


def undivided(schema: ast.Schema, resolved: ResolvedSchema,
		struct: ResolvedStruct, expr: ast.Expr,
		same: "Mapping[str, object] | None" = None) -> ast.Expr:
	"""`expr` with a divisor its type lets be zero answering zero, for
	Python, where one raises: `a / b` as `a / max(b, 1) * min(b, 1)`.

	`[min = 1]` is what lets the rule be written, and `messages` is asked of
	frames nobody has held to it."""
	if isinstance(expr, ast.Unary):
		return dataclasses.replace(expr, operand = undivided(
			schema, resolved, struct, expr.operand, same))
	if not isinstance(expr, ast.Binary):
		return expr
	left  = undivided(schema, resolved, struct, expr.left, same)
	right = undivided(schema, resolved, struct, expr.right, same)
	held  = dataclasses.replace(expr, left = left, right = right)
	if expr.op in ("<<", ">>"):
		return _unshifted(schema, resolved, struct, expr, held, same)
	if expr.op not in ("/", "%") or rule_spans(
			schema, resolved, struct, expr.right, same).of(expr.right).low > 0:
		return held
	one = ast.IntLiteral(expr.span, 1, "1")
	return ast.Binary(
		expr.span, "*", dataclasses.replace(held, right = ast.Call(
			expr.span, "max", (right, one))),
		ast.Call(expr.span, "min", (right, one)))


def _unshifted(schema: ast.Schema, resolved: ResolvedSchema,
		struct: ResolvedStruct, expr: ast.Binary, held: ast.Binary,
		same: "Mapping[str, object] | None") -> ast.Expr:
	"""A shift whose amount may leave 0 to 63, as 0 there, for Python
	(26.1630): every other reader answers 0 -- the walker's `SHL` and
	`SHR`, C's and C++'s `situ_int128_shl`, Rust's guard, the spans above,
	which clamp the amount at 63 -- and Python's `<<` is exact. ext4's
	`8 << (10 + log_block_size)` over a superblock nobody had validated
	built an integer of 2^32 bits, half a gigabyte, and answered otherwise
	than C from 54 on.

	In `min` and `max` alone, which every renderer spells: the amount held
	to 0..63, times 1 where it is at least 0 and 1 where it is below 64."""
	by = rule_spans(schema, resolved, struct, expr.right, same).of(expr.right)
	if 0 <= by.low and by.high <= 63:
		return held
	span = expr.span

	def number(value: int) -> ast.IntLiteral:
		return ast.IntLiteral(span, value, str(value))

	def call(name: str, *args: ast.Expr) -> ast.Call:
		return ast.Call(span, name, tuple(args))

	amount = held.right
	inside = call("min", call("max", amount, number(0)), number(63))
	shifted = dataclasses.replace(held, right = inside)
	at_least = call("min", call("max", ast.Binary(span, "+", amount,
	                                              number(1)), number(0)),
	                number(1))
	below = call("min", call("max", ast.Binary(span, "-", number(64),
	                                           amount), number(0)),
	             number(1))
	return ast.Binary(span, "*", ast.Binary(span, "*", shifted, at_least),
	                  below)


_ORDERS = {"==": operator.eq, "!=": operator.ne, "<": operator.lt,
           "<=": operator.le, ">": operator.gt, ">=": operator.ge}


def _parts(schema: ast.Schema, resolved: ResolvedSchema,
		struct: ResolvedStruct, when: ast.When
		) -> Iterator[tuple[ast.Expr, Spans]]:
	"""A `when`, and each rule over a run in it, with what its nodes can be."""
	expr, same = traverse.run_equalities(when.expr, struct, resolved.structs,
	                                     when.name)
	asked: list[tuple[ResolvedStruct, ast.Expr, traverse.RunRule | None]] = [
		(struct, expr, None)]
	asked += [(held.element, held.body, held) for held in same.values()
	          if isinstance(held, traverse.RunRule) and held.kind != "unique"]
	for over, body, rule in asked:
		yield body, rule_spans(schema, resolved, over, body, same, rule, struct)


def too_wide(schema: ast.Schema, resolved: ResolvedSchema,
		struct: ResolvedStruct, when: ast.When) -> ast.Expr | None:
	"""The first part of a `when`, or of a rule in it, that may pass the
	widest number C, C++ and Rust compute in."""
	return next((spans.wide for _, spans in _parts(schema, resolved, struct,
	                                               when)
	             if spans.wide is not None), None)


def never(schema: ast.Schema, resolved: ResolvedSchema,
		struct: ResolvedStruct, when: ast.When
		) -> tuple[ast.Binary, tuple[int, int]] | None:
	"""A comparison of a `when` that a number decides whatever the message
	says, and what the other side can be: `kind == 300` of a `u8` wherever
	it stands, and `kind < 0` where it decides the rule. `kind >= 0 && kind
	<= 12` is how a range is written, and has two answers."""
	for body, spans in _parts(schema, resolved, struct, when):
		by: list[tuple[ast.Binary, tuple[int, int]]] = []
		settled = _settled(body, spans, by)
		found = next((one for one in by if settled is not None
		              or one[0].op in ("==", "!=")), None)
		if found is not None:
			return found
	return None


def _settled(expr: ast.Expr, spans: Spans,
		by: list[tuple[ast.Binary, tuple[int, int]]]) -> bool | None:
	"""The one answer `expr` has for every message, or None; `by` gains the
	comparisons that have one."""
	if isinstance(expr, ast.Unary) and expr.op == "!":
		inner = _settled(expr.operand, spans, by)
		return None if inner is None else not inner
	if not isinstance(expr, ast.Binary):
		return None
	if expr.op in ("&&", "||"):
		sides = [_settled(one, spans, by) for one in (expr.left, expr.right)]
		if (expr.op == "||") in sides:
			return expr.op == "||"
		return None if None in sides else expr.op == "&&"
	if expr.op not in _ORDERS:
		return None
	left, right = spans.of(expr.left), spans.of(expr.right)
	for held, other in ((left, right), (right, left)):
		if other.low != other.high or held.low == held.high:
			continue
		if expr.op in ("==", "!="):
			if held.low <= other.low <= held.high:
				continue
			answer = expr.op == "!="
		else:
			ends = {_ORDERS[expr.op](*((one, other.low) if held is left
			                           else (other.low, one)))
			        for one in (held.low, held.high)}
			if len(ends) == 2:
				continue
			answer = ends.pop()
		by.append((expr, (held.low, held.high)))
		return answer
	return None


def rust_condition(schema: ast.Schema, resolved: ResolvedSchema,
		struct: ResolvedStruct, expr: ast.Expr,
		read: Callable[[str, str], str],
		same: "Mapping[str, object] | None" = None,
		rule: "traverse.RunRule | None" = None,
		outer_of: ResolvedStruct | None = None,
		amount: bool = False) -> str:
	"""`condition` for Rust, or a `sum`'s body where `amount`, which converts nothing by itself: every read
	cast to one type that holds each node's range, `read` taking it beside
	the source. `i64` where that does and no read is one already, which
	clippy calls a cast to itself, and `i128` otherwise. It was `usize`,
	which is a `u32` where a pointer is, and panicked below zero."""
	leaf, stated = _reader(schema, resolved, struct,
	                       lambda name: read(name, "i128"), same, rule, outer_of)
	spans = Spans(leaf, stated)
	spans.of(expr)
	kind = "i64" if INT64[0] <= spans.low and spans.high <= INT64[1] \
		and all(one.within(INT32) or one.within(UINT32) or one.within(
			(INT64[0] + 1, INT64[1] - 1)) for one in spans.leaves) else "i128"
	typed, _ = _reader(schema, resolved, struct,
	                   lambda name: read(name, kind), same, rule, outer_of)

	def spelled(node: ast.Expr) -> str:
		"""A label past `i64` is `UINT64_C(..)` in C and its digits here."""
		held = typed(node)
		return str(held.low) if held.literal else held.text

	if amount:
		return _rust_text(expr, kind, spans, spelled, amount) + " as u64"
	return unwrap_parens(_rust_text(expr, kind, spans, spelled))


def _rust_text(expr: ast.Expr, kind: str, spans: Spans,
		leaf: Callable[[ast.Expr], str], amount: bool = False) -> str:
	"""`expr` in Rust, every leaf of type `kind`: a condition, or the number
	it is where `amount`."""
	def boolean(node: ast.Expr) -> bool:
		return isinstance(node, ast.Binary) \
			and node.op in (*COMPARISONS, *LOGICAL) \
			or isinstance(node, ast.Unary) and node.op == "!"

	def truth(node: ast.Expr) -> str:
		"""A condition, which in Rust a number is not: held to zero, as C
		and Python hold it (26.1339)."""
		return text(node) if boolean(node) else f"({text(node)} != 0)"

	def number(node: ast.Expr, typed_by: str = "") -> str:
		"""A truth used as a number, 1 or 0 as the other three read one:
		`(a > 9) + 1` or `any(...) == 1`, which Rust would not add or
		compare with an integer, so those did not compile (26.1552)."""
		return (f"{kind}::from({unwrap_parens(text(node))})" if boolean(node)
		        else text(node, typed_by))

	def text(node: ast.Expr, typed_by: str = "") -> str:
		if isinstance(node, ast.IntLiteral):
			return f"{node.value}{typed_by}" if typed_by else node.text
		if isinstance(node, ast.CharLiteral):
			return f"{node.code}{typed_by}"
		if isinstance(node, ast.Binary) and node.op in LOGICAL:
			before = truth(node.left)
			if _chained(node):
				before = before[1:-1]
			return f"({before} {node.op} {truth(node.right)})"
		if isinstance(node, ast.Unary) and node.op == "!":
			return f"(!{truth(node.operand)})"
		if isinstance(node, ast.Binary):
			# A shift's left operand is typed by nothing it meets, so a
			# constant there says what it is.
			# Two truths compare as truths; a truth beside a number is one.
			both  = node.op in ("==", "!=") and boolean(node.left) \
				and boolean(node.right)
			side  = text if both else number
			left  = side(node.left, f"_{kind}" if node.op in ("<<", ">>")
			             else typed_by)
			right = side(node.right, "" if node.op in ("<<", ">>")
			             else typed_by)
			plain = f"({left} {node.op} {right})"
			if node.op in ("<<", ">>") and not 0 <= (
					held := spans.of(node.right)).low <= held.high <= 63:
				return (f"(if (0..64).contains(&{right})"
				        f" {{ {plain[1:-1]} }} else {{ 0 }})")
			if node.op in ("/", "%") \
					and (held := spans.of(node.right)).low <= 0 <= held.high:
				return (f"(if {unwrap_parens(right)} == 0 {{ 0 }}"
				        f" else {{ {plain[1:-1]} }})")
			return plain
		if isinstance(node, ast.Unary):
			op = "!" if node.op == "~" else node.op
			return f"({op}{number(node.operand, typed_by)})"
		if isinstance(node, ast.Call) and node.name == "popcount":
			return f"({number(node.args[0], f'_{kind}')}.count_ones() as {kind})"
		if isinstance(node, ast.Call) and node.name == ast.LOOKUP:
			found = rust_spelling(node.name, [
				number(node.args[0], f"_{kind}"),
				*map(str, looked_up(node))])
			return found if kind == "i64" else f"{kind}::from({found})"
		if isinstance(node, ast.Call) and node.name in (
				"min", "max", "align_up"):
			spelled = rust_spelling(node.name, [
				number(arg, typed_by) for arg in node.args])
			return spelled
		return leaf(node)

	return number(expr) if amount else truth(expr)


def _relation_leaf(constraint: "Constraint", locals_for: Mapping[str, str]
		) -> "tuple[Callable[[ast.Expr], Value], Callable[[ast.Expr], Interval | None]]":
	"""What a relation's test reads: a local, held in 64 bits of the sign
	its constraint is bound in, whose range is its field's type's."""
	from situc.relation import paths_in

	kind = "i64" if constraint.signed else "u64"

	def leaf(node: ast.Expr) -> Value:
		path = paths_in(node)[0]
		signed, bits = constraint.types[path]
		return Value(locals_for[path], kind, *span_of(bits, signed), bare=True)

	def stated(node: ast.Expr) -> Interval | None:
		found = paths_in(node)
		if not isinstance(node, (ast.Access, ast.NameRef)) or not found:
			return None
		low, high = constraint.ranges[found[0]]
		return Interval(low, high)

	return leaf, stated


def relation_spans(constraint: "Constraint") -> Spans:
	assert constraint.expr is not None
	spans = Spans(*_relation_leaf(constraint, constraint.locals_for))
	spans.of(constraint.expr)
	return spans


def relation_test(constraint: "Constraint", locals_for: Mapping[str, str],
		cast: Callable[[str, str], str]) -> str:
	"""A relation's test as C or C++, in parentheses."""
	assert constraint.expr is not None
	leaf, stated = _relation_leaf(constraint, locals_for)
	return f"({Exact(leaf, stated, cast).condition(constraint.expr)})"


def rust_relation_test(constraint: "Constraint",
		locals_for: Mapping[str, str]) -> tuple[str, str]:
	"""A relation's test as Rust, in parentheses, and the type its reads
	are bound in: 64 bits of either sign where one holds every node."""
	assert constraint.expr is not None
	spans = relation_spans(constraint)
	fits  = [name for name, held in (("u64", UINT64), ("i64", INT64))
	         if held[0] <= spans.low and spans.high <= held[1]]
	kind  = ("i64" if "i64" in fits and (constraint.signed or "u64" not in fits)
	         else "u64" if "u64" in fits else "i128")
	leaf, _ = _relation_leaf(constraint, locals_for)
	text = _rust_text(constraint.expr, kind, spans, lambda node: leaf(node).text)
	return text if wrapped(text) else f"({text})", kind


def c_cast(kind: str, text: str) -> str:
	"""`text` converted to "i64", "u64" or "u32" in C."""
	return f"({_STANDARD[kind]}){text}"


def cpp_cast(kind: str, text: str) -> str:
	"""As `c_cast` in C++, the text's own parentheses the cast's."""
	return (f"static_cast<std::{_STANDARD[kind]}>"
	        f"({text[1:-1] if wrapped(text) else text})")


_STANDARD = {"i64": "int64_t", "u64": "uint64_t", "u32": "uint32_t"}


def _called(text: str) -> bool:
	"""Whether `text` is one call, which needs no parentheses of its own."""
	at = text.find("(")
	return at > 0 and " " not in text[:at] and wrapped(text[at:])


def _stated_most(stated: Interval | None, held: Value) -> int:
	if stated is None or stated.hi is None:
		return held.high
	return min(held.high, stated.hi)


def _chained(expr: ast.Binary) -> bool:
	"""Whether `expr` is one more term of a chain of `&&` or of `||`, whose
	parentheses say nothing. clang reads 256 deep and no more (26.2083)."""
	return isinstance(expr.left, ast.Binary) and expr.left.op == expr.op


def wrapped(text: str) -> bool:
	"""Whether one pair of parentheses holds all of `text`."""
	if not text.startswith("(") or not text.endswith(")"):
		return False
	depth = 0
	for at, one in enumerate(text):
		depth += (one == "(") - (one == ")")
		if depth == 0:
			return at == len(text) - 1
	return False


def leaf_value(resolved: ResolvedSchema, struct: ResolvedStruct,
		name: str, text: str,
		same: "Mapping[str, object]", rule: "traverse.RunRule | None" = None,
		outer_of: ResolvedStruct | None = None) -> Value:
	"""A leaf of a `when` over `struct`, read as `text`, with its range.

	`same` holds what `run_equalities` lifted. In a rule's body `struct` is
	the element's, and `rule` and `outer_of` say what its `situ_outer<k>`
	locals were read from."""
	placement = traverse.readable_by_name(struct).get(name)
	if placement is None:
		lifted = same.get(name)
		if isinstance(lifted, traverse.RunLength):
			return Value(text, "u64", *UINT32)
		if isinstance(lifted, traverse.RunMatches) \
				or isinstance(lifted, traverse.ArmRead) and lifted.there:
			return Value(text, None, 0, 1)
		if isinstance(lifted, traverse.ArmRead):
			placement = lifted.found.member
		if isinstance(lifted, traverse.RunEquality):
			return Value(text, "int", 0, 1)
		if isinstance(lifted, traverse.RunRule) and lifted.kind == "sum":
			return Value(text, "u64", 0, INT64[1])
		if name == "remaining" or isinstance(lifted, traverse.RunRule):
			return Value(text, "u32", *UINT32)
		elif rule is not None and name.startswith(traverse.THERE):
			return Value(text, None, 0, 1)
		elif rule is not None and name.startswith(traverse.INNER):
			placement = rule.inner[int(name[len(traverse.INNER):])].member
		elif rule is not None and name.startswith(traverse.PRIOR):
			placement = rule.prior[int(name[len(traverse.PRIOR):])]
		elif rule is not None and outer_of is not None \
				and name.startswith(traverse.OUTER):
			read = rule.outer[int(name[len(traverse.OUTER):])]
			at = traverse.positional(read, outer_of, resolved.structs)
			if at is not None:
				placement = at.member
			else:
				assert isinstance(read, ast.Access)
				# The whole path: `gif.screen.width` is a scalar of a
				# nested struct, read before the walk as `gif.width` would
				# be (26.1577).
				from situc.invariant import paths_in
				placement = next((one for one in outer_of.layout.placements
				                  if one.path == paths_in(read)[0]), None)
				# Or a value the struct names (26.2027).
				value = resolved.lets.get(paths_in(read)[0])
				if placement is None and value is not None:
					placement = value.placement
	if placement is not None and placement.varint is not None:
		signed = placement.varint_signed
		return Value(text, None, *(INT64 if signed else UINT64))
	if placement is not None and placement.scalar is not None:
		scalar = placement.scalar
		span = span_of(scalar.bits, scalar.signed)
		env  = resolved.layout.env
		if placement.type_name in env.byte_enums:
			return Value(text, None, *span_of(max(placement.size_bits, 8),
			                                  False))
		# What a digit string, an enum or a nested read is in C differs by
		# the helper that reads it, so only its range is said.
		if placement.radix is not None or "." in name \
				or placement.type_name in env.enums:
			return Value(text, None, *span)
		return Value(text, kind_of(scalar.bits, scalar.signed), *span,
		             bare=True)
	# `size`, `sum` and `offset` of something in the frame. A size that is
	# a constant is one.
	constant = re.fullmatch(r"\(*(\d+)u?\)*", text)
	if constant is not None:
		return literal(int(constant.group(1)))
	return Value(text, None, *UINT32)
