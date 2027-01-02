"""Ways of writing a schema fact that no target language decides.

One function so far, and the reason it is here rather than in a backend: how a
delimiter reads is a property of the delimiter. Three headers describing one
schema should spell CRLF the same way, and the second backend to need this
copied it before this module existed.
"""

from __future__ import annotations

import functools
import re
from collections.abc import Callable, Iterable, Mapping
from dataclasses import replace
from typing import TypeVar

from situc import ast


def render_delimiter(delim: bytes) -> str:
	"""A delimiter as a reader of the generated code would write it.

	`"\\r\\n"` rather than `{0x0D, 0x0A}`: the comment is there to be checked
	against the specification somebody is implementing, and that specification
	says CRLF.
	"""
	named = {0x0D: "\\r", 0x0A: "\\n", 0x09: "\\t", 0x00: "\\0"}
	shown = "".join(named.get(byte, chr(byte) if 0x20 <= byte < 0x7F
	                          else f"\\x{byte:02x}")
	                for byte in delim)
	return f'`"{shown}"`'


def over_fields(names: list[str], source: str,
		getter: Callable[[str], str]) -> str:
	"""A schema expression rewritten so each field name is a read of it.

	`(hdr_ext_len + 1) * 8 - 2` becomes the same arithmetic over whatever the
	backend calls reading `hdr_ext_len`. The expression's shape is the
	schema's and identical in every target; only the read differs, which is
	the same split `situc.invariant` makes for the same reason.

	**Longest name first**, or `len` rewrites the `len` inside `hdr_ext_len`
	and the result names a getter that does not exist. That is not
	hypothetical: those two fields sit side by side in an IPv6 extension
	header, which is the schema this was written for.

	**One pass, not one per name.** Sequential substitution can rewrite what
	an earlier substitution wrote: every backend's getter mentions the view it
	reads through, so a schema with a field called `view` or `self` would have
	had that word replaced inside the reads already emitted. Nothing in the
	tree is named either, which is exactly the kind of latent collision
	invariant 29 is about -- generated code shares a namespace with names the
	schema chose. A single alternation cannot match its own output.
	"""
	source = guard_divisions(source)
	rewritten = source
	# Only the names it may hold: a pattern of every name a large struct has
	# took longer to compile than the rest of the function to run.
	held = tuple(name for name in names if name in source)
	if held:
		rewritten = _any_of(held).sub(
			lambda hit: getter(hit.group(0)), source)

	# And nothing left over. This substitutes what it is given and passed the
	# rest through, so a name the caller did not list reached the target
	# verbatim: Lua saw a global (invariant 60, fixed there), and C saw `if
	# (which != 17u)` with no `which` in scope -- a discriminant behind a
	# delimited member, which `readable_names` used to leave out. A rewriter
	# that cannot rewrite a name has not got an answer, and saying so is the
	# difference between a caller that declines the member and generated code
	# that does not build.
	leftover = _unrewritten(source, names)
	if leftover is not None:
		raise UnknownName(leftover)
	return rewritten


@functools.lru_cache(maxsize=256)
def _any_of(names: tuple[str, ...]) -> re.Pattern[str]:
	"""The names as whole words, the longest first. Kept, because the same few
	are asked for by every accessor behind one expression."""
	pattern = "|".join(re.escape(name)
	                   for name in sorted(names, key=len, reverse=True))
	return re.compile(rf"\b(?:{pattern})\b")


class UnknownName(KeyError):
	"""An expression names something the caller cannot read."""


def _unrewritten(source: str, names: list[str]) -> str | None:
	"""The first identifier in `source` that is neither a name nor a builtin.

	Dotted paths count as one name, so `hdr.n` is looked for whole rather
	than as `hdr` and `n` -- which is what the caller lists.
	"""
	known = set(names) | set(CALL_ARITY)
	# Not inside a number: `0x11` contains `x11`, and a hex literal is the
	# commonest thing in a `while` condition. The lookbehind is what keeps
	# this reading identifiers rather than substrings.
	for hit in re.finditer(
			r"(?<![A-Za-z0-9_.])(?<!::)[A-Za-z_][A-Za-z0-9_]*"
			r"(?:::[A-Za-z_][A-Za-z0-9_]*)?"   # a namespace's (26.1558)
			r"(?:\.[A-Za-z_][A-Za-z0-9_]*)*", source):
		name = hit.group(0)
		if name in known:
			continue
		# A dotted name whose head is known is a read of that name's field,
		# which the caller listed under the whole path or not at all.
		if any(name == one or name.startswith(f"{one}.") for one in known):
			continue
		return name
	return None


def translate_operators(source: str, *, conj: str, disj: str,
		ne: str, neg: str, div: str = "/") -> str:
	"""A schema condition in a target that does not spell C's operators.

	The schema's operators are C's, which is a choice the language made once
	and C, C++ and Rust are all happy with. Python spells three of them in
	words and Lua spells four, so both needed this -- and both needed it in
	the same order, which is the reason it is one function.

	**`!=` before `!`.** Rewriting negation first eats the `!` of an
	inequality and leaves `not =`, which is not an expression in either
	language. It is one line either way and the wrong line reads fine.

	**`div` is the same shape and was not handled.** `/` is integer division
	in C, C++ and Rust and float division in Python and Lua, so `body[n / 2]`
	generated a Python slice bound of `2.5` -- `TypeError: slice indices must
	be integers` -- and an offset that stayed a float from there on. The
	docstring above this one had named that hazard as an analogy for the `||`
	it did fix, which is as close as a comment gets to being a bug report.
	Both spell floor division `//`, and floor and truncation agree wherever
	both operands are non-negative: every size is, since a size whose lower
	bound the solver cannot derive is refused (section 8.5). A signed operand
	inside a *condition* is where the two still part.
	"""
	source = source.replace("!=", "\x00")		# park it out of reach of `!`
	source = re.sub(r"!", neg, source)
	source = source.replace("\x00", ne)
	source = source.replace("&&", conj).replace("||", disj)
	if div != "/":
		source = re.sub(r"(?<![/*])/(?![/*])", div, source)
	return re.sub(r"\s+", " ", source).strip()


def with_sums(source: str, sum_of: Callable[[str], str | None],
		size_of: Callable[[str], str | None] | None = None
		) -> tuple[str, dict[str, str]]:
	"""`source` with each `sum(run)` and `size(member)` lifted out, and what
	stands for each.

	A name in an expression is a field's read, and a run has none, and neither
	call is a field. So each comes out first and goes back as an `extra`, or
	the rendering would reach for a getter that does not exist (26.896, 26.897).
	"""
	found: dict[str, str] = {}

	def lift(render: Callable[[str], str | None]) -> Callable[[re.Match[str]], str]:
		def one(match: re.Match[str]) -> str:
			held = render(match.group(1))
			if held is None:
				raise UnknownName(match.group(0))
			token = f"situ_call_{len(found)}"
			found[token] = held
			return token
		return one

	text = re.sub(r"\bsum\(\s*(\w+)\s*\)", lift(sum_of), source)
	if size_of is not None:
		# A struct's name may be qualified, `size(tls::psk_hint)` (26.1558).
		text = re.sub(r"\bsize\(\s*(\w+(?:::\w+)?(?:\.\w+)*)\s*\)",
		              lift(size_of), text)
	return text, found


_Read = TypeVar("_Read")


def with_elements(source: str, read: Callable[[str, str], _Read]
		) -> tuple[str, dict[str, _Read]]:
	"""`source` with each `run[index].path` lifted out, as `with_sums` lifts
	a call, and what stands for each (26.1895).

	`read` is handed the element as written and its index, which is an
	expression of its own and may hold another.
	"""
	found: dict[str, _Read] = {}
	pieces: list[str] = []
	at = 0
	while True:
		opened = _INDEXED.search(source, at)
		if opened is None:
			pieces.append(source[at:])
			return "".join(pieces), found
		index, end = _arguments(source, opened.end())
		if index is None or end is None:
			raise UnknownName(opened.group(0))
		path = _BELOW.match(source, end)
		assert path is not None		# it may be empty
		token = f"{ELEMENT_TOKEN}{len(found)}"
		found[token] = read(source[opened.start():path.end()], index[0])
		pieces += [source[at:opened.start()], token]
		at = path.end()


#: What stands for an element's own index in a rendered argument until the
#: walk that knows it says so (26.1897): a name no target has, so an argument
#: that kept it does not compile, where one that read 0 would hand every
#: element the first one's value.
EACH_TOKEN = "situ_each_index"


def with_index(source: str, extra: dict[str, str] | None,
		said: str = EACH_TOKEN) -> tuple[str, dict[str, str] | None]:
	"""`index()` as `EACH_TOKEN`, a name the `extra` handed back holds, as
	`said`."""
	if "index()" not in source:
		return source, extra
	return (source.replace("index()", EACH_TOKEN),
	        {**(extra or {}), EACH_TOKEN: said})


def elements_named(source: str) -> list[tuple[str, str]]:
	"""Each element an expression reads, as its run and the path in it, those
	an index reads among them."""
	found: list[tuple[str, str]] = []

	def read(text: str, index: str) -> str:
		run, _, rest = text.partition("[")
		found.append((run, rest[rest.index(index) + len(index):]
		              .lstrip(" )]").lstrip(".")))
		with_elements(index, read)
		return ""

	with_elements(source, read)
	return found


_INDEXED = re.compile(r"(?<![\w.])[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*\[")
_BELOW   = re.compile(r"(?:\.[A-Za-z_]\w*)*")

#: What stands for an element lifted out: a read held as a leaf, unlike a
#: `sum`, so a mask of one reads it whole (26.1652).
ELEMENT_TOKEN = "situ_element_"


def filled(text: str, signs: "dict[str, tuple[str, bool]]") -> str:
	"""An expression as a target writes it, with each element it reads in
	place of its token: last, since what a spelling does to an expression's
	leaves is not to be done to those of an element's index."""
	return re.sub(rf"\b{ELEMENT_TOKEN}[0-9]+\b",
	              lambda hit: signs[hit.group(0)][0]
	              if hit.group(0) in signs else hit.group(0), text) \
		if signs else text


def sheltered(read: Callable[[str], str], leaves: tuple[str, ...],
		signs: "dict[str, tuple[str, bool]]") -> Callable[[str], str]:
	"""`read`, with a token `filled` puts back for what a read is written of.

	Spelling an expression rewrites its leaves and its builtin calls, and
	it is textual. A read of a number behind another struct's variable part
	holds the arithmetic that finds it, whose own sizes were rewritten with
	the leaves of the expression around it, and whose `min(a, b)` was taken
	for one of the schema's (26.1949)."""
	def shelter(text: str) -> str:
		bare = unwrap_parens(text)
		if bare != text:
			return f"({shelter(bare)})"
		if not any(leaf in text for leaf in leaves) \
				and _A_CALL.search(text) is None:
			return text
		token = f"{ELEMENT_TOKEN}{len(signs)}"
		signs[token] = (text, False)
		return token

	def one(name: str) -> str:
		text = read(name)
		for leaf in leaves:
			if text.startswith(leaf) \
					and _arguments(text, len(leaf))[1] == len(text):
				return f"{leaf}{shelter(text[len(leaf):-1])})"
		return shelter(text)

	return one


def element_value(load: str, shift: int, bits: int, signed: bool,
		width: int, literal: str = "{}", cast: str = "{}") -> str:
	"""What an element holds, from the unsigned 64 bits a runtime's helper
	loaded: a bit field shifted and masked, and a signed one's sign spread.
	`literal` spells an unsigned constant, `cast` a conversion to the signed
	type of 64 bits."""
	value = f"({load} >> {shift})" if shift else load
	if bits != width * 8:
		value = f"({value} & {literal.format(hex((1 << bits) - 1))})"
	if not signed:
		return value
	if bits == 64 and cast != "{}":
		return cast.format(value)
	top = 1 << (bits - 1)
	return (f"({cast.format(f'({value} ^ {literal.format(hex(top))})')}"
	        f" - {top})")


#: How many arguments each value builtin takes. `situc.expr` is authoritative
#: about which exist; this is what a backend has to be able to spell.
CALL_ARITY = {"min": 2, "max": 2, "align_up": 2, "popcount": 1,
              ast.LOOKUP: 2,		# the index, and then the table (26.2038)
              "situ_div0": 2, "situ_mod0": 2, "situ_shl0": 2, "situ_shr0": 2,
              "situ_bits": 1, "situ_low": 1, "situ_number": 1,
              "situ_add": 2, "situ_sub": 2, "situ_mul": 2, "situ_exact": 1,
              "situ_whole": 1, "situ_upto": 2, "situ_held": 2}

_A_CALL = re.compile(rf"(?<![.>:\w])(?:{'|'.join(CALL_ARITY)})\s*\(")

#: What a bitwise subexpression may hold and still be read whole: its reads,
#: constants, and the operators that cannot pass the widest of them (26.1652).
_BITWISE = ("&", "|", "^", ">>")


@functools.cache
def parsed(source: str) -> ast.Expr:
	"""An expression a layout carries as source, as the tree it was."""
	from situc.diagnostics import Source
	from situc.parser import Parser
	return Parser(Source("<expression>", source)).parse_expr()


def grouped(source: str, text: str) -> str:
	"""What `source` was rendered as, whole beside an `==`: in C that binds
	tighter than `|`, `&` and `&&` (26.1882). A path stands as it is."""
	if re.fullmatch(r"[\w.]+", source):
		return text
	depth = 0
	for at, one in enumerate(text):
		depth += (one == "(") - (one == ")")
		if depth == 0 and at < len(text) - 1:
			return f"({text})"
	return text


#: The operators whose answer is yes or no.
TRUTH = ("==", "!=", "<", "<=", ">", ">=", "&&", "||")


def is_truth(expr: ast.Expr) -> bool:
	"""Whether `expr` is a comparison or joins some: 1 or 0 as a number, and
	in Rust a `bool` (26.1882)."""
	return isinstance(expr, ast.Binary) and expr.op in TRUTH \
		or isinstance(expr, ast.Unary) and expr.op == "!"


def counts_a_truth(node: ast.Expr) -> bool:
	"""Whether a comparison, `&&`, `||` or `!` in `node` is an operand of
	arithmetic or of a comparison, where it means 1 or 0 and Lua's text, or
	Rust's, would hand on its boolean."""
	children: list[ast.Expr] = []
	if isinstance(node, ast.Binary):
		children = [node.left, node.right]
		if node.op not in ("&&", "||") and any(map(is_truth, children)):
			return True
	elif isinstance(node, ast.Unary):
		children = [node.operand]
		if node.op != "!" and is_truth(node.operand):
			return True
	elif isinstance(node, ast.Call) and node.name in (
			"min", "max", ast.LOOKUP):
		children = list(node.args)
		if any(map(is_truth, children)):
			return True
	return any(map(counts_a_truth, children))


def joins_and_in_or(node: ast.Expr) -> bool:
	"""Whether `node` writes `a || b && c`, in all of it or a part."""
	if isinstance(node, ast.Binary):
		sides = (node.left, node.right)
		return node.op == "||" and any(
			isinstance(side, ast.Binary) and side.op == "&&"
			for side in sides) or any(map(joins_and_in_or, sides))
	if isinstance(node, ast.Unary):
		return joins_and_in_or(node.operand)
	return isinstance(node, ast.Call) \
		and any(map(joins_and_in_or, node.args))


def compared(expr: ast.Expr, asked: bool = False) -> ast.Expr:
	"""`expr` with each number asked as a truth -- what `&&`, `||` and `!`
	take, and with `asked` the whole of it -- compared with zero.

	For Lua, where 0 is true: `s.flags & 1 && s.n == 2` held whenever `n`
	was 2 (26.1909). `expr` itself where nothing in it is such a number."""
	joins = isinstance(expr, ast.Binary) and expr.op in ("&&", "||")
	if isinstance(expr, ast.Binary):
		left  = compared(expr.left, joins)
		right = compared(expr.right, joins)
		if left is not expr.left or right is not expr.right:
			expr = replace(expr, left=left, right=right)
	elif isinstance(expr, ast.Unary):
		operand = compared(expr.operand, expr.op == "!")
		if operand is not expr.operand:
			expr = replace(expr, operand=operand)
	elif isinstance(expr, ast.Call) and expr.name in ("min", "max"):
		args = tuple(compared(arg) for arg in expr.args)
		if any(one is not arg for one, arg in zip(args, expr.args)):
			expr = replace(expr, args=args)
	if asked and not is_truth(expr):
		return ast.Binary(expr.span, "!=", expr,
		                  ast.IntLiteral(expr.span, 0, "0"))
	return expr


def asked_as_truths(source: str) -> str:
	"""`compared` of an expression's source: `flag && kind < 2` with the flag
	compared with zero, since Rust's `&&` takes no number and Python's gives
	one back (26.2059). The source itself where nothing in it is one."""
	if "&&" not in source and "||" not in source and "!" not in source:
		return source
	from situc.unparse import expr_to_source

	said = parsed(source)
	told = compared(said)
	return source if told is said else expr_to_source(told, explicit=True)


def truths_joined(source: str) -> str:
	"""`(a == 0) & (b == 2)` as `&&`, and `|` as `||`, which is what
	`ast.let_plain` writes for a named value's: the same 1 or 0, and no
	`&` between two C++ `bool`s, or two comparisons of C, which clang warns
	of (26.2065, 26.2077)."""
	if not re.search(r"(?<!&)&(?!&)|(?<!\|)\|(?!\|)", source):
		return source
	from situc.unparse import expr_to_source

	def walk(node: ast.Expr) -> ast.Expr:
		if isinstance(node, ast.Binary):
			left, right = walk(node.left), walk(node.right)
			if node.op in ("&", "|") and is_truth(left) and is_truth(right):
				return ast.Binary(node.span, node.op * 2, left, right)
			return node if left is node.left and right is node.right \
				else replace(node, left=left, right=right)
		if isinstance(node, ast.Unary):
			operand = walk(node.operand)
			return node if operand is node.operand \
				else replace(node, operand=operand)
		if isinstance(node, ast.Call):
			args = tuple(walk(arg) for arg in node.args)
			return node if all(a is b for a, b in zip(args, node.args)) \
				else replace(node, args=args)
		return node

	said = parsed(source)
	told = walk(said)
	return source if told is said else expr_to_source(told, explicit=True)


def low_bits(node: ast.Expr,
		number: Callable[[ast.Expr], int | None]) -> tuple[ast.Expr, int] | None:
	"""What a mask, or a remainder by a power of two, keeps the low bits of,
	and the mask (26.1996); None where `node` is neither, or where what it
	keeps is not a sum, a difference, a product or `~` of reads.

	The low bits of those are their operands' low bits, however far the
	whole goes: worked out modulo 2^64 they are exact, where a sum of reads
	held to `LEAF_MAX` first has others."""
	def linear(one: ast.Expr) -> bool:
		if isinstance(one, ast.Binary):
			if one.op in ("<<", ">>"):
				by = number(one.right)
				return by is not None and 0 <= by <= 32 and linear(one.left)
			return one.op in ("+", "-", "*", "&", "|", "^") \
				and linear(one.left) and linear(one.right)
		if isinstance(one, ast.Unary):
			return one.op in ("-", "~") and linear(one.operand) \
				and number(one.operand) is None
		if isinstance(one, ast.NameRef):
			return not one.name.startswith("situ_") \
				or one.name.startswith(ELEMENT_TOKEN)
		return isinstance(one, (ast.Access, ast.IntLiteral)) \
			or isinstance(one, ast.Call) and one.name == ast.ELEMENT

	if not isinstance(node, ast.Binary) or node.op not in ("&", "%"):
		return None
	sides = [(node.left, number(node.right))]
	if node.op == "&":
		sides.append((node.right, number(node.left)))
	for kept, mask in sides:
		if mask is None:
			continue
		if node.op == "%":
			if mask <= 0 or mask & (mask - 1):
				continue
			mask -= 1
		if 0 <= mask <= 0x7FFFFFFF and linear(kept) and number(kept) is None:
			return kept, mask
	return None


def read_whole(node: ast.Expr, constants: Mapping[str, int]) -> bool:
	"""Whether a size reads the members of this subexpression whole and holds
	what it comes to, rather than holding each: `guard_divisions`' rule, asked
	of the expression as it was written, `constants` by the names it has for
	them (26.1652, 26.1875, 26.1913), and `low_bits`' (26.1996)."""
	def number(one: ast.Expr) -> int | None:
		if isinstance(one, ast.IntLiteral):
			return one.value
		return constants.get(one.name) if isinstance(one, ast.NameRef) else None

	def whole(one: ast.Expr) -> bool:
		if isinstance(one, ast.Binary):
			if one.op in ("/", "%"):
				return (number(one.right) or 0) > 0 and whole(one.left)
			return one.op in _BITWISE and whole(one.left) and whole(one.right)
		return isinstance(one, (ast.NameRef, ast.Access, ast.IntLiteral)) \
			or isinstance(one, ast.Call) and one.name == ast.ELEMENT

	def reads(one: ast.Expr) -> bool:
		return reads(one.left) or reads(one.right) \
			if isinstance(one, ast.Binary) \
			else number(one) is None
	return isinstance(node, ast.Binary) and whole(node) and reads(node) \
		or low_bits(node, number) is not None


def constants_written(source: str, constants: Mapping[str, int]) -> str:
	"""`source` with each constant it names beside a division, a shift or a
	mask written as its number, which is how `guard_divisions` knows one from
	a member (26.1918).

	`w % FIVE` was a remainder by a member: `w` was held to `LEAF_MAX` before
	it was divided, where `w % 5` divides what `w` is, so 0x8B8E7A4E left 2
	and not 1. An expression with no such operator is returned as it came."""
	if not any(op in source for op in ("/", "%", "<<", ">>", "&", "|", "^")):
		return source
	held = tuple(name for name in constants if name in source)
	if not held:
		return source
	return re.sub(rf"(?<![\w.:])(?:{_any_of(held).pattern})(?![\w.:])",
	              lambda hit: str(constants[hit.group(0)])
	              if constants[hit.group(0)] >= 0
	              else f"({constants[hit.group(0)]})", source)


def guard_divisions(source: str) -> str:
	"""Each `/` and `%` whose divisor is not a constant as a call that is 0
	where the divisor is, as the walkers' programs divide (26.1581).

	The solver admits such a divisor only where a constraint rules zero out
	-- ext4's `blocks_per_group [min = 8]` -- and a constraint holds only of
	a validated message, so an accessor asked before `validate` divided by
	zero: SIGFPE in C and C++, a panic in Rust, `ZeroDivisionError` out of
	Python. A bound derived from constraints is a claim about valid messages
	(26.693). An expression with no such divisor is returned as it came, so
	its generated code does not move.

	And each shift by what is not a constant, as the walkers' programs
	shift: 0 where the amount is 64 or more or below zero (26.1642). The solver admits such an amount where a `[max]` keeps it
	below 64, and that too holds only of a validated message: ext4's table
	sits at `(first_data_block + 1) * (1024 << log_block_size)`, which an
	accessor computes before `validate`. Past the bound C and C++ shifted
	out of range, which is undefined, Rust masked the amount, and Python
	built the number whole -- a quarter of a gigabyte for one call at
	2^32 - 1 -- and refused where the other three placed the table."""
	if not any(op in source for op in ("/", "%", "<<", ">>", "&", "|", "^")):
		return source
	from situc import ast
	from situc.diagnostics import Source
	from situc.parser import Parser
	from situc.unparse import expr_to_source
	try:
		expr = Parser(Source("<expression>", source)).parse_expr()
	except Exception:
		return source

	moved = False

	def walk(node: ast.Expr) -> ast.Expr:
		nonlocal moved
		if isinstance(node, ast.Binary):
			left, right = walk(node.left), walk(node.right)
			if node.op in ("/", "%") and not isinstance(right, ast.IntLiteral):
				moved = True
				return ast.Call(node.span,
				                "situ_div0" if node.op == "/" else "situ_mod0",
				                (left, right))
			if node.op in ("<<", ">>") and not isinstance(right, ast.IntLiteral):
				moved = True
				return ast.Call(node.span,
				                "situ_shl0" if node.op == "<<" else "situ_shr0",
				                (left, right))
			return ast.Binary(node.span, node.op, left, right)
		if isinstance(node, ast.Unary):
			return ast.Unary(node.span, node.op, walk(node.operand))
		if isinstance(node, ast.Call):
			return ast.Call(node.span, node.name,
			                tuple(walk(arg) for arg in node.args))
		return node

	def whole(node: ast.Expr) -> bool:
		"""Whether this is a bitwise subexpression of reads and constants, or
		a quotient or remainder of one by a constant (26.1875)."""
		if isinstance(node, ast.Binary):
			if node.op in ("/", "%"):
				return isinstance(node.right, ast.IntLiteral) \
					and node.right.value > 0 and whole(node.left)
			return node.op in _BITWISE and whole(node.left) \
				and whole(node.right)
		if isinstance(node, ast.Call):
			return node.name == "situ_shr0" and all(map(whole, node.args))
		# Not a name standing for a call lifted out ahead of this: a
		# `sum(...)` is a value of its own, not a read held as a leaf, and
		# cpio's `sum(data) & 0xFFFFFFFF` was a checksum held to `LEAF_MAX`.
		if isinstance(node, ast.NameRef):
			return not node.name.startswith("situ_") \
				or node.name.startswith(ELEMENT_TOKEN)
		return isinstance(node, (ast.Access, ast.IntLiteral))

	def reads(node: ast.Expr) -> bool:
		if isinstance(node, ast.Binary):
			return reads(node.left) or reads(node.right)
		if isinstance(node, ast.Call):
			return any(map(reads, node.args))
		return isinstance(node, (ast.NameRef, ast.Access))

	calls = {"+": "situ_add", "-": "situ_sub", "*": "situ_mul"}

	def wrapping(node: ast.Expr) -> ast.Expr:
		"""What a mask keeps the low bits of, each operator that may pass 64
		bits as the call each target spells modulo 2^64."""
		if isinstance(node, ast.Binary):
			left, right = wrapping(node.left), wrapping(node.right)
			return ast.Call(node.span, calls[node.op], (left, right)) \
				if node.op in calls \
				else ast.Binary(node.span, node.op, left, right)
		if isinstance(node, ast.Unary):
			inner = wrapping(node.operand)
			return ast.Unary(node.span, "~", inner) if node.op == "~" else \
				ast.Call(node.span, "situ_sub", (
					ast.IntLiteral(node.span, 0, "0"), inner))
		return node

	# And each bitwise subexpression over reads, as one leaf (26.1652). A
	# leaf is held to `LEAF_MAX` so that a sum or a product of them cannot
	# overflow, and a bound past it is past every message -- which is true
	# of what only grows. A mask, a shift right or an `|` of the held value
	# is another number, as a remainder or a quotient is: ext4's descriptor size reads bit 7 of
	# `feature_incompat`, and at 0x80000000 the held 0x7FFFFFFF has bit 7
	# set, so C, C++ and Rust measured 64-byte descriptors where Python and
	# the walker measure 32. Read whole and held once, these cannot pass the
	# widest read in them, so nothing overflows.
	def apart(node: ast.Expr) -> ast.Expr:
		"""Each such subexpression as a number worked out unsigned and not
		held, where the reads about it are not (26.2020)."""
		if whole(node) and reads(node) \
				and not isinstance(node, (ast.NameRef, ast.Access)):
			return ast.Call(node.span, "situ_number", (node,))
		if isinstance(node, ast.Binary):
			return ast.Binary(node.span, node.op, apart(node.left),
			                  apart(node.right))
		if isinstance(node, ast.Unary):
			return ast.Unary(node.span, node.op, apart(node.operand))
		if isinstance(node, ast.Call):
			return ast.Call(node.span, node.name,
			                tuple(apart(arg) for arg in node.args))
		return node

	def lift(node: ast.Expr) -> ast.Expr:
		nonlocal moved
		# Every read in it is whole already (`exact.sized`).
		if isinstance(node, ast.Call) and node.name == "situ_exact":
			moved = True
			return node
		if isinstance(node, ast.Call) and node.name == "situ_whole":
			moved = True
			return ast.Call(node.span, "situ_exact", (apart(node.args[0]),))
		if isinstance(node, ast.Call) and node.name == "situ_upto":
			moved = True
			return ast.Call(node.span, node.name, (lift(node.args[0]),
			                                       node.args[1]))
		if whole(node) and reads(node) \
				and not isinstance(node, (ast.NameRef, ast.Access)):
			moved = True
			return ast.Call(node.span, "situ_bits", (node,))
		low = low_bits(node, lambda one: one.value
		               if isinstance(one, ast.IntLiteral) else None)
		if low is not None:
			moved = True
			kept, mask = low
			return ast.Call(node.span, "situ_low", (ast.Binary(
				node.span, "&", wrapping(kept),
				ast.IntLiteral(node.span, mask, str(mask))),))
		if isinstance(node, ast.Binary):
			return ast.Binary(node.span, node.op, lift(node.left),
			                  lift(node.right))
		if isinstance(node, ast.Unary):
			return ast.Unary(node.span, node.op, lift(node.operand))
		if isinstance(node, ast.Call):
			return ast.Call(node.span, node.name,
			                tuple(lift(arg) for arg in node.args))
		return node

	# Every operator parenthesised, as the layout's own source is: the call
	# stands where an operand stood, and Python's and Rust's tables are not
	# situ's (`expr_to_source`). A division alone was written bare, and
	# `((a / n > b) < a) + 1` chained in Python (26.2049).
	guarded = lift(walk(expr))
	return expr_to_source(guarded, explicit=True) if moved else source


def _grouped(text: str) -> str:
	"""`text` in one pair of parentheses, which it may have already."""
	return text if unwrap_parens(text) != text else f"({text})"


def wide_shifts(text: str, spelled: str, cast: str) -> str:
	"""`text` with each integer literal a shift takes as its LEFT operand
	spelled 64 bits wide, `spelled` naming how, and each field read so
	through `cast` (26.1490).

	C and C++ type a shift by its promoted left operand, so `1 << e` is an
	`int` whatever `e` is: past 31 it is undefined, while the range check
	admits any amount below 64 -- `[max = 40]` -- and Rust and Python shift
	in 64 bits. `u8 d[(1 << e) - 1]` at `e = 33` was a message C and C++
	accepted and the other two refused."""
	text = re.sub(r"(?<![\w.])(\d+)(?= << )",
	              lambda held: spelled.format(held.group(1)), text)
	# And a field read by its getter, through `cast`, which a `when` reads plainly where a
	# layout expression's leaf is already 64 bits: `s.a << s.d` over a
	# `u8 a` was an `int` too. A getter's arguments hold no parentheses.
	return re.sub(r"(?<![\w.>])((?:situ_\w+_get|(?:this->|element\.|arm\.)"
	              r"\w+)\([^()]*\))(?= << )",
	              lambda held: cast.format(held.group(1)), text)


def expand_calls(source: str, spell: Callable[[str, list[str]], str]) -> str:
	"""Rewrite each builtin call in a rendered expression as the target
	spells it.

	The expression reaches a backend as source text, and every backend passed
	it through unchanged -- so `align_up(nla_len, 4)` arrived in C, C++,
	Python and Rust as a call to a function that exists in none of them, and
	the generated code did not compile. It had never been noticed because no
	schema in the repository used a builtin in a size, which is a fact about
	which schemas got written rather than a fact about the language.

	`spell` is the backend's, because this is the one part of an expression
	that genuinely differs: C has a conditional operator and Python has
	`min`. What the *arithmetic* is stays here, so four targets cannot round
	an alignment three ways.

	Called after the field names have been rewritten, so the arguments are
	already reads. They can therefore contain parentheses and, where a
	builtin nests, commas -- both of which is why this counts depth rather
	than reaching for a regex.
	"""
	for name in sorted(CALL_ARITY, key=len, reverse=True):
		source = _expand_one(source, name, spell)
	return source


def _expand_one(source: str, name: str,
		spell: Callable[[str, list[str]], str]) -> str:
	"""One pass, left to right, never re-reading what it has written.

	Rescanning from the start was an infinite loop the moment a target spells
	a builtin with the builtin's own name: Python's `min` *is* `min`, so the
	expansion found its own output and expanded it again. `situc build` hung
	rather than emitting anything wrong, which is the good failure -- and it
	took a schema that actually calls one to find it (invariant 15).

	Arguments are expanded before the call around them, so a nested builtin
	still gets its own spelling.
	"""
	# NOT `\b`, and the difference is a crash. `over_fields` runs first and
	# rewrites a field named `min` into the target's getter -- `this->min()`
	# in C++, `self.min()` in Rust -- at which point `min(` is in the text
	# and a word boundary sits right before it, so this read the GETTER as
	# the two-argument builtin and handed one argument to `c_spelling`,
	# which unpacks two: `ValueError: not enough values to unpack`, an
	# uncaught traceback rather than a diagnostic. C and Python never met it
	# because their reads are `situ_s_min_get(view)` and `self.min`, neither
	# of which spells `min(`. So a builtin call is a name reached by
	# NOTHING -- not a member access, not a qualified name, not a longer
	# identifier (26.696).
	pattern = re.compile(rf"(?<![.>:\w]){re.escape(name)}\s*\(")
	pieces: list[str] = []
	cursor = 0

	while True:
		found = pattern.search(source, cursor)
		if found is None:
			pieces.append(source[cursor:])
			return "".join(pieces)

		args, end = _arguments(source, found.end())
		if args is None or end is None:
			pieces.append(source[cursor:])
			return "".join(pieces)	# unbalanced: leave it for the target

		pieces.append(source[cursor:found.start()])
		pieces.append(spell(name, [expand_calls(arg, spell) for arg in args]))
		cursor = end


def _rounded(value: str, unit: str, one: str, div: str) -> str:
	"""`align_up`, as arithmetic. One definition, four targets.

	The same rounding `situc.expr` folds a constant with, which is the reason
	it is written once: a generated `align_up` that rounds differently from
	the one the solver folded would make a schema mean two things depending on
	whether the alignment was a literal.
	"""
	return f"((({value}) + ({unit}) - {one}) {div} ({unit}) * ({unit}))"


#: What holds a read to `LEAF_MAX` in each target, and what reads it whole.
_LEAF_READS = (("::situ::rt::leaf_u(", "static_cast<std::int64_t>("),
               ("situ_rt::leaf_u(", "situ_rt::bits_u("),
               ("situ_leaf_u64(", "(int64_t)("),
               ("leaf(", "int("))


def _all_bits(text: str) -> str:
	"""A size expression's reads, unsaturated, for `popcount` (26.899).

	A leaf is held to 2^31 - 1 so that four targets add up alike, and a bitmap
	is not a length: bit 31 of a `u32` saturated away reads as thirty-one set
	bits. No sum follows this, since the count is what comes out.
	"""
	for leaf, whole in _LEAF_READS:
		text = re.sub(rf"(?<![\w:]){re.escape(leaf)}", whole, text)
	return text


def _held_whole(text: str, leaf: str, signed: str, whole: str,
		held: str, cast: str, below: tuple[str, str]) -> str:
	"""`situ_bits`: a bitwise subexpression's unsigned reads whole and the
	result held as one leaf (26.1652), where its reads were held at all.

	Unsigned throughout, `cast` being what a shift in it was made signed by:
	a `u64` past 2^63 read signed was below zero, and so was its remainder
	or its shift right (26.1875).

	Signed where a signed read is among them, BELOW being how each target
	reads the unsigned ones then and how it reads a signed one whole: held
	first, an `i64` past 2^31 masked with 7 was 7 whatever it was (26.1982)."""
	if signed in text:
		inner = re.sub(rf"(?<![\w:]){re.escape(leaf)}", below[0], text)
		inner = re.sub(rf"(?<![\w:]){re.escape(signed)}", below[1], inner)
		return f"{signed}{inner})"
	if leaf not in text:
		return _grouped(text)
	inner = re.sub(rf"(?<![\w:]){re.escape(leaf)}", whole, text)
	return held.format(inner.replace(cast, whole) if cast else inner)


#: The operator each of `guard_divisions`' calls modulo 2^64 is.
_WRAPPING = {"situ_add": "+", "situ_sub": "-", "situ_mul": "*"}


def _joined(name: str, args: list[str]) -> str:
	"""One of them as an operator, each side of it whole: a target's table
	of what binds tighter is not to be asked."""
	left, right = (one if re.fullmatch(r"\w+", one) else _grouped(one)
	               for one in args)
	return f"({left} {_WRAPPING[name]} {right})"


def _low_of(text: str, reads: tuple[tuple[str, str], ...],
		cast: str) -> str:
	"""`situ_low`: a masked expression with each read whole, what it comes to
	in `cast` (26.1996). As it stands where its reads were not held."""
	whole = text
	for leaf, bits in reads:
		whole = re.sub(rf"(?<![\w:.]){re.escape(leaf)}", bits, whole)
	return _grouped(text) if whole == text else cast.format(whole)


def c_table(numbers: Iterable[int]) -> tuple[str, int, int]:
	"""A table's numbers as the bytes of a C string, big-endian, with how many
	bytes each takes and how many there are: a literal a header may use in the
	middle of an expression in C and in C++ alike, and which no compiler calls
	unused (26.2038)."""
	held = tuple(numbers)
	each = next(size for size in (1, 2, 4) if max(held) < 1 << size * 8)
	return ('"' + "".join(f"\\{byte:03o}" for one in held
	                      for byte in one.to_bytes(each, "big")) + '"',
	        each, len(held))


def c_spelling(name: str, args: list[str],
		wide: str = "(int64_t){}") -> str:
	"""C and C++: a conditional operator, and unsigned literals for the flags
	this project builds generated code under."""
	if name == ast.LOOKUP:
		text, each, count = c_table(map(int, args[1:]))
		index = unwrap_parens(args[0])
		if re.match(r"(?:\w+(?:->|\.))*[A-Za-z_]\w*\(.*\)", index) \
				and "leaf_" not in index:
			# A getter as the schema's type has it, and what is added to one:
			# a `u64` is no `int64_t` to a stricter compiler, and one past it
			# is past the table.
			whole = re.fullmatch(r"[^()]*\((?:[^()]|\([^()]*\))*\)", index)
			index = wide.format(index if whole else f"({index})")
		elif index.startswith("[&]"):		# a getter read where it is asked
			index = wide.format(f"({index})")
		return (f"situ_lookup_i64({text}, {each}u, {count}u,"
		        f" {index})")
	if name in ("situ_div0", "situ_mod0"):
		op = "/" if name == "situ_div0" else "%"
		return f"(({args[1]}) == 0 ? 0 : ({args[0]}) {op} ({args[1]}))"
	if name in ("situ_shl0", "situ_shr0"):
		# Unsigned, so nothing is undefined, and an amount below zero is as
		# far past 63 as any. A left shift is held to `SITU_LEAF_MAX` as a
		# leaf is, so it neither wraps nor overflows what it is added to or
		# multiplied by: Python and the walkers take it whole, and a place
		# or a size past that is past every message in all of them
		# (26.1642).
		by, left = f"(uint64_t)({args[1]})", f"(uint64_t)({args[0]})"
		if name == "situ_shr0":
			return f"({by} > 63u ? 0 : (int64_t)({left} >> {by}))"
		return (f"({by} > 63u ? 0 : {left} > ((uint64_t)SITU_LEAF_MAX >> {by})"
		        f" ? (int64_t)SITU_LEAF_MAX : (int64_t)({left} << {by}))")
	if name == "popcount":
		return f"situ_popcount_i64({_all_bits(args[0])})"
	if name in _WRAPPING:
		return _joined(name, args)
	if name == "situ_upto":
		return _low_of(args[0], tuple(
			(f"{held}(", f"{wide}({args[1]}, ") for held, wide in (
				("situ_leaf_u64", "situ_upto_u64"),
				("situ_leaf_i64", "situ_upto_i64"))), "({})")
	if name == "situ_held":
		return f"situ_upto_i64({args[1]}, {unwrap_parens(args[0])})"
	if name == "situ_number" and "situ_leaf_i64(" not in args[0]:
		return _held_whole(args[0], "situ_leaf_u64(", "situ_leaf_i64(",
		                   "(uint64_t)(", "(int64_t)({})", "(int64_t)(", ("", ""))
	if name in ("situ_exact", "situ_number"):
		return _low_of(args[0], (("situ_leaf_u64(", "(int64_t)("),
		                         ("situ_leaf_i64(", "(int64_t)(")), "({})")
	if name == "situ_low":
		return _low_of(args[0], (("situ_leaf_u64(", "(uint64_t)("),
		                         ("situ_leaf_i64(", "(uint64_t)(int64_t)(")),
		               "(int64_t)({})")
	if name == "situ_bits":
		return _held_whole(args[0], "situ_leaf_u64(", "situ_leaf_i64(",
		                   "(uint64_t)(", "situ_leaf_u64({})", "(int64_t)(",
		                   ("(int64_t)(", "(int64_t)("))
	left, right = args
	if name == "align_up":
		return _rounded(left, right, "1u", "/")
	comparison = "<" if name == "min" else ">"
	return f"((({left}) {comparison} ({right})) ? ({left}) : ({right}))"


def cpp_spelling(name: str, args: list[str]) -> str:
	"""C++: C's, but casts its own way, which `-Wold-style-cast` holds it
	to."""
	if name == ast.LOOKUP:
		return c_spelling(name, args, "static_cast<std::int64_t>({})")
	if name in ("situ_shl0", "situ_shr0"):
		by = f"static_cast<std::uint64_t>({args[1]})"
		left = f"static_cast<std::uint64_t>({args[0]})"
		if name == "situ_shr0":
			return (f"({by} > 63u ? 0 : static_cast<std::int64_t>({left}"
			        f" >> {by}))")
		limit = "static_cast<std::uint64_t>(SITU_LEAF_MAX)"
		return (f"({by} > 63u ? 0 : {left} > ({limit} >> {by})"
		        f" ? static_cast<std::int64_t>(SITU_LEAF_MAX)"
		        f" : static_cast<std::int64_t>({left} << {by}))")
	if name == "situ_upto":
		return _low_of(args[0], tuple(
			(f"{held}(", f"{wide}({args[1]}, ") for held, wide in (
				("::situ::rt::leaf_u", "::situ::rt::upto_u"),
				("::situ::rt::leaf_i", "::situ::rt::upto_i"))), "({})")
	if name == "situ_held":
		return f"::situ::rt::upto_i({args[1]}, {unwrap_parens(args[0])})"
	if name == "situ_number" and "::situ::rt::leaf_i(" not in args[0]:
		return _held_whole(args[0], "::situ::rt::leaf_u(", "::situ::rt::leaf_i(",
		                   "static_cast<std::uint64_t>(", "static_cast<std::int64_t>({})", "static_cast<std::int64_t>(", ("", ""))
	if name in ("situ_exact", "situ_number"):
		return _low_of(args[0], (
			("::situ::rt::leaf_u(", "static_cast<std::int64_t>("),
			("::situ::rt::leaf_i(", "static_cast<std::int64_t>(")), "({})")
	if name == "situ_low":
		return _low_of(args[0], (
			("::situ::rt::leaf_u(", "static_cast<std::uint64_t>("),
			("::situ::rt::leaf_i(", "static_cast<std::uint64_t>(")),
			"static_cast<std::int64_t>({})")
	if name == "situ_bits":
		return _held_whole(args[0], "::situ::rt::leaf_u(",
		                   "::situ::rt::leaf_i(",
		                   "static_cast<std::uint64_t>(",
		                   "::situ::rt::leaf_u({})",
		                   "static_cast<std::int64_t>(",
		                   ("static_cast<std::int64_t>(",
		                    "static_cast<std::int64_t>("))
	return c_spelling(name, args)


def rust_spelling(name: str, args: list[str]) -> str:
	"""`core::cmp` rather than a conditional expression.

	`if a < b { (a) } else { (b) }` is correct Rust and `-D warnings` refuses
	it -- "unnecessary parentheses around block return value" -- and dropping
	the parentheses would change what the arithmetic means. Invariant 23 is
	the reason that matters: generated code that warns teaches a reader to
	ignore warnings.
	"""
	if name == ast.LOOKUP:
		return (f"situ_rt::lookup(&[{', '.join(args[1:])}],"
		        f" {unwrap_parens(args[0])})")
	if name in ("situ_div0", "situ_mod0"):
		if not re.search(r"[A-Za-z]", args[0]):
			# A literal has no type of its own to call a method on either,
			# and takes the divisor's (26.2041).
			sign = "/" if name == "situ_div0" else "%"
			return (f"(match {unwrap_parens(args[1])}"
			        f" {{ 0 => 0, by => {args[0]} {sign} by }})")
		op = "checked_div" if name == "situ_div0" else "checked_rem"
		return f"({args[0]}).{op}({unwrap_parens(args[1])}).unwrap_or(0)"
	if name in ("situ_shl0", "situ_shr0"):
		# A plain shift, typed by where it stands -- a literal has no type
		# of its own to call `checked_shl` on -- by an amount held below 64,
		# which is all Rust checks of a shift.
		left = args[0] if args[0].isdigit() else f"({unwrap_parens(args[0])})"
		if name == "situ_shr0":
			return (f"(match u32::try_from({unwrap_parens(args[1])})"
			        f" {{ Ok(by) if by < 64 => {left} >> by, _ => 0 }})")
		# Held to `LEAF_MAX` as a leaf is, as C's is (26.1642). The bound's
		# literal is typed by `left`, and a literal left is an `i32`: a
		# shift of it by 32 or more panicked under overflow checks and
		# was masked without them, so from 32 to 52 the product went
		# unheld and wrapped -- ext4's table read at 0 (26.1651). Past 30
		# the bound is 0, as it is shifted 31.
		return (f"(match u32::try_from({unwrap_parens(args[1])})"
		        f" {{ Ok(by) if by < 64 => if {left} > (0x7FFF_FFFF >> by.min(31))"
		        f" {{ 0x7FFF_FFFF }} else {{ {left} << by }}, _ => 0 }})")
	if name == "popcount":
		return f"({unwrap_parens(_all_bits(args[0]))}).count_ones() as i64"
	if name in _WRAPPING:
		if "situ_rt::leaf_" not in "".join(args):
			return _joined(name, args)
		return (f"i64::wrapping_{name[5:]}({unwrap_parens(args[0])},"
		        f" {unwrap_parens(args[1])})")
	if name == "situ_upto":
		return _low_of(args[0], tuple(
			(f"{held}(", f"{wide}({args[1]}, ") for held, wide in (
				("situ_rt::leaf_u", "situ_rt::upto_u"),
				("situ_rt::leaf_i", "situ_rt::upto_i"))), "({})")
	if name == "situ_held":
		return f"situ_rt::upto_i({args[1]}, {unwrap_parens(args[0])})"
	if name == "situ_number" and "situ_rt::leaf_i(" not in args[0]:
		return _held_whole(args[0], "situ_rt::leaf_u(", "situ_rt::leaf_i(",
		                   "(", "situ_rt::bits_u({})", "", ("", ""))
	if name in ("situ_exact", "situ_number"):
		whole = _low_of(args[0], (("situ_rt::leaf_u(", "situ_rt::bits_u("),
		                          ("situ_rt::leaf_i(", "situ_rt::bits_i(")),
		                "{}")
		return f"situ_rt::bits_i({unwrap_parens(whole)})"
	if name == "situ_low":
		return _low_of(args[0], (("situ_rt::leaf_u(", "situ_rt::bits_u("),
		                         ("situ_rt::leaf_i(", "situ_rt::bits_i(")),
		               "situ_rt::leaf_i({})")
	if name == "situ_bits":
		return _held_whole(args[0], "situ_rt::leaf_u(", "situ_rt::leaf_i(",
		                   "(", "situ_rt::leaf_u({})", "",
		                   ("situ_rt::bits_u(", "("))
	left, right = args
	if name == "align_up":
		return _rounded(left, right, "1", "/")
	return f"core::cmp::{name}({unwrap_parens(left)}, {unwrap_parens(right)})"


def unwrap_parens(text: str) -> str:
	"""One layer of parentheses, where they wrap the whole expression.

	The field renderer parenthesises every read, and `-D warnings` calls a
	parenthesised function argument unnecessary. Only where the outer pair
	matches, so `(a) + (b)` is left alone.

	Public because the Rust backend needs it at its `advance` sites too, and
	a second copy is a second thing to be wrong: 26.496 made `-D warnings`
	the standard for generated Rust and the offset cache was outside what
	that gate reached, so `--materialize` emitted a redundant pair that
	refused to compile (26.697).
	"""
	if not (text.startswith("(") and text.endswith(")")):
		return text
	depth = 0
	for index, char in enumerate(text):
		depth += 1 if char == "(" else -1 if char == ")" else 0
		if depth == 0 and index < len(text) - 1:
			return text
	return text[1:-1]


def python_spelling(name: str, args: list[str]) -> str:
	if name == ast.LOOKUP:
		return (f"_situ_lookup(({', '.join(args[1:])},),"
		        f" {unwrap_parens(args[0])})")
	if name in ("situ_div0", "situ_mod0"):
		op = "//" if name == "situ_div0" else "%"
		return f"(({args[0]}) {op} ({args[1]}) if ({args[1]}) else 0)"
	if name in ("situ_shl0", "situ_shr0"):
		op = "<<" if name == "situ_shl0" else ">>"
		return (f"((({args[0]}) {op} ({args[1]})) if 0 <= ({args[1]}) < 64"
		        f" else 0)")
	if name == "popcount":
		return f"({_all_bits(args[0])}).bit_count()"
	if name in _WRAPPING:
		return _joined(name, args)
	if name == "situ_upto":
		most = (1 << int(args[1])) - 1
		return _low_of(args[0], (("leaf(", f"_situ_upto({most}, "),), "({})")
	if name == "situ_held":
		return (f"_situ_upto({(1 << int(args[1])) - 1},"
		        f" {unwrap_parens(args[0])})")
	if name in ("situ_low", "situ_exact", "situ_number"):
		return _low_of(args[0], (("leaf(", "int("),), "({})")
	if name == "situ_bits":
		# Python's integers are exact at either sign, so a signed read is
		# read whole too, and `leaf` holds the result as it held each read.
		held = re.sub(r"(?<![\w:.])leaf\(", "int(", args[0])
		return _grouped(args[0]) if held == args[0] else f"leaf({held})"
	left, right = args
	if name == "align_up":
		return _rounded(left, right, "1", "//")
	return f"{name}(({left}), ({right}))"


def lua_spelling(name: str, args: list[str]) -> str:
	if name == ast.LOOKUP:
		return (f"(({{[0] = {', '.join(args[1:])}}})"
		        f"[{unwrap_parens(args[0])}] or 0)")
	if name in ("situ_div0", "situ_mod0"):
		op = "//" if name == "situ_div0" else "%"
		return (f"(function(l, r) if r == 0 then return 0 end; "
		        f"return l {op} r end)(({args[0]}), ({args[1]}))")
	if name in ("situ_shl0", "situ_shr0"):
		by = "2 ^ r" if name == "situ_shl0" else "2 ^ -r"
		return (f"(function(l, r) if r < 0 or r >= 64 then return 0 end; "
		        f"return math.floor(l * {by}) end)(({args[0]}), ({args[1]}))")
	if name in _WRAPPING:
		return _joined(name, args)
	if name == "situ_low":
		# A remainder by a power of two, as it was before `low_bits`: Lua
		# 5.2 has no `&`, and a mask as it was written is spelled by its
		# tree and never comes here (26.2006).
		kept, _, mask = args[0].rpartition(" & ")
		return f"(({kept}) % {int(mask.strip(' ()'), 0) + 1})"
	if name in ("situ_bits", "situ_exact", "situ_number", "situ_upto"):
		return _grouped(args[0])
	if name == "situ_held":
		return f"math.min({unwrap_parens(args[0])}, {(1 << int(args[1])) - 1})"
	if name == "popcount":
		return ("(function(v) local n = 0; while v > 0 do n = n + v % 2; "
		        f"v = math.floor(v / 2) end; return n end)({args[0]})")
	left, right = args
	if name == "align_up":
		return f"(math.floor((({left}) + ({right}) - 1) / ({right})) * ({right}))"
	return f"math.{name}(({left}), ({right}))"


def _arguments(source: str, start: int) -> tuple[list[str] | None, int | None]:
	"""The comma-separated arguments of a call whose `(` is at `start - 1`.

	Braces too: Rust reads a nested struct that takes an argument through
	`S { bytes: .., arg_k: 2 }`, and the comma in it cut the call short
	(26.1888)."""
	depth = 1
	args: list[str] = []
	piece = start
	for index in range(start, len(source)):
		char = source[index]
		if char in "([{":
			depth += 1
		elif char in ")]}":
			depth -= 1
			if depth == 0:
				args.append(source[piece:index].strip())
				return args, index + 1
		elif char == "," and depth == 1:
			args.append(source[piece:index].strip())
			piece = index + 1
	return None, None
