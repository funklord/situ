"""One element of a run, read by index in what sizes or places a member.

`u8 a[lens[which]]`, `u8 b[n] at table[which].offset` (26.1895). The parser
makes such a read an `ast.ELEMENT` call; what it reads, and every reason it
cannot, is decided here once for the solver, the packer and every backend.

The value is the element's, and 0 where the index is below zero or not below
the run's count, or where the frame does not hold the element whole.

A member of an earlier variant's arm, `u8 body[opt.len]`, is read the same way
(26.1896): a variant is a run of the one arm its discriminant chooses, which
is there or is not. The parser gives it `ast.OnlyOne` for an index.

Either may be of a struct this one holds, `m.table[k].len` (26.1939): the read
is that struct's own, from where it starts.
"""

from __future__ import annotations

from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass, replace
from typing import TYPE_CHECKING, NoReturn, Protocol

from situc import ast
from situc.diagnostics import error
from situc.expr import Interval, scalar_interval
from situc.types import BITS_PER_BYTE, ScalarKind

if TYPE_CHECKING:
	from situc.layout import Arm, Placement, StructLayout

#: The widest load a reader makes for one value.
WIDEST = 8

NOTES = ("the run is a counted one of this struct, declared before what reads "
         "it: `u16 lens[n]; u8 body[lens[k]];`, or of structs of one fixed "
         "size, `table[k].length` (26.1895); or of a struct declared before "
         "it, `header.table[k].length` (26.1939)",)


ARM_NOTES = ("a size, a count, an `at` and an argument read a number at a "
             "fixed place in an arm of a variant of this struct, declared "
             "before what reads it: `variant opt switch (flags & 1) { case 1: "
             "u16 len; default: nothing none; } u8 body[opt.len];`, with "
             "`struct nothing { }`, 0 where the arm is not the one chosen "
             "(26.1896)",)


@dataclass(frozen=True)
class ElementRead:
	"""Where an element's value is: `width` bytes at `first` of the element,
	and of the number they make, `bits` above the lowest `shift`."""

	run: "Placement"
	stride: int
	first: int
	width: int
	big: bool
	signed: bool
	bits: int
	shift: int
	#: What is read, by its path in the element's struct; "" of a run of
	#: numbers.
	path: str
	interval: Interval
	#: The arm that has it, where `run` is a variant and what is read is
	#: there only when that one is chosen (26.1896).
	arm: "Arm | None" = None
	#: That arm's member.
	member: "Placement | None" = None
	#: Where the run is a nested struct's, `h.table[k].len`: each struct on
	#: the way to it, outermost first, and the one it is in (26.1939).
	through: tuple["Placement", ...] = ()
	owner: str = ""

	@property
	def whole(self) -> bool:
		"""Whether the value is every bit of the bytes loaded."""
		return self.bits == self.width * BITS_PER_BYTE


class HasLayout(Protocol):
	"""A resolved struct, which holds the solved one."""

	@property
	def layout(self) -> "StructLayout": ...


def calls_in(expr: ast.Expr | None, name: str = ast.ELEMENT) -> list[ast.Call]:
	"""Every element read in an expression, one inside another's index
	first; or every call of another `name`."""
	if isinstance(expr, ast.Call):
		found = [one for arg in expr.args for one in calls_in(arg, name)]
		return [*found, expr] if expr.name == name else found
	if isinstance(expr, ast.Binary):
		return calls_in(expr.left, name) + calls_in(expr.right, name)
	if isinstance(expr, ast.Unary):
		return calls_in(expr.operand, name)
	return []


def paths_in(expr: ast.Expr) -> list[ast.Access]:
	"""Every dotted path an expression reads as a number, those of an element
	read being the read's."""
	if isinstance(expr, ast.Access):
		return [expr]
	if isinstance(expr, ast.Binary):
		return paths_in(expr.left) + paths_in(expr.right)
	if isinstance(expr, ast.Unary):
		return paths_in(expr.operand)
	if isinstance(expr, ast.Call) and expr.name == ast.LOOKUP:
		return paths_in(expr.args[0])
	return []


def outermost(expr: ast.Expr) -> list[ast.Call]:
	"""The element reads of an expression that no other's index holds, as its
	text has them, left to right."""
	if isinstance(expr, ast.Call):
		if expr.name == ast.ELEMENT:
			return [expr]
		return [one for arg in expr.args for one in outermost(arg)]
	if isinstance(expr, ast.Binary):
		return outermost(expr.left) + outermost(expr.right)
	if isinstance(expr, ast.Unary):
		return outermost(expr.operand)
	return []


def arguments_of(schema: ast.Schema, struct: ast.StructDecl,
		member: ast.Member) -> tuple[ast.Attr, ...]:
	"""What `member` is handed, with `index` as the element's own where it is
	a run and nothing the struct can name is called that (26.1897)."""
	given = getattr(member, "arguments", ())
	if not given or not isinstance(member, ast.Field) or not (
			member.array is not None and member.array.size is not None
			or member.repeat is not None
			or member.until is not None) \
			or not any(ast.EACH in ast.names_in(one.value) for one in given) \
			or names_index(schema, struct):
		return tuple(given)
	return tuple(one if one.value is None
	             else replace(one, value=ast.with_each(one.value))
	             for one in given)


def names_index(schema: ast.Schema, struct: ast.StructDecl) -> bool:
	"""Whether `index` in `struct` is something the schema calls that."""
	from situc.wellformed import _walk_members

	return any(getattr(one, "name", None) == ast.EACH
	           for one in (*_walk_members(struct.members), *struct.lets,
	                       *schema.consts(), *schema.enums(),
	                       *(held for decl in schema.enums()
	                         for held in decl.members)))


def reads_index(source: str) -> bool:
	"""Whether an argument, as text, reads the element's own index."""
	return ast.EACH_TEXT in source


def reads_an_arm(expr: ast.Expr) -> bool:
	return any(isinstance(ast.element_parts(call)[1], ast.OnlyOne)
	           for call in calls_in(expr))


def named(expr: ast.Expr, names: Mapping[int, str]) -> ast.Expr:
	"""`expr` with each call of `names`, by its `id`, as that name."""
	if isinstance(expr, ast.Call):
		if id(expr) in names:
			return ast.NameRef(expr.span, names[id(expr)])
		return ast.Call(expr.span, expr.name,
		                tuple(named(one, names) for one in expr.args))
	if isinstance(expr, ast.Binary):
		return ast.Binary(expr.span, expr.op, named(expr.left, names),
		                  named(expr.right, names))
	if isinstance(expr, ast.Unary):
		return ast.Unary(expr.span, expr.op, named(expr.operand, names))
	return expr


def read_of(call: ast.Call, struct: str, placements: "Iterable[Placement]",
		layouts: "Mapping[str, StructLayout]",
		ranges: Mapping[str, Interval] = {}) -> ElementRead:
	"""What `call` reads, or a `SituError` naming why nothing can. `ranges`
	holds what the numbers of the arms so far may be."""
	from situc.unparse import expr_to_source

	target, which, path = ast.element_parts(call)
	shown  = expr_to_source(call)
	in_arm = isinstance(which, ast.OnlyOne)

	def refuse(why: str, label: str, *notes: str) -> NoReturn:
		raise error(f"`{shown}` reads {why}", call.span, label = label,
		            notes = [*notes, *(ARM_NOTES if in_arm else NOTES)])

	steps = _steps(target)
	if steps is None:
		refuse("an element of a run this struct does not hold itself",
		       "not a member of this struct",
		       "a run inside another run's element is read by that struct's "
		       "own view")
	if len(steps) > 1:
		return _through(refuse, struct, steps, call, placements, layouts)
	assert isinstance(target, ast.NameRef)
	placements = list(placements)
	run = next((held for held in placements
	            if held.path == f"{struct}.{target.name}"), None)
	if run is None and in_arm:
		if not any(held.path.endswith(f".{target.name}")
		           for held in placements):
			refuse(f"an arm of `{target.name}`, which is not declared before "
			       "it in this struct", "nothing to read yet")
		refuse(f"an arm of `{target.name}`, which is inside a sealed or coded "
		       "region", "not a plain member of the frame")
	if run is None:
		refuse(f"`{target.name}`, which is not a run declared before it in "
		       "this struct", "no such run here")

	name = f"`{target.name}`"
	if run.kind == "variant":
		if not in_arm:
			refuse(f"an element of {name}, which is a variant",
			       "one of its arms, not several",
			       f"a member of an arm is `{target.name}.member`")
		return _arm_read(refuse, struct, run, path, placements, layouts,
		                 ranges)
	if run.kind != "field" or run.located is not None \
			or run.from_end is not None or run.codec is not None \
			or run.sealed_by is not None:
		refuse(f"{name}, which is not a plain member of the frame",
		       "placed elsewhere, or not a field")
	if run.since is not None:
		refuse(f"{name}, which only some versions of the message have",
		       "a versioned run")
	if run.radix is not None:
		refuse(f"{name}, whose brackets count the digits of one number",
		       "a text number")
	if run.delimiters or run.repeat_while is not None or run.skip:
		refuse(f"{name}, whose elements are found by walking it",
		       "not a counted run")
	size = run.length_ast
	if size is None or run.pinned_runs is not None:
		refuse(f"{name}, which is not a run", "one value, not several")
	if "remaining" in ast.names_in(size):
		refuse(f"{name}, which is counted by what is left of the frame",
		       "not a counted run")
	if run.varint is not None:
		refuse(f"{name}, whose elements are of differing widths",
		       "a run of varints")

	inner = layouts.get(run.type_name)
	if inner is None:
		if path:
			refuse(f"a member of {name}'s element, which is a number",
			       f"a `{run.type_name}` has no members")
		if run.scalar is None or run.scalar.bits % BITS_PER_BYTE:
			refuse(f"{name}, whose elements are not whole bytes",
			       "not numbers of whole bytes")
		return _number(refuse, name, run, run, 0, run.scalar.bits, "",
		               scalar_interval(run.scalar.bits, run.scalar.signed))

	if not path:
		refuse(f"an element of {name}, which is a struct",
		       f"a `{run.type_name}`", "name a field of it")
	if not inner.is_fixed_size or not inner.is_byte_sized:
		refuse(f"an element of {name}, and one `{run.type_name}` is not of "
		       "the same size as the next", "no place to compute",
		       "an element is found by multiplying, so each takes the same "
		       "whole number of bytes")
	return _member(refuse, f"an element of {name}", run, inner, path)


def _steps(target: ast.Expr) -> list[str] | None:
	"""`h.table` as its names, or None for what is not a path."""
	if isinstance(target, ast.NameRef):
		return [target.name]
	if isinstance(target, ast.Access):
		above = _steps(target.base)
		return None if above is None else [*above, target.name]
	return None


def _through(refuse: "Refusal", struct: str, steps: list[str], call: ast.Call,
		placements: "Iterable[Placement]",
		layouts: "Mapping[str, StructLayout]") -> ElementRead:
	"""What `call` reads of a struct this one holds, whose own read it is once
	the holder is found (26.1939)."""
	step   = steps[0]
	holder = next((held for held in placements
	               if held.path == f"{struct}.{step}"), None)
	if holder is None:
		refuse(f"`{step}`, which is not declared before it in this struct",
		       "no such member here")
	inner = layouts.get(holder.type_name)
	name  = f"`{step}`"
	if inner is None or holder.kind != "field":
		refuse(f"a member of {name}, which is no struct", "not a struct")
	if holder.length_ast is not None or holder.pinned_runs is not None \
			or holder.delimiters or holder.repeat_while is not None \
			or holder.skip:
		refuse(f"a run of {name}, which is a run itself",
		       "one element of it is not named")
	if holder.located is not None or holder.from_end is not None \
			or holder.codec is not None or holder.sealed_by is not None \
			or holder.offset_bits is not None \
			and holder.offset_bits % BITS_PER_BYTE:
		refuse(f"a run of {name}, which is not a plain member of the frame",
		       "placed elsewhere")
	if holder.since is not None:
		refuse(f"a run of {name}, which only some versions of the message have",
		       "a versioned member")
	# Its own: what a struct in it is handed, it hands.
	if any(held.parameter and held.path.count(".") == 1
	       for held in inner.placements):
		refuse(f"a run of {name}, whose struct is handed arguments",
		       f"`{inner.name}` takes a `parameter`")
	if inner.size_bits % BITS_PER_BYTE:
		refuse(f"a run of {name}, and a `{inner.name}` is not whole bytes",
		       "not whole bytes")
	target: ast.Expr = ast.NameRef(call.span, steps[1])
	for one in steps[2:]:
		target = ast.Access(call.span, target, one)
	read = read_of(ast.Call(call.span, call.name, (target, *call.args[1:])),
	               inner.name, inner.placements, layouts, inner.value_ranges)
	return replace(read, through=(holder, *read.through),
	               owner=read.owner or inner.name)


def _member(refuse: "Refusal", what: str, run: "Placement",
		inner: "StructLayout", path: str) -> ElementRead:
	"""A number `path` below what starts as an `inner` does, `what` saying
	what that is."""
	# An arm's own struct is handed its arguments where the arm is, which every
	# reader finds; one in a run, or one on the way further in, is not
	# (26.1937). A struct the read does not go through hands its own on.
	if any(held.parameter and (
			run.kind != "variant" if held.path.count(".") == 1
			else f"{inner.name}.{path}".startswith(
				f"{held.path.rpartition('.')[0]}."))
	       for held in inner.placements):
		refuse(f"{what}, which is handed arguments",
		       f"`{inner.name}` takes a `parameter`")

	held = _within(inner, path)
	where = f"`{inner.name}.{path}`"
	if held is None:
		refuse(f"{where}, which `{inner.name}` does not have",
		       "no such member")
	if held.parameter:
		refuse(f"{where}, which is handed to it", "a `parameter`")
	if held.scalar is None or held.kind != "field" \
			or held.length_ast is not None or held.radix is not None \
			or held.varint is not None or held.delimiters \
			or held.pinned_runs is not None:
		refuse(f"{where}, which is not one number", "not a number")
	if held.offset_bits is None or held.since is not None \
			or held.located is not None or held.from_end is not None \
			or held.codec is not None or held.sealed_by is not None \
			or _in_an_arm(inner, held):
		refuse(f"{where}, which is not at one place in every element",
		       "not a plain member of the element")
	# Its least size, where an arm is a struct its own bytes measure: one
	# element, so nothing is found by it (26.1937).
	if inner.size_bits % BITS_PER_BYTE:
		refuse(f"{what}, and a `{inner.name}` is not whole bytes",
		       "not whole bytes")
	return _number(refuse, where, run, held, held.offset_bits,
	               inner.size_bits, path,
	               inner.value_ranges.get(path) or scalar_interval(
	                   held.scalar.bits, held.scalar.signed))


def _arm_read(refuse: "Refusal", struct: str, variant: "Placement", path: str,
		placements: "Iterable[Placement]",
		layouts: "Mapping[str, StructLayout]",
		ranges: Mapping[str, Interval]) -> ElementRead:
	"""`opt.len`, or `opt.head.len` in an arm that is a struct: the run is of
	one element, as long as the arm (26.1896)."""
	name = f"`{variant.name}`"
	if variant.sealed_by is not None or variant.codec is not None:
		refuse(f"an arm of {name}, which is inside a sealed or coded region",
		       "not a plain member of the frame")
	member, _, below = path.partition(".")
	where  = f"{struct}.{variant.name}.{member}"
	held   = next((one for one in placements if one.path == where), None)
	chosen = next((arm for arm in variant.arm_cases if arm.member == where),
	              None)
	if held is None or chosen is None:
		refuse(f"an arm of {name} that is no member", "no such member")
	named = f"`{variant.name}.{member}`"
	if held.kind != "field" or held.located is not None \
			or held.from_end is not None or held.codec is not None:
		refuse(f"{named}, which is not a plain member of the arm",
		       "placed elsewhere, or not a field")
	if held.since is not None or variant.since is not None:
		refuse(f"{named}, which only some versions of the message have",
		       "a versioned arm")
	if held.varint is not None:
		refuse(f"{named}, whose length its own bytes decide", "a varint")
	if held.radix is not None:
		refuse(f"{named}, which is a number in text", "a text number")
	if held.length_ast is not None or held.pinned_runs is not None \
			or held.delimiters or held.repeat_while is not None or held.skip:
		refuse(f"{named}, which is not one number", "a run")

	inner = layouts.get(held.type_name)
	if inner is not None:
		if not below:
			refuse(f"{named}, which is a struct", f"a `{held.type_name}`",
			       "name a field of it")
		read = _member(refuse, named, variant, inner, below)
	else:
		if below:
			refuse(f"a member of {named}, which is a number",
			       f"a `{held.type_name}` has no members")
		if held.scalar is None or held.scalar.bits % BITS_PER_BYTE:
			refuse(f"{named}, which is not whole bytes",
			       "not a number of whole bytes")
		read = _number(refuse, named, variant, held, 0, held.scalar.bits, "",
		               ranges.get(f"{variant.name}[].{member}")
		               or scalar_interval(held.scalar.bits, held.scalar.signed))
	return replace(read, arm=chosen, member=held)


def _within(inner: "StructLayout", path: str) -> "Placement | None":
	return next((held for held in inner.placements
	             if held.path == f"{inner.name}.{path}"), None)


def _in_an_arm(inner: "StructLayout", held: "Placement") -> bool:
	"""Whether a variant decides if the member is there."""
	parts = held.path.split(".")
	above = {".".join(parts[:cut]) for cut in range(2, len(parts))}
	return any(one.kind == "variant" and one.path in above
	           for one in inner.placements)


def _number(refuse: "Refusal", name: str, run: "Placement",
		held: "Placement", at: int, stride: int, path: str,
		interval: Interval) -> ElementRead:
	scalar = held.scalar
	assert scalar is not None
	if scalar.kind not in (ScalarKind.UINT, ScalarKind.SINT, ScalarKind.BIT) \
			or scalar.is_bcd:
		refuse(f"{name}, which is not an integer", f"a `{held.type_name}`")
	if held.marker is not None or held.endian is ast.Endian.NATIVE:
		refuse(f"{name}, whose byte order the schema does not say",
		       "a marker's order, or the host's")
	first = at // BITS_PER_BYTE
	width = -(-(at + scalar.bits) // BITS_PER_BYTE) - first
	if width > WIDEST:
		refuse(f"{name}, which stands across {width} bytes",
		       f"more than {WIDEST} in one load")
	if at % BITS_PER_BYTE == 0 and scalar.bits % BITS_PER_BYTE == 0:
		big, shift = held.endian is ast.Endian.BIG, 0
	else:
		# Counted from the first byte's top bit, or from its bottom one.
		big   = held.bit_order is not ast.BitOrder.LSB_FIRST
		below = at - first * BITS_PER_BYTE
		shift = width * BITS_PER_BYTE - below - scalar.bits if big else below
	low, high = interval.lo, interval.hi
	return ElementRead(
		run, stride // BITS_PER_BYTE, first, width, big, scalar.signed,
		scalar.bits, shift, path,
		# 0 is what an index past the run reads, whatever a bound says.
		Interval(min(low, 0), None if high is None else max(high, 0),
		         interval.lo_known))


class Refusal(Protocol):
	def __call__(self, why: str, label: str, *notes: str) -> NoReturn: ...


def of_text(source: str, struct: str, resolved: Mapping[str, HasLayout]
		) -> ElementRead:
	"""`read_of` for a backend, which holds the read as the solver's text and
	the structs as they were resolved. Nothing the solver took is refused."""
	from situc.diagnostics import Source
	from situc.parser import Parser

	call = ast.with_elements(Parser(Source("<expression>", source)).parse_expr())
	assert isinstance(call, ast.Call) and call.name == ast.ELEMENT, source
	layouts = _Layouts(resolved)
	placements = layouts[struct].placements
	target, _, path = ast.element_parts(call)
	at = struct
	for step in (_steps(target) or [""])[:-1]:
		at = next(one.type_name for one in layouts[at].placements
		          if one.path == f"{at}.{step}")
	if any(one.kind == "variant"
	       and one.path == f"{at}.{(_steps(target) or [''])[-1]}"
	       for one in layouts[at].placements):
		call = ast.Call(call.span, ast.ELEMENT, (
			target, ast.OnlyOne(call.span, 0, "0"),
			ast.StringLiteral(call.span, path)))
	return read_of(call, struct, placements, layouts)


def reads_through(struct: str, holder: "Placement",
		resolved: Mapping[str, HasLayout]) -> list[ElementRead]:
	"""What the members of `struct`, and its named values (26.1948), read of
	a run or an arm in the struct `holder` is, each once (26.1939)."""
	found: dict[tuple[str, ...], ElementRead] = {}
	for source in (*(text for held in _own(struct, resolved)
	                 for text in (held.size_expr, held.located,
	                              *(value for _, value in held.arguments))),
	               *resolved[struct].layout.let_sources):
		for text in _texts(source or ""):
			if not text.startswith(f"{holder.name}."):
				continue
			read = of_text(text, struct, resolved)
			found.setdefault(spelled(read), read)
	return list(found.values())


def _own(struct: str, resolved: Mapping[str, HasLayout]
		) -> "list[Placement]":
	"""The members of a struct, its arms' and its regions' too, and none of a
	struct it holds, which are written in that one's names."""
	placements = resolved[struct].layout.placements
	inside = tuple(f"{held.path}{end}" for held in placements
	               if held.type_name in resolved for end in (".", "["))
	return [held for held in placements if not held.path.startswith(inside)]


def read_from_outside(struct: str, resolved: Mapping[str, HasLayout]
		) -> list[ElementRead]:
	"""What other structs read of a run or an arm `struct` can find, each once
	and as read from `struct` (26.1939)."""
	found: dict[tuple[str, ...], ElementRead] = {}
	for name, holder in ((name, held) for name in resolved
	                     for held in _own(name, resolved)
	                     if held.type_name in resolved):
		for read in reads_through(name, holder, resolved):
			for depth, step in enumerate(read.through):
				if step.type_name == struct:
					below = replace(read, through=read.through[depth + 1:])
					found.setdefault(spelled(below), below)
	return list(found.values())


def _texts(source: str) -> list[str]:
	"""Each element read an expression makes, those in an index among them."""
	from situc.names import with_elements

	found: list[str] = []

	def read(text: str, index: str) -> str:
		found.append(text)
		with_elements(index, read)
		return ""

	if "[" in source:
		with_elements(source, read)
	return found


def spelled(read: ElementRead) -> tuple[str, ...]:
	"""What a read is of, each step of it, whatever its index."""
	return (*(one.name for one in read.through), read.run.name,
	        *((read.member.name,) if read.member is not None else ()),
	        *(read.path.split(".") if read.path else ()))


class _Layouts(Mapping[str, "StructLayout"]):
	"""The solved layout of each resolved struct, looked up as asked."""

	def __init__(self, resolved: Mapping[str, HasLayout]) -> None:
		self.resolved = resolved

	def __getitem__(self, name: str) -> "StructLayout":
		return self.resolved[name].layout

	def __iter__(self) -> Iterator[str]:
		return iter(self.resolved)

	def __len__(self) -> int:
		return len(self.resolved)
