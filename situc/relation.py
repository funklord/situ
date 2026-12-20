"""What a relation means, once, for every backend (26.95, decision 0030).

A relation is a pure predicate over two views. Resolving one -- walking
`response.hdr.msg` down to the getter that reads it, deciding whether the
comparison has a correct spelling at all -- is the *language*, not a property
of any target. So the walk lives here and the spelling does not, which is the
shape `invariant.py` already uses and for the same reason: four copies of a
recursive descent over six node types is what `traverse.py` exists to prevent.

**The refusals are shared, deliberately.** Python's integers are arbitrary
precision and would happily compare a `u64` against an `i8`; C, C++ and Rust
cannot, because no 64-bit type holds both ranges. Letting Python accept what
the other three refuse would make a schema mean one thing in one backend and
another elsewhere -- the exact failure the four-way agreement tests exist to
catch. A relation is therefore refused everywhere or nowhere, and the reason
is decided here.

What a backend supplies is how to spell a sub-view acquisition, a read and a
comparison. What it never decides is whether the relation is expressible.
"""

from __future__ import annotations

import dataclasses
from collections.abc import Callable
from dataclasses import dataclass, field

from situc import ast
from situc.layout import Placement
from situc.resolve import ResolvedSchema, ResolvedStruct
from situc.traverse import Positional, is_own_member, local_name
from situc.types import ScalarKind

#: Operators a relation body may use.
#:
#: A closed set on purpose. An operator that reached four backends unchecked
#: because they happen to spell it alike is a silent difference waiting for
#: the first language that does not.
OPERATORS = frozenset({
	"==", "!=", "<", "<=", ">", ">=",
	"+", "-", "*", "/", "%",
	"&", "|", "^", "<<", ">>",
	"&&", "||",
})

UNARY = frozenset({"-", "~", "!"})


class Refused(Exception):
	"""This relation cannot be emitted, and the message says why.

	Raised rather than returned because a refusal surfaces from anywhere in
	the walk and every caller wants the same thing: drop this one relation,
	keep the rest, and say so.
	"""


@dataclass(frozen=True)
class SubView:
	"""Acquire `struct.member` out of `source`, binding `target`.

	`into` is the struct the sub-view *is*, as against `struct`, which is the
	one whose accessor reaches it. C never needs the distinction -- every view
	there is a `situ_view_t` -- and C++ declares the local's type outright, so
	conflating the two produced a header that named the parent class and did
	not compile.
	"""

	struct: str
	member: str
	into: str
	source: str
	target: str
	path: str


@dataclass(frozen=True)
class Read:
	"""Read the scalar `struct.member` out of `source`, binding `target`.

	With `region`, the member is behind that sealed region's gate (26.1122):
	`source` is the gate rather than a view, and the accessor is the
	gate's."""

	struct: str
	member: str
	source: str
	target: str
	path: str
	region: str | None = None


@dataclass(frozen=True)
class ReadBytes:
	"""Bind the bytes of the fixed-size array `struct.member` in `source`.

	A separate binding from `Read` because it is a different operation, not a
	relaxed one: there is no scalar to widen, no signedness to reconcile, and
	the thing bound is a span rather than a value.
	"""

	struct: str
	member: str
	source: str
	target: str
	path: str
	#: Bytes, known here because only fixed-size arrays reach this.
	length: int
	#: As on `Read`: the sealed region whose gate this is read through.
	region: str | None = None


Binding = SubView | Read | ReadBytes


@dataclass(frozen=True)
class ArmRead:
	"""`x.body.share.id` of a run's element `x` (26.1561): the element's arm
	`arm` of struct `into`, and its scalar `member`, bound to `target`, or 0
	with `there` bound to 0 where another arm is present. Every comparison
	reading it is true only where it is there, as a `when` reads an arm
	(26.1548)."""

	struct: str
	arm: str
	into: str
	member: str
	source: str
	target: str
	there: str
	path: str
	#: The names the rewritten body reads them by.
	named: str = ""
	there_named: str = ""


@dataclass(frozen=True)
class RunOver:
	"""`must any(g in hello.groups: g.group == reply.group)` (26.1511).

	The constraint's expression is the body, asked of each element of
	`source.member` in turn: `reads` bind the element's members, through
	`element_local`, before each asking, and the constraint's other
	bindings -- the other message's fields -- are read once before the
	walk. `any` holds where one element does, `all` where every one does,
	so an empty run makes `any` false and `all` true.
	"""

	kind: str
	struct: str
	member: str
	element: str
	source: str
	path: str
	element_local: str
	reads: tuple[Read, ...]
	#: Whether the elements measure themselves: then the walk takes them
	#: through the run's cursor, one pass, rather than by index, which
	#: would walk from the start for each (26.1511).
	cursor: bool = False
	#: Where the run is inside a `[holds]` member of the message, `hello.
	#: suites.all`: that member's struct is viewed first, through
	#: `(struct of the message, member)`, and `struct`/`member` above are
	#: the held struct's and its run's (26.1515).
	through: tuple[str, str] | None = None
	#: Members of an element's variant arm the body reads (26.1561).
	arms: tuple[ArmRead, ...] = ()
	#: Rules over runs inside the body, each walked per element before the
	#: body is asked, its answer a name in it (26.1562).
	nested: tuple["Nested", ...] = ()
	#: Where the run is an enclosing element's, through its arm: (that
	#: element's struct, the arm's local name, the arm's struct). The
	#: source is then the enclosing element's local, and an arm that is
	#: not there is a run of none (26.1562).
	outer_arm: tuple[str, str, str] | None = None


@dataclass(frozen=True)
class Nested:
	"""A rule over a run inside another's body (26.1562): its walk, the
	body asked of each of its elements, and the local its answer, 0 or 1,
	is bound to under the name the enclosing body reads."""

	over: RunOver
	body: ast.Expr
	name: str
	result: str


def levels(over: RunOver) -> "list[Nested]":
	"""Every nested walk under `over`, outermost first."""
	found: list[Nested] = []
	for one in over.nested:
		found += [one, *levels(one.over)]
	return found


@dataclass(frozen=True)
class BytesEqual:
	"""`==` or `!=` between two equal-length fixed-size arrays.

	Kept off the expression tree on purpose. Every other constraint is an
	expression over scalars that each backend spells with its own operators;
	this one is "do these bytes equal those bytes", which C spells with
	`memcmp`, Rust and Python with `==` on a slice, and no backend spells by
	widening anything. Putting it in the expression would make four backends
	each decide what an array operand means, which is what this module exists
	to prevent.
	"""

	left: str
	right: str
	length: int
	negated: bool


@dataclass
class Constraint:
	"""One `must`: what to bind, in order, and the test over the bindings."""

	bindings: list[Binding] = field(default_factory=list)
	locals_for: dict[str, str] = field(default_factory=dict)
	expr: ast.Expr | None = None
	#: Whether every operand must be widened as signed. Meaningless where a
	#: language has no fixed-width integers, and harmless to ignore there.
	signed: bool = False
	#: What each path's type holds, as (signed, bits), and the range a
	#: literal bound states for it: what the test is rendered exactly over
	#: (`situc.exact`, 26.1490).
	types: dict[str, tuple[bool, int]] = field(default_factory=dict)
	ranges: dict[str, tuple[int, int | None]] = field(default_factory=dict)
	#: Set where the constraint is a rule over a run's elements: `expr` is
	#: then the body, asked of each (26.1511). Only a caller that asked for
	#: it -- `plan(runs=True)` -- is handed one.
	over: RunOver | None = None
	#: Set instead of `expr` where the constraint compares two arrays. A
	#: backend that finds this emits its own byte comparison and ignores the
	#: expression, which is still carried for the comment at the call site.
	bytes_equal: BytesEqual | None = None


def paths_in(expr: ast.Expr) -> list[str]:
	"""Every dotted path the expression names, in order, with duplicates.

	`invariant.paths_in` answers a similar question and is not reused: it
	folds a `Call`'s arguments into the caller's list, which is right for an
	invariant -- where `size(x)` names `x` -- and wrong here, where a call is
	refused outright and its arguments must not be promoted into paths that
	look reachable.
	"""
	if isinstance(expr, ast.Access):
		base = paths_in(expr.base)
		return [f"{base[0]}.{expr.name}"] if base else [expr.name]
	if isinstance(expr, ast.NameRef):
		return [expr.name]
	if isinstance(expr, ast.Binary):
		return paths_in(expr.left) + paths_in(expr.right)
	if isinstance(expr, ast.Unary):
		return paths_in(expr.operand)
	return []


def _member(struct: ResolvedStruct, name: str) -> Placement | None:
	for entry in struct.entries:
		placement = entry.placement
		if (is_own_member(struct, placement)
				and local_name(struct, placement) == name):
			return placement
	return None


def after_region(relation: ast.Relation) -> str | None:
	"""The sealed region `[after = ...]` matches the reply behind (26.1122).

	Only the reply's -- the second parameter's -- fields are read through
	its gate: the request is the caller's own and was never in question."""
	held = next((attr for attr in relation.attrs if attr.name == "after"),
	            None)
	name = getattr(held.value, "name", None) if held is not None else None
	return name if isinstance(name, str) else None


def _gated_leaf(struct: ResolvedStruct, region: str, name: str,
		path: str) -> Placement:
	"""The member `name` of sealed region `region`, which only its gate
	reaches. A member nested deeper is refused: the gate's accessors are the
	region's own members."""
	for entry in struct.entries:
		placement = entry.placement
		if placement.path == f"{struct.name}.{region}.{name}":
			return placement
	raise Refused(f"`{path}` names no member of `{region}`")


def _gate(components: list[str], position: int, struct: ResolvedStruct,
		placement: Placement, gated: str | None) -> bool:
	"""Whether this component is the gated region, reached by the reply."""
	return (gated is not None and position == 0
	        and placement.kind == "sealed" and components[1] == gated)


def _leaf_placement(path: str, params: dict[str, ast.RelationParam],
		resolved: ResolvedSchema, gated: dict[str, str] | None = None
		) -> Placement:
	"""The placement a path ends at, without binding anything.

	The walk in `plan` binds as it goes, which is what a backend needs and
	the wrong shape for deciding whether the comparison is expressible at
	all: that answer has to be known for *both* sides before either is
	bound, or a refusal arrives half-way through a constraint.
	"""
	components = path.split(".")
	param      = params[components[0]]
	struct     = resolved.structs.get(param.type_name)
	if struct is None:
		raise Refused(f"`{param.type_name}` has no resolved layout")

	placement: Placement | None = None
	region = (gated or {}).get(components[0])
	for position, component in enumerate(components[1:]):
		placement = _member(struct, component)
		if placement is None:
			raise Refused(f"`{struct.name}.{component}` has no placement")
		if position == len(components) - 2:
			break
		if _gate(components, position, struct, placement, region):
			if len(components) != 3:
				raise Refused(f"`{path}` reaches past a member of `{region}`")
			return _gated_leaf(struct, component, components[2], path)
		nested = resolved.structs.get(placement.type_name or "")
		if nested is None and placement.kind == "sealed":
			raise Refused(
				f"`{path}` is behind `{component}`'s gate, which only a "
				f"verified open hands out; the conversation table reads it "
				f"with `[after = {component}]` (26.1122)")
		if nested is None:
			raise Refused(f"`{path}` reaches through `{component}`, "
			              f"which is not a struct")
		struct = nested

	if placement is None:
		raise Refused(f"`{path}` names no member")
	return placement


def _array_bytes(path: str, placement: Placement) -> int:
	"""How many bytes the array occupies, or a refusal naming why not."""
	scalar = placement.scalar
	if scalar is None:
		raise Refused(f"`{path}` names `{placement.kind}`, which is not an "
		              f"array of scalars")
	if scalar.kind is ScalarKind.FLOAT:
		raise Refused(f"`{path}` is an array of floating point, and an exact "
		              f"comparison of one is rarely what a wire contract means")
	if scalar.bits % 8 != 0:
		raise Refused(f"`{path}` has {scalar.bits}-bit elements, which do not "
		              f"land on byte boundaries to compare")
	assert placement.array_count is not None
	return placement.array_count * (scalar.bits // 8)


def _array_equality(expr: ast.Expr, params: dict[str, ast.RelationParam],
		resolved: ResolvedSchema, where: str,
		gated: dict[str, str] | None = None
		) -> tuple[str, str, int, bool] | None:
	"""`a.x == b.y` between two equal-length fixed arrays, or None.

	None means "not this shape", and the ordinary scalar path handles it --
	including one side being an array, which `_leaf` refuses with the reason
	it always did.

	The refusals here are the narrow ones the shape needs. Differing lengths
	stay refused because a schema comparing a 16-byte field against a 32-byte
	one is almost certainly a mistake, and silently comparing the shorter
	prefix would be the dangerous reading. Ordering is refused because a key
	has no order: `<` over two identifiers is a question nobody asked.
	"""
	if not isinstance(expr, ast.Binary) or expr.op not in ("==", "!=", "<",
	                                                       "<=", ">", ">="):
		return None

	paths = [paths_in(side) for side in (expr.left, expr.right)]
	if any(len(side) != 1 for side in paths):
		return None

	left, right = paths[0][0], paths[1][0]
	places = [_leaf_placement(one, params, resolved, gated)
	          for one in (left, right)]
	if all(place.array_count is None for place in places):
		return None
	if any(place.array_count is None for place in places):
		# One side an array and the other not. `_leaf` already says what is
		# wrong with that, and says it about the side that is wrong.
		return None

	if expr.op not in ("==", "!="):
		raise Refused(f"{where} orders two arrays with `{expr.op}`, and an "
		              f"identifier has no order -- equality is the only "
		              f"comparison a key answers")

	widths = [_array_bytes(one, place) for one, place in zip((left, right), places)]
	if widths[0] != widths[1]:
		raise Refused(f"{where} compares {widths[0]} bytes against "
		              f"{widths[1]}; a comparison that held only over the "
		              f"shorter one would answer a question the schema did "
		              f"not ask")

	kinds = [place.scalar.kind for place in places if place.scalar is not None]
	if len(set(kinds)) != 1:
		raise Refused(f"{where} compares arrays of different element types")

	return left, right, widths[0], expr.op == "!="


def _leaf(path: str, placement: Placement) -> tuple[bool, int]:
	"""Signedness and width of the scalar a path ends at, or a refusal."""
	scalar = placement.scalar
	if scalar is None:
		raise Refused(f"`{path}` names `{placement.kind}`, which has no single "
		              f"value to compare")
	if placement.array_count is not None:
		raise Refused(f"`{path}` is an array, and a relation compares one "
		              f"value against another")
	if scalar.kind is ScalarKind.FLOAT:
		raise Refused(f"`{path}` is floating point, and an exact comparison of "
		              f"one is rarely what a wire contract means")
	return scalar.signed, scalar.bits


def _amount_range(placement: Placement) -> tuple[int, int | None]:
	"""What the value at `placement` can be, for the shift rule alone.

	The type's own range, narrowed by a *literal* `[max]`, `[min]` or
	`[must_eq]`. Deliberately narrower than `layout.constrain`, which folds
	an arbitrary expression against the solver's environment: a relation is
	checked without one, and an amount that needs an environment to bound is
	not one a reader can see is bounded either.
	"""
	scalar = placement.scalar
	if scalar is None:
		return 0, None
	if scalar.signed:
		lo: int = -(1 << (scalar.bits - 1))
		hi: int | None = (1 << (scalar.bits - 1)) - 1
	else:
		lo, hi = 0, (1 << scalar.bits) - 1

	for attr in placement.attrs:
		if not isinstance(attr.value, ast.IntLiteral):
			continue
		if attr.name == "must_eq":
			return attr.value.value, attr.value.value
		if attr.name == "max":
			hi = attr.value.value if hi is None else min(hi, attr.value.value)
		elif attr.name == "min":
			lo = max(lo, attr.value.value)
	return lo, hi


def _widen(operands: list[tuple[bool, int]], where: str) -> bool:
	"""Whether the constraint's operands widen as signed, or a refusal.

	Signed wins wherever it can, because every unsigned width below 64 fits in
	a signed 64-bit value without changing it. What it cannot cover is a
	64-bit unsigned alongside anything signed: no 64-bit type holds both
	ranges, so the comparison has no correct spelling in C, C++ or Rust and is
	refused in all four -- Python included, so that a schema does not mean one
	thing there and another everywhere else.
	"""
	if not any(signed for signed, _ in operands):
		return False
	if any(not signed and bits >= 64 for signed, bits in operands):
		raise Refused(f"{where} compares a 64-bit unsigned value against a "
		              f"signed one, and no 64-bit type holds both ranges")
	return True


def _arm_finder(var: str, run: Placement, element: ResolvedStruct,
		resolved: ResolvedSchema
		) -> "Callable[[ast.Expr], Positional | None]":
	"""What finds `var.variant.arm.member` in a body, for `_inner_reads`."""
	from situc.traverse import through_an_arm

	def find(node: ast.Expr) -> "Positional | None":
		return through_an_arm(node, var, run, element, resolved.structs)
	return find


@dataclass
class _Walking:
	"""What the walks of one constraint share: the locals numbered so far,
	the operands and ranges every level adds, and the other message's paths
	a nested body reads, which the constraint binds once before the walk."""

	params: dict[str, ast.RelationParam]
	resolved: ResolvedSchema
	where: str
	index: int
	operands: list[tuple[bool, int]] = field(default_factory=list)
	ranges: dict[str, tuple[int, int | None]] = field(default_factory=dict)
	message_paths: list[str] = field(default_factory=list)
	nests: int = 0
	tags: int = 0


def _walk(expr: ast.Quantified, state: _Walking,
		scope: dict[str, tuple[ResolvedStruct, str, Placement]],
		depth: int) -> tuple[RunOver, ast.Expr]:
	"""The walk a rule over one run makes, and its body as the walk asks it:
	its arm reads and nested rules replaced by names. A refusal says which
	part of it this cannot walk yet."""
	from situc.traverse import (INNER, THERE, Positional, _inner_reads,
	                            holds_of, rule_run_fault, through_an_arm)

	where, resolved = state.where, state.resolved
	if expr.prior:
		raise Refused(f"{where}: a rule of an element beside the one before "
		              f"it is a `when`'s (26.1571)")
	if expr.kind not in ("any", "all"):
		raise Refused(f"{where}: `{expr.kind}` over a run is a `when`'s; "
		              f"a relation asks `any` or `all` (26.1511)")
	run = paths_in(expr.run)
	root, *steps = run[0].split(".") if len(run) == 1 else ("", "")
	through: tuple[str, str] | None = None
	outer_arm: tuple[str, str, str] | None = None
	if root in scope and len(steps) in (1, 3):
		# An enclosing element's own run, or one in its arm (26.1562).
		holder, source, _ = scope[root]
		struct = holder
		if len(steps) == 3:
			arm = next((one for one in holder.layout.placements
			            if one.path == f"{holder.name}.{steps[0]}.{steps[1]}"
			            and one.type_name in resolved.structs), None)
			if arm is None:
				raise Refused(f"{where}: `{run[0]}` is not a run in an arm "
				              f"of `{holder.name}` (26.1562)")
			struct = resolved.structs[arm.type_name or ""]
			outer_arm = (holder.name, local_name(holder, arm), struct.name)
	elif root in state.params and len(steps) in (1, 2):
		param = state.params[root]
		found_struct = resolved.structs.get(param.type_name)
		if found_struct is None:
			raise Refused(f"`{param.type_name}` has no resolved layout")
		struct = found_struct
		source = root
		if len(steps) == 2:
			bytes_ = _member(struct, steps[0])
			held = holds_of(bytes_) if bytes_ is not None else None
			if bytes_ is None or held is None or held not in resolved.structs:
				raise Refused(f"{where}: `{root}.{steps[0]}` holds no struct, "
				              f"so `{run[0]}` reaches through nothing (26.1515)")
			through = (struct.name, local_name(struct, bytes_))
			struct = resolved.structs[held]
	else:
		raise Refused(f"{where}: the run must be a member of one of the two "
		              f"messages, `message.run`, or of a struct one of its "
		              f"members holds, `message.bytes.run` (26.1511), or of "
		              f"an enclosing element or its arm (26.1562)")
	placement = _member(struct, steps[-1])
	fault = rule_run_fault(resolved.structs, placement)
	if fault is not None:
		raise Refused(f"{where}: `{run[0]}` cannot be walked: {fault}")
	assert placement is not None
	element = resolved.structs[placement.type_name or ""]
	local = "_e" if depth == 0 else f"_e{depth}"
	here = {**scope, expr.var: (element, local, placement)}

	# A rule inside this one is walked per element, its answer a name.
	nested: list[Nested] = []

	def lift(node: ast.Expr) -> ast.Expr:
		if isinstance(node, ast.Quantified):
			over, inner_body = _walk(node, state, here, depth + 1)
			name = f"situ_q{state.nests}"
			nested.append(Nested(over, inner_body, name, f"_q{state.nests}"))
			state.nests += 1
			state.operands.append((False, 8))
			state.ranges[name] = (0, 1)
			return ast.NameRef(node.span, name)
		if isinstance(node, ast.Binary):
			return dataclasses.replace(node, left = lift(node.left),
			                           right = lift(node.right))
		if isinstance(node, ast.Unary):
			return dataclasses.replace(node, operand = lift(node.operand))
		return node

	body = lift(expr.body)

	# A member of an element's arm, `x.body.share.id`, is a name of its
	# own and a flag saying the arm is there, as in a `when` (26.1561);
	# per element in scope, so two walks over one struct stay apart.
	arms: list[ArmRead] = []
	for var, (held_struct, held_local, held_run) in here.items():
		inner: list[Positional] = []
		names = ((INNER, THERE) if len(here) == 1 else
		         (f"{INNER}{state.tags}_", f"{THERE}{state.tags}_"))
		state.tags += 1
		body = _inner_reads(body, inner,
		                    _arm_finder(var, held_run, held_struct, resolved),
		                    names)
		for at, through_arm in enumerate(inner):
			# `through_an_arm` finds only reads through an arm.
			assert through_arm.arm is not None
			value, there = f"_{state.index}", f"_{state.index + 1}"
			state.index += 2
			arm_path = through_arm.arm.path.split(".", 1)[1]
			path = f"{var}.{arm_path}.{through_arm.member.name}"
			arms.append(ArmRead(
				held_struct.name, local_name(held_struct, through_arm.arm),
				through_arm.holder.name,
				local_name(through_arm.holder, through_arm.member),
				held_local, value, there, path,
				f"{names[0]}{at}", f"{names[1]}{at}"))
			state.operands += [_leaf(path, through_arm.member), (False, 8)]
			state.ranges[f"{names[0]}{at}"] = _amount_range(through_arm.member)
			state.ranges[f"{names[1]}{at}"] = (0, 1)

	reads: list[Read] = []
	for path in dict.fromkeys(paths_in(body)):
		head, _, rest = path.partition(".")
		if head in state.params and head not in here:
			# The other message's: bound once, before the outermost walk.
			if depth:
				state.message_paths.append(path)
			continue
		if head not in here:
			continue
		held_struct, held_local, _ = here[head]
		found = _member(held_struct, rest) if "." not in rest else None
		if found is None or found.scalar is None \
				or found.array_count is not None:
			raise Refused(f"{where}: `{path}` is not a number of "
			              f"`{held_struct.name}` (26.1511)")
		reads.append(Read(held_struct.name, local_name(held_struct, found),
		                  held_local, f"_{state.index}", path))
		state.index += 1
		state.operands.append(_leaf(path, found))
		state.ranges[path] = _amount_range(found)
	over = RunOver(expr.kind, struct.name, local_name(struct, placement),
	               element.name, source, run[0], local, tuple(reads),
	               not element.layout.is_fixed_size, through, tuple(arms),
	               tuple(nested), outer_arm)
	return over, body


def plan(relation: ast.Relation, resolved: ResolvedSchema,
		gated: bool = False, runs: bool = False) -> list[Constraint]:
	"""Every constraint resolved to bindings, or a refusal naming the reason.

	The local names are `_0`, `_1` and so on with the path in a comment at the
	call site: a name derived from the path could collide with a parameter the
	schema author chose, and a number cannot.

	`gated` reads the reply's fields behind `[after = REGION]` through that
	region's gate (26.1122) -- which only the conversation table, handed the
	gate, can do. The predicate is handed two views, and a path behind the
	gate stays refused there.

	`runs` hands back a rule over a run's elements as a constraint with
	`over` set (26.1511); only the relate predicates walk one, so every
	other caller is refused it in words rather than handed a shape it
	would misread.
	"""
	params = {param.name: param for param in relation.params}
	region = after_region(relation)
	gates  = ({relation.params[1].name: region}
	          if gated and region is not None and len(relation.params) == 2
	          else {})
	plans: list[Constraint] = []
	index = 0

	for number, must in enumerate(relation.body, start=1):
		where      = f"constraint {number} of `{relation.name}`"
		constraint = Constraint(expr=must.expr)
		operands: list[tuple[bool, int]] = []
		#: Path to what its value can be, for the shift rule in `_check`.
		ranges: dict[str, tuple[int, int | None]] = {}
		body  = must.expr
		inner = ""
		message_paths: list[str] = []
		if isinstance(must.expr, ast.Quantified):
			if not runs:
				raise Refused(
					f"{where} is a rule over `{paths_in(must.expr.run)[0]}`'s "
					f"elements, which only a relate predicate walks yet "
					f"(26.1511)")
			walking = _Walking(params, resolved, where, index)
			over, body = _walk(must.expr, walking, {}, 0)
			index = walking.index
			operands, ranges = walking.operands, walking.ranges
			constraint.over = over
			constraint.expr = body
			message_paths = walking.message_paths
			for walk in [over, *(one.over for one in levels(over))]:
				constraint.locals_for.update(
					{read.path: read.target for read in walk.reads})
				for arm in walk.arms:
					constraint.locals_for[arm.named] = arm.target
					constraint.locals_for[arm.there_named] = arm.there
			for one in levels(over):
				constraint.locals_for[one.name] = one.result
			inner = must.expr.var
		arrays = (None if inner else
		          _array_equality(must.expr, params, resolved, where, gates))

		for path in dict.fromkeys([*paths_in(body), *message_paths]):
			if inner and path.partition(".")[0] == inner \
					or path in constraint.locals_for:
				continue
			components = path.split(".")
			param      = params[components[0]]
			struct     = resolved.structs.get(param.type_name)
			if struct is None:
				raise Refused(f"`{param.type_name}` has no resolved layout")

			source = param.name
			walked = param.name
			behind: str | None = None

			for position, component in enumerate(components[1:]):
				walked = f"{walked}.{component}"
				placement = _member(struct, component) if behind is None \
					else _gated_leaf(struct, behind, component, path)
				if placement is None:
					# wellformed proved the name exists on the declaration; a
					# placement absent here means the solver dropped it,
					# which is a different fact and gets a different sentence.
					raise Refused(f"`{struct.name}.{component}` has no placement")

				if behind is None and _gate(components, position, struct,
				                            placement,
				                            gates.get(components[0])):
					# The region itself binds nothing: the gate IS the
					# source, and its accessors read the members.
					if len(components) != 3:
						raise Refused(f"`{path}` reaches past a member of "
						              f"`{component}`")
					behind = component
					continue

				target = f"_{index}"
				index += 1
				last   = position == len(components) - 2

				if last:
					if arrays is not None:
						constraint.bindings.append(
							ReadBytes(struct.name, component, source, target,
							          path, _array_bytes(path, placement),
							          behind))
						constraint.locals_for[path] = target
						break
					operands.append(_leaf(path, placement))
					ranges[path] = _amount_range(placement)
					constraint.bindings.append(
						Read(struct.name, component, source, target, path,
						     behind))
					constraint.locals_for[path] = target
					break

				nested = resolved.structs.get(placement.type_name or "")
				if nested is None and placement.kind == "sealed":
					raise Refused(
						f"`{path}` is behind `{component}`'s gate, which only "
						f"a verified open hands out; the conversation table "
						f"reads it with `[after = {component}]` (26.1122)")
				if nested is None:
					raise Refused(f"`{path}` reaches through `{component}`, "
					              f"which is not a struct")
				constraint.bindings.append(
					SubView(struct.name, component, nested.name, source,
					        target, walked))
				source = target
				struct = nested

		if arrays is not None:
			left, right, length, negated = arrays
			constraint.bytes_equal = BytesEqual(
				constraint.locals_for[left], constraint.locals_for[right],
				length, negated)
		else:
			constraint.signed = _widen(operands, where)
			_check(body, constraint.locals_for, where, constraint.signed,
			       ranges)
			for one in (levels(constraint.over) if constraint.over else ()):
				_check(one.body, constraint.locals_for, where,
				       constraint.signed, ranges)
			constraint.ranges = ranges
			constraint.types  = dict(zip(ranges, operands, strict=True))
			if too_wide(constraint):
				raise Refused(f"{where} may need more than 127 bits to "
				              f"compute, and C, C++ and Rust have no wider "
				              f"whole number")

		plans.append(constraint)

	return plans


def path_bindings(path: str, param: ast.RelationParam,
		resolved: ResolvedSchema, first: int = 0, bytes_ok: bool = False
		) -> tuple[list[SubView | Read | ReadBytes], Placement]:
	"""The bindings that read one scalar `path` from a view of `param`, and
	the placement it ends at -- the walk `plan` makes for each operand,
	alone, for a construct that reads a field rather than comparing two
	(a replay window's counter, nonce and expiry, 26.1120). Locals are
	numbered from `first`. With `bytes_ok`, a fixed-size array ends the
	walk as its bytes -- a nonce that is 24 random bytes rather than a
	count (fuzznet, inbox 20261123T1215Z)."""
	components = path.split(".")
	struct = resolved.structs.get(param.type_name)
	if struct is None:
		raise Refused(f"`{param.type_name}` has no resolved layout")
	bindings: list[SubView | Read | ReadBytes] = []
	source, walked, index = param.name, param.name, first
	for position, component in enumerate(components[1:]):
		walked = f"{walked}.{component}"
		placement = _member(struct, component)
		if placement is None:
			raise Refused(f"`{struct.name}.{component}` has no placement")
		target = f"_{index}"
		index += 1
		if position == len(components) - 2:
			if bytes_ok and placement.array_count is not None \
					and placement.kind == "field":
				bindings.append(ReadBytes(struct.name, component, source,
				                          target, path,
				                          _array_bytes(path, placement)))
				return bindings, placement
			if placement.scalar is None or placement.array_count is not None:
				raise Refused(f"`{path}` is not a scalar field")
			bindings.append(Read(struct.name, component, source, target,
			                     path))
			return bindings, placement
		nested = resolved.structs.get(placement.type_name or "")
		if nested is None:
			raise Refused(f"`{path}` reaches through `{component}`, which "
			              f"is not a struct")
		bindings.append(SubView(struct.name, component, nested.name, source,
		                        target, walked))
		source, struct = target, nested
	raise Refused(f"`{path}` names no field")


def _shift_amount(expr: ast.Expr,
		ranges: dict[str, tuple[int, int | None]] | None) -> tuple[int, int | None]:
	"""What the right-hand side of a shift can evaluate to.

	A literal is its own range. A path is what the field can hold, narrowed
	by a literal bound. Anything else -- an expression, or a path the caller
	did not collect -- is unknown, which the rule treats as unprovable rather
	than as safe.
	"""
	if isinstance(expr, ast.IntLiteral):
		return expr.value, expr.value
	if isinstance(expr, (ast.Access, ast.NameRef)) and ranges is not None:
		found = paths_in(expr)
		if len(found) == 1 and found[0] in ranges:
			return ranges[found[0]]
	return 0, None


#: A relation widens every operand to 64 bits before comparing, so a shift
#: amount at or above this is undefined in C, refused by rustc and an ordinary
#: answer in Python -- three behaviours for one schema (0049).
SHIFT_WIDTH = 64


def _check(expr: ast.Expr, locals_for: dict[str, str], where: str,
		signed: bool = False,
		ranges: dict[str, tuple[int, int | None]] | None = None) -> None:
	"""Refuse anything a relation may not hold, before any backend sees it."""
	if isinstance(expr, ast.IntLiteral):
		return
	if isinstance(expr, (ast.Access, ast.NameRef)):
		return
	if isinstance(expr, ast.Binary):
		if expr.op not in OPERATORS:
			raise Refused(f"{where} uses `{expr.op}`, which a relation may not")
		if signed and expr.op in ("/", "%"):
			# Spelling `/` as `//` in Python is right for two non-negative
			# operands and wrong for the rest: C, C++ and Rust truncate
			# toward zero and Python floors, so `-7 / 2` is -3 there and -4
			# here, and `-7 % 3` is -1 there and 2 here. Measured, not
			# reasoned.
			#
			# 26.208 refused the same pair in a field expression for the same
			# reason. Carrying it across is what `bound_widening` says should
			# have happened for bounds and did not: a rule that exists in one
			# path and not the next is a caveat, not a guard.
			raise Refused(
				f"{where} divides a signed value, and the backends do not "
				f"agree what that means -- C, C++ and Rust truncate toward "
				f"zero where Python floors, so `-7 / 2` is -3 in three of "
				f"them and -4 in the fourth")
		if expr.op in ("<<", ">>"):
			low, high = _shift_amount(expr.right, ranges)
			if low < 0 or high is None or high >= SHIFT_WIDTH:
				raise Refused(
					f"{where} shifts by an amount that is not provably below "
					f"{SHIFT_WIDTH}, and the backends do not agree about one "
					f"that is not -- C leaves it undefined, rustc refuses it, "
					f"and Python answers; bound the field with `[max = 63]` or "
					f"write a literal amount")
		_check(expr.left, locals_for, where, signed, ranges)
		_check(expr.right, locals_for, where, signed, ranges)
		return
	if isinstance(expr, ast.Unary):
		if expr.op not in UNARY:
			raise Refused(f"{where} uses unary `{expr.op}`, which a relation "
			              f"may not")
		_check(expr.operand, locals_for, where, signed, ranges)
		return
	if isinstance(expr, ast.Call):
		raise Refused(f"{where} calls `{expr.name}`; a relation compares values "
		              f"a getter returns, and asks the layout nothing")
	raise Refused(f"{where} holds an expression a relation cannot emit")


#: How a language spells the three operators whose text is not universal.
#: Everything else in `OPERATORS` is identical in C, C++, Rust and Python.
@dataclass(frozen=True)
class Spelling:
	logical_and: str = "&&"
	logical_or: str = "||"
	logical_not: str = "!"
	#: How this language spells integer division. Python's `/` is float
	#: division and every other backend's is integer, so a relation reading
	#: `b.hdr.tweak / a.hdr.index` answered `1` in C, C++ and Rust and
	#: `1.5 == 1` -- false -- in Python. The same message, the same relation,
	#: opposite verdicts, which is the failure this module's header says the
	#: shared refusals exist to prevent (26.214).
	#:
	#: The main Python emitter has spelled this `//` since 8.6.2 and names the
	#: hazard in its own docstring. Relations never asked it. `bound_widening`
	#: describes the identical shape one construct over: a rule that exists,
	#: and a path that did not carry it across.
	divide: str = "/"


C_LIKE = Spelling()
PYTHON = Spelling(logical_and="and", logical_or="or", logical_not="not ",
                  divide="//")


def bare(test: str) -> str:
	"""`test` without the parentheses `render` puts round the whole of it.

	Asked as an `if`'s whole condition, `if ((a == b))` is what clang's
	`-Wparentheses-equality` and rustc's `unused_parens` refuse; `!(...)`
	keeps the pair and needs it (26.1515)."""
	depth = 0
	for at, char in enumerate(test):
		depth += {"(": 1, ")": -1}.get(char, 0)
		if depth == 0:
			return test[1:-1] if at == len(test) - 1 and test[0] == "(" \
				else test
	return test


def too_wide(constraint: Constraint) -> bool:
	from situc.exact import relation_spans

	return relation_spans(constraint).wide is not None


def render(expr: ast.Expr, locals_for: dict[str, str],
		spelling: Spelling = C_LIKE) -> str:
	"""The constraint as source, with each path replaced by its local.

	`_check` has already refused everything this cannot render, so a node
	reaching the fallthrough is a compiler bug rather than a schema error.
	"""
	if isinstance(expr, ast.IntLiteral):
		return str(expr.value)

	if isinstance(expr, (ast.Access, ast.NameRef)):
		return locals_for[paths_in(expr)[0]]

	if isinstance(expr, ast.Binary):
		op = {"&&": spelling.logical_and,
		      "||": spelling.logical_or,
		      "/":  spelling.divide}.get(expr.op, expr.op)
		left  = render(expr.left, locals_for, spelling)
		right = render(expr.right, locals_for, spelling)
		return f"({left} {op} {right})"

	if isinstance(expr, ast.Unary):
		op = spelling.logical_not if expr.op == "!" else expr.op
		return f"({op}{render(expr.operand, locals_for, spelling)})"

	raise AssertionError(f"unrendered node {type(expr).__name__}: `_check` "
	                     f"should have refused it")


def refusals(schema: ast.Schema, resolved: ResolvedSchema,
		runs: bool = False) -> list[tuple[str, str]]:
	"""Every relation that gets no predicate, and why.

	The same list in every backend, which is the point: reported rather than
	silently skipped, because a caller who asked for the rung and found their
	predicate missing would conclude the generator was broken.
	"""
	found = []
	for relation in schema.relations():
		try:
			plan(relation, resolved, runs=runs)
		except Refused as why:
			found.append((relation.name, str(why)))
	return found


def plans(schema: ast.Schema, resolved: ResolvedSchema,
		runs: bool = False) -> list[tuple[ast.Relation, list[Constraint]]]:
	"""Every relation that can be emitted, planned. Refusals are dropped."""
	ready = []
	for relation in schema.relations():
		try:
			ready.append((relation, plan(relation, resolved, runs=runs)))
		except Refused:
			continue
	return ready


def key_pair(relation: ast.Relation, expr: ast.Expr) -> tuple[str, str] | None:
	"""The (request, response) paths `expr` says are equal, or None where it
	is not an identity.

	One plain field each side and nothing done to either: `a.ack == s.seq +
	1` reads one path from each message too, and keyed on them a table held
	`seq` against `ack` and dropped the `+ 1` -- the right reply refused and
	the wrong one taken (26.1517). What is not an identity is a rule.
	"""
	first, second = (param.name for param in relation.params)
	if not isinstance(expr, ast.Binary) or expr.op != "==":
		return None
	if not all(isinstance(side, (ast.Access, ast.NameRef))
	           for side in (expr.left, expr.right)):
		return None
	left, right = paths_in(expr.left), paths_in(expr.right)
	if len(left) != 1 or len(right) != 1:
		return None
	roots = (left[0].split(".")[0], right[0].split(".")[0])
	if roots == (first, second):
		return left[0], right[0]
	if roots == (second, first):
		return right[0], left[0]
	return None


def rules(relation: ast.Relation, resolved: ResolvedSchema) -> list[Constraint]:
	"""What a keyed relation asks beyond its key (26.1518).

	A table matches a reply on the key, so the equalities hold of any reply
	it matches; these are the rest, which whoever holds both messages asks
	before taking the reply as the answer. Empty where the relation has no
	key -- no table matches for it -- and where it states nothing else.

	An `[after = REGION]` relation's reply is read through that region's
	gate, as its key is: what is behind it by the gate's accessors, what is
	clear by the view the gate was opened over (26.1519).
	"""
	constraints = plan(relation, resolved,
	                   gated = after_region(relation) is not None, runs = True)
	keyed = [key_pair(relation, must.expr) is not None for must in relation.body]
	if not any(keyed):
		return []
	return [one for one, key in zip(constraints, keyed) if not key]


def gated_rules(schema: ast.Schema, resolved: ResolvedSchema
		) -> list[tuple[ast.Relation, list[Constraint]]]:
	"""Each relation whose reply is a gate, with the rules a driver asks of
	it. Apart from `plans`, because such a relation may have no predicate
	over two views and still have these (26.1519)."""
	found = []
	for relation in schema.relations():
		if after_region(relation) is None:
			continue
		try:
			beyond = rules(relation, resolved)
		except Refused:
			continue
		if beyond:
			found.append((relation, beyond))
	return found


def conversation_key(relation: ast.Relation) -> list[tuple[str, str]]:
	"""The paths a relation says must be equal, as (request, response) pairs.

	**The equality constraints are the conversation key**, and that is the
	whole reason a relation buys more than the comparison it spells. A
	dissector needs to know what to hash a conversation on and a fuzz harness
	needs to know which bytes to copy from one message into the other; both
	are this list, and neither needs a second declaration in the schema.

	Only a top-level `==` between the two parameters counts. `b.index <
	a.chunks` is a rule about a pair and not a thing that identifies one, and
	`b.x == b.y` names one message -- which `wellformed` already refuses, but
	the filter here is what makes this function's answer true rather than
	true-by-luck.
	"""
	found = (key_pair(relation, must.expr) for must in relation.body)
	return [pair for pair in found if pair is not None]


#: Bits a *packed* key may occupy: one `uint64_t`, today's spelling, kept
#: byte-identical for every relation that fits it (0042). Wider keys and keys
#: with byte-string parts are exact bytes instead -- never a digest, because a
#: collision is a silently wrong pairing in the pairing layer.
KEY_BITS = 64

#: The ceiling on an exact-bytes key. A named number rather than a principle:
#: it covers every identifier 14.8 names -- TLS session ids at 32, Noise and
#: WireGuard static keys at 32, QUIC connection ids at 20 -- and it exists so
#: a schema cannot draft a kilobyte of payload into the slot table. A protocol
#: that outgrows it moves it the way 0042 moved KEY_BITS: by its own record.
#:
#: 32 -> 64 by 26.1123: fuzznet keys a message's pieces by its sender's
#: 32-byte static key, the message number and the piece count, 38 bytes,
#: and reassembly is keyed by exactly that relation. 64 holds a 32-byte key
#: beside another, or beside the identifiers a key is paired with, and
#: still keeps a payload out of the slot table.
KEY_MAX_BYTES = 64


def keykey_width(resolved: ResolvedSchema, bind: Read) -> int:
	struct = resolved.structs[bind.struct]
	for entry in struct.entries:
		placement = entry.placement
		if placement.path == f"{bind.struct}.{bind.member}":
			return placement.size_bits or 0
	return 0


#: A key part ends in a `Read` for a scalar or a `ReadBytes` for an exact
#: byte string (0042); the `SubView`s before it are the walk that gets there.
#: A backend asks `isinstance` of the last step, which it already did for the
#: first two kinds.
KeyStep = SubView | Read | ReadBytes
Side = list[tuple[list[KeyStep], int]]


@dataclass(frozen=True)
class KeyLayout:
	"""How a relation's conversation key is represented (0042).

	`packed` is today's spelling -- every part a scalar, 64 bits or fewer,
	shift-packed into one word -- and a relation that fit yesterday keeps
	byte-identical generated code. Anything else is the exact bytes: parts
	in declaration order, a scalar part as ceil(width/8) bytes big-endian, a
	bytes part as its own bytes. One layout, four spellings; the sequence of
	bytes is the language's so the backends cannot disagree about it.
	"""

	packed: bool
	total_bytes: int
	request: Side
	response: Side


def key_width(resolved: ResolvedSchema, bind: Read) -> int:
	"""How many bits the field a read lands on occupies."""
	struct = resolved.structs[bind.struct]
	within = f"{bind.region}." if bind.region else ""
	for entry in struct.entries:
		placement = entry.placement
		if placement.path == f"{bind.struct}.{within}{bind.member}":
			return placement.size_bits or 0
	return 0


def key_part(layout: "KeyLayout", path: str) -> tuple[int, int] | None:
	"""Where the part of the key read from `path` -- the relation's FIRST
	message, as `first.field` -- sits in the key, or None where no part is.

	A packed key shifts each part in, so `(shift, width)` in bits, its
	shift the widths of the parts after it; the exact-bytes key lays parts
	in order, so `(offset, length)` in bytes. A reassembly's `per` cap
	compares one part of two keys (fuzznet, inbox 20261122T1804Z).
	"""
	paths  = [chain[-1].path for chain, _ in layout.request]
	widths = [width for _, width in layout.request]
	if path not in paths:
		return None
	at = paths.index(path)
	if layout.packed:
		return sum(widths[at + 1:]), widths[at]
	sizes = [(width + 7) // 8 for width in widths]
	return sum(sizes[:at]), sizes[at]


def key_layout(relation: ast.Relation,
		resolved: ResolvedSchema) -> KeyLayout:
	"""The reads that build each side's key, in declaration order.

	Taken from the plan rather than resolved again here, so the accessors a
	key is read through are the same ones the predicate compares.
	"""
	first, second = (param.name for param in relation.params)
	pairs = conversation_key(relation)
	if not pairs:
		raise Refused("it states no equality, so nothing identifies an exchange")

	request: Side = []
	response: Side = []
	total = 0
	any_bytes = False

	# `runs`: a rule over a run's elements is no equality, so it is no
	# part of a key, as any other constraint that is not one (26.1511);
	# the table matches on the key and the caller's predicate asks the rest.
	for constraint, must in zip(plan(relation, resolved, gated=True,
	                                 runs=True),
	                            relation.body):
		# `!=`, a comparison, arithmetic on either side, a rule over a run:
		# a constraint, and nothing about it says which exchange this is.
		if key_pair(relation, must.expr) is None:
			continue

		if constraint.bytes_equal is not None:
			byte_reads = [bind for bind in constraint.bindings
			              if isinstance(bind, ReadBytes)]
			if len(byte_reads) != 2:
				continue

			for bind in byte_reads:
				chain: list[KeyStep] = [
					step for step in constraint.bindings
					if isinstance(step, (SubView, Read, ReadBytes))
					and (step.path == bind.path
					     or bind.path.startswith(step.path + "."))]
				side: tuple[list[KeyStep], int] = (chain, bind.length * 8)
				(request if bind.path.split(".")[0] == first
				 else response).append(side)

			total += byte_reads[0].length * 8
			any_bytes = True
			continue

		reads = [bind for bind in constraint.bindings if isinstance(bind, Read)]
		if len(reads) != 2:
			continue

		for read in reads:
			chain = [step for step in constraint.bindings
			         if isinstance(step, (SubView, Read))
			         and (step.path == read.path
			              or read.path.startswith(step.path + "."))]
			side = (chain, key_width(resolved, read))
			(request if read.path.split(".")[0] == first else response).append(side)

		total += key_width(resolved, reads[0])

	total_bytes = (total + 7) // 8
	if total_bytes > KEY_MAX_BYTES:
		raise Refused(f"its key is {total_bytes} bytes and the ceiling is "
		              f"{KEY_MAX_BYTES}; hashing it down would make two "
		              f"exchanges that collided indistinguishable, so a key "
		              f"this wide moves the ceiling by its own record (0042)")
	if not request or len(request) != len(response):
		raise Refused("its key does not read one field from each message")

	return KeyLayout(packed=not any_bytes and total <= KEY_BITS,
	                 total_bytes=total_bytes,
	                 request=request, response=response)
