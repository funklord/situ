"""The capability lattice: axes, values, weakening order and meet.

This is the core of the compiler (project.md section 11). Every other pass
exists to feed it or to report its results, and where a design decision
elsewhere conflicts with keeping it sound and decidable, the lattice wins.

The axes are independent. Each is a lattice with a defined weakening order, and
the vector is a product lattice: incomparable vectors exist and that is fine.
The compiler never needs a total order, only meet.

**Nothing strengthens a capability.** Every construct either leaves an axis
alone or weakens it. If an implementation seems to need the other direction,
the axis definition is wrong -- stop and ask.
"""

from __future__ import annotations

import functools
from dataclasses import dataclass
from enum import Enum


class Axis(Enum):
	SIZE		= "size"
	OFFSET		= "offset"
	ACCESS		= "access"
	MUTATE		= "mutate"
	ADDRESS		= "address"
	ALIGN		= "align"
	REPR		= "repr"
	ATOMIC		= "atomic"
	CANONICAL	= "canonical"
	STAGE		= "stage"
	AUTH		= "auth"
	SECRECY		= "secrecy"
	EFFECT		= "effect"


# Domains, strongest first, exactly as section 11.1 orders them. This is the
# normative table; the code below reads it rather than restating it.
#
# `stage` is the one axis that increases rather than weakens, so it is listed
# in the direction of less usable and treated uniformly with the rest.
#
# `auth` is not ordered: it is a set-valued tag identity (doc/capability-axes).
# Meet still needs a direction, and Covered is the more constrained of the two,
# since mutating covered bytes marks a tag dirty. Where both sides are Covered
# the parameters are unioned rather than picked between -- see SET_VALUED.
DOMAINS: dict[Axis, tuple[str, ...]] = {
	Axis.SIZE:	("Fixed", "Bounded", "Unbounded"),
	# `DataPlaced` sits between `Dynamic` and `Scanned`: reaching it is one
	# read and an addition, so it is not a search -- but the number comes from
	# the message rather than from the members before it, so nothing about the
	# frame bounds it and it may point anywhere.
	#
	# `MessageStatic` is a constant measured from the message rather than from
	# the frame a reader holds (26.888). Below `FrameStatic`, because a view
	# cannot resolve it and every read takes the message and checks the bound.
	# Above `Dynamic`, because no member has to be read to find it.
	Axis.OFFSET:	("AbsoluteStatic", "FrameStatic", "MessageStatic", "Dynamic",
			 "DataPlaced", "Scanned"),
	Axis.ACCESS:	("Random", "Sequential"),
	Axis.MUTATE:	("InPlaceFixed", "InPlaceSlack", "Shifting",
			 "RewriteRequired", "Immutable"),
	Axis.ADDRESS:	("Stable", "FrameStable", "Unstable"),
	Axis.ALIGN:	("Aligned", "Unaligned"),
	Axis.REPR:	("MemoryIdentical", "ValueConverted", "TextConverted",
			 "ConditionallyConverted"),
	Axis.ATOMIC:	("AtomicWord", "NonAtomic"),
	Axis.CANONICAL:	("Canonical", "CanonicalGiven", "NonCanonical"),
	Axis.STAGE:	("CompileTime", "ParseTime", "TransformTime", "VerifyGated"),
	Axis.AUTH:	("Uncovered", "Covered"),
	Axis.SECRECY:	("Public", "Secret"),
	Axis.EFFECT:	("Pure", "EffectOnRead", "EffectOnWrite", "EffectBoth"),
}

# Axes whose parameter carries strength rather than identity. `Aligned(8)` is
# stronger than `Aligned(2)`; `AbsoluteStatic(0x04)` is not stronger or weaker
# than `AbsoluteStatic(0x08)`, it is simply a different offset.
NUMERIC_STRENGTH = frozenset({Axis.ALIGN})

# Axes whose parameters are a set. Meeting two values at the same base unions
# them rather than choosing: a struct spanning two tags is covered by both, and
# reporting one of them would lose the other -- which is exactly the information
# a caller needs to know what goes stale (section 14.2).
SET_VALUED = frozenset({Axis.AUTH})


@dataclass(frozen=True)
class Value:
	"""One axis value, with any parameters it carries."""

	base: str
	params: tuple[str, ...] = ()

	def render(self) -> str:
		if not self.params:
			return self.base
		return f"{self.base}({', '.join(self.params)})"

	def __str__(self) -> str:
		return self.render()


#: Each axis at its strongest, which is what one absent from a vector is.
STRONGEST: dict[Axis, Value] = {axis: Value(domain[0])
                                for axis, domain in DOMAINS.items()}


def rank(axis: Axis, value: Value) -> int:
	"""Position in the weakening order; larger is weaker."""
	domain = DOMAINS[axis]
	if value.base not in domain:
		raise ValueError(f"`{value.base}` is not a value of axis `{axis.value}`")
	return domain.index(value.base)


def is_at_least(axis: Axis, actual: Value, required: Value) -> bool:
	"""Whether `actual` is at least as strong as `required` on one axis."""
	actual_rank   = rank(axis, actual)
	required_rank = rank(axis, required)

	if actual_rank != required_rank:
		return actual_rank < required_rank

	if axis in NUMERIC_STRENGTH and actual.params and required.params:
		return int(actual.params[0]) >= int(required.params[0])

	return True


def meet_values(axis: Axis, left: Value, right: Value) -> Value:
	"""The weaker of two values on one axis.

	Meet is the worst case, never the best. Where both sides sit at the same
	base but carry a strength-bearing parameter, the smaller parameter wins.
	"""
	if left == right:
		return left

	if rank(axis, left) != rank(axis, right):
		return left if rank(axis, left) > rank(axis, right) else right

	if axis in NUMERIC_STRENGTH and left.params and right.params:
		return left if int(left.params[0]) <= int(right.params[0]) else right

	if axis in SET_VALUED and (left.params or right.params):
		merged = tuple(dict.fromkeys(left.params + right.params))
		return Value(left.base, merged)

	return left


@dataclass(frozen=True)
class Vector:
	"""One field's capability vector.

	Axes absent from `values` are at their strongest, which is the identity
	element: a fixed-size, byte-aligned, host-order scalar weakens nothing.
	"""

	values: tuple[tuple[Axis, Value], ...] = ()

	def __hash__(self) -> int:
		"""Worked out once: a large schema asks it of each member."""
		held: int | None = self.__dict__.get("hashed")
		if held is None:
			held = hash(self.values)
			object.__setattr__(self, "hashed", held)
		return held

	def get(self, axis: Axis) -> Value:
		for held, value in self.values:
			if held is axis:
				return value
		return STRONGEST[axis]

	def with_value(self, axis: Axis, value: Value) -> Vector:
		"""Set an axis, refusing to strengthen it.

		The refusal is an assertion rather than a diagnostic because it is an
		implementation error, not a schema error: invariant 2 of section 26 says
		no construct may strengthen a capability.
		"""
		current = self.get(axis)
		if rank(axis, value) < rank(axis, current):
			raise ValueError(
				f"cannot strengthen {axis.value} from {current} to {value}; "
				"no construct may strengthen a capability (project.md section 26)")

		kept = tuple((held, held_value) for held, held_value in self.values
		             if held is not axis)
		return Vector(kept + ((axis, value),))

	@functools.lru_cache(maxsize=4096)	# few differ, however many members
	def meet(self, other: Vector) -> Vector:
		"""Pointwise worst case. A struct's vector is the meet of its members'."""
		# Built in one go: axis by axis through `with_value`, which copies
		# the vector and compares again, this was a quarter of a large
		# schema's compile. A meet cannot strengthen, so nothing is lost.
		mine, theirs = dict(self.values), dict(other.values)
		return Vector(tuple(
			(axis, meet_values(axis, mine.get(axis) or STRONGEST[axis],
			                   theirs.get(axis) or STRONGEST[axis]))
			for axis in Axis))

	def is_at_least(self, other: Vector) -> bool:
		return all(is_at_least(axis, self.get(axis), other.get(axis)) for axis in Axis)

	def items(self) -> list[tuple[Axis, Value]]:
		return [(axis, self.get(axis)) for axis in Axis]


def strongest() -> Vector:
	"""The identity vector: every axis at its strongest value."""
	return Vector()


def meet_all(vectors: list[Vector]) -> Vector:
	result = strongest()
	for vector in vectors:
		result = result.meet(vector)
	return result
