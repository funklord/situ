"""Padding a Kaitai spec works out from its stream's position.

`size: (- _io.pos) % 4` pads to a multiple of four counted from the start of
the stream; situ's `pad_to(4)` counts from the start of the struct it is in
(0043). They are one where the struct starts at a multiple of four, wherever
it is used, and that is what is asked here before one is written for the
other (26.1903).
"""

from __future__ import annotations

import re
from collections.abc import Callable, Mapping
from typing import Any, Protocol

from situc import ksy_varint

#: `(4 - _io.pos) % 4`, whose first number may be any multiple of the last,
#: none among them, and the same with the position reduced beforehand.
_PADDING = re.compile(
	r"\(\s*(\d*)\s*-\s*_io\s*\.\s*pos\s*(?:%\s*(\d+)\s*)?\)\s*%\s*(\d+)")

_NUMBER = re.compile(r"[usf]([1248])(?:le|be)?")


class Declared(Protocol):
	"""A type of the spec: where it was declared, and what it says."""

	key: tuple[str, ...]
	spec: dict[str, Any]


def padded_to(attr: Mapping[str, Any]) -> int | None:
	"""What a member pads the stream to a multiple of, None of any other."""
	if any(key in attr for key in ("type", "repeat", "if", "pos", "io",
	                               "valid", "process", "terminator")):
		return None
	said = _PADDING.fullmatch(str(attr.get("size", "")).strip())
	if said is None:
		return None
	to = int(said[3])
	if to < 1 or int(said[1] or 0) % to or int(said[2] or to) != to:
		return None
	return to


def only_padding(spec: Mapping[str, Any]) -> int | None:
	"""What a type pads to that holds nothing else."""
	seq = spec.get("seq") or []
	if len(seq) != 1 or not isinstance(seq[0], dict) \
			or spec.get("instances") or spec.get("params"):
		return None
	return padded_to(seq[0])


class Starts:
	"""Which types start at a multiple of `to` wherever they are used.

	Assumed of every type at first and taken back from each one some use
	contradicts, until none does: a run of records each padded at its end
	starts each at a multiple because the one before it did.
	"""

	def __init__(self, types: "Mapping[tuple[str, ...], Declared]",
			resolve: "Callable[[str, Any], Declared | None]", to: int) -> None:
		self._types   = types
		self._resolve = resolve
		self._to      = to
		self._sizes: dict[tuple[str, ...], int | None] = {}
		self.aligned  = set(types)
		while True:
			self._sizes = {}
			wrong = {key for holder in types.values()
			         for key in self._contradicted(holder)}
			if not wrong & self.aligned:
				return
			self.aligned -= wrong

	def _contradicted(self, holder: Declared) -> set[tuple[str, ...]]:
		"""The types `holder` uses at what may be no multiple."""
		found: set[tuple[str, ...]] = set()
		at = 0 if holder.key in self.aligned else None
		for attr in holder.spec.get("seq") or []:
			if isinstance(attr, dict):
				found |= self._misplaced(attr, holder, at)
				at = self._after(attr, holder, at)
		for attr in (holder.spec.get("instances") or {}).values():
			if isinstance(attr, dict) and "value" not in attr:
				place = str(attr.get("pos", ""))
				found |= self._misplaced(
					attr, holder, int(place) % self._to if place.isdigit()
					else None)
		return found

	def _misplaced(self, attr: dict[str, Any], holder: Declared,
			at: int | None) -> set[tuple[str, ...]]:
		if "size" in attr or attr.get("size-eos") or "terminator" in attr:
			return set()		# a stream of its own, counted from its start
		used = [one for one in self._used(attr, holder) if one is not None]
		if at == 0 and ("repeat" not in attr
		                or self._element(attr, holder) == 0):
			return set()
		return {one.key for one in used}

	def _used(self, attr: dict[str, Any], holder: Declared
			) -> list[Declared | None]:
		"""The types a member may be of, None for one that is no type."""
		kind = attr.get("type")
		if isinstance(kind, dict):
			return [self._resolve(str(one), holder)
			        for one in (kind.get("cases") or {}).values()]
		return [self._resolve(str(kind), holder)] if kind else []

	def _after(self, attr: dict[str, Any], holder: Declared,
			at: int | None) -> int | None:
		"""How far past a multiple the stream stands behind a member."""
		if (to := padded_to(attr)) is not None:
			return 0 if to % self._to == 0 else None
		if "repeat" not in attr and "if" not in attr and "size" not in attr \
				and isinstance(attr.get("type"), str) \
				and (one := self._resolve(attr["type"], holder)) is not None \
				and (to := only_padding(one.spec)) is not None:
			return 0 if to % self._to == 0 else None
		size = self._element(attr, holder)
		if "repeat" in attr and size:
			count = str(attr.get("repeat-expr", ""))
			size = size * int(count) if count.isdigit() else None
		if at is None or size is None or "if" in attr and size % self._to:
			return None
		return (at + size) % self._to

	def _element(self, attr: dict[str, Any], holder: Declared) -> int | None:
		"""A member's size, or one element's of a run, less some multiple."""
		if "contents" in attr:
			said = attr["contents"]
			items = said if isinstance(said, list) else [said]
			return sum(len(one.encode("utf-8")) if isinstance(one, str) else 1
			           for one in items) % self._to
		if "size" in attr:
			size = str(attr["size"])
			return int(size) % self._to if size.isdigit() else None
		kind = attr.get("type")
		if kind is None or attr.get("size-eos") or ksy_varint.MARK in attr:
			return None
		if isinstance(kind, dict):
			sizes = {self._kind(str(one), holder)
			         for one in (kind.get("cases") or {}).values()}
			if not any(str(one) == "_" for one in kind.get("cases") or {}):
				sizes.add(0)		# no case matches, and nothing is read
			return sizes.pop() if len(sizes) == 1 else None
		return self._kind(str(kind), holder)

	def _kind(self, kind: str, holder: Declared) -> int | None:
		if number := _NUMBER.fullmatch(kind):
			return int(number[1]) % self._to
		used = self._resolve(kind, holder)
		if used is None:
			return None
		if used.key not in self._sizes:
			self._sizes[used.key] = None		# of itself, not known
			at: int | None = 0 if used.key in self.aligned else None
			for attr in used.spec.get("seq") or []:
				at = self._after(attr, used, at) \
					if isinstance(attr, dict) else None
			self._sizes[used.key] = at if used.key in self.aligned else None
		return self._sizes[used.key]
