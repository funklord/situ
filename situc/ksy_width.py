"""The sizes a Kaitai spec states of a struct that has that size (26.1963).

`size: 16, type: header` gives the member a stream of its own. situ says
that as the one arm of a variant of 16 bytes, and a condition reads nothing
out of an arm, so an iNES file whose trainer is there `if:
header.f6.trainer` was cut short at it. Where `header` takes 16 bytes
whatever it holds, the stream says nothing the struct does not, and the
member is the struct. Where it takes fewer, the rest are bytes behind it.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable
from typing import Any

_BITS = re.compile(r"b([1-9][0-9]*)(le|be)?$")

#: What a member's keys may be for its width to be that of what it is.
_VARIES = ("if", "repeat", "size-eos", "terminator", "process")

Width = Callable[[dict[str, Any]], "int | None"]
Resolve = Callable[[str, Any], Any]


def _asks_outside(spec: dict[str, Any]) -> bool:
	"""Whether a type asks about the stream it is in -- a place in it, how
	long it is, its end -- or about what holds it. What cannot be read there
	leaves the member its bytes, and those need the size: zip's `flags`
	reads the method behind it."""
	placed = any(isinstance(one, dict) and ("pos" in one or "io" in one)
	             for one in (spec.get("instances") or {}).values())
	own = {key: value for key, value in spec.items() if key != "types"}
	return placed or re.search(r"\b_(?:io|parent|root)\b",
	                           repr(own)) is not None


def _reaches_out(kind: Any, resolve: Resolve, seen: set[int]) -> bool:
	"""Whether a type, or one it holds at any depth, asks outside itself: a
	file held in another is a stream for the sake of a table in a command
	in it, whose places count from where it begins."""
	if id(kind) in seen:
		return False
	seen.add(id(kind))
	if _asks_outside(kind.spec):
		return True
	for attr in [*(kind.spec.get("seq") or []),
	             *(kind.spec.get("instances") or {}).values()]:
		held = attr.get("type") if isinstance(attr, dict) else None
		for one in (list((held.get("cases") or {}).values())
		            if isinstance(held, dict) else [held]):
			target = resolve(str(one), kind)
			if target is not None and _reaches_out(target, resolve, seen):
				return True
	return False


def width(kind: Any, fixed: Width, resolve: Resolve,
          within: tuple[int, ...] = ()) -> int | None:
	"""The bytes a type takes whatever it holds, or None."""
	if id(kind) in within or not within and _reaches_out(kind, resolve,
	                                                     set()):
		return None
	total, bits, order = 0, 0, None
	for attr in kind.spec.get("seq") or []:
		if not isinstance(attr, dict):
			return None
		text = attr.get("type")
		held = _BITS.match(str(text))
		if held is not None and not any(key in attr for key in _VARIES):
			# Bits of the other order would start a byte of their own.
			if order not in (None, held.group(2)) and bits:
				return None
			order = held.group(2)
			bits += int(held.group(1))
			continue
		total, bits = total + (bits + 7) // 8, 0
		one = fixed(attr)
		if one is None:
			if not isinstance(text, str) \
					or any(key in attr for key in _VARIES):
				return None
			if "size" in attr:
				size = attr["size"]
				one = size if type(size) is int else None
			else:
				target = resolve(text, kind)
				one = None if target is None else width(
					target, fixed, resolve, (*within, id(kind)))
			if one is None:
				return None
		total += one
	return total + (bits + 7) // 8


def unframe(kinds: Iterable[Any], fixed: Width, resolve: Resolve) -> None:
	"""Drop each size that is the width of the struct it is stated of, and
	write what one states beyond that as bytes."""
	every = list(kinds)
	said  = repr([kind.spec for kind in every])
	for kind in every:
		members = list(kind.spec.get("seq") or [])
		placed  = [(name, one) for name, one in
		           (kind.spec.get("instances") or {}).items()
		           if isinstance(one, dict) and "value" not in one]
		wider: list[tuple[int, dict[str, Any]]] = []
		for index, (name, attr) in enumerate(
				[(str(one.get("id")), one) for one in members
				 if isinstance(one, dict)] + placed):
			size, text = attr.get("size"), attr.get("type")
			if type(size) is not int or not isinstance(text, str) \
					or "process" in attr or "terminator" in attr \
					or re.search(rf"\b{re.escape(name)}\._io\b", said):
				continue
			target = resolve(text, kind)
			taken  = None if target is None \
				else width(target, fixed, resolve)
			if taken is None or taken > size:
				continue
			if taken == size:
				del attr["size"]
			elif index < len(members) and "repeat" not in attr \
					and "if" not in attr:
				del attr["size"]
				wider.append((members.index(attr), {
					"id": f"{name}_rest", "size": size - taken}))
		for at, rest in reversed(wider):
			members.insert(at + 1, rest)
		if wider:
			kind.spec["seq"] = members
