"""The numbers a Kaitai spec writes as text, as situ's (26.1906).

Kaitai reads `num_images` as three characters and asks `num_images.to_i`
wherever it wants the number. situ says it where the member is declared,
`decimal u64 num_images[3] [padded]`, so a text member asked for its number,
and for nothing else, is one.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterator
from typing import Any

#: The mark such a member carries, and its situ type.
MARK = "-situ-decimal"

#: The digits that hold any number of 64 bits, less one.
_WIDEST = 19

#: What sizes something, where a number below zero is refused.
_SIZING = ("size", "repeat-expr", "pos")


def _types(spec: dict[str, Any]) -> Iterator[dict[str, Any]]:
	yield spec
	for one in (spec.get("types") or {}).values():
		if isinstance(one, dict):
			yield from _types(one)


def _members(spec: dict[str, Any]) -> list[dict[str, Any]]:
	return [one for one in [*(spec.get("seq") or []),
	                        *(spec.get("instances") or {}).values()]
	        if isinstance(one, dict)]


def _text(attr: dict[str, Any]) -> bool:
	"""Whether a member is text situ can read as one number."""
	if attr.get("type") not in ("str", "strz") or not attr.get("id") \
			or {"repeat", "if", "valid", "include", "process", "size-eos",
			    "consume", "eos-error"} & set(attr):
		return False
	if "size" in attr:
		return isinstance(attr["size"], int) \
			and 0 < attr["size"] <= _WIDEST and attr["type"] == "str" \
			and attr.get("terminator") in (None, 0, 0x20) \
			and attr.get("pad-right") in (None, 0, 0x20)
	ends = attr.get("terminator", 0 if attr["type"] == "strz" else None)
	return isinstance(ends, int) and not chr(ends).isdigit()


def mark(spec: dict[str, Any], texts: Callable[[dict[str, Any]], list[str]]
		) -> None:
	"""Mark each text member whose number alone is asked for."""
	kinds = list(_types(spec))
	said  = [[text for one in _members(kind) for text in texts(one)]
	         for kind in kinds]
	every = [text for some in said for text in some]
	sized = [str(one[key]) for kind in kinds for one in _members(kind)
	         for key in _SIZING if key in one]
	named: dict[str, int] = {}
	for kind in kinds:
		for one in kind.get("seq") or []:
			if isinstance(one, dict):
				named[str(one.get("id"))] = named.get(str(one.get("id")), 0) + 1
	for kind, own in zip(kinds, said, strict=True):
		for attr in kind.get("seq") or []:
			if not isinstance(attr, dict) or not _text(attr):
				continue
			name  = re.escape(str(attr["id"]))
			here  = [(rf"(?<![\w.]){name}\b", own)]
			# Through a path, `header.num.to_i`, whose member is known by
			# its name alone: taken only where one type has it.
			if named[str(attr["id"])] == 1:
				here.append((rf"\.\s*{name}\b", every))
			asked = [hit for pattern, among in here for text in among
			         for hit in re.finditer(pattern + r"(\.to_i\b)?", text)]
			if not asked or not all(hit[1] for hit in asked):
				continue
			wanted = [str(raw) for raw, one
			          in (kind.get("instances") or {}).items()
			          if isinstance(one, dict)
			          and re.search(rf"\b{name}\.to_i\b",
			                        str(one.get("value", "")))]
			sizes = any(re.search(rf"\b(?:{'|'.join([name, *wanted])})\b", one)
			            for one in sized)
			attr[MARK] = "u64" if sizes or not wanted else "i64"
