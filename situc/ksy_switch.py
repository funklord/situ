"""A Kaitai switch over strings, as one over which of them it is.

`switch-on: type` with a case for each of `"PLTE"` and `"IDAT"` chooses by
bytes, and situ's `switch` by a number. The number is the case's own, from 1,
and 0 of none: `(type == "PLTE") * 1 + (type == "IDAT") * 2`, whose
comparisons are read as any of bytes written out are (26.1969).
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from typing import Any

#: The mark of a type switched so: what each number stands for.
LABELS = "-situ-labels"

_LITERAL = re.compile(r"""\s*("[^"\\]*"|'[^']*'|\[[^\[\]"']*\])\s*""")


def _held(spec: dict[str, Any]) -> Iterator[dict[str, Any]]:
	for attr in [*(spec.get("seq") or []),
	             *(spec.get("instances") or {}).values()]:
		if isinstance(attr, dict):
			yield attr
	for one in (spec.get("types") or {}).values():
		if isinstance(one, dict):
			yield from _held(one)


def _sum(parts: list[str]) -> str:
	"""The parts added in halves: a chain is as deep in parentheses as it is
	long once each operation has its own, and Python reads 200 of them."""
	if len(parts) == 1:
		return parts[0]
	half = len(parts) // 2
	return f"({_sum(parts[:half])}) + ({_sum(parts[half:])})"


def number(spec: dict[str, Any]) -> None:
	"""Give each case of a switch over strings its number."""
	for attr in _held(spec):
		kind = attr.get("type")
		if not isinstance(kind, dict):
			continue
		cases  = kind.get("cases") or {}
		labels = [label for label in cases if label != "_"]
		found  = [_LITERAL.fullmatch(label) if isinstance(label, str)
		          else None for label in labels]
		if not labels or not all(found):
			continue
		on   = str(kind.get("switch-on", "")).strip()
		said = [one[1] for one in found if one]
		attr["type"] = {
			**kind,
			"switch-on": _sum([f"({on} == {label}) * {at}"
			                   for at, label in enumerate(said, 1)]),
			"cases": {**{at: cases[label]
			             for at, label in enumerate(labels, 1)},
			          **({"_": cases["_"]} if "_" in cases else {})},
			LABELS: dict(enumerate(said, 1))}
