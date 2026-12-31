"""The variable-length numbers of Kaitai's library, as situ's (26.1904).

Kaitai has no such number: `vlq_base128_be` and `vlq_base128_le`, which
MIDI, SQLite, protobuf and dex import, are a run of bytes of one flag and
seven bits, and a `value` summed over the run by its index. situ reads the
run and can say no such sum, so nothing sized by one could be read. It has
the number itself, `varint_type`, and a type of that shape is put as one
field, `value`, which is what everything else asks of it.
"""

from __future__ import annotations

import re
from typing import Any

#: The mark a field of such a type carries, by its encoding.
MARK = "-situ-varint"

#: What each `value` begins with, spaces and brackets aside.
_HIGH_FIRST = "groups[last].value+last>=1?groups[last-1].value<<7:0"
_LOW_FIRST  = "groups[0].value+len>=2?groups[1].value<<7:0"

#: What the run and the sum are made of, which nothing else asks for.
_WORKINGS = frozenset({"last", "value"})


def _bare(text: Any) -> str:
	return re.sub(r"[\s()]", "", str(text))


def _summed(spec: dict[str, Any], group: dict[str, Any]) -> str | None:
	"""Which end the sum puts the first group at."""
	instances = spec.get("instances") or {}
	value     = instances.get("value")
	if not isinstance(value, dict):
		return None
	said = _bare(value.get("value"))
	if "<<" in said and said.count("<<") != 7:
		return None		# a sum of fewer groups is another number
	if said.startswith(_HIGH_FIRST) and _bare(
			(instances.get("last") or {}).get("value")) == "groups.size-1":
		return "be128"
	if said.startswith(_LOW_FIRST):
		return "leb128"
	# Since 2024 a group is handed the sum so far and what it is worth.
	so_far = (group.get("instances") or {}).get("interm_value")
	worth  = _bare((spec["seq"][0]).get("type"))
	if said == "groups.last.interm_value" and isinstance(so_far, dict) \
			and _bare(so_far.get("value")).startswith(
				"prev_interm_value+value*multiplier") \
			and "groups[_index-1].multiplier*128" in worth \
			and worth.endswith(":1"):
		return "leb128"
	return None


def _written_out(spec: dict[str, Any]) -> bool:
	"""Whether a type is a LEB128 number of up to ten bytes with a member
	to each byte, there where the one before it says so, as Mach-O's
	`uleb128` is, and a `value` that sums them (26.1964)."""
	seq   = spec.get("seq") or []
	value = (spec.get("instances") or {}).get("value")
	if len(seq) != 10 or not isinstance(value, dict):
		return False
	names = [str(one.get("id")) if isinstance(one, dict) else ""
	         for one in seq]
	for index, one in enumerate(seq):
		asked = {"id", "type"} if index == 0 else {"id", "type", "if"}
		if not isinstance(one, dict) or one.get("type") != "u1" \
				or {key for key in one if key not in
				    ("doc", "doc-ref")} != asked \
				or index and _bare(one["if"]).lower() \
				!= f"{names[index - 1]}&0x80!=0":
			return False
	# A byte's part is left out where one before it said it was the last.
	# Which byte is asked is not looked at: Mach-O asks the eighth of the
	# tenth, whose value of nine bytes is then no number.
	parts = re.split(r"\+\w+&0x80==0\?0:", _bare(value.get("value")))
	return parts == [f"{name}%128<<{7 * index}"
	                 for index, name in enumerate(names)]


def encoding(spec: dict[str, Any]) -> str | None:
	"""The encoding of a type that is one such number, None of another."""
	if _written_out(spec):
		return "leb128"
	seq = spec.get("seq") or []
	if len(seq) != 1 or not isinstance(seq[0], dict) \
			or seq[0].get("id") != "groups" \
			or seq[0].get("repeat") != "until" \
			or _bare(seq[0].get("repeat-until")) != "not_.has_next" \
			or (spec.get("meta") or {}).get("bit-endian", "be") != "be":
		return None
	name  = _bare(seq[0].get("type")).split("_index")[0]
	group = (spec.get("types") or {}).get(name)
	if not isinstance(group, dict):
		return None
	bits = [(one.get("id"), one.get("type"))
	        for one in group.get("seq") or [] if isinstance(one, dict)]
	if bits != [("has_next", "b1"), ("value", "b7")]:
		return None
	return _summed(spec, group)


def replace(spec: dict[str, Any]) -> None:
	"""Put each such type in a spec, and the spec if it is one, as a field."""
	found = encoding(spec)
	if found is None:
		for one in (spec.get("types") or {}).values():
			if isinstance(one, dict):
				replace(one)
		return
	value = (spec.get("instances") or {}).get("value") or {}
	left  = sorted(set(spec.get("instances") or {}) - _WORKINGS)
	if len(spec["seq"]) > 1:
		left = [str(one["id"]) for one in spec["seq"]] + left
	spec["seq"] = [{"id": "value", "type": "u8", MARK: found,
	                "-situ-left": left,
	                **({"doc": value["doc"]} if "doc" in value else {})}]
	spec["instances"] = {}
	spec["types"]     = {}
