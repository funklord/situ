"""An accessor asks its member's offset once (26.1211).

A member placed behind one of no one size has an offset function that
measures what is in front of it, and an accessor asked it twice: once to
see the member fits the view, once to read or write it --

    return situ_in_bounds(view, situ_resource_rtype_offset(view), 2u)
        ? (uint16_t)(situ_get_be16((situ_base(view)
                                   + situ_resource_rtype_offset(view)) + 0u))
        : (uint16_t)0;

GCC does not merge the two at `-Os`: `rtype` read, `ttl` read and `ttl`
written on a DNS resource cost 966 instructions, each a walk of the owner
name twice, and 497 with one walk. Rather than teach each of the templates
that write accessors, the finished header is rewritten: in a function
calling the same `situ_..._offset(view)` more than once, the answer is held
in a local declared just before the first use.

Exact, because an offset is a function of the view and its bytes alone,
and so only where nothing in the function writes before a later use: a
write before one -- a shifting setter that moves bytes, then places what
follows -- leaves the function as it was. So does a first use inside a
nested block, where the local would not reach the others.
"""

from __future__ import annotations

import re

_DEFINITION = re.compile(r"^static inline [\w ]+?\**\b(\w+)\(")
_OFFSET = re.compile(r"\b(\w+_offset)\(view\)")
_WRITES = re.compile(r"\bsitu_(?:put\w*|set_bits\w*|msg_touch|move\w*)\(|"
                     r"\bmemmove\(|\bmemcpy\(")


def rewrite(header: str) -> str:
	lines = header.split("\n")
	out: list[str] = []
	at = 0
	while at < len(lines):
		line = lines[at]
		if _DEFINITION.match(line) is None or line.rstrip().endswith(";") \
				or at + 1 >= len(lines) or lines[at + 1] != "{":
			out.append(line)
			at += 1
			continue
		end = at + 2
		while end < len(lines) and lines[end] != "}":
			end += 1
		if end >= len(lines):
			out.extend(lines[at:])
			break
		out.extend([line, "{", *_once(lines[at + 2:end]), "}"])
		at = end + 1
	return "\n".join(out)


def _once(body: list[str]) -> list[str]:
	"""A function body with each repeated offset asked once, where exact."""
	text = "\n".join(body)
	if "at_once_" in text:
		return body
	counts: dict[str, int] = {}
	for found in _OFFSET.finditer(text):
		counts[found.group(1)] = counts.get(found.group(1), 0) + 1
	held = 0
	for called, count in sorted(counts.items()):
		if count < 2:
			continue
		uses = [index for index, line in enumerate(body)
		        if f"{called}(view)" in line]
		first = uses[0]
		if not body[first].startswith("\t") or body[first].startswith("\t\t"):
			continue
		writes = [index for index, line in enumerate(body)
		          if _WRITES.search(line)]
		# A write strictly before a use could have moved what it measures;
		# a write on the use's own line is the use (`put(base + offset)`).
		# In a loop a write after a use comes before the next pass's use.
		if any(write < use for write in writes for use in uses) or (
				writes and any(re.search(r"\b(?:while|for|loop)\b", one)
				               for one in body)):
			continue
		name = f"at_once_{held}"
		held += 1
		body = [one.replace(f"{called}(view)", name) for one in body]
		body.insert(first, f"\tconst uint32_t {name} = {called}(view);")
	return body
