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
#: A getter and an extent are measures too: a variant's length reads its
#: discriminant once per arm, `rtype` six times in a DNS resource's extent.
_OFFSET = re.compile(r"\b(situ_\w+_(?:offset|get|extent))\(view\)")
_WRITES = re.compile(r"\bsitu_(?:put\w*|set_bits\w*|msg_touch|move\w*)\(|"
                     r"\bmemmove\(|\bmemcpy\(")


def rewrite(header: str, source: str | None = None) -> tuple[str, str]:
	"""The header and the source with each repeated measure asked once.

	The source's checks too (26.1215): a JSON value's check asked `kind`
	-- a whitespace scan -- once per arm and once per arm's length, with
	the header's own answer types for the locals."""
	returns = _returns(header)
	return _functions(header, returns, _DEFINITION), \
		_functions(source or "", returns, _SOURCE_DEFINITION, eager=False)


#: A function the source defines: a check, a fast check, a builder.
_SOURCE_DEFINITION = re.compile(r"^(?:static )?[\w ]+?\**\b(\w+)\(.*\)$")


def _returns(header: str) -> dict[str, str]:
	# What each function hands back, for the local holding its answer.
	returns = {found.group(2): found.group(1) for found in re.finditer(
		r"^static inline ([\w ]+?) (\w+)\(situ_view_t view\)$", header, re.M)}
	# A getter moves ahead of its first use only where it guards its own
	# read. One at a constant offset reads unguarded, trusting the guard
	# beside it in the same expression -- `fits && x_get(view) == 1` -- and
	# held in a local ahead of that guard it read past a missing value.
	# An offset and an extent answer safely on any view.
	bodies: dict[str, str] = {}
	for found in re.finditer(r"^static inline [\w ]+? (\w+_get)\(situ_view_t"
	                         r" view\)\n\{\n(.*?)\n\}", header, re.M | re.S):
		bodies.setdefault(found.group(1), found.group(2))
	for name in [one for one in returns if one.endswith("_get")]:
		if "situ_in_bounds(" not in bodies.get(name, ""):
			del returns[name]
	return returns


def _functions(text: str, returns: dict[str, str],
		definition: re.Pattern[str], eager: bool = True) -> str:
	lines = text.split("\n")
	out: list[str] = []
	at = 0
	while at < len(lines):
		line = lines[at]
		if definition.match(line) is None or line.rstrip().endswith(";") \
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
		out.extend([line, "{", *_once(lines[at + 2:end], returns, eager),
		            "}"])
		at = end + 1
	return "\n".join(out)


def _once(body: list[str], returns: dict[str, str],
		eager: bool = True) -> list[str]:
	"""A function body with each repeated offset asked once, where exact.

	Not `eager`, only where the first use is asked whatever happens: a
	check's arm lengths stand in a cascade on the discriminant, and held
	ahead of it CBOR's item measured all five arms (0.51, 26.1215)."""
	text = "\n".join(body)
	# A function that sets up a view of its own -- `required` frames the
	# bytes it is handed -- measures a different view after that line.
	if "at_once_" in text or re.search(r"^\s+view(?:\.\w+)?\s*=[^=]", text,
	                                   re.M):
		return body
	counts: dict[str, int] = {}
	for found in _OFFSET.finditer(text):
		counts[found.group(1)] = counts.get(found.group(1), 0) + 1
	held = 0
	for called, count in sorted(counts.items()):
		if count < 2 or called not in returns:
			continue
		uses = [index for index, line in enumerate(body)
		        if f"{called}(view)" in line]
		first = uses[0]
		if not body[first].startswith("\t") or body[first].startswith("\t\t"):
			continue
		if not eager and re.search(r"\?|&&|\|\|",
		                           body[first].split(f"{called}(view)")[0]):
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
		body.insert(first, f"\tconst {returns[called]} {name}"
		                   f" = {called}(view);")
	return body
