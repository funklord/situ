"""An accessor asks a measure once, in C++ (26.1211).

C's rewrite (`situc/codegen/c/offset_once.py`) in this backend's spelling.
A C++ accessor places its member by an expression over what is in front of
it -- `walked_(0u)`, `owner_extent()` -- and wrote it twice, once to see
the member fits and once to read or write it; each is a walk. In a method
calling the same measure more than once, the answer is held in a local
declared before the first use, under the same two conditions: nothing in
the method writes before a later use, and the first use is a statement of
the method's own rather than inside a nested block.
"""

from __future__ import annotations

import re

_HEAD = re.compile(r"^\t(?:\[\[nodiscard\]\] )?[\w:<>]+ \w+\([^()]*\)"
                   r"(?: const)? noexcept$")
_MEASURE = re.compile(r"(?<![\w.>:])(?:this->)?(walked_\(\d+u\)|\w+_extent\(\))")
#: A run asked whether the frame holds it.
_FITS = re.compile(r"^\t\tif \(!\w+_fits\(\)\) \{$")
_WRITES = re.compile(r"\bsitu_(?:put\w*|set_bits\w*|msg_touch|move\w*)\(|"
                     r"\bmemmove\(|\bmemcpy\(|\bset_\w+\(|\btouch\(")


def rewrite(header: str) -> str:
	lines = header.split("\n")
	# A getter answering a number is a measure too: a variant's length reads
	# its discriminant once per arm. Keyed by name, with its type.
	getters = {found.group(2): found.group(1) for found in re.finditer(
		r"^\t\[\[nodiscard\]\] (std::u?int\d+_t|bool) ([a-z]\w*)\(\)"
		r" const noexcept\n\t\{\n(?=(?:(?!\n\t\}).)*situ_in_bounds\()",
		header, re.M | re.S)}
	# Only a getter guarding its own read (C's 26.1211 note): one at a
	# constant offset trusts a guard beside it, and moved ahead of that
	# guard read past a missing value under ASan.
	out: list[str] = []
	at = 0
	while at < len(lines):
		line = lines[at]
		if _HEAD.match(line) is None or at + 1 >= len(lines) \
				or lines[at + 1] != "\t{":
			out.append(line)
			at += 1
			continue
		end = lines.index("\t}", at + 2)
		out.extend([line, "\t{", *_once(lines[at + 2:end], getters), "\t}"])
		at = end + 1
	return "\n".join(out)


def _fitted(body: list[str]) -> list[str]:
	"""A run whose place the message decides is asked whether it fits with
	every such member, and again with every counted one, each a walk of the
	run and of what is ahead of it. The second, the same lines, goes with
	the comment over it; `check` writes nothing between them."""
	seen: set[tuple[str, ...]] = set()
	out: list[str] = []
	at = 0
	while at < len(body):
		asked = tuple(body[at:at + 4])
		if _FITS.match(body[at]) and len(asked) == 4 and asked[3] == "\t\t}":
			if asked in seen:
				if out and out[-1].endswith("*/"):
					while not out[-1].startswith("\t\t/* "):
						out.pop()
					out.pop()
				at += 4
				continue
			seen.add(asked)
		out.append(body[at])
		at += 1
	return out


def _once(body: list[str], getters: dict[str, str]) -> list[str]:
	body = _fitted(body)
	text = "\n".join(body)
	if "at_once_" in text:
		return body
	counts: dict[str, int] = {}
	for found in _MEASURE.finditer(text):
		counts[found.group(1)] = counts.get(found.group(1), 0) + 1
	for found in re.finditer(r"(?<![\w.>:])(?:this->)?([a-z]\w*)\(\)", text):
		if found.group(1) in getters and f"{found.group(1)}()" not in counts:
			called = f"{found.group(1)}()"
			counts[called] = len(re.findall(
				rf"(?<![\w.>:])(?:this->)?{re.escape(found.group(1))}\(\)", text))
	held = 0
	for called, count in sorted(counts.items()):
		if count < 2:
			continue
		pattern = re.compile(rf"(?<![\w.>:])(?:this->)?{re.escape(called)}")
		uses = [index for index, line in enumerate(body)
		        if pattern.search(line)]
		first = uses[0]
		if not body[first].startswith("\t\t") \
				or body[first].startswith("\t\t\t"):
			continue
		writes = [index for index, line in enumerate(body)
		          if _WRITES.search(line)]
		# In a loop a write after a use comes before the next pass's use.
		if any(write < use for write in writes for use in uses) or (
				writes and any(re.search(r"\b(?:while|for|loop)\b", one)
				               for one in body)):
			continue
		name = f"at_once_{held}"
		held += 1
		body = [pattern.sub(name, one) for one in body]
		# `auto`: the same name answers a number in one class and an enum
		# in another (TLS's `kind`), so a type read by name was wrong.
		# Through `this`: a local of the method may share the getter's name
		# (`check`'s `sink`, a member called `sink`).
		body.insert(first, f"\t\tconst auto {name} = this->{called};")
	return body
