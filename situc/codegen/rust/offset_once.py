"""An accessor asks a measure once, in Rust (26.1211).

C's rewrite (`situc/codegen/c/offset_once.py`) in this backend's spelling:
a function calling the same measure -- `self._walked(n)`,
`self.X_extent()`, through `self.as_ref()` in a setter -- more than once
holds the answer in a local before the first use, where nothing writes
before a later use and the first use is a statement of the function's own.
"""

from __future__ import annotations

import re

_HEAD = re.compile(r"^\t(?:pub(?:\(crate\))? )?fn \w+(?:<[^>]*>)?\(&(?:mut )?self[^)]*\)"
                   r"(?: -> [^{]+)? \{$")
_MEASURE = re.compile(r"\bself\.(?:as_ref\(\)\.)?(_walked\(\d+\)|\w+_extent\(\))")
_WRITES = re.compile(r"\bsitu_rt::write\w*\(|\bcopy_from_slice\(|"
                     r"\bcopy_within\(|\bself\.set_\w+\(|\.fill\(")


def rewrite(module: str) -> str:
	lines = module.split("\n")
	# A getter answering a number is a measure too (C++'s 26.1211 note).
	# Only a getter guarding its own read: one at a constant offset trusts
	# a guard beside it, and moved ahead of that guard reads past the end.
	getters = set(re.findall(r"^\tpub fn ([a-z]\w*)\(&self\) -> "
	                         r"(?:u\d+|i\d+|usize|bool) \{\n"
	                         r"(?=(?:(?!\n\t\}).)*(?:saturating_sub|remaining\())",
	                         module, re.M | re.S))
	out: list[str] = []
	at = 0
	while at < len(lines):
		line = lines[at]
		if _HEAD.match(line) is None:
			out.append(line)
			at += 1
			continue
		end = lines.index("\t}", at + 1)
		out.extend([line, *_once(lines[at + 1:end], getters), "\t}"])
		at = end + 1
	return "\n".join(out)


def _once(body: list[str], getters: set[str]) -> list[str]:
	text = "\n".join(body)
	if "at_once_" in text:
		return body
	counts: dict[str, int] = {}
	for found in _MEASURE.finditer(text):
		counts[found.group(1)] = counts.get(found.group(1), 0) + 1
	for found in re.finditer(r"\bself\.(?:as_ref\(\)\.)?([a-z]\w*)\(\)", text):
		if found.group(1) in getters:
			called = f"{found.group(1)}()"
			counts[called] = counts.get(called, 0) + 1
	held = 0
	for called, count in sorted(counts.items()):
		if count < 2:
			continue
		pattern = re.compile(rf"\bself\.(?:as_ref\(\)\.)?{re.escape(called)}")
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
		spelled = pattern.search(body[first])
		assert spelled is not None
		name = f"at_once_{held}"
		held += 1
		body = [pattern.sub(name, one) for one in body]
		body.insert(first, f"\t\tlet {name} = {spelled.group(0)};")
	return body
