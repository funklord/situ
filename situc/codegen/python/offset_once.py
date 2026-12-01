"""An accessor asks a measure once, in Python (26.1211).

C's rewrite (`situc/codegen/c/offset_once.py`) in this backend's spelling,
where each repeat is also a call: a method or property reading the same
measure -- `self._walked()`, a `self.X_extent` property -- more than once
holds the answer in a local before the first use, where nothing writes
before a later use and the first use is a statement of the method's own.
"""

from __future__ import annotations

import re

_HEAD = re.compile(r"^\tdef \w+\(self[^)]*\)(?: -> [^:]+)?:$")
_MEASURE = re.compile(r"\bself\.(_walked\(\)|\w+_extent)\b(?![(_\w])")
_WRITES = re.compile(r"\bself\._write\w*\(|\.buffer\[[^]]*\]\s*=|"
                     r"\bself\.\w+\s*=(?!=)|\.touch\(")


def rewrite(module: str) -> str:
	lines = module.split("\n")
	out: list[str] = []
	at = 0
	while at < len(lines):
		line = lines[at]
		if _HEAD.match(line) is None:
			out.append(line)
			at += 1
			continue
		end = at + 1
		while end < len(lines) and (not lines[end].strip()
		                            or lines[end].startswith("\t\t")):
			end += 1
		while end > at + 1 and not lines[end - 1].strip():
			end -= 1
		out.extend([line, *_once(lines[at + 1:end])])
		at = end
	return "\n".join(out)


def _once(body: list[str]) -> list[str]:
	text = "\n".join(body)
	if "at_once_" in text:
		return body
	counts: dict[str, int] = {}
	for found in _MEASURE.finditer(text):
		counts[found.group(1)] = counts.get(found.group(1), 0) + 1
	held = 0
	for called, count in sorted(counts.items()):
		if count < 2:
			continue
		pattern = re.compile(rf"\bself\.{re.escape(called)}"
		                     + (r"" if called.endswith(")") else r"\b(?![(_\w])"))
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
		body.insert(first, f"\t\t{name} = self.{called}")
	return body
