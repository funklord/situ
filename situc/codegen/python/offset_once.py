"""An accessor asks a measure once, in Python (26.1211).

C's rewrite (`situc/codegen/c/offset_once.py`) in this backend's spelling,
where each repeat is also a call: a method or property reading the same
measure -- `self._walked()`, a `self.X_extent` property -- more than once
holds the answer in a local before the first use, where nothing writes
before a later use and the first use is a statement of the method's own.

A getter is a measure too where it cannot raise -- one placed by a scan
answers 0 where the frame does not reach it -- and so is a lead asked at
a constant: a JSON value's checks read `kind`, a whitespace scan, once
per arm (26.1214).
"""

from __future__ import annotations

import re

_HEAD = re.compile(r"^\tdef \w+\(self[^)]*\)(?: -> [^:]+)?:$")
#: With no `\b` after the call's `)`, where there is none to match: it was
#: there, and `self._walked()` was never once held.
_MEASURE = re.compile(r"\bself\.(_walked\(\)|\w+_extent\b(?![(_\w]))")
#: A run asked whether the frame holds it, and what is raised if not.
_FITS = re.compile(r"^\t\tif not self\.\w+_fits\(\):$")
_WRITES = re.compile(r"\bself\._write\w*\(|\.buffer\[[^]]*\]\s*=|"
                     r"\bself\.\w+\s*=(?!=)|\.touch\(")


_CLASS = re.compile(r"^class (\w+)\(View\):$")
_GETTER = re.compile(r"^\tdef (\w+)\(self\) -> int:$")


def _pure(lines: list[str]) -> dict[str, set[str]]:
	"""Each class's getters that read a number and cannot raise."""
	found: dict[str, set[str]] = {}
	owner = ""
	for at, line in enumerate(lines):
		named = _CLASS.match(line)
		if named is not None:
			owner = named.group(1)
			continue
		getter = _GETTER.match(line)
		if getter is None or not owner or lines[at - 1] != "\t@property":
			continue
		end = at + 1
		while end < len(lines) and (not lines[end].strip()
		                            or lines[end].startswith("\t\t")):
			end += 1
		body = "\n".join(lines[at + 1:end])
		if "raise" not in body and re.search(
				r"\breturn self\._(?:read|bits)\(", body):
			found.setdefault(owner, set()).add(getter.group(1))
	return found


def rewrite(module: str) -> str:
	lines = module.split("\n")
	pure = _pure(lines)
	out: list[str] = []
	owner = ""
	at = 0
	while at < len(lines):
		line = lines[at]
		named = _CLASS.match(line)
		if named is not None:
			owner = named.group(1)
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
		out.extend([line, *_once(lines[at + 1:end], pure.get(owner, set()))])
		at = end
	return "\n".join(out)


def _fitted(body: list[str]) -> list[str]:
	"""A run whose place the message decides is asked whether it fits with
	every such member, and again with every counted one, each a walk of the
	run and of what is ahead of it. The second, the same two lines, goes
	with the comment over it; `validate` writes nothing between them."""
	seen: set[tuple[str, str]] = set()
	out: list[str] = []
	at = 0
	while at < len(body):
		if _FITS.match(body[at]) and at + 1 < len(body):
			asked = (body[at], body[at + 1])
			if asked in seen:
				while out and out[-1].startswith("\t\t# "):
					out.pop()
				at += 2
				continue
			seen.add(asked)
		out.append(body[at])
		at += 1
	return out


def _once(body: list[str], pure: set[str] | None = None) -> list[str]:
	body = _fitted(body)
	text = "\n".join(body)
	if "at_once_" in text:
		return body
	counts: dict[str, int] = {}
	for found in _MEASURE.finditer(text):
		counts[found.group(1)] = counts.get(found.group(1), 0) + 1
	for found in re.finditer(r"\bself\.(\w+_lead\(\d+\))", text):
		counts[found.group(1)] = counts.get(found.group(1), 0) + 1
	for getter in pure or ():
		asked = len(re.findall(rf"\bself\.{getter}\b(?![(_\w])", text))
		if asked:
			counts[getter] = counts.get(getter, 0) + asked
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
