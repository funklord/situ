"""What a generated module says where Python itself stops following (26.1585).

A recursive struct is read by recursion, one struct a level, and `[limit]`
says how deep. CPython counts frames of its own, 1000 of them unless the
program says otherwise, so a schema whose `[limit]` is past a few hundred
levels -- or whose `[depth]` is -- let a message inside its bound out of
`validate` as `RecursionError`, which no caller catching `SituError` caught.
0054 has the answer for it: a message well formed and deeper than this
program follows is `DepthError`.
"""
from __future__ import annotations

import re

from situc.codegen.python.one_pass import _class
from situc.resolve import ResolvedSchema
from situc.traverse import is_recursive

#: A method the recursion runs through: each takes the depth it is at, but
#: for `validate`, which recurses where no probe bounds it first, and what
#: the probe leaves it, `validate_below`.
_FOLLOWS = re.compile(r"\tdef (?:\w+\((?:self|cls)\b.*\bdepth: int\b.*"
                      r"|validate(?:_below)?\(self\)) -> .*:$")


def follow_no_further(module: str, resolved: ResolvedSchema) -> str:
	"""`module` with each recursive struct's own methods turning the
	interpreter's `RecursionError` into `DepthError`.

	Inside the methods rather than around the calls that enter them, since a
	recursion is entered from many places -- a parent's one-pass check goes
	straight into a child's -- and a `try` is no frame, so nothing is
	followed less deep for it. Where raising the answer itself finds no
	frame left, the level above says it.
	"""
	from situc.codegen.python.emit import py_name
	lines = module.split("\n")
	for name in resolved.structs:
		if not is_recursive(resolved.structs, name):
			continue
		found = _class(lines, py_name(name))
		if found is None:
			continue
		at, end = found
		while at < end:
			if _FOLLOWS.match(lines[at]) is None:
				at += 1
				continue
			first = at + 1
			if lines[first].lstrip().startswith('"""'):
				while not lines[first].rstrip().endswith('"""') \
						or lines[first].strip() == '"""' and first == at + 1:
					first += 1
				first += 1
			last = first
			while last < end and (not lines[last]
			                      or lines[last].startswith("\t\t")):
				last += 1
			while not lines[last - 1]:
				last -= 1
			body = [f"\t{line}" if line else line for line in lines[first:last]]
			lines[first:last] = [
				"\t\ttry:", *body,
				"\t\texcept RecursionError:",
				f'\t\t\traise DepthError("{name}: nested deeper than Python'
				' follows, `sys.setrecursionlimit`") from None']
			end += 3
			at = last + 3
	return "\n".join(lines)
