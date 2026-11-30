"""Validation in one pass over a recursive struct, in Python (26.1200).

26.1196's one-pass check in this backend's spelling. Each class of a
recursion cycle gains `_check_fast`, which walks its members as the cursor
extent does, measures each recursing member by that member's own
`_check_fast` -- checking it on the way -- and runs `validate_below`'s own
lines, as `_check_fast_rest`, over the view cut to what it measured, with
each recursing member's extent handed in. It only accepts: `validate`
tries it before the nesting probe, and anything it refuses goes to the
probe and `validate_below`, whose exception and `which` stand.

Where Python differs: `_check_fast` answers the span, or -1 for "not
accepted", having no out-parameter; an element of a run that is not
accepted fails the run at once, since in every run this derives for an
element that does not fit already means the run did not end by its own
rule. A `while` run's end is its condition's break, which is the same
answer `_ended` reads off the walk's last element. Blocks are indentation,
so what is dropped is a statement with what it holds.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from situc import traverse
from situc.layout import Placement

if TYPE_CHECKING:
	from situc.codegen.python.emit import Emitter
	from situc.resolve import ResolvedStruct


class Refused(Exception):
	"""This class's fast check cannot be derived; the cycle keeps its form."""


@dataclass
class _Fast:
	name: str
	methods: list[str] = field(default_factory=list)


def _class(lines: list[str], owner: str) -> tuple[int, int] | None:
	head = f"class {owner}(View):"
	if head not in lines:
		return None
	start = lines.index(head)
	end = next((at for at in range(start + 1, len(lines))
	            if lines[at] and not lines[at].startswith(("\t", "#"))),
	           len(lines))
	return start, end


def _method(lines: list[str], owner: str, name: str) -> list[str] | None:
	"""A method's body, one tab less deep, docstring and all."""
	lines = "\n".join(lines).split("\n")
	found = _class(lines, owner)
	if found is None:
		return None
	for at in range(*found):
		if re.match(rf"\tdef {name}\(", lines[at]):
			# A signature may run on: the body starts after its colon.
			begin = at
			while not lines[begin].rstrip().endswith(":"):
				begin += 1
			end = next((one for one in range(begin + 1, found[1])
			            if lines[one] and not lines[one].startswith("\t\t")),
			           found[1])
			while end > begin + 1 and not lines[end - 1].strip():
				end -= 1
			return [one[1:] for one in lines[begin + 1:end]]
	return None


def _without_docstring(body: list[str]) -> list[str]:
	if not body or not body[0].lstrip().startswith('"""'):
		return body
	if body[0].strip().endswith('"""') and len(body[0].strip()) > 3:
		return body[1:]
	end = next(at for at in range(1, len(body)) if '"""' in body[at])
	return body[end + 1:]


def _blocks(lines: list[str], at: int) -> int:
	"""Where the statement at `at` ends, its clauses included."""
	indent = len(lines[at]) - len(lines[at].lstrip("\t"))
	end = at + 1
	while end < len(lines):
		line = lines[end]
		depth = len(line) - len(line.lstrip("\t"))
		if line.strip() and depth <= indent and not (
				depth == indent and line.strip().startswith(
					("except", "else:", "finally:", "elif "))):
			break
		end += 1
	return end


class OnePass:
	"""The fast checks of one recursion cycle, or None for the whole cycle."""

	def __init__(self, emitter: Emitter, lines: list[str]) -> None:
		self.emitter = emitter
		self.structs = emitter.resolved.structs
		self.lines   = lines
		self.refused = ""
		self.cycle: set[str] = set()

	def _ident(self, struct: ResolvedStruct, member: Placement) -> str:
		from situc.codegen.python.emit import py_name
		return py_name(traverse.local_name(struct, member)).replace(".", "_")

	def _marks(self, name: str) -> int:
		return len(self.emitter._reads(self.structs[name]))

	def _deeper(self, struct: ResolvedStruct, child: str) -> str:
		return "depth + 1" if traverse.descends(self.structs, struct, child) \
			else "depth"

	def _call(self, child: str, view: str, depth: str) -> str:
		return f"{view}._check_fast(True, [0] * {self._marks(child)}, {depth})"

	def derive(self, cycle: list[str]) -> dict[str, _Fast] | None:
		self.cycle = set(cycle)
		built: dict[str, _Fast] = {}
		try:
			for name in cycle:
				built[name] = self._struct(self.structs[name])
		except Refused as refused:
			self.refused = str(refused)
			return None
		return built

	def _struct(self, struct: ResolvedStruct) -> _Fast:
		emitter = self.emitter
		owner = struct.name
		below = _method(self.lines, owner, "validate_below")
		if below is None:
			raise Refused(f"{struct.name} has no validate_below")
		below = _without_docstring(below)
		if emitter._arguments(struct):
			raise Refused("a struct that takes arguments")
		own = traverse.own_members(struct)
		first = next((at for at, member in enumerate(own)
		              if traverse.member_recurses(self.structs, struct, member)),
		             None)
		if first is None:
			raise Refused("nothing recurses")
		behind = own[first:]
		reads = emitter._reads(struct)
		steps = traverse._steps_over(struct, own,
		                             {member.path for member in reads})
		if steps is None or traverse.versioned_tail(self.structs, struct) \
				or traverse.ends_in_the_frame(self.structs, struct, always=True):
			raise Refused("no cursor walk")
		if any(member.located is not None for member in own):
			raise Refused("a member placed elsewhere")

		built = _Fast(owner)
		recursing = [member for member in behind
		             if traverse.member_recurses(self.structs, struct, member)]
		local = {member.path: self._ident(struct, member) for member in own}
		chosen: dict[str, dict[str, int]] = {}
		descended: set[str] = set()
		walked: list[str] = []
		advanced = 0
		bound = ["\t\tif term < 0 or term > self._len - at:",
		         "\t\t\treturn -1", "\t\tat += term"]
		for step in steps:
			if step.kind == "advance":
				advanced += step.size
				walked.extend([f"\t\tif {step.size} > self._len - at:",
				               "\t\t\treturn -1", f"\t\tat += {step.size}"])
				continue
			member = step.member
			assert member is not None
			name = local[member.path]
			if step.kind == "read":
				where = "at"
				if member.skip:
					where = f"advance(at, self.{name}_lead(at), self._len)"
				walked.append(f"\t\tmarks[{reads.index(member)}] = {where}")
				continue
			if step.kind != "term":
				raise Refused(f"a {step.kind} step")
			if member in recursing:
				descended.add(member.path)
				walked.extend(self._recursing(struct, member, name, built,
				                              chosen))
			else:
				walked.append(f"\t\tterm = {self._plain(struct, member)}")
			walked.extend(bound)
		skipped = [member.path for member in recursing
		           if member.path not in descended]
		if skipped:
			raise Refused(f"a recursing member the walk does not reach: "
			              f"{skipped[0]}")
		fixed = sum(traverse.fixed_span_bits(member) for member in own
		            if traverse.occupies_fixed_bytes(member))
		if fixed % 8 or fixed // 8 < advanced:
			raise Refused("the fixed bytes do not add up")
		if fixed // 8 > advanced:
			tail = fixed // 8 - advanced
			walked.extend([f"\t\tif {tail} > self._len - at:",
			               "\t\t\treturn -1", f"\t\tat += {tail}"])

		extents = [f"e_{local[member.path]}" for member in recursing]
		chosen_by = [f"sel_{variant}" for variant in chosen]
		known = [*extents, *chosen_by]
		rest = self._checks(struct, below, recursing, local, chosen)
		bounds = [int(found) for line in emitter._depth_checks(struct)
		          for found in re.findall(r"self\.nesting > (\d+)", line)]
		if not bounds:
			raise Refused("no bound to keep")
		handed = ", ".join(known)
		body = [
			"",
			"\tdef _check_fast(self, narrow: bool, marks: _situ_list[int],"
			" depth: int) -> int:",
			'\t\t"""One pass over the subtree (26.1200): the span where it'
			" is", "\t\taccepted, -1 for anything `validate` must judge."
			'"""',
			"\t\tat = 0",
			"\t\tterm = 0",
			*(f"\t\t{one} = 0" for one in extents),
			*(f"\t\t{one} = -1" for one in chosen_by),
			f"\t\tif depth > {min(bounds)}:",
			"\t\t\treturn -1",
		]
		if struct.layout.size_bytes and struct.layout.register is None:
			body.extend([f"\t\tif self._len < {struct.layout.size_bytes}:",
			             "\t\t\treturn -1"])
		body.extend(f"\t\tmarks[{index}] = self._len"
		            for index in range(len(reads)))
		cut = f"{owner}(self._msg, self._at, at)"
		body.extend([
			*walked,
			"\t\ttry:",
			f"\t\t\t({cut} if narrow else self)._check_fast_rest({handed})",
			"\t\texcept SituError:",
			"\t\t\treturn -1",
			"\t\treturn at",
			"",
			f"\tdef _check_fast_rest(self{''.join(f', {one}: int' for one in known)})"
			" -> None:",
			*(rest if any(line.strip() for line in rest) else ["\t\tpass"]),
		])
		built.methods = [*built.methods, *body]
		self._unread(struct, built.methods, behind, local)
		return built

	def _plain(self, struct: ResolvedStruct, member: Placement) -> str:
		emitter = self.emitter
		rendered = emitter._length_expression(struct, member, "at",
		                                      depth="depth")
		if rendered is None:
			raise Refused(f"{member.path} has no length")
		length = emitter._reading_marks(struct, rendered)
		for one in emitter._measures.get(member.path, ()):
			length = re.sub(rf"\bself\.{one}\b(?![(_])", f"self.{one}_from(at)",
			                length)
		if member.offset_bits is None:
			length = length.replace(
				emitter._offset_expression(struct, member) or "\0", "at")
		if re.search(r"\bdepth\b", length):
			raise Refused(f"{member.path} carries the depth")
		return length

	def _arms(self, struct: ResolvedStruct,
			member: Placement) -> list[Placement]:
		depth = member.path.count(".") + 1
		return [entry.placement for entry in struct.entries
		        if entry.placement.path.startswith(member.path + ".")
		        and entry.placement.path.count(".") == depth]

	def _recursing(self, struct: ResolvedStruct, member: Placement,
			name: str, built: _Fast,
			chosen: dict[str, dict[str, int]]) -> list[str]:
		if member.skip:
			raise Refused(f"{member.path} recurses behind a lead")
		held = self.structs.get(member.type_name or "")
		if member.array_count is not None or member.sized_by is not None \
				or member.repeat_while is not None \
				or _method(self.lines, struct.name,
				           f"_{name}_walk_from_at") is not None:
			return self._run(struct, member, name, built)
		if held is not None and held.name in self.cycle \
				and not self._arms(struct, member):
			view = f"{held.name}(self._msg, self._at + at, self._len - at)"
			return [f"\t\tterm = {self._call(held.name, view, self._deeper(struct, held.name))}",
			        f"\t\te_{name} = term"]
		return self._variant(struct, member, name, built, chosen)

	def _variant(self, struct: ResolvedStruct, member: Placement, name: str,
			built: _Fast, chosen: dict[str, dict[str, int]]) -> list[str]:
		arms = self._arms(struct, member)
		if not arms or any(arm.located is not None for arm in arms):
			raise Refused(f"{member.path} has an arm placed elsewhere")
		length = self.emitter._length_expression(struct, member, "at",
		                                         depth="depth")
		if length is None:
			raise Refused(f"{member.path} has no length")
		chosen[name] = {}
		for index, arm in enumerate(arms):
			held = self.structs.get(arm.type_name or "")
			if held is None or held.name not in self.cycle:
				continue
			armed = self._ident(struct, arm)
			chosen[name][armed] = index
			helper = f"_{armed}_fast"
			length, found = re.subn(
				rf"\bself\.{armed}_extent(?:_from)?_at\((?:at, )?depth\)",
				f"self.{helper}(at, chose, depth)", length)
			if found != 1:
				raise Refused(f"arm {arm.path} is not measured once in {length}")
			view = f"{held.name}(self._msg, self._at + at, self._len - at)"
			built.methods.extend([
				"",
				f"\tdef {helper}(self, at: int, chose: _situ_list[int],"
				" depth: int) -> int:",
				f"\t\tchose[0] = {index}",
				f"\t\treturn {self._call(held.name, view, self._deeper(struct, held.name))}",
			])
		if not chosen[name]:
			raise Refused(f"{member.path} recurses through no arm")
		# An arm measured from a base it is handed, where the class has no
		# such form: it finds the base itself, at no cost while nothing in
		# front of the variant recurses -- `_unread` refuses it otherwise.
		for found in set(re.findall(r"\bself\.(\w+_extent)_from\(at\)",
		                            length)):
			if _method(self.lines, struct.name, f"{found}_from") is None:
				length = length.replace(f"self.{found}_from(at)",
				                        f"self.{found}")
		if re.search(r"\bdepth\b", re.sub(r"\w+_fast\([^()]*\)", "", length)):
			raise Refused(f"{member.path} still carries the depth")
		return ["\t\tchose = [-1]", f"\t\tterm = {length}",
		        f"\t\tsel_{name} = chose[0]", f"\t\te_{name} = term"]

	def _run(self, struct: ResolvedStruct, member: Placement, name: str,
			built: _Fast) -> list[str]:
		element = self.structs.get(member.type_name or "")
		if element is None or element.name not in self.cycle:
			raise Refused(f"{member.path} is a run of something else")
		walk = _method(self.lines, struct.name, f"_{name}_walk_from_at")
		if walk is None:
			walk = _method(self.lines, struct.name, f"_{name}_walk_from")
		if walk is None:
			# A counted run walks by its span, not by a list of starts.
			walk = _method(self.lines, struct.name, f"{name}_span_from_at")
		if walk is None:
			raise Refused(f"no _{name}_walk_from_at")
		walk = _without_docstring(walk)
		shape = re.compile(r"\t\tsize\s+= _element\._extent(?:_marked)?_at"
		                   r"\(depth \+ 1(, read)?\)")
		measured = [at for at, line in enumerate(walk) if shape.fullmatch(line)]
		if len(measured) != 1:
			raise Refused(f"_{name}_walk_from_at does not measure once")
		matched = shape.fullmatch(walk[measured[0]])
		assert matched is not None
		if bool(matched.group(1)) != bool(self._marks(element.name)):
			raise Refused(f"_{name}_walk_from_at reads what is not marked")
		marks = "read" if matched.group(1) else "[]"
		walk[measured[0]:measured[0] + 1] = [
			f"\t\tsize = _element._check_fast(True, {marks},"
			f" {self._deeper(struct, element.name)})",
			"\t\tif size < 0:", "\t\t\treturn -1"]
		loop = next(at for at, line in enumerate(walk)
		            if line.startswith("\twhile "))
		end = _blocks(walk, loop)
		counted = re.fullmatch(r"\twhile n < (.+) and at < self\._len:",
		                       walk[loop])
		exits = [at for at in range(loop, end) if walk[at].strip() == "break"]
		if counted is not None:
			if exits != [at for at in range(loop, end)
			             if walk[at].strip() == "break"] \
					or walk[-1].strip() != "return n if count_only else at - start":
				raise Refused(f"{name}_span_from_at is not a counted walk")
			walk[end:end] = [f"\tif n != {counted.group(1)}:", "\t\treturn -1"]
			walk[-1] = "\treturn at - start"
			return self._helper(struct, name, walk, built, ended=False)
		condition = [at for at in exits
		             if walk[at - 1].lstrip("\t").startswith("if not (")]
		if member.repeat_while is not None:
			if len(condition) != 1:
				raise Refused(f"_{name}_walk_from_at has no condition break")
			success = condition
		else:
			success = self._ended(struct.name, name, walk[loop:end], exits,
			                      loop)
		for at in reversed(success):
			indent = walk[at][:len(walk[at]) - len(walk[at].lstrip("\t"))]
			walk[at:at + 1] = [f"{indent}ended = True", walk[at]]
		end = _blocks(walk, loop)
		walk[end:end] = ["\tif not ended:", "\t\treturn -1"]
		ret = [at for at, line in enumerate(walk)
		       if line.strip() == "return starts"]
		if len(ret) != 1:
			raise Refused(f"_{name}_walk_from_at does not end as a walk")
		walk[ret[0]:ret[0] + 1] = ["\treturn starts[-1] - start"]
		return self._helper(struct, name, walk, built, ended=True)

	def _helper(self, struct: ResolvedStruct, name: str, walk: list[str],
			built: _Fast, ended: bool) -> list[str]:
		for line in walk:
			if "_check_fast(" not in line and re.search(r"\bdepth\b", line):
				raise Refused(f"{name}'s walk carries the depth: {line}")
		helper = f"_{name}_check_fast"
		built.methods.extend([
			"",
			f"\tdef {helper}(self, start: int, depth: int) -> int:",
			*(["\t\tended = False"] if ended else []),
			*("\t" + line if line else line for line in walk)])
		return [f"\t\tterm = self.{helper}(at, depth)", f"\t\te_{name} = term"]

	def _ended(self, owner: str, name: str, loop: list[str],
			exits: list[int], offset: int) -> list[int]:
		ended = _method(self.lines, owner, f"_{name}_ended")
		if ended is None:
			raise Refused(f"no _{name}_ended")
		ended = _without_docstring(ended)
		start = next((at for at, line in enumerate(ended)
		              if line.startswith("\twhile ")), None)
		if start is None:
			raise Refused(f"_{name}_ended is not a walk")
		finish = _blocks(ended, start)
		answers = [line.strip() for line in ended[start:finish]
		           if line.strip() in ("return False", "return True")]
		if len(answers) != len(exits) \
				or [line.strip() for line in ended[finish:] if line.strip()] \
				!= ["return False"]:
			raise Refused(f"_{name}_ended and its walk disagree")
		return [at for at, answer in zip(exits, answers)
		        if answer == "return True"]

	def _checks(self, struct: ResolvedStruct, below: list[str],
			recursing: list[Placement], local: dict[str, str],
			chosen: dict[str, dict[str, int]]) -> list[str]:
		out: list[str] = []
		for line in below:
			for member in recursing:
				name = local[member.path]
				line = re.sub(rf"\bself\.{name}_(?:extent|span)\b(?![(_])",
				              f"e_{name}", line)
				line = re.sub(rf"\bself\._?{name}_(?:ended|fits)\(\)", "True",
				              line)
				for armed in chosen.get(name, {}):
					line = re.sub(rf"\bself\.{armed}_extent\b(?![(_])",
					              f"e_{name}", line)
			out.append("\t" + line if line else line)
		return self._drop(out)

	def _drop(self, lines: list[str]) -> list[str]:
		def comment(line: str) -> bool:
			return line.lstrip("\t").startswith("#")

		out: list[str] = []
		at = 0
		while at < len(lines):
			line = lines[at]
			if line in ("\t\tif not True:", "\t\tif not (True):"):
				while out and comment(out[-1]):
					out.pop()
				at = _blocks(lines, at)
				continue
			if not line.startswith(("\t\ttry:", "\t\twhile ")):
				out.append(line)
				at += 1
				continue
			end = _blocks(lines, at)
			block = lines[at:end]
			if not any(".validate_below()" in one for one in block):
				out.extend(block)
				at = end
				continue
			for one in block:
				code = one.strip()
				if code.startswith("raise") and code != "raise":
					raise Refused(f"a child's block refuses otherwise: {code}")
			while out and comment(out[-1]):
				out.pop()
			at = end
		return out

	def _unread(self, struct: ResolvedStruct, body: list[str],
			behind: list[Placement], local: dict[str, str]) -> None:
		text = "\n".join(body)
		names = sorted((local[member.path] for member in behind),
		               key=len, reverse=True)
		first = behind[0]
		leaf_arms = [self._ident(struct, arm)
		             for arm in self._arms(struct, first)
		             if arm.type_name not in self.cycle] \
			if traverse.member_recurses(self.structs, struct, first) else []
		for found in re.finditer(r"\bself\._?(\w+)\b", text):
			called = found.group(1)
			owner = next((name for name in names
			              if called == name or called.startswith(name + "_")),
			             None)
			if owner is None:
				continue
			suffix = called[len(owner):]
			if suffix.endswith(("_from", "_lead", "_fast")):
				continue
			if owner == local[first.path] and any(
					called == arm or called.startswith(arm + "_")
					for arm in leaf_arms):
				continue
			raise Refused(f"{struct.name}'s fast check still reads {called}")
		if re.search(r"\.(?:_extent|_extent_at|_extent_marked_at|nesting"
		             r"|_nesting_at|validate_below)\b", text):
			raise Refused(f"{struct.name}'s fast check still measures a child")
