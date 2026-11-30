"""Validation in one pass over a recursive struct, in Rust (26.1199).

C's 26.1196 and C++'s 26.1198 in this backend's spelling: each view of a
recursion cycle gains `check_fast`, which walks its members as the cursor
extent does, measures each recursing member by that member's own
`check_fast` -- checking it on the way -- and runs `check_which_below`'s
own lines, as `check_fast_rest`, over the view cut to what it measured,
with each recursing member's extent handed in. It only accepts:
`check_which` tries it before the nesting probe, and any refusal falls back
to the probe and `check_which_below`.

Where Rust differs from C++: a view is a slice, so cutting it is
`&self.bytes[..at]`; the methods go in an `impl` block of their own at the
end of the module, which Rust allows; a child's check is a statement or a
`match` as often as a block; and the lints the generated module is built
under (`-D warnings`) are answered once, by an `allow` on each method.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from situc import traverse
from situc.codegen.c.names import c_name
from situc.layout import Placement

if TYPE_CHECKING:
	from situc.codegen.rust.emit import Emitter
	from situc.resolve import ResolvedStruct

ALLOW = "\t#[allow(unused_assignments, unused_mut, unused_variables)]"


class Refused(Exception):
	"""This view's fast check cannot be derived; the cycle keeps its form."""


@dataclass
class _Fast:
	name: str
	methods: list[str] = field(default_factory=list)


def _impl(lines: list[str], owner: str) -> tuple[int, int] | None:
	start = next((at for at, line in enumerate(lines)
	              if line == f"impl<'a> {owner}<'a> {{"), None)
	if start is None:
		return None
	return start, lines.index("}", start)


def _method(lines: list[str], owner: str, name: str) -> list[str] | None:
	"""A method's body, one tab less deep, from the view's own `impl`.

	Read from the lines split again, since an element of the module's list
	may hold several: `"\\tlet _ = n;\\n\\t\\tfalse"` is one."""
	lines = "\n".join(lines).split("\n")
	found = _impl(lines, owner)
	if found is None:
		return None
	for at in range(*found):
		line = lines[at]
		if re.match(rf"\t(?:pub )?fn {name}\(", line) and line.endswith("{"):
			end = lines.index("\t}", at)
			return [one[1:] if one.startswith("\t") else one
			        for one in lines[at + 1:end]]
	return None


class OnePass:
	"""The fast checks of one recursion cycle, or None for the whole cycle."""

	def __init__(self, emitter: Emitter, lines: list[str],
			pascal: dict[str, str]) -> None:
		self.emitter = emitter
		self.structs = emitter.resolved.structs
		self.lines   = lines
		self.pascal  = pascal
		self.refused = ""
		self.cycle: set[str] = set()

	def _ident(self, struct: ResolvedStruct, member: Placement) -> str:
		from situc.codegen.rust.emit import _ident
		return _ident(c_name(traverse.local_name(struct, member)))

	def _marks(self, name: str) -> int:
		return len(self.emitter._reads(self.structs[name]))

	def _deeper(self, struct: ResolvedStruct, child: str) -> str:
		return "depth + 1" if traverse.descends(self.structs, struct, child) \
			else "depth"

	def _call(self, child: str, view: str, span: str, depth: str) -> str:
		"""`child`'s fast check over the view expression `view`."""
		count = self._marks(child)
		marks = f"&mut [0usize; {count}]" if count else "&mut []"
		return f"({view}).check_fast(true, {span}, {marks}, {depth})"

	# -- the cycle -------------------------------------------------------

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
		owner = self.pascal[struct.name]
		below = _method(self.lines, owner, "check_which_below")
		if below is None:
			raise Refused(f"{struct.name} has no check_which_below")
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
		bound = ["\t\tif term > situ_rt::remaining(self.bytes.len(), at) {",
		         "\t\t\treturn false;", "\t\t}", "\t\tat += term;"]
		for step in steps:
			if step.kind == "advance":
				advanced += step.size
				walked.extend([
					f"\t\tif {step.size} > situ_rt::remaining(self.bytes.len(),"
					" at) {", "\t\t\treturn false;", "\t\t}",
					f"\t\tat += {step.size};"])
				continue
			member = step.member
			assert member is not None
			name = local[member.path]
			if step.kind == "read":
				where = "at"
				if member.skip:
					where = (f"situ_rt::advance(at, self.{name}_lead(at),"
					         " self.bytes.len())")
				walked.append(f"\t\tmarks[{reads.index(member)}] = {where};")
				continue
			if step.kind != "term":
				raise Refused(f"a {step.kind} step")
			if member in recursing:
				descended.add(member.path)
				walked.extend(self._recursing(struct, member, name, built,
				                              chosen))
			else:
				walked.append(f"\t\tterm = {self._plain(struct, member)};")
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
			walked.extend([
				f"\t\tif {tail} > situ_rt::remaining(self.bytes.len(), at) {{",
				"\t\t\treturn false;", "\t\t}", f"\t\tat += {tail};"])

		extents = [f"e_{local[member.path]}" for member in recursing]
		chosen_by = [f"sel_{variant}" for variant in chosen]
		known = [*extents, *chosen_by]
		rest = self._checks(struct, below, recursing, local, chosen)
		bounds = [int(found) for line in emitter._depth_checks(struct)
		          for found in re.findall(r"nesting\(\) > (\d+)", line)]
		if not bounds:
			raise Refused("no bound to keep")
		handed = ", ".join(["&mut sink", *known])
		body = [
			ALLOW,
			"\tpub fn check_fast(&self, narrow: bool, span: &mut usize,"
			" marks: &mut [usize], depth: usize) -> bool {",
			"\t\tlet mut at = 0usize;",
			"\t\tlet mut term = 0usize;",
			"\t\tlet mut ok = true;",
			*(f"\t\tlet mut {one} = 0usize;" for one in extents),
			*(f"\t\tlet mut {one} = usize::MAX;" for one in chosen_by),
			"\t\tlet mut sink = Self::NO_CHECK;",
			"\t\t*span = 0;",
			f"\t\tif depth > {min(bounds)} {{",
			"\t\t\treturn false;", "\t\t}",
		]
		if struct.layout.size_bytes and struct.layout.register is None:
			body.extend([f"\t\tif self.bytes.len() < {struct.layout.size_bytes} {{",
			             "\t\t\treturn false;", "\t\t}"])
		body.extend(f"\t\tmarks[{index}] = self.bytes.len();"
		            for index in range(len(reads)))
		body.extend([
			*walked,
			"\t\t*span = at;",
			"\t\tif narrow {",
			f"\t\t\treturn (Self {{ bytes: &self.bytes[..at] }})"
			f".check_fast_rest({handed}).is_ok();",
			"\t\t}",
			f"\t\tself.check_fast_rest({handed}).is_ok()",
			"\t}", ""])
		parameters = "".join(f", {one}: usize" for one in known)
		body.extend([
			ALLOW,
			f"\tpub fn check_fast_rest(&self, which: &mut u32{parameters})"
			" -> Result<()> {",
			*("\t" + line if line else line for line in rest),
			"\t}", ""])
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
			length = re.sub(rf"\bself\.{one}\(\)", f"self.{one}_from(at)",
			                length)
		if member.offset_bits is None:
			length = length.replace(
				emitter._offset_expression(struct, member) or "\0", "at")
		if re.search(r"\bdepth\b", length):
			raise Refused(f"{member.path} carries the depth")
		return emitter._unparen(length)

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
		owner = self.pascal[struct.name]
		if member.array_count is not None or member.sized_by is not None \
				or member.repeat_while is not None \
				or _method(self.lines, owner, f"{name}_span_from_at") is not None:
			return self._run(struct, member, name, built)
		if held is not None and held.name in self.cycle \
				and not self._arms(struct, member):
			view = f"{self.pascal[held.name]} {{ bytes: &self.bytes[at..] }}"
			return [f"\t\tif !{self._call(held.name, view, '&mut term', self._deeper(struct, held.name))} {{",
			        "\t\t\treturn false;", "\t\t}",
			        f"\t\te_{name} = term;"]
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
			helper = f"{armed}_fast"
			length, found = re.subn(
				rf"\bself\.{armed}_extent(?:_from)?_at\((?:at, )?depth\)",
				f"self.{helper}(at, &mut ok, &mut sel_{name}, depth)", length)
			if found != 1:
				raise Refused(f"arm {arm.path} is not measured once in {length}")
			view = f"{self.pascal[held.name]} {{ bytes: &self.bytes[at..] }}"
			built.methods.extend([
				ALLOW,
				f"\tfn {helper}(&self, at: usize, ok: &mut bool,"
				" selected: &mut usize, depth: usize) -> usize {",
				"\t\tlet mut span = 0usize;",
				f"\t\t*selected = {index};",
				f"\t\t*ok = {self._call(held.name, view, '&mut span', self._deeper(struct, held.name))};",
				"\t\tspan",
				"\t}", ""])
		if not chosen[name]:
			raise Refused(f"{member.path} recurses through no arm")
		if re.search(r"\bdepth\b", re.sub(r"\w+_fast\([^()]*\)", "", length)):
			raise Refused(f"{member.path} still carries the depth")
		return ["\t\tok = true;",
		        f"\t\tterm = {self.emitter._unparen(length)};",
		        "\t\tif !ok {", "\t\t\treturn false;", "\t\t}",
		        f"\t\te_{name} = term;"]

	def _run(self, struct: ResolvedStruct, member: Placement, name: str,
			built: _Fast) -> list[str]:
		owner = self.pascal[struct.name]
		element = self.structs.get(member.type_name or "")
		if element is None or element.name not in self.cycle:
			raise Refused(f"{member.path} is a run of something else")
		walk = _method(self.lines, owner, f"{name}_span_from_at")
		if walk is None:
			raise Refused(f"no {name}_span_from_at")
		shape = re.compile(r"\t\tlet size\s+= (element|\(?"
		                   + re.escape(self.pascal[element.name])
		                   + r" \{ bytes: &self\.bytes\[at\.\.\] \}\)?)\."
		                   r"extent(?:_marked)?_at\(depth \+ 1(, &mut read)?\);")
		measured = [at for at, line in enumerate(walk) if shape.fullmatch(line)]
		if len(measured) != 1:
			raise Refused(f"{name}_span_from_at does not measure once")
		matched = shape.fullmatch(walk[measured[0]])
		assert matched is not None
		marks = "&mut read" if matched.group(2) else "&mut []"
		if bool(matched.group(2)) != bool(self._marks(element.name)):
			raise Refused(f"{name}_span_from_at reads what is not marked")
		walk[measured[0]:measured[0] + 1] = [
			"\t\tlet mut size = 0usize;",
			f"\t\tlet ok = {matched.group(1)}.check_fast(true, &mut size,"
			f" {marks}, {self._deeper(struct, element.name)});"]
		fits = measured[0] + 2
		while fits < len(walk) and not walk[fits].strip():
			fits += 1
		if not re.fullmatch(r"\t\tif size == 0 \|\| size > situ_rt::remaining"
		                    r"\(self\.bytes\.len\(\), at\) \{", walk[fits]):
			raise Refused(f"{name}_span_from_at does not bound its element")
		close = walk.index("\t\t}", fits)
		walk[close + 1:close + 1] = ["\t\tif !ok {", "\t\t\treturn false;",
		                             "\t\t}"]
		loop = next(at for at, line in enumerate(walk)
		            if line.startswith("\twhile "))
		end = walk.index("\t}", loop)
		counted = re.fullmatch(
			r"\twhile n < (.+) && at < self\.bytes\.len\(\) \{", walk[loop])
		if counted is not None:
			walk[end + 1:end + 1] = [f"\tif n != {counted.group(1)} {{",
			                         "\t\treturn false;", "\t}"]
		else:
			for at in reversed(self._ended(owner, name, walk[loop:end + 1])):
				walk[loop + at:loop + at + 1] = [
					walk[loop + at].replace("break;", "ended = true;"),
					walk[loop + at]]
			end = walk.index("\t}", loop)
			walk[end + 1:end + 1] = ["\tif !ended {", "\t\treturn false;", "\t}"]
		if walk[-1] != "\tat - start":
			raise Refused(f"{name}_span_from_at does not end as a span")
		walk[-1:] = ["\t*span = at - start;", "\ttrue"]
		for line in walk:
			if "check_fast(" not in line and re.search(r"\bdepth\b", line):
				raise Refused(f"{name}_span_from_at carries the depth: {line}")
		helper = f"{name}_check_fast"
		built.methods.extend([
			ALLOW,
			f"\tfn {helper}(&self, start: usize, span: &mut usize,"
			" depth: usize) -> bool {",
			*([] if counted else ["\t\tlet mut ended = false;"]),
			*("\t" + line if line else line for line in walk),
			"\t}", ""])
		return [f"\t\tif !self.{helper}(at, &mut term, depth) {{",
		        "\t\t\treturn false;", "\t\t}", f"\t\te_{name} = term;"]

	def _ended(self, owner: str, name: str, loop: list[str]) -> list[int]:
		ended = _method(self.lines, owner, f"{name}_ended")
		if ended is None:
			raise Refused(f"no {name}_ended")
		start = next(at for at, line in enumerate(ended)
		             if line.startswith("\twhile "))
		finish = ended.index("\t}", start)
		answers = [line.strip() for line in ended[start:finish + 1]
		           if line.strip() in ("return false;", "return true;")]
		exits = [at for at, line in enumerate(loop) if line.strip() == "break;"]
		if len(answers) != len(exits) \
				or [line.strip() for line in ended[finish + 1:]
				    if line.strip()] not in (["let _ = n;", "false"],
				                             ["false"]):
			raise Refused(f"{name}_ended and its span disagree")
		return [at for at, answer in zip(exits, answers)
		        if answer == "return true;"]

	# -- the checks ------------------------------------------------------

	def _checks(self, struct: ResolvedStruct, below: list[str],
			recursing: list[Placement], local: dict[str, str],
			chosen: dict[str, dict[str, int]]) -> list[str]:
		out: list[str] = []
		for line in below:
			for member in recursing:
				name = local[member.path]
				line = re.sub(rf"\bself\.{name}_(?:extent|span)\(\)",
				              f"e_{name}", line)
				line = re.sub(rf"\bself\.{name}_(?:ended|fits)\(\)", "true", line)
				for armed in chosen.get(name, {}):
					line = re.sub(rf"\bself\.{armed}_extent\(\)", f"e_{name}",
					              line)
			out.append(line)
		return self._drop(out)

	def _drop(self, lines: list[str]) -> list[str]:
		"""Without the statements and blocks that check a child of the
		cycle, which phase one has done, nor the guards true by having got
		here."""
		def comment(line: str) -> bool:
			return line.lstrip("\t").startswith("//")

		out: list[str] = []
		at = 0
		while at < len(lines):
			line = lines[at]
			if line in ("\tif !true {", "\tif !(true) {"):
				while out and comment(out[-1]):
					out.pop()
				at = lines.index("\t}", at) + 1
				continue
			if ".validate_below()" in line and line.endswith(";") \
					and line.startswith("\t") and not line.startswith("\t\t"):
				if not re.fullmatch(r"\tself\.\w+\(\)\?\.validate_below\(\)\?;",
				                    line):
					raise Refused(f"a child's check reads otherwise: {line}")
				at += 1
				continue
			if not (line == "\t{" or (line.startswith("\tmatch ")
			                          and line.endswith("{"))):
				out.append(line)
				at += 1
				continue
			end = lines.index("\t}", at)
			block = lines[at:end + 1]
			if not any(".validate_below()" in one for one in block):
				out.extend(block)
				at = end + 1
				continue
			for one in block:
				code = one.strip()
				if code.startswith("return ") and code not in (
						"return Err(e);", "return Err(other),"):
					raise Refused(f"a child's block refuses otherwise: {code}")
			while out and comment(out[-1]):
				out.pop()
			at = end + 1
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
		for found in re.finditer(r"\bself\.(\w+)\(", text):
			called = found.group(1)
			owner = next((name for name in names
			              if called == name or called.startswith(name + "_")),
			             None)
			if owner is None:
				continue
			suffix = called[len(owner):]
			if suffix.endswith(("_from", "_lead", "_fast")) \
					or suffix.endswith("_check_fast"):
				continue
			if suffix == "_count" and self._cheap(struct, called, names):
				continue
			if owner == local[first.path] and any(
					called == arm or called.startswith(arm + "_")
					for arm in leaf_arms):
				continue
			raise Refused(f"{struct.name}'s fast check still calls {called}")
		if re.search(r"\.(?:extent|extent_at|extent_marked_at|nesting"
		             r"|nesting_at|check_which_below|validate_below)\(", text):
			raise Refused(f"{struct.name}'s fast check still measures a child")

	def _cheap(self, struct: ResolvedStruct, called: str,
			behind: list[str]) -> bool:
		text = _method(self.lines, self.pascal[struct.name], called)
		if text is None:
			return False
		for found in re.finditer(r"\bself\.(\w+)\(", "\n".join(text)):
			if any(found.group(1) == one or found.group(1).startswith(one + "_")
			       for one in behind):
				return False
		return not re.search(r"extent|_span", "\n".join(text))
