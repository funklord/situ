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

#: What a fast check found, in the text of one: its own locals, and not the
#: accessors of a member the schema called `e` or `o`, which are reached
#: through the view or called (26.1413).
LOCALS = r"(?<![\w.>])(marks|e_\w+)\b(?!\()"


class Refused(Exception):
	"""This view's fast check cannot be derived; the cycle keeps its form."""


@dataclass
class _Fast:
	name: str
	methods: list[str] = field(default_factory=list)
	#: A flat struct's `check_which` tries it first (26.1210); one that is
	#: only a parent's callee does not.
	worth: bool = True
	#: What each method lifted into this check is declared as, by its name.
	lifted: dict[str, str] = field(default_factory=dict)


def _impl(lines: list[str], owner: str) -> tuple[int, int] | None:
	start = next((at for at, line in enumerate(lines)
	              if line == f"impl<'a> {owner}<'a> {{"), None)
	if start is None:
		return None
	return start, lines.index("}", start)


class _Module:
	"""The module's text as one pass reads it: split once, since an element
	of the emitter's list may hold several lines, and each class's methods
	found once. The emitter writes into its own list between passes and not
	during one. Split for every question, `edges` spent a third of its build
	on it (26.1406)."""

	def __init__(self, lines: list[str]) -> None:
		self.lines = "\n".join(lines).split("\n")
		self._methods: dict[str, dict[str, int]] = {}

	def methods(self, owner: str) -> dict[str, int]:
		"""Where each method of the view's own `impl` is declared."""
		if owner not in self._methods:
			named: dict[str, int] = {}
			for at in range(*(_impl(self.lines, owner) or (0, 0))):
				line = self.lines[at]
				head = re.match(r"\t(?:pub(?:\(crate\))? )?fn ((?:r#)?\w+)\(", line)
				if head is not None and line.endswith("{"):
					named.setdefault(head.group(1), at)
			self._methods[owner] = named
		return self._methods[owner]


def _method(module: _Module, owner: str, name: str) -> list[str] | None:
	"""A method's body, one tab less deep, from the view's own `impl`."""
	at = module.methods(owner).get(name)
	if at is None:
		return None
	end = module.lines.index("\t}", at)
	return [one[1:] if one.startswith("\t") else one
	        for one in module.lines[at + 1:end]]


class OnePass:
	"""The fast checks of one recursion cycle, or None for the whole cycle."""

	def __init__(self, emitter: Emitter, lines: list[str],
			pascal: dict[str, str]) -> None:
		self.emitter = emitter
		self.structs = emitter.resolved.structs
		self.module  = _Module(lines)
		self.pascal  = pascal
		self.refused = ""
		#: A flat set (26.1210): C's 26.1206 in this backend.
		self.flat = False
		self.descended: set[str] = set()
		self.ended_tail: str | None = None
		self.cycle: set[str] = set()
		#: Structs of the flat set a cycle's leaf arm may be checked by,
		#: and the ones it was: C's 26.1228.
		self.leaves: set[str] = set()
		self.leaves_used: set[str] = set()

	def _ident(self, struct: ResolvedStruct, member: Placement) -> str:
		"""The member's name as the rest of a longer one: `type_extent`,
		`e_type`. A keyword needs no `r#` there, and `e_r#type` is no name:
		a member called `type` behind one of no fixed size did not compile
		(26.1413)."""
		return c_name(traverse.local_name(struct, member))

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

	def _recurses(self, struct: ResolvedStruct, member: Placement) -> bool:
		"""Whether a member is measured by a fast check of the set."""
		if not self.flat:
			return traverse.member_recurses(self.structs, struct, member)
		if member.kind == "variant":
			return any(arm is not None and arm.type_name in self.cycle
			           for _, arm in traverse.arm_members(struct, member))
		return member.type_name in self.cycle

	def _is_run(self, struct: ResolvedStruct, name: str) -> bool:
		forms = [f"{name}_span_from_at"]
		if self.flat:
			forms.append(f"{name}_span_from")
		return any(_method(self.module, self.pascal[struct.name], form)
		           is not None for form in forms)

	def _costly(self, struct: ResolvedStruct, member: Placement,
			local: dict[str, str]) -> bool:
		"""A run, or a member holding a struct that holds a struct of no
		one size (C++'s 26.1209)."""
		if self._is_run(struct, local[member.path]) \
				or member.array_count is not None \
				or member.repeat_while is not None:
			return True
		held = [member.type_name,
		        *(arm.type_name for _, arm in
		          traverse.arm_members(struct, member) if arm is not None)]
		return any(one in self.structs and any(
			inner.type_name in self.structs
			and not self.structs[inner.type_name].layout.is_fixed_size
			for inner in traverse.own_members(self.structs[one]))
			for one in held)

	def _struct(self, struct: ResolvedStruct) -> _Fast:
		#: Arms outside the set the walk checked on the way (26.1223).
		self.leaf_checked: list[str] = []
		self.leaf_classes: set[str] = set()
		emitter = self.emitter
		owner = self.pascal[struct.name]
		below = _method(self.module, owner,
		                "check_which" if self.flat else "check_which_below")
		if below is None:
			raise Refused(f"{struct.name} has no check_which_below")
		if emitter._arguments(struct):
			raise Refused("a struct that takes arguments")
		own = traverse.own_members(struct)
		first = next((at for at, member in enumerate(own)
		              if self._recurses(struct, member)), None)
		if self.flat:
			placed = next((at for at, member in enumerate(own)
			               if member.offset_bits is None
			               or not traverse.spans_a_constant(struct, member)),
			              None)
			first = min((at for at in (first, placed) if at is not None),
			            default=None)
		if first is None:
			raise Refused("nothing recurses")
		behind = own[first:]
		reads = emitter._reads(struct)
		steps = traverse._steps_over(struct, own,
		                             {member.path for member in reads},
		                             aligns=self.flat)
		if steps is None or traverse.versioned_tail(self.structs, struct) \
				or (traverse.ends_in_the_frame(self.structs, struct,
				                               always=True)
				    and not self.flat):
			raise Refused("no cursor walk")
		if any(member.located is not None for member in own):
			raise Refused("a member placed elsewhere")

		built = _Fast(owner)
		recursing = [member for member in behind
		             if self._recurses(struct, member)]
		local = {member.path: self._ident(struct, member) for member in own}
		chosen: dict[str, dict[str, int]] = {}
		descended: set[str] = set()
		#: A flat struct's plain members the walk measured.
		measured: list[Placement] = []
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
			if step.kind == "align":
				unit = emitter._alignment(struct, member) \
					if hasattr(emitter, "_alignment") else None
				if unit is None:
					raise Refused(f"{member.path} aligns by nothing here")
				walked.append(f"\t\tat = situ_rt::align_up(at, {unit},"
				              " self.bytes.len());")
				continue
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
				if self.flat and member in behind:
					measured.append(member)
					walked.append(f"\t\te_{name} = term;")
			walked.extend(bound)
		skipped = [member.path for member in recursing
		           if member.path not in descended]
		if skipped:
			raise Refused(f"a recursing member the walk does not reach: "
			              f"{skipped[0]}")
		fixed = sum(traverse.fixed_span_bits(member) for member in own
		            if traverse.spans_a_constant(struct, member))
		if fixed % 8 or fixed // 8 < advanced:
			raise Refused("the fixed bytes do not add up")
		if fixed // 8 > advanced:
			tail = fixed // 8 - advanced
			walked.extend([
				f"\t\tif {tail} > situ_rt::remaining(self.bytes.len(), at) {{",
				"\t\t\treturn false;", "\t\t}", f"\t\tat += {tail};"])

		extents = [f"e_{local[member.path]}"
		           for member in [*recursing, *measured]]
		chosen_by = [f"sel_{variant}" for variant in chosen]
		known = [*extents, *chosen_by]
		self.descended = set()
		for member in own:
			if member.path not in descended:
				continue
			if member.kind != "variant":
				self.descended.add(local[member.path])
				continue
			self.descended.update(
				self._ident(struct, arm) for arm in self._arms(struct, member)
				if arm.type_name in self.cycle)
		rest = self._checks(struct, below, recursing, local, chosen,
		                    measured, built)
		bounds = [int(found) for line in emitter._depth_checks(struct)
		          for found in re.findall(r"nesting\(\) > (\d+)", line)]
		if not bounds and not self.flat:
			raise Refused("no bound to keep")
		# C++'s rule (26.1209): a run of the set's structs descended, or a
		# member placed behind two descended members or one costly one.
		built.worth = any(member.path in descended
		                  and self._is_run(struct, local[member.path])
		                  for member in own)
		seen = 0
		costly = False
		for member in own:
			if member.offset_bits is None and (seen >= 2 or costly):
				built.worth = True
			if member.path in descended:
				seen += 1
				costly = costly or self._costly(struct, member, local)
		handed = ", ".join(["&mut sink", *(["&*marks"] if self.flat and reads
		                                   else []), *known])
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
			*([f"\t\tif depth > {min(bounds)} {{",
			   "\t\t\treturn false;", "\t\t}"] if bounds else []),
		]
		if struct.layout.size_bytes and struct.layout.register is None:
			body.extend([f"\t\tif self.bytes.len() < {struct.layout.size_bytes} {{",
			             "\t\t\treturn false;", "\t\t}"])
		body.extend(f"\t\tmarks[{index}] = self.bytes.len();"
		            for index in range(len(reads)))
		# Ending in its frame, it spans the view and not what its last run
		# reached: narrowed to that, what the frame cut was outside the
		# struct, and a parent's fast check accepted it (26.1376).
		if traverse.ends_in_the_frame(self.structs, struct, always=True):
			walked.append("\t\tat = self.bytes.len();")
		body.extend([
			*walked,
			"\t\t*span = at;",
			"\t\tif narrow {",
			f"\t\t\treturn (Self {{ bytes: &self.bytes[..at] }})"
			f".check_fast_rest({handed}).is_ok();",
			"\t\t}",
			f"\t\tself.check_fast_rest({handed}).is_ok()",
			"\t}", ""])
		parameters = "".join([*([", marks: &[usize]"] if self.flat and reads
		                        else []),
		                      *(f", {one}: usize" for one in known)])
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
		# Measured from a base it is handed where the view has that form;
		# where not, the member finds its base itself (C's `_plain`).
		for found in sorted(set(re.findall(r"\bself\.(\w+)_from\(at\)", length))):
			if _method(self.module, self.pascal[struct.name],
			           f"{found}_from") is None:
				length = length.replace(f"self.{found}_from(at)",
				                        f"self.{found}()")
		# A measure the view declined to emit is no length (26.1208).
		for called in sorted(set(re.findall(r"\bself\.([a-z]\w*)\(", length))):
			if _method(self.module, self.pascal[struct.name], called) is None:
				raise Refused(f"{member.path} is measured by {called},"
				              " which is not emitted")
		return emitter._unparen(length)

	def _arms(self, struct: ResolvedStruct,
			member: Placement) -> list[Placement]:
		return traverse.directly_under(struct, member)

	def _recursing(self, struct: ResolvedStruct, member: Placement,
			name: str, built: _Fast,
			chosen: dict[str, dict[str, int]]) -> list[str]:
		if member.skip:
			raise Refused(f"{member.path} recurses behind a lead")
		held = self.structs.get(member.type_name or "")
		owner = self.pascal[struct.name]
		if member.array_count is not None or member.sized_by is not None \
				or member.repeat_while is not None \
				or self._is_run(struct, name):
			return self._run(struct, member, name, built)
		if held is not None and held.name in self.cycle \
				and (member.kind != "variant" if self.flat
				     else not self._arms(struct, member)):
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
		# One that runs to a delimiter has a form handed its base only where
		# the cursor's pass wants it: called all the same, neither language
		# compiled (26.2110). C's refuses it as what finds its own base.
		for arm in arms:
			if arm.delimiters and arm.type_name not in self.structs \
					and _method(self.module, self.pascal[struct.name],
					            self._ident(struct, arm) + "_span_from") is None:
				raise Refused(f"{arm.path} has no form handed its base")
		for index, arm in enumerate(arms):
			held = self.structs.get(arm.type_name or "")
			if held is not None and held.name not in self.cycle:
				length = self._leaf_arm(struct, name, arm, held, index,
				                        length, built, chosen)
				continue
			if held is None:
				continue
			armed = self._ident(struct, arm)
			chosen[name][armed] = index
			helper = f"{armed}_fast"
			form = rf"\bself\.{armed}_extent(?:_from\(at\)|\(\))" \
				if self.flat else \
				rf"\bself\.{armed}_extent(?:_from)?_at\((?:at, )?depth\)"
			length, found = re.subn(
				form, f"self.{helper}(at, &mut ok, &mut sel_{name}, depth)",
				length)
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

	def _leaf_arm(self, struct: ResolvedStruct, name: str, arm: Placement,
			held: ResolvedStruct, index: int, length: str, built: _Fast,
			chosen: dict[str, dict[str, int]]) -> str:
		"""An arm outside the set, measured and validated where the walk
		measures it: C's 26.1223."""
		if self.emitter._child_args(struct, arm, index="n"):
			return length
		armed = self._ident(struct, arm)
		form = rf"\bself\.{armed}_extent(?:_from\(at\)|\(\))"
		helper = f"{armed}_fast"
		replaced, found = re.subn(
			form, f"self.{helper}(at, &mut ok, &mut sel_{name}, depth)",
			length)
		if found != 1:
			return length
		kind = self.pascal[held.name]
		if not self.flat and held.name in self.leaves:
			# The leaf's own one-pass check, narrowed, as a run's element
			# is: C's 26.1228.
			view = f"{kind} {{ bytes: &self.bytes[at..] }}"
			built.methods.extend([
				ALLOW,
				f"\tfn {helper}(&self, at: usize, ok: &mut bool,"
				" selected: &mut usize, depth: usize) -> usize {",
				"\t\tlet _ = depth;",
				f"\t\t*selected = {index};",
				"\t\tlet mut span = 0usize;",
				f"\t\t*ok = {self._call(held.name, view, '&mut span', '0')};",
				"\t\tspan",
				"\t}", ""])
			chosen[name][armed] = index
			self.leaf_checked.append(armed)
			self.leaf_classes.add(kind)
			self.leaves_used.add(held.name)
			return replaced
		built.methods.extend([
			ALLOW,
			f"\tfn {helper}(&self, at: usize, ok: &mut bool,"
			" selected: &mut usize, depth: usize) -> usize {",
			"\t\tlet _ = depth;",
			f"\t\t*selected = {index};",
			f"\t\tlet span = {kind} {{ bytes: &self.bytes[at..] }}.extent();",
			"\t\tif span > situ_rt::remaining(self.bytes.len(), at) {",
			"\t\t\t*ok = false;",
			"\t\t\treturn span;",
			"\t\t}",
			f"\t\t*ok = {kind} {{ bytes: &self.bytes[at..at + span] }}"
			".validate().is_ok();",
			"\t\tspan",
			"\t}", ""])
		chosen[name][armed] = index
		self.leaf_checked.append(armed)
		self.leaf_classes.add(kind)
		return replaced

	def _run(self, struct: ResolvedStruct, member: Placement, name: str,
			built: _Fast) -> list[str]:
		owner = self.pascal[struct.name]
		element = self.structs.get(member.type_name or "")
		if element is None or element.name not in self.cycle:
			raise Refused(f"{member.path} is a run of something else")
		walk = _method(self.module, owner, f"{name}_span_from_at")
		if walk is None and self.flat:
			walk = _method(self.module, owner, f"{name}_span_from")
		if walk is None:
			raise Refused(f"no {name}_span_from_at")
		shape = re.compile(r"\t\tlet size\s+= (element|\(?"
		                   + re.escape(self.pascal[element.name])
		                   + r" \{ bytes: &self\.bytes\[at\.\.\] \}\)?)\."
		                   r"extent(?:_marked)?(?:_at)?\((?:depth \+ 1)?"
		                   r"(, &mut read|&mut read)?\);")
		measured = [at for at, line in enumerate(walk) if shape.fullmatch(line)]
		if len(measured) != 1:
			raise Refused(f"{name}_span_from_at does not measure once")
		matched = shape.fullmatch(walk[measured[0]])
		assert matched is not None
		marks = "&mut read" if matched.group(2) else "&mut []"
		if self.flat and not matched.group(2) and self._marks(element.name):
			# A plain run's walk reads none of the element's marks.
			marks = f"&mut [0usize; {self._marks(element.name)}]"
		elif bool(matched.group(2)) != bool(self._marks(element.name)):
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
			r"\twhile (n|sum) < (.+) && at < self\.bytes\.len\(\) \{", walk[loop])
		framed = counted is None \
			and walk[loop] == "\twhile at < self.bytes.len() {" \
			and _method(self.module, owner, f"{name}_ended") is None \
			and _method(self.module, owner, f"{name}_fits") is not None
		if counted is not None:
			# Or a sum it has to reach (26.1980).
			asked = "!=" if counted.group(1) == "n" else "<"
			walk[end + 1:end + 1] = [f"\tif {counted.group(1)} {asked} "
			                         f"{counted.group(2)} {{",
			                         "\t\treturn false;", "\t}"]
		elif framed:
			# A `[remaining]` run ends where the frame does, which is what
			# `_fits` asks (26.1219, Python's 26.1216).
			walk[end + 1:end + 1] = ["\tif at < self.bytes.len() {",
			                         "\t\treturn false;", "\t}"]
			# And no more than its `max N` elements (26.1802).
			most = traverse.cap_count(self.structs, member)
			if most is not None:
				walk[loop:loop + 1] = [
					"\tlet mut seen = 0usize;", walk[loop],
					f"\t\tif seen == {most} {{", "\t\t\treturn false;",
					"\t\t}", "\t\tseen += 1;"]
		else:
			for at in reversed(self._ended(owner, name, walk[loop:end + 1])):
				walk[loop + at:loop + at + 1] = [
					walk[loop + at].replace("break;", "ended = true;"),
					walk[loop + at]]
			end = walk.index("\t}", loop)
			walk[end + 1:end + 1] = [
				*([f"\tif {self.ended_tail} {{", "\t\tended = true;", "\t}"]
				  if self.ended_tail else []),
				"\tif !ended {", "\t\treturn false;", "\t}"]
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
			*([] if counted or framed else ["\t\tlet mut ended = false;"]),
			*("\t" + line if line else line for line in walk),
			"\t}", ""])
		return [f"\t\tif !self.{helper}(at, &mut term, depth) {{",
		        "\t\t\treturn false;", "\t\t}", f"\t\te_{name} = term;"]

	def _ended(self, owner: str, name: str, loop: list[str]) -> list[int]:
		ended = _method(self.module, owner, f"{name}_ended")
		if ended is None:
			raise Refused(f"no {name}_ended")
		start = next(at for at, line in enumerate(ended)
		             if line.startswith("\twhile "))
		finish = ended.index("\t}", start)
		answers = [line.strip() for line in ended[start:finish + 1]
		           if line.strip() in ("return false;", "return true;")]
		exits = [at for at, line in enumerate(loop) if line.strip() == "break;"]
		tail = [line.strip() for line in ended[finish + 1:] if line.strip()]
		self.ended_tail = None
		capped = re.fullmatch(r"(n >= \d+)", tail[-1]) \
			if self.flat and tail else None
		if capped is not None and tail[:-1] in ([], ["let _ = n;"]):
			# A `while` run with a `max`: reaching it ends the run (C's
			# 26.1206), and the walk's loop stops there too.
			self.ended_tail = capped.group(1)
		elif tail not in (["let _ = n;", "false"], ["false"]):
			raise Refused(f"{name}_ended and its span disagree")
		if len(answers) != len(exits):
			raise Refused(f"{name}_ended and its span disagree")
		return [at for at, answer in zip(exits, answers)
		        if answer == "return true;"]

	# -- the checks ------------------------------------------------------

	def _checks(self, struct: ResolvedStruct, below: list[str],
			recursing: list[Placement], local: dict[str, str],
			chosen: dict[str, dict[str, int]],
			measured: list[Placement] | None = None,
			built: _Fast | None = None) -> list[str]:
		measured = measured or []
		out: list[str] = []
		for line in below:
			line = self._substitute(line, recursing, local, chosen, measured)
			if self.flat and built is not None:
				line = self._lift(struct, line, recursing, local, chosen,
				                  measured, built)
			out.append(line)
		return self._drop(out)

	def _substitute(self, line: str, recursing: list[Placement],
			local: dict[str, str], chosen: dict[str, dict[str, int]],
			measured: list[Placement]) -> str:
		if "self." not in line:
			return line
		# Each call looked up by its name, where a pattern per member made a
		# struct's check cost its members times its lines (26.1410). What is
		# put in is a local and no call, so one answer cannot meet another.
		held = {local[member.path] for member in recursing}
		ends = {armed: name for name in held for armed in chosen.get(name, {})}
		if self.flat:
			# A plain member's span, and where the members the lengths read
			# are: the walk has both (26.1210).
			spans = held | {local[member.path] for member in measured}
		else:
			spans = held

		def answer(found: re.Match[str]) -> str:
			name, asked = found.group(1), found.group(2)
			if asked in ("ended", "fits"):
				return "true" if name in held else found.group(0)
			if name in spans:
				return f"e_{name}"
			return f"e_{ends[name]}" if asked == "extent" and name in ends \
				else found.group(0)

		line = re.sub(r"\bself\.((?:r#)?\w+)_(extent|span|ended|fits)\(\)",
		              answer, line)
		if self.flat:
			line = re.sub(r"\bself\._walked\((\d+)\)", r"marks[\1]", line)
		return line

	def _lift(self, struct: ResolvedStruct, line: str,
			recursing: list[Placement], local: dict[str, str],
			chosen: dict[str, dict[str, int]], measured: list[Placement],
			built: _Fast, deep: int = 0) -> str:
		"""A method the checks still call the slow way, rewritten as C's
		`_lift` (26.1206) does, what it reads passed in."""
		owner = self.pascal[struct.name]
		for called in sorted(set(re.findall(r"\bself\.([a-z]\w*)\(\)", line))):
			if called.endswith("_fast") or re.search(r"_lifted(?:_\d+)?$", called):
				continue
			text = self._declared(owner, called)
			if text is None:
				continue
			returns, body = text
			lines = [self._substitute(one, recursing, local, chosen, measured)
			         for one in body]
			if deep < 3:
				lines = [self._lift(struct, one, recursing, local, chosen,
				                    measured, built, deep + 1)
				         for one in lines]
			read = sorted(set(re.findall(LOCALS,
			                             "\n".join(lines))))
			if not read:
				continue
			# Not `_fast`: an arm's measure is `<arm>_fast` already, and a
			# Rust arm's view is the arm's own name.
			helper = f"{called}_lifted"
			taken = "".join(", marks: &[usize]" if one == "marks"
			                else f", {one}: usize" for one in read)
			def headed(name: str) -> str:
				return f"\tfn {name}(&self{taken}) -> {returns} {{"

			# Lifted again where the depth ran out, it reads less than the
			# first did: another function, and so another name (26.1413).
			again = 1
			while built.lifted.get(helper, headed(helper)) != headed(helper):
				again += 1
				helper = f"{called}_lifted_{again}"
			head = headed(helper)
			if helper not in built.lifted:
				built.lifted[helper] = head
				built.methods.extend([ALLOW, head, *lines, "\t}", ""])
			line = re.sub(rf"\bself\.{called}\(\)",
			              f"self.{helper}({', '.join(read)})", line)
		return line

	def _declared(self, owner: str, name: str
			) -> tuple[str, list[str]] | None:
		"""A method's return type and body, from the view's own `impl`."""
		lines = self.module.lines
		at = self.module.methods(owner).get(name)
		head = None if at is None else re.fullmatch(
			rf"\tpub fn {name}\(&self\) -> (.+) \{{", lines[at])
		if at is None or head is None:
			return None
		return head.group(1), lines[at + 1:lines.index("\t}", at + 1)]

	def _walked_into(self, block: list[str], before: list[str]) -> bool:
		"""Whether a block checks a member the flat walk descended into:
		a `match` on the arm's view by the arm's name, else the comment
		just above the block."""
		if not any(".validate()" in one for one in block):
			return False
		# Behind its present test, where it has one (26.1215).
		matched = re.fullmatch(r"\tmatch (?:if .+ \{ )?self\.(\w+)\(\)"
		                       r"(?: \} else \{ Err\(Error::Version\) \})? \{",
		                       block[0])
		if matched is not None:
			return matched.group(1) in self.descended
		at = len(before)
		while at > 0 and before[at - 1].lstrip("\t").startswith("//"):
			at -= 1
		if at == len(before):
			return False
		said = before[at]
		named = re.match(r"\t// `?(\w+)\.(\w+)(?:\.(\w+))?", said)
		if named is None or " holds a `" in "".join(before[at:]):
			return False
		attr = named.group(2) if named.group(3) is None \
			else f"{named.group(2)}_{named.group(3)}"
		return attr in self.descended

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
			walked = self.flat and re.fullmatch(
				r"\tself\.(\w+)\(\)\?\.validate\(\)\?;", line)
			if walked and walked.group(1) in self.descended:
				at += 1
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
			opened = re.fullmatch(r"\tmatch (?:if .+ \{ )?self\.(\w+)\(\)"
			                      r"(?: \} else \{ Err\(Error::Version\) \})?"
			                      r" \{", block[0])
			if opened is not None and opened.group(1) in self.leaf_checked:
				# An arm the walk validated where it measured it (26.1223).
				while out and comment(out[-1]):
					out.pop()
				at = end + 1
				continue
			if not any(".validate_below()" in one for one in block) \
					and not (self.flat and self._walked_into(block, out)):
				out.extend(block)
				at = end + 1
				continue
			for one in block:
				code = one.strip()
				# `return Err(other);` since the arm check is a block with a
				# statement per refusal (26.1602).
				if code.startswith("return ") and code not in (
						"return Err(e);", "return Err(other),",
						"return Err(other);"):
					raise Refused(f"a child's block refuses otherwise: {code}")
			while out and comment(out[-1]):
				out.pop()
			at = end + 1
		return out

	def _unread(self, struct: ResolvedStruct, body: list[str],
			behind: list[Placement], local: dict[str, str]) -> None:
		text = "\n".join(body)
		names = sorted((local[member.path] for member in behind
		                if not self.flat or self._recurses(struct, member)),
		               key=len, reverse=True)
		every = sorted(local.values(), key=len, reverse=True)
		first = behind[0]
		leaf_arms = [self._ident(struct, arm)
		             for arm in self._arms(struct, first)
		             if arm.type_name not in self.cycle] \
			if self._recurses(struct, first) else []
		for found in re.finditer(r"\bself\.(\w+)\(", text):
			called = found.group(1)
			owner = next((name for name in every
			              if called == name or called.startswith(name + "_")),
			             None)
			if owner is None or owner not in names:
				continue
			suffix = called[len(owner):]
			if suffix.endswith(("_from", "_lead", "_fast", "_lifted")) \
					or suffix.endswith("_check_fast"):
				continue
			if suffix == "_count" and self._cheap(struct, called, names):
				continue
			if owner == local[first.path] and any(
					called == arm or called.startswith(arm + "_")
					for arm in leaf_arms):
				continue
			raise Refused(f"{struct.name}'s fast check still calls {called}")
		slow = r"\.(?:nesting|nesting_at|check_which_below|validate_below)\(" \
			if self.flat else \
			(r"\.(?:extent|extent_at|extent_marked_at|nesting"
			 r"|nesting_at|check_which_below|validate_below)\(")
		# A leaf arm's helper measures and validates a struct outside the
		# cycle, which is the point of it (26.1223).
		text = "\n".join(line for line in text.split("\n")
		                 if not any(f"{one} {{ bytes:" in line
		                            for one in self.leaf_classes))
		if re.search(slow, text):
			raise Refused(f"{struct.name}'s fast check still measures a child")

	def _cheap(self, struct: ResolvedStruct, called: str,
			behind: list[str]) -> bool:
		text = _method(self.module, self.pascal[struct.name], called)
		if text is None:
			return False
		for found in re.finditer(r"\bself\.(\w+)\(", "\n".join(text)):
			if any(found.group(1) == one or found.group(1).startswith(one + "_")
			       for one in behind):
				return False
		return not re.search(r"extent|_span", "\n".join(text))
