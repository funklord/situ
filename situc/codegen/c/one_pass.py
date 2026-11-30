"""Validation in one pass over a recursive struct (26.1196).

After 26.1175 a cycle's `check` probed once, but every level still measured
its children by walking their subtrees: `member` asks `held`'s extent to
place `sep`, `members` asks each `member`'s extent to step its run, and
`value` asks its arm's extent to see that it fits. Each walk is the whole
subtree, so a document `d` levels deep is walked about `d` times over --
65% of a nested JSON validate (run 28).

A *fast* check per struct of the cycle, `situ_<s>_check_fast`, walks once.
It measures its members front to back, as the cursor extent does
(26.909), and measures each recursing member by calling that member's own
fast check, which checks it on the way and hands back where it ended. Then
it runs the struct's ordinary checks -- `check_below`'s lines, derived
rather than written again -- with every accessor that would have walked
replaced by what the measuring pass found.

It only ever ACCEPTS. Any refusal anywhere, and anything the fast pass is
not sure of (a member that would leave the frame, a run that did not end
by its own rule), answers "not OK", and the public `check` then runs
`check_below` as before for the verdict and `*which`. So the obligation is
one-sided -- fast OK implies check_below OK -- and a refused message costs
what it always did, plus the fast pass that gave up.

A cycle this cannot derive for keeps today's form whole: `derive` answers
None, and nothing is emitted. What it cannot derive is decided by reading
the lines it produced, not by listing constructs: a fast body that still
calls an accessor behind the recursion -- one that would measure the
subtree again -- is refused, so the speed is checked rather than hoped for.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from situc import traverse
from situc.codegen.c.names import c_name, ident, macro
from situc.layout import Placement

if TYPE_CHECKING:
	from situc.codegen.c.emit import Emitter
	from situc.resolve import ResolvedStruct

#: What a C function definition in the generated header looks like at its
#: first line; the body ends at the first `}` in column zero.
_DEFINITION = re.compile(r"^static inline [\w ]+?\**\b(situ\w*|\w+)\(")


def functions(text: str) -> dict[str, list[str]]:
	"""Every function the header defines, by name, as its lines."""
	found: dict[str, list[str]] = {}
	lines = text.split("\n")
	at = 0
	while at < len(lines):
		head = _DEFINITION.match(lines[at])
		if head is None or lines[at].rstrip().endswith(";"):
			at += 1
			continue
		end = at
		while end < len(lines) and lines[end] != "}":
			if lines[end].rstrip().endswith(";") and end == at:
				break
			end += 1
		if end < len(lines) and lines[end] == "}":
			found[head.group(1)] = lines[at:end + 1]
		at = end + 1
	return found


class Refused(Exception):
	"""This struct's fast check cannot be derived; the cycle keeps its form."""


@dataclass
class _Fast:
	"""What one struct's fast check is made of while it is being built."""
	name: str
	helpers: list[str] = field(default_factory=list)
	prototypes: list[str] = field(default_factory=list)
	body: list[str] = field(default_factory=list)


class OnePass:
	"""The fast checks of one recursion cycle, or None for the whole cycle."""

	def __init__(self, emitter: Emitter, header: str) -> None:
		self.emitter = emitter
		self.prefix  = emitter.prefix
		self.structs = emitter.resolved.structs
		self.header  = functions(header)
		self.refused = ""

	# -- names -----------------------------------------------------------

	def fast(self, name: str) -> str:
		return ident(self.prefix, name, "check_fast")

	def _marks(self, name: str) -> int:
		return len(self.emitter._reads(self.structs[name]))

	def call(self, name: str, view: str, span: str, depth: str,
			indent: str, into: str = "ok") -> list[str]:
		"""Lines that run `name`'s fast check over `view` into `into`."""
		count = self._marks(name)
		if count:
			return [f"{indent}{{", f"{indent}\tuint32_t inner[{count}];", "",
			        f"{indent}\t{into} = {self.fast(name)}({view}, NULL,"
			        f" 1, {span}, inner, {depth});", f"{indent}}}"]
		return [f"{indent}{into} = {self.fast(name)}({view}, NULL, 1,"
		        f" {span}, {depth});"]

	def signature(self, name: str) -> str:
		marks = ", uint32_t *marks" if self._marks(name) else ""
		return (f"static situ_err_t {self.fast(name)}(situ_view_t view,"
		        f" uint32_t *which, int narrow, uint32_t *span{marks},"
		        " uint32_t depth)")

	def deeper(self, struct: ResolvedStruct, child: str) -> str:
		"""The depth a child is checked at: one more where it is a level of
		the cycle, as `nesting` counts (26.1175)."""
		return "depth + 1u" if self.emitter._descends(struct, child) \
			else "depth"

	# -- the cycle -------------------------------------------------------

	def derive(self, cycle: list[str], below: dict[str, list[str]]
			) -> dict[str, _Fast] | None:
		"""Every struct's fast check, or None if any one cannot be had."""
		self.cycle = set(cycle)
		built: dict[str, _Fast] = {}
		try:
			for name in cycle:
				if name not in below:
					raise Refused(f"{name} has no check_below")
				built[name] = self._struct(self.structs[name], below[name])
		except Refused as refused:
			#: Why, for a test or a reader asking why a cycle kept its form.
			self.refused = str(refused)
			return None
		return built

	# -- one struct ------------------------------------------------------

	def _struct(self, struct: ResolvedStruct, below: list[str]) -> _Fast:
		emitter = self.emitter
		if emitter._argument_tail(struct):
			raise Refused("a struct that takes arguments")
		own = traverse.own_members(struct)
		first = next((at for at, member in enumerate(own)
		              if traverse.member_recurses(self.structs, struct, member)),
		             None)
		if first is None:
			raise Refused("nothing recurses")
		behind = own[first:]
		reads = emitter._reads(struct)
		marked = {member.path for member in behind} \
			| {member.path for member in reads}
		steps = traverse._steps_over(struct, own, marked)
		if steps is None:
			raise Refused("no cursor walk")
		if traverse.versioned_tail(self.structs, struct) is not None \
				or traverse.ends_in_the_frame(self.structs, struct,
				                              always=True):
			raise Refused("a length that is the frame's or the version's")

		built = _Fast(struct.name)
		local = {member.path: c_name(emitter._local(struct, member))
		         for member in own}
		walked: list[str] = []
		used_term = False
		advanced = 0
		chosen: dict[str, dict[str, int]] = {}
		descended: set[str] = set()
		for step in steps:
			if step.kind == "advance":
				advanced += step.size
				walked.extend([
					f"\tif ({step.size}u > situ_remaining_u32(view.limit, at)) {{",
					"\t\treturn SITU_ERR_BOUNDS;",
					"\t}",
					f"\tat = at + {step.size}u;"])
				continue
			member = step.member
			assert member is not None
			name = local[member.path]
			if step.kind == "read":
				where = "at"
				if member.skip:
					lead = ident(self.prefix, struct.name, name, "lead_from")
					where = f"situ_advance_u32(at, {lead}(view, at), view.limit)"
				walked.append(f"\to_{name} = {where};")
				if member in reads:
					walked.append(f"\tmarks[{reads.index(member)}] = o_{name};")
				continue
			if step.kind != "term":
				raise Refused(f"a {step.kind} step")
			used_term = True
			if traverse.member_recurses(self.structs, struct, member):
				descended.add(member.path)
				walked.extend(self._recursing(struct, member, name, built,
				                              chosen))
			else:
				walked.extend(self._plain(struct, member))
			walked.extend([
				"\tif (term > situ_remaining_u32(view.limit, at)) {",
				"\t\treturn SITU_ERR_BOUNDS;",
				"\t}",
				"\tat = at + term;"])

		# The checks below drop every child's `check_below`, which is sound
		# only for a child this walk descended into. A variant whose arm is
		# placed elsewhere takes no bytes of its own and is no step at all,
		# so a located chain's links went unchecked (26.1196).
		skipped = [member.path for member in own
		           if traverse.member_recurses(self.structs, struct, member)
		           and member.path not in descended]
		if skipped:
			raise Refused(f"a recursing member the walk does not reach: "
			              f"{skipped[0]}")
		fixed = sum(traverse.fixed_span_bits(member) for member in own
		            if member.located is None
		            and traverse.occupies_fixed_bytes(member))
		if fixed % 8 or any(member.located is not None for member in own):
			raise Refused("bits or placed members")
		tail = fixed // 8 - advanced
		if tail < 0:
			raise Refused("the fixed bytes do not add up")
		if tail:
			walked.extend([
				f"\tif ({tail}u > situ_remaining_u32(view.limit, at)) {{",
				"\t\treturn SITU_ERR_BOUNDS;",
				"\t}",
				f"\tat = at + {tail}u;"])

		checks = self._checks(struct, below, behind, local, chosen)
		head = [self.signature(struct.name), "{", "\tuint32_t at = 0u;"]
		# Written first, so that a walk reading it after a refusal reads a
		# length that stops it rather than an indeterminate one.
		opening = ["\t*span = 0u;"]
		head.extend(f"\tuint32_t o_{local[member.path]} = 0u;"
		            for member in own if member.path in marked)
		head.extend(f"\tuint32_t e_{local[member.path]} = 0u;"
		            for member in behind
		            if traverse.member_recurses(self.structs, struct, member))
		head.extend(f"\tuint32_t sel_{variant} = 0xFFFFFFFFu;"
		            for variant in chosen)
		if used_term:
			head.append("\tuint32_t term;")
		if any("ok = " in line for line in walked):
			head.append("\tsitu_err_t ok;")
		head.append("")
		# The probe's bound, kept by the walk that descends: a level past it
		# is one `nesting` would have counted (26.1175).
		bounds = [int(found) for line in emitter._depth_checks(struct)
		          for found in re.findall(r"_nesting\(view\) > (\d+)u", line)]
		if not bounds:
			raise Refused("no bound to keep")
		opening.extend([f"\tif (depth > {min(bounds)}u) {{",
		                "\t\treturn SITU_ERR_CONSTRAINT;", "\t}"])
		# Before a byte is read, as `check` and the extent guard theirs: a
		# walk hands this whatever is left of the frame, nothing included,
		# and a discriminant read from an empty view is read past it.
		if struct.layout.size_bytes and struct.layout.register is None:
			opening.extend([
				f"\tif (view.limit < {macro(self.prefix, struct.name, 'SIZE_MIN')}) {{",
				"\t\treturn SITU_ERR_BOUNDS;", "\t}"])
		head.extend(opening)
		head.extend(f"\tmarks[{index}] = view.limit;"
		            for index in range(len(reads)))
		body = [*head, *walked,
		        "\t*span = at;",
		        "\tif (narrow) {",
		        "\t\t(void)situ_view_sub(view, 0u, at, &view);",
		        "\t}",
		        *checks]
		built.body = self._used(body)
		self._unread(struct, [*built.helpers, *built.body], behind, local)
		built.prototypes.insert(0, self.signature(struct.name) + ";")
		return built

	@staticmethod
	def _used(body: list[str]) -> list[str]:
		"""Without the locals nothing reads: a member behind the recursion
		that no check asks about is still placed, and `-Wall` refuses a
		variable that is only ever written."""
		for line in list(body):
			declared = re.fullmatch(r"\tuint32_t ((?:o|e)_\w+) = 0u;", line)
			if declared is None:
				continue
			name = declared.group(1)
			written = re.compile(rf"\t{name} = [^;]*;")
			if any(re.search(rf"\b{name}\b", one) for one in body
			       if one != line and not written.fullmatch(one)):
				continue
			body = [one for one in body
			        if one != line and not written.fullmatch(one)]
		return body

	def _plain(self, struct: ResolvedStruct, member: Placement) -> list[str]:
		"""A member that does not recurse, measured as the cursor does."""
		emitter = self.emitter
		length = emitter._reading_marks(struct, emitter._length_expression(
			struct, member, running="at", depth="depth"))
		for one in emitter._measures.get(member.path, ()):
			length = re.sub(rf"\b{one}\(view\b", f"{one}_from(view, at", length)
		if member.offset_bits is None:
			length = length.replace(emitter._base_expression(struct, member),
			                        "at")
		if re.search(r"\bdepth\b", length):
			raise Refused("a plain term that carries the depth")
		return [f"\tterm = {length};"]

	def _recursing(self, struct: ResolvedStruct, member: Placement,
			name: str, built: _Fast,
			chosen: dict[str, dict[str, int]]) -> list[str]:
		"""A member that is the recursion: its children's fast checks."""
		if member.skip or self.emitter._child_args(struct, member):
			raise Refused("a recursing member with a lead or arguments")
		held = self.structs.get(member.type_name or "")
		arms = self._arms(struct, member)
		if member.array_count is not None or member.sized_by is not None \
				or member.repeat_while is not None \
				or self._is_run(struct, name):
			return self._run(struct, member, name, built)
		if held is not None and held.name in self.cycle:
			lines = ["\t{", "\t\tsitu_view_t rest;", "",
			         "\t\t(void)situ_view_sub(view, at,"
			         " situ_remaining_u32(view.limit, at), &rest);"]
			lines.extend(self.call(held.name, "rest", "&term",
			                       self.deeper(struct, held.name), "\t\t"))
			lines.extend(["\t\tif (ok != SITU_OK) {", "\t\t\treturn ok;",
			              "\t\t}", "\t}", f"\te_{name} = term;"])
			return lines
		if not arms and member.type_name is not None:
			raise Refused(f"recursion through {member.path}")
		return self._variant(struct, member, name, built, chosen)

	def _arms(self, struct: ResolvedStruct,
			member: Placement) -> list[Placement]:
		depth = member.path.count(".") + 1
		return [entry.placement for entry in struct.entries
		        if entry.placement.path.startswith(member.path + ".")
		        and entry.placement.path.count(".") == depth]

	def _is_run(self, struct: ResolvedStruct, name: str) -> bool:
		span = ident(self.prefix, struct.name, name, "span_from_at")
		return span in self.header

	def _variant(self, struct: ResolvedStruct, member: Placement, name: str,
			built: _Fast, chosen: dict[str, dict[str, int]]) -> list[str]:
		"""A variant some of whose arms recurse: the selected arm's fast check,
		through a helper the length's own conditional calls."""
		emitter = self.emitter
		length = emitter._length_expression(struct, member, running="at",
		                                    depth="depth")
		chosen[name] = {}
		# Every arm starts where the variant does, which the walk and the
		# substitutions below both rest on. One placed `at` an offset of its
		# own does not: a located chain's next link (26.1197's neighbour in
		# `test_a_located_chain.py`) was measured from the wrong byte and a
		# chain looping to itself accepted.
		if any(arm.located is not None for arm in self._arms(struct, member)):
			raise Refused(f"{member.path} has an arm placed elsewhere")
		for index, arm in enumerate(self._arms(struct, member)):
			held = self.structs.get(arm.type_name or "")
			if held is None or held.name not in self.cycle:
				continue
			armed = c_name(emitter._local(struct, arm))
			chosen[name][armed] = index
			measured = ident(self.prefix, struct.name, armed, "extent")
			helper = ident(self.prefix, struct.name, armed, "fast")
			found = re.subn(rf"\b{measured}(?:_from)?_at\(view, (?:at, )?depth\)",
			                f"{helper}(view, at, &ok, &sel_{name}, depth)",
			                length)
			length = found[0]
			if found[1] != 1:
				raise Refused(f"arm {arm.path} is not measured once in {length}")
			signature = (f"static uint32_t {helper}(situ_view_t view,"
			             " uint32_t at, situ_err_t *ok, uint32_t *selected,"
			             " uint32_t depth)")
			built.prototypes.append(signature + ";")
			lines = [signature, "{", "\tsitu_view_t rest;",
			         "\tuint32_t span = 0u;", "\tsitu_err_t ok_;", "",
			         f"\t*selected = {index}u;",
			         "\t(void)situ_view_sub(view, at,"
			         " situ_remaining_u32(view.limit, at), &rest);"]
			lines.extend(self.call(held.name, "rest", "&span",
			                       self.deeper(struct, held.name), "\t",
			                       "ok_"))
			lines.extend(["\t*ok = ok_;", "\treturn span;", "}", ""])
			built.helpers.extend(lines)
		if not chosen[name]:
			raise Refused(f"{member.path} recurses through no arm")
		# An arm measured from a base it is handed, where the header has no
		# such form: the arm finds the base itself, which costs nothing while
		# nothing in front of the variant recurses -- and `_unread` refuses
		# the call where something does.
		for found in set(re.findall(r"\b(\w+_extent)_from\(view, at\)",
		                            length)):
			if f"{found}_from" not in self.header:
				length = length.replace(f"{found}_from(view, at)",
				                        f"{found}(view)")
		if re.search(r"\bdepth\b", re.sub(r"\w+_fast\([^()]*\)", "", length)):
			raise Refused(f"{member.path} still carries the depth")
		return ["\tok = SITU_OK;", f"\tterm = {length};",
		        "\tif (ok != SITU_OK) {", "\t\treturn ok;", "\t}",
		        f"\te_{name} = term;"]

	def _run(self, struct: ResolvedStruct, member: Placement, name: str,
			built: _Fast) -> list[str]:
		"""A run of the cycle's structs: its span walk, with each element
		measured by its fast check and the run's own ending asked of the
		exit the walk took."""
		element = self.structs.get(member.type_name or "")
		if element is None or element.name not in self.cycle:
			raise Refused(f"{member.path} is a run of something else")
		span = ident(self.prefix, struct.name, name, "span_from_at")
		text = self.header.get(span)
		if text is None:
			raise Refused(f"no {span}")
		walk = list(text[2:-1])
		measured = [at for at, line in enumerate(walk)
		            if re.fullmatch(r"\t\tsize = \w+\(element, depth \+ 1u"
		                            r"(, read)?\);", line)]
		if len(measured) != 1:
			raise Refused(f"{span} does not measure its element once")
		read = ", read" if walk[measured[0]].endswith(", read);") else ""
		if bool(read) != bool(self._marks(element.name)):
			raise Refused(f"{span} reads what the element does not mark")
		walk[measured[0]] = (f"\t\tok = {self.fast(element.name)}(element,"
		                     f" NULL, 1, &size{read},"
		                     f" {self.deeper(struct, element.name)});")
		# After the check that the element fits, which is what decides
		# whether the walk takes it at all: an element that does not fit is
		# not one `check_below` checks either.
		fits = measured[0] + 1
		if walk[fits] != "\t\tif (size == 0u || size > " \
				"situ_remaining_u32(view.limit, at)) {":
			raise Refused(f"{span} does not bound its element")
		close = walk.index("\t\t}", fits)
		walk[close + 1:close + 1] = ["\t\tif (ok != SITU_OK) {",
		                             "\t\t\treturn ok;", "\t\t}"]

		loop = next(at for at, line in enumerate(walk)
		            if line.startswith("\twhile ("))
		end = walk.index("\t}", loop)
		counted = re.fullmatch(r"\twhile \(n < (.+) && at < view\.limit\) \{",
		                       walk[loop])
		if counted is not None:
			total = counted.group(1)
			walk[end + 1:end + 1] = [f"\tif (n != {total}) {{",
			                         "\t\treturn SITU_ERR_CONSTRAINT;", "\t}"]
		else:
			ended = self._ended(struct, name, walk[loop:end + 1])
			for at in reversed(ended):
				walk[loop + at:loop + at + 1] = [
					walk[loop + at].replace("break;", "ended = 1;"),
					walk[loop + at]]
			end = walk.index("\t}", loop)
			walk[end + 1:end + 1] = ["\tif (!ended) {",
			                         "\t\treturn SITU_ERR_CONSTRAINT;", "\t}"]
		if walk[-1] != "\treturn at - start;":
			raise Refused(f"{span} does not end as a span")
		walk[-1:] = ["\t*span = at - start;", "\treturn SITU_OK;"]
		for at, line in enumerate(walk):
			if "_check_fast(" not in line and re.search(r"\bdepth\b", line):
				raise Refused(f"{span} carries the depth elsewhere: {line}")

		helper = ident(self.prefix, struct.name, name, "check_fast")
		signature = (f"static situ_err_t {helper}(situ_view_t view,"
		             " uint32_t start, uint32_t *span, uint32_t depth)")
		built.prototypes.append(signature + ";")
		declared = ["\tsitu_err_t ok = SITU_OK;"]
		if counted is None:
			declared.append("\tint ended = 0;")
		built.helpers.extend([signature, "{", *declared, *walk, "}", ""])
		return [f"\tok = {helper}(view, at, &term, depth);",
		        "\tif (ok != SITU_OK) {", "\t\treturn ok;", "\t}",
		        f"\te_{name} = term;"]

	def _ended(self, struct: ResolvedStruct, name: str,
			loop: list[str]) -> list[int]:
		"""Which of the walk's exits are the run ending by its own rule.

		Read off `_ended`, which is the same walk answering yes or no: its
		exits are the span walk's, one for one, and the ones that say yes
		are the ones that end the run. The two are emitted from one
		prologue, so they line up; where they do not, nothing is assumed.
		"""
		ended = self.header.get(ident(self.prefix, struct.name, name, "ended"))
		if ended is None:
			raise Refused(f"no _ended for {struct.name}.{name}")
		start = next(at for at, line in enumerate(ended)
		             if line.startswith("\twhile ("))
		finish = ended.index("\t}", start)
		answers = [line.strip() for line in ended[start:finish + 1]
		           if line.strip() in ("return 0;", "return 1;")]
		exits = [at for at, line in enumerate(loop) if line.strip() == "break;"]
		if len(answers) != len(exits) or ended[finish + 1:] != [
				"\t(void)n;", "\treturn 0;", "}"]:
			raise Refused(f"{struct.name}.{name}'s _ended and span disagree")
		if ended[start] != loop[0] and not re.fullmatch(
				r"\twhile \(at (<|\+ 1u <=) view\.limit\) \{", loop[0]):
			raise Refused(f"{struct.name}.{name}'s loops differ")
		return [at for at, answer in zip(exits, answers)
		        if answer == "return 1;"]

	# -- the checks ------------------------------------------------------

	def _checks(self, struct: ResolvedStruct, below: list[str],
			behind: list[Placement], local: dict[str, str],
			chosen: dict[str, dict[str, int]]) -> list[str]:
		"""`check_below`'s body with what phase one found put in."""
		body = below[2:]
		recursing = [member for member in behind
		             if traverse.member_recurses(self.structs, struct, member)]
		out: list[str] = []
		for line in body:
			for member in behind:
				name = local[member.path]
				stem = ident(self.prefix, struct.name, name)
				line = re.sub(rf"\b{stem}_offset\(view\)", f"o_{name}", line)
				getter = f"{stem}_get_from"
				if re.search(rf"\b{stem}_get\(view\)", line):
					if getter not in self.header:
						raise Refused(f"no {getter}")
					line = re.sub(rf"\b{stem}_get\(view\)",
					              f"{getter}(view, o_{name})", line)
				if member not in recursing:
					continue
				line = re.sub(rf"\b{stem}_(extent|span)\(view\)", f"e_{name}",
				              line)
				line = re.sub(rf"\b{stem}_(ended|fits)\(view\)", "1", line)
				line = re.sub(rf"\b{stem}_view\(view, (&\w+)\)",
				              rf"situ_view_sub(view, o_{name}, e_{name}, \1)", line)
				# Every arm starts where the variant does.
				for held in self._arms(struct, member):
					starts = ident(self.prefix, struct.name,
					               c_name(self.emitter._local(struct, held)))
					line = re.sub(rf"\b{starts}_offset\(view\)", f"o_{name}",
					              line)
				for armed, index in chosen.get(name, {}).items():
					arm = ident(self.prefix, struct.name, armed)
					line = re.sub(rf"\b{arm}_extent\(view\)", f"e_{name}", line)
					line = re.sub(
						rf"\b{arm}_view\(view, (&\w+)\)",
						rf"(sel_{name} == {index}u ? situ_view_sub(view,"
						rf" o_{name}, e_{name}, \1) : SITU_ERR_VERSION)", line)
			out.append(line)
		return self._drop(out)

	def _drop(self, lines: list[str]) -> list[str]:
		"""Without the blocks that check a child of the cycle, which phase one
		has done, nor the guards that are true by having got here."""
		children = "|".join(re.escape(ident(self.prefix, name, "check_below"))
		                    for name in sorted(self.cycle))
		out: list[str] = []
		at = 0
		while at < len(lines):
			line = lines[at]
			if line in ("\tif (!1) {", "\tif (!(1)) {"):
				while out and out[-1].lstrip("\t").startswith(("/*", "*")):
					out.pop()
				at = lines.index("\t}", at) + 1
				continue
			if line != "\t{":
				out.append(line)
				at += 1
				continue
			end = lines.index("\t}", at)
			block = lines[at:end + 1]
			if not any(re.search(rf"\b(?:{children})\(", one) for one in block):
				out.extend(block)
				at = end + 1
				continue
			for one in block:
				code = one.strip()
				if code.startswith("return ") and code not in (
						"return err;", "return got;"):
					raise Refused(f"a child's block refuses otherwise: {code}")
			while out and out[-1].lstrip("\t").startswith(("/*", "*")):
				out.pop()
			at = end + 1
		return out

	def _cheap(self, name: str, stem: str, behind: list[str]) -> bool:
		"""Whether a header function reads what is in front of the recursion
		only, and so costs nothing to call: a counted run's `_count`, which
		reads its count field."""
		text = self.header.get(name)
		if text is None:
			return False
		for found in re.finditer(rf"\b{re.escape(stem)}_(\w+)\(",
		                         "\n".join(text[1:])):
			if any(found.group(1) == one or found.group(1).startswith(one + "_")
			       for one in behind):
				return False
		return not any(re.search(rf"\b{ident(self.prefix, other, 'extent')}",
		                         line)
		               for other in self.cycle for line in text[1:])

	def _unread(self, struct: ResolvedStruct, body: list[str],
			behind: list[Placement], local: dict[str, str]) -> None:
		"""Refuse a fast check that would still measure a subtree: a call to
		an accessor of a member behind the recursion that nothing above
		replaced, or to a child's extent or `check_below`."""
		text = "\n".join(body)
		first = behind[0]
		leaf_arms = []
		if traverse.member_recurses(self.structs, struct, first):
			leaf_arms = [c_name(self.emitter._local(struct, arm))
			             for arm in self._arms(struct, first)
			             if arm.type_name not in self.cycle]
		names = sorted((local[member.path] for member in behind),
		               key=len, reverse=True)
		for found in re.finditer(
				rf"\b{re.escape(ident(self.prefix, struct.name))}_(\w+)\(",
				text):
			called = found.group(1)
			owner = next((name for name in names
			              if called == name or called.startswith(name + "_")),
			             None)
			if owner is None:
				continue
			suffix = called[len(owner):]
			# A `_from` takes the base it is handed, which is what phase one
			# found, and a `_fast` is this module's own.
			if suffix.endswith(("_from", "_fast")):
				continue
			if suffix == "_count" and self._cheap(
					f"{ident(self.prefix, struct.name)}_{called}",
					ident(self.prefix, struct.name), names):
				continue
			if owner == local[first.path] and any(
					called.startswith(arm + "_") or called == arm
					for arm in leaf_arms) and suffix.endswith(
					("_view", "_extent", "_offset", "_fast")):
				continue
			raise Refused(f"{struct.name}'s fast check still calls "
			              f"{ident(self.prefix, struct.name)}_{called}")
		for name in self.cycle:
			for suffix in ("extent", "extent_at", "extent_marked_at",
			               "check_below", "validate", "check", "nesting"):
				if re.search(rf"\b{ident(self.prefix, name, suffix)}\(", text):
					raise Refused(f"{struct.name}'s fast check still calls "
					              f"{ident(self.prefix, name, suffix)}")
