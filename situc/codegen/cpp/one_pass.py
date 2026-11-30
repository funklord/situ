"""Validation in one pass over a recursive struct, in C++ (26.1198).

C's 26.1196 in this backend's spelling: each class of a recursion cycle
gains `check_fast`, which measures its members front to back as the cursor
extent does, measures each recursing member by that member's own
`check_fast` -- checking it on the way -- and then runs `check_below`'s
own lines, as `check_fast_rest`, on the struct narrowed to what it
measured, with each recursing member's extent handed in rather than walked
again. It only accepts: `check` tries it before the nesting probe and
falls back to the probe and `check_below` for any refusal, so the verdict
and `*which_` are theirs.

Derived from the header's own lines rather than written again, and read
back afterwards: a cycle whose fast check would still call something that
measures a subtree keeps today's form whole. C is the reference for the
reasons; this module says only where C++ differs.

Where C++ differs:

  * Offsets are expressions over the members' extents, not named
    accessors, so phase two needs only the recursing members' extents --
    `held_extent()` becomes `e_held` -- and every offset after it follows.
  * A method cannot narrow `this`, so phase two is a second method,
    called on a copy of the class over the narrowed view, taking the
    extents as arguments.
  * Every definition is out of the class, after all of them, as the cycle's
    own deferred bodies are: the classes of a cycle name each other.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from situc import traverse
from situc.codegen.c.names import bare_name, c_name
from situc.layout import Placement

if TYPE_CHECKING:
	from situc.codegen.cpp.emit import Emitter
	from situc.resolve import ResolvedStruct

OK = "::situ::rt::err::ok"


class Refused(Exception):
	"""This class's fast check cannot be derived; the cycle keeps its form."""


@dataclass
class _Fast:
	name: str
	declarations: list[str] = field(default_factory=list)
	definitions: list[str] = field(default_factory=list)


def _method(lines: list[str], owner: str, name: str,
		signature: str | None = None) -> list[str] | None:
	"""A method's body, one tab deep however it was written: in its class,
	or out of it as `inline ... owner::name(...)`."""
	inside = None
	at = 0
	while at < len(lines):
		line = lines[at]
		if line.startswith(f"class {owner} : "):
			inside = owner
		elif line == "};":
			inside = None
		if inside == owner and line.startswith("\t[[nodiscard]] ") \
				and re.search(rf"[ *]{name}\(", line) \
				and not line.rstrip().endswith(";") \
				and (signature is None or signature in line) \
				and at + 1 < len(lines) and lines[at + 1] == "\t{":
			end = lines.index("\t}", at + 2)
			return [one[1:] if one.startswith("\t") else one
			        for one in lines[at + 2:end]]
		if line.startswith(("inline ", "[[nodiscard]] inline ")) \
				and f" {owner}::{name}(" in line \
				and (signature is None or signature in line) \
				and at + 1 < len(lines) and lines[at + 1] == "{":
			end = lines.index("}", at + 2)
			return list(lines[at + 2:end])
		at += 1
	return None


class OnePass:
	"""The fast checks of one recursion cycle, or None for the whole cycle."""

	def __init__(self, emitter: Emitter, lines: list[str]) -> None:
		self.emitter = emitter
		self.structs = emitter.resolved.structs
		self.space   = f"::{emitter.namespace}::"
		self.lines   = lines
		self.refused = ""
		self.cycle: set[str] = set()

	def _marks(self, name: str) -> int:
		return len(self.emitter._reads(self.structs[name]))

	def _deeper(self, struct: ResolvedStruct, child: str) -> str:
		return "depth + 1u" if traverse.descends(self.structs, struct, child) \
			else "depth"

	def _call(self, child: str, on: str, span: str, depth: str,
			into: str = "ok") -> list[str]:
		"""Lines running `child`'s fast check over the view `on` into `into`."""
		count = self._marks(child)
		marks = ", inner" if count else ""
		lines = ["{"]
		if count:
			lines.extend([f"\tstd::uint32_t inner[{count}];", ""])
		lines.append(f"\t{into} = {self.space}{c_name(child)}({on}).check_fast("
		             f"nullptr, true, {span}{marks}, {depth});")
		lines.append("}")
		return lines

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
		owner = c_name(struct.name)
		below = _method(self.lines, owner, "check_below",
		                "(std::uint32_t *which_)")
		if below is None:
			raise Refused(f"{struct.name} has no check_below")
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
		local = {member.path: bare_name(traverse.local_name(struct, member))
		         for member in own}
		chosen: dict[str, dict[str, int]] = {}
		descended: set[str] = set()
		walked: list[str] = []
		advanced = 0
		for step in steps:
			if step.kind == "advance":
				advanced += step.size
				walked.extend([
					f"\tif ({step.size}u > situ_remaining_u32(raw_.limit, at)) {{",
					"\t\treturn ::situ::rt::err::bounds;", "\t}",
					f"\tat = at + {step.size}u;"])
				continue
			member = step.member
			assert member is not None
			name = local[member.path]
			if step.kind == "read":
				where = "at"
				if member.skip:
					where = f"situ_advance_u32(at, {name}_lead(at), raw_.limit)"
				walked.append(f"\tmarks[{reads.index(member)}] = {where};")
				continue
			if step.kind != "term":
				raise Refused(f"a {step.kind} step")
			if member in recursing:
				descended.add(member.path)
				walked.extend(self._recursing(struct, member, name, built,
				                              chosen))
			else:
				walked.append(f"\tterm = {self._plain(struct, member)};")
			walked.extend([
				"\tif (term > situ_remaining_u32(raw_.limit, at)) {",
				"\t\treturn ::situ::rt::err::bounds;", "\t}",
				"\tat = at + term;"])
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
				f"\tif ({tail}u > situ_remaining_u32(raw_.limit, at)) {{",
				"\t\treturn ::situ::rt::err::bounds;", "\t}",
				f"\tat = at + {tail}u;"])

		extents = [f"e_{local[member.path]}" for member in recursing]
		chosen_by = [f"sel_{variant}" for variant in chosen]
		known = [*extents, *chosen_by]
		rest = self._checks(struct, below, recursing, local, chosen, known)
		bounds = [int(found) for line in emitter._depth_checks(struct)
		          for found in re.findall(r"nesting\(\) > (\d+)u", line)]
		if not bounds:
			raise Refused("no bound to keep")
		marks = ", std::uint32_t *marks" if reads else ""
		head = [
			f"inline ::situ::rt::err {owner}::check_fast(std::uint32_t *which_,"
			f" bool narrow, std::uint32_t *span{marks}, std::uint32_t depth)"
			" const noexcept",
			"{",
			"\tstd::uint32_t at = 0u;",
			*([] if not any("term" in line for line in walked)
			  else ["\tstd::uint32_t term = 0u;"]),
			*(["\t::situ::rt::err ok = ::situ::rt::err::ok;"]
			  if any("ok" in line for line in walked) else []),
			*(f"\tstd::uint32_t {one} = 0u;" for one in extents),
			*(f"\tstd::uint32_t {one} = 0xFFFFFFFFu;" for one in chosen_by),
			"",
			"\t*span = 0u;",
			f"\tif (depth > {min(bounds)}u) {{",
			"\t\treturn ::situ::rt::err::constraint;", "\t}",
		]
		if struct.layout.size_bytes and struct.layout.register is None:
			head.extend([f"\tif (raw_.limit < {struct.layout.size_bytes}u) {{",
			             "\t\treturn ::situ::rt::err::bounds;", "\t}"])
		head.extend(f"\tmarks[{index}] = raw_.limit;"
		            for index in range(len(reads)))
		handed = ", ".join(["which_", *known])
		body = [*head, *walked,
		        "\t*span = at;",
		        "\tif (narrow) {",
		        "\t\tsitu_view_t cut;",
		        "",
		        "\t\t(void)situ_view_sub(raw_, 0u, at, &cut);",
		        f"\t\treturn {self.space}{owner}(cut).check_fast_rest({handed});",
		        "\t}",
		        f"\treturn check_fast_rest({handed});",
		        "}", ""]
		parameters = "".join(f", std::uint32_t {one}" for one in known)
		body.extend([
			f"inline ::situ::rt::err {owner}::check_fast_rest(std::uint32_t"
			f" *which_{parameters}) const noexcept",
			"{",
			*(f"\t(void){one};" for one in known),
			*rest,
			"}", ""])
		built.definitions = [*built.definitions, *body]
		built.declarations = [
			f"\t[[nodiscard]] ::situ::rt::err check_fast(std::uint32_t *which_,"
			f" bool narrow, std::uint32_t *span{marks}, std::uint32_t depth)"
			" const noexcept;",
			f"\t[[nodiscard]] ::situ::rt::err check_fast_rest(std::uint32_t"
			f" *which_{parameters}) const noexcept;",
			*built.declarations]
		self._unread(struct, built.definitions, behind, local)
		return built

	def _plain(self, struct: ResolvedStruct, member: Placement) -> str:
		"""A member that does not recurse, measured as the cursor does."""
		emitter = self.emitter
		rendered = emitter._length_expression(struct, member, "at",
		                                      depth="depth")
		if rendered is None:
			raise Refused(f"{member.path} has no length")
		length = emitter._reading_marks(struct, rendered)
		for one in emitter._measures.get(member.path, ()):
			length = re.sub(rf"(?<![\w.>]){one}\(\)", f"{one}_from(at)", length)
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
				or _method(self.lines, c_name(struct.name),
				           f"{name}_span_from_at") is not None:
			return self._run(struct, member, name, built)
		if held is not None and held.name in self.cycle \
				and not self._arms(struct, member):
			lines = ["\t{", "\t\tsitu_view_t rest;", "",
			         "\t\t(void)situ_view_sub(raw_, at,"
			         " situ_remaining_u32(raw_.limit, at), &rest);"]
			lines.extend("\t\t" + one if one else one for one in self._call(
				held.name, "rest", "&term", self._deeper(struct, held.name)))
			lines.extend(["\t\tif (ok != ::situ::rt::err::ok) {",
			              "\t\t\treturn ok;", "\t\t}", "\t}",
			              f"\te_{name} = term;"])
			return lines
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
		owner = c_name(struct.name)
		chosen[name] = {}
		for index, arm in enumerate(arms):
			held = self.structs.get(arm.type_name or "")
			if held is None or held.name not in self.cycle:
				continue
			armed = bare_name(traverse.local_name(struct, arm))
			chosen[name][armed] = index
			helper = f"{armed}_fast"
			length, found = re.subn(
				rf"(?<![\w.>]){armed}_extent(?:_from)?_at\((?:at, )?depth\)",
				f"{helper}(at, &ok, &sel_{name}, depth)", length)
			if found != 1:
				raise Refused(f"arm {arm.path} is not measured once in {length}")
			built.declarations.append(
				f"\t[[nodiscard]] std::uint32_t {helper}(std::uint32_t at,"
				" ::situ::rt::err *ok, std::uint32_t *selected,"
				" std::uint32_t depth) const noexcept;")
			call = self._call(held.name, "rest", "&span",
			                  self._deeper(struct, held.name), "*ok")
			built.definitions.extend([
				f"inline std::uint32_t {owner}::{helper}(std::uint32_t at,"
				" ::situ::rt::err *ok, std::uint32_t *selected,"
				" std::uint32_t depth) const noexcept",
				"{",
				"\tsitu_view_t rest;",
				"\tstd::uint32_t span = 0u;",
				"",
				f"\t*selected = {index}u;",
				"\t(void)situ_view_sub(raw_, at,"
				" situ_remaining_u32(raw_.limit, at), &rest);",
				*("\t" + one if one else one for one in call),
				"\treturn span;",
				"}", ""])
		if not chosen[name]:
			raise Refused(f"{member.path} recurses through no arm")
		if re.search(r"\bdepth\b", re.sub(r"\w+_fast\([^()]*\)", "", length)):
			raise Refused(f"{member.path} still carries the depth")
		return ["\tok = ::situ::rt::err::ok;", f"\tterm = {length};",
		        "\tif (ok != ::situ::rt::err::ok) {", "\t\treturn ok;", "\t}",
		        f"\te_{name} = term;"]

	def _run(self, struct: ResolvedStruct, member: Placement, name: str,
			built: _Fast) -> list[str]:
		"""A run of the cycle's classes: its span walk with each element
		measured by its fast check, the run's ending asked of the exit the
		walk took (C's `_run`)."""
		owner = c_name(struct.name)
		element = self.structs.get(member.type_name or "")
		if element is None or element.name not in self.cycle:
			raise Refused(f"{member.path} is a run of something else")
		walk = _method(self.lines, owner, f"{name}_span_from_at")
		if walk is None:
			raise Refused(f"no {name}_span_from_at")
		shape = re.compile(r"\t\tconst std::uint32_t size = (element|"
		                   + re.escape(f"{self.space}{c_name(element.name)}")
		                   + r"\(raw\))\.extent(?:_marked)?_at\(depth \+ 1(?:u)?"
		                   r"(, read)?\);")
		measured = [at for at, line in enumerate(walk) if shape.fullmatch(line)]
		if len(measured) != 1:
			raise Refused(f"{name}_span_from_at does not measure once")
		matched = shape.fullmatch(walk[measured[0]])
		assert matched is not None
		read = ", read" if matched.group(2) else ""
		if bool(read) != bool(self._marks(element.name)):
			raise Refused(f"{name}_span_from_at reads what is not marked")
		walk[measured[0]:measured[0] + 1] = [
			"\t\tstd::uint32_t size = 0u;",
			f"\t\tok = {matched.group(1)}.check_fast(nullptr, true, &size{read},"
			f" {self._deeper(struct, element.name)});"]
		fits = measured[0] + 2
		while fits < len(walk) and not walk[fits].strip():
			fits += 1
		if not re.fullmatch(r"\t\tif \(size == 0u? \|\| size > "
		                    r"situ_remaining_u32\(raw_\.limit, at\)\) \{",
		                    walk[fits]):
			raise Refused(f"{name}_span_from_at does not bound its element")
		close = walk.index("\t\t}", fits)
		walk[close + 1:close + 1] = ["\t\tif (ok != ::situ::rt::err::ok) {",
		                             "\t\t\treturn ok;", "\t\t}"]
		loop = next(at for at, line in enumerate(walk)
		            if line.startswith("\twhile ("))
		end = walk.index("\t}", loop)
		counted = re.fullmatch(r"\twhile \(n < (.+) && at < raw_\.limit\) \{",
		                       walk[loop])
		if counted is not None:
			walk[end + 1:end + 1] = [f"\tif (n != {counted.group(1)}) {{",
			                         "\t\treturn ::situ::rt::err::constraint;",
			                         "\t}"]
		else:
			for at in reversed(self._ended(owner, name, walk[loop:end + 1])):
				walk[loop + at:loop + at + 1] = [
					walk[loop + at].replace("break;", "ended = true;"),
					walk[loop + at]]
			end = walk.index("\t}", loop)
			walk[end + 1:end + 1] = ["\tif (!ended) {",
			                         "\t\treturn ::situ::rt::err::constraint;",
			                         "\t}"]
		if walk[-1] != "\treturn at - start;":
			raise Refused(f"{name}_span_from_at does not end as a span")
		walk[-1:] = ["\t*span = at - start;", "\treturn ::situ::rt::err::ok;"]
		for line in walk:
			if "check_fast(" not in line and re.search(r"\bdepth\b", line):
				raise Refused(f"{name}_span_from_at carries the depth: {line}")
		helper = f"{name}_check_fast"
		signature = (f"{helper}(std::uint32_t start, std::uint32_t *span,"
		             " std::uint32_t depth) const noexcept")
		built.declarations.append(f"\t[[nodiscard]] ::situ::rt::err {signature};")
		built.definitions.extend([
			f"inline ::situ::rt::err {owner}::{signature}",
			"{",
			"\t::situ::rt::err ok = ::situ::rt::err::ok;",
			*([] if counted else ["\tbool ended = false;"]),
			*walk, "}", ""])
		return [f"\tok = {helper}(at, &term, depth);",
		        "\tif (ok != ::situ::rt::err::ok) {", "\t\treturn ok;", "\t}",
		        f"\te_{name} = term;"]

	def _ended(self, owner: str, name: str, loop: list[str]) -> list[int]:
		ended = _method(self.lines, owner, f"{name}_ended")
		if ended is None:
			raise Refused(f"no {name}_ended")
		start = next(at for at, line in enumerate(ended)
		             if line.startswith("\twhile ("))
		finish = ended.index("\t}", start)
		answers = [line.strip() for line in ended[start:finish + 1]
		           if line.strip() in ("return false;", "return true;")]
		exits = [at for at, line in enumerate(loop) if line.strip() == "break;"]
		if len(answers) != len(exits) \
				or [line.strip() for line in ended[finish + 1:]
				    if line.strip()] not in (["(void)n;", "return false;"],
				                             ["return false;"]):
			raise Refused(f"{name}_ended and its span disagree")
		return [at for at, answer in zip(exits, answers)
		        if answer == "return true;"]

	# -- the checks ------------------------------------------------------

	def _checks(self, struct: ResolvedStruct, below: list[str],
			recursing: list[Placement], local: dict[str, str],
			chosen: dict[str, dict[str, int]], known: list[str]) -> list[str]:
		"""`check_below`'s body with each recursing member's extent handed in."""
		out: list[str] = []
		for line in below:
			for member in recursing:
				name = local[member.path]
				line = re.sub(rf"(?<![\w.>])(?:this->)?{name}_"
				              r"(?:extent|span)\(\)", f"e_{name}", line)
				line = re.sub(rf"(?<![\w.>])(?:this->)?{name}_(?:ended|fits)\(\)",
				              "true", line)
				for armed in chosen.get(name, {}):
					line = re.sub(rf"(?<![\w.>])(?:this->)?{armed}_extent\(\)",
					              f"e_{name}", line)
			out.append(line)
		return self._drop(out)

	def _drop(self, lines: list[str]) -> list[str]:
		"""Without the blocks that check a child of the cycle, which phase one
		has done, nor the guards true by having got here."""
		out: list[str] = []
		at = 0
		while at < len(lines):
			line = lines[at]
			if line in ("\tif (!true) {", "\tif (!(true)) {"):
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
			if not any(".check_below(nullptr)" in one
			           or ".validate_below()" in one for one in block):
				out.extend(block)
				at = end + 1
				continue
			for one in block:
				code = one.strip()
				if code.startswith("return ") and code not in (
						"return e;", "return got;", "return inner;"):
					raise Refused(f"a child's block refuses otherwise: {code}")
			while out and out[-1].lstrip("\t").startswith(("/*", "*")):
				out.pop()
			at = end + 1
		return out

	def _cheap(self, struct: ResolvedStruct, called: str,
			behind: list[str]) -> bool:
		"""Whether a method reads only what is in front of the recursion: a
		counted run's `_count`, which reads its count field."""
		text = _method(self.lines, c_name(struct.name), called)
		if text is None:
			return False
		for found in re.finditer(r"(?<![\w.>:])(?:this->)?(\w+)\(",
		                         "\n".join(text)):
			if any(found.group(1) == one or found.group(1).startswith(one + "_")
			       for one in behind):
				return False
		return not re.search(r"\.extent|_extent|_span", "\n".join(text))

	def _unread(self, struct: ResolvedStruct, body: list[str],
			behind: list[Placement], local: dict[str, str]) -> None:
		"""Refuse a fast check that would still measure a subtree."""
		text = "\n".join(body)
		names = sorted((local[member.path] for member in behind),
		               key=len, reverse=True)
		first = behind[0]
		leaf_arms = [bare_name(traverse.local_name(struct, arm))
		             for arm in self._arms(struct, first)
		             if arm.type_name not in self.cycle] \
			if traverse.member_recurses(self.structs, struct, first) else []
		for found in re.finditer(r"(?<![\w.>:])(?:this->)?(\w+)\(", text):
			called = found.group(1)
			owner = next((name for name in names
			              if called == name or called.startswith(name + "_")),
			             None)
			if owner is None:
				continue
			suffix = called[len(owner):]
			if suffix.endswith(("_from", "_lead", "_fast", "_from_at")) \
					and not suffix.endswith(("_extent_from_at",
					                         "_span_from_at")):
				continue
			if suffix == "_count" and self._cheap(struct, called, names):
				continue
			if owner == local[first.path] and any(
					called == arm or called.startswith(arm + "_")
					for arm in leaf_arms):
				continue
			raise Refused(f"{struct.name}'s fast check still calls {called}")
		for name in self.cycle:
			cls = re.escape(f"{self.space}{c_name(name)}")
			if re.search(rf"\.(?:extent|extent_at|extent_marked_at|nesting"
			             r"|nesting_at|check_below|validate_below)\(", text) \
					or re.search(rf"{cls}\([^()]*\)\.(?:check|validate)\(", text):
				raise Refused(f"{struct.name}'s fast check still measures a"
				              " child")
