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
from situc.codegen.c.names import bare_name
from situc.codegen.cpp.names import class_name
from situc.layout import Placement

if TYPE_CHECKING:
	from situc.codegen.cpp.emit import Emitter
	from situc.resolve import ResolvedStruct

#: What a fast check found, in the text of one: its own locals, and not the
#: accessors of a member the schema called `e` or `o`, which are reached
#: through the view or called (26.1413).
LOCALS = r"(?<![\w.>:])(marks|e_\w+)\b(?!\(|>\()"

OK = "::situ::rt::err::ok"


class Refused(Exception):
	"""This class's fast check cannot be derived; the cycle keeps its form."""


@dataclass
class _Fast:
	name: str
	declarations: list[str] = field(default_factory=list)
	definitions: list[str] = field(default_factory=list)
	#: A flat struct's `check` tries it first (26.1209); one that is only
	#: a parent's callee does not.
	worth: bool = True
	#: What each method lifted into this check is declared as, by its name.
	lifted: dict[str, str] = field(default_factory=dict)


class _Module:
	"""The header's lines as one pass reads them, with each line that may
	declare a method found by the method's name, and the class it stands in.

	The emitter writes into its list between passes and not during one. Read
	from the top for every question, a header of `edges`' size took 43 s of
	its 73 under the profiler (26.1406)."""

	def __init__(self, lines: list[str]) -> None:
		self.lines = list(lines)
		self._declared: dict[str, list[tuple[int, str | None]]] = {}
		inside: str | None = None
		for at, line in enumerate(self.lines):
			opened = re.match(r"class (\w+) : ", line)
			if opened is not None:
				inside = opened.group(1)
			elif line == "};":
				inside = None
			if line.startswith(("\t[[nodiscard]] ", "inline ",
			                    "[[nodiscard]] inline ")):
				for name in re.findall(r"[ *:](\w+)\(", line):
					self._declared.setdefault(name, []).append((at, inside))

	def declared(self, name: str) -> list[tuple[int, str | None]]:
		"""The lines that may declare `name`, each with its class."""
		return self._declared.get(name, [])


def _method(module: _Module, owner: str, name: str,
		signature: str | None = None) -> list[str] | None:
	"""A method's body, one tab deep however it was written: in its class,
	or out of it as `inline ... owner::name(...)`."""
	lines = module.lines
	for at, inside in module.declared(name):
		line = lines[at]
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
	return None


class OnePass:
	"""The fast checks of one recursion cycle, or None for the whole cycle."""

	def __init__(self, emitter: Emitter, lines: list[str]) -> None:
		self.emitter = emitter
		self.structs = emitter.resolved.structs
		self.space   = f"::{emitter.namespace}::"
		self.module  = _Module(lines)
		self.refused = ""
		self.cycle: set[str] = set()
		#: A flat set (26.1209): C's 26.1206 in this backend.
		self.flat = False
		self.descended: set[str] = set()
		self.ended_tail: str | None = None
		#: Structs of the flat set a cycle's leaf arm may be checked by,
		#: and the ones it was: C's 26.1228.
		self.leaves: set[str] = set()
		self.leaves_used: set[str] = set()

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
		lines.append(f"\t{into} = {self.space}{class_name(self.structs[child])}({on}).check_fast("
		             f"nullptr, true, {span}{marks}, {depth});")
		lines.append("}")
		return lines

	def _recurses(self, struct: ResolvedStruct, member: Placement) -> bool:
		"""Whether a member is measured by a fast check of the set."""
		if not self.flat:
			return traverse.member_recurses(self.structs, struct, member)
		if member.kind == "variant":
			return any(arm is not None and arm.type_name in self.cycle
			           for _, arm in traverse.arm_members(struct, member))
		return member.type_name in self.cycle

	def _placed_after_a_struct(self, struct: ResolvedStruct,
			own: list[Placement]) -> bool:
		"""Whether a member is placed behind one holding a struct of no one
		size, whose offset is then a measure of that struct."""
		behind_one = False
		for member in own:
			if behind_one and member.offset_bits is None:
				return True
			held = [member.type_name,
			        *(arm.type_name for _, arm in
			          traverse.arm_members(struct, member) if arm is not None)]
			behind_one = behind_one or any(
				one in self.structs
				and not self.structs[one].layout.is_fixed_size for one in held)
		return False

	def _costly(self, struct: ResolvedStruct, member: Placement,
			local: dict[str, str]) -> bool:
		"""A run, or a member holding a struct that holds a struct of no
		one size: what measuring twice costs more than a walk."""
		if self._is_run(struct, local[member.path]) \
				or member.array_count is not None \
				or member.repeat_while is not None:
			return True
		held = [member.type_name,
		        *(arm.type_name for _, arm in
		          traverse.arm_members(struct, member) if arm is not None)]
		return any(one in self.structs and self._placed_after_a_struct(
			self.structs[one], traverse.own_members(self.structs[one]))
			or (one in self.structs and any(
				inner.type_name in self.structs
				and not self.structs[inner.type_name].layout.is_fixed_size
				for inner in traverse.own_members(self.structs[one])))
			for one in held)

	def _is_run(self, struct: ResolvedStruct, name: str) -> bool:
		forms = [f"{name}_span_from_at"]
		if self.flat:
			forms.append(f"{name}_span_from")
		return any(_method(self.module, class_name(struct), form) is not None
		           for form in forms)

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
		#: Arms outside the set the walk checked on the way (26.1223).
		self.leaf_checked: list[str] = []
		self.leaf_classes: set[str] = set()
		emitter = self.emitter
		owner = class_name(struct)
		below = _method(self.module, owner,
		                "check" if self.flat else "check_below",
		                "(std::uint32_t *which_)")
		if below is None:
			raise Refused(f"{struct.name} has no check_below")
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
		local = {member.path: bare_name(traverse.local_name(struct, member))
		         for member in own}
		chosen: dict[str, dict[str, int]] = {}
		descended: set[str] = set()
		#: A flat struct's plain members the walk measured.
		measured: list[Placement] = []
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
			if step.kind == "align":
				unit = emitter._alignment(struct, member)
				if unit is None:
					raise Refused(f"{member.path} aligns by nothing")
				walked.append(f"\tat = situ_align_up_u32(at, {unit}, raw_.limit);")
				continue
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
				if self.flat and member in behind:
					measured.append(member)
					walked.append(f"\te_{name} = term;")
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
		            if traverse.spans_a_constant(struct, member))
		if fixed % 8 or fixed // 8 < advanced:
			raise Refused("the fixed bytes do not add up")
		if fixed // 8 > advanced:
			tail = fixed // 8 - advanced
			walked.extend([
				f"\tif ({tail}u > situ_remaining_u32(raw_.limit, at)) {{",
				"\t\treturn ::situ::rt::err::bounds;", "\t}",
				f"\tat = at + {tail}u;"])

		extents = [f"e_{local[member.path]}"
		           for member in [*recursing, *measured]]
		chosen_by = [f"sel_{variant}" for variant in chosen]
		known = [*extents, *chosen_by]
		# What the walk checked: a member it descended into, and of a
		# variant only the arms of the set (Python's 26.1208 lesson).
		self.descended = set()
		for member in own:
			if member.path not in descended:
				continue
			if member.kind != "variant":
				self.descended.add(local[member.path])
				continue
			self.descended.update(
				bare_name(traverse.local_name(struct, arm))
				for arm in self._arms(struct, member)
				if arm.type_name in self.cycle)
		if self.flat and reads:
			known = ["marks", *known]
		rest = self._checks(struct, below, recursing, local, chosen, known,
		                    measured, built)
		bounds = [int(found) for line in emitter._depth_checks(struct)
		          for found in re.findall(r"nesting\(\) > (\d+)u", line)]
		if not bounds and not self.flat:
			raise Refused("no bound to keep")
		# Narrower than C's rule, measured (26.1209). C's -- a run of the
		# set's structs, or a member behind any struct -- let pcapng's block,
		# its trailer behind a packet the set does not hold, run at 0.77;
		# any descended child let FLAC's frame header, its CRC behind one
		# leaf, run at 0.84. What gains here: a run of the set's structs
		# descended, or a member placed behind two descended members --
		# gzip's optional fields in a row -- or behind one costly one.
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
			  if any(re.search(r"\bok\b(?<!::ok)", line) for line in walked)
			  else []),
			*(f"\tstd::uint32_t {one} = 0u;" for one in extents),
			*(f"\tstd::uint32_t {one} = 0xFFFFFFFFu;" for one in chosen_by),
			"",
			"\t*span = 0u;",
			*([f"\tif (depth > {min(bounds)}u) {{",
			   "\t\treturn ::situ::rt::err::constraint;", "\t}"]
			  if bounds else ["\t(void)depth;"]),
		]
		if struct.layout.size_bytes and struct.layout.register is None:
			head.extend([f"\tif (raw_.limit < {struct.layout.size_bytes}u) {{",
			             "\t\treturn ::situ::rt::err::bounds;", "\t}"])
		head.extend(f"\tmarks[{index}] = raw_.limit;"
		            for index in range(len(reads)))
		# Ending in its frame, it spans the view and not what its last run
		# reached: narrowed to that, what the frame cut was outside the
		# struct, and a parent's fast check accepted it (26.1376).
		if traverse.ends_in_the_frame(self.structs, struct, always=True):
			walked.append("\tat = raw_.limit;")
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
		parameters = "".join(", const std::uint32_t *marks" if one == "marks"
		                     else f", std::uint32_t {one}" for one in known)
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
		# A measure the class declined to emit is no length (Python's
		# 26.1208 finding, the same shape here).
		for called in sorted(set(re.findall(r"(?<![\w.>:])(?:this->)?(\w+_(?:extent|span)"
		                                    r"(?:_from)?)\(", length))):
			if _method(self.module, class_name(struct), called) is None:
				raise Refused(f"{member.path} is measured by {called},"
				              " which is not emitted")
		return length

	def _arms(self, struct: ResolvedStruct,
			member: Placement) -> list[Placement]:
		return traverse.directly_under(struct, member)

	def _recursing(self, struct: ResolvedStruct, member: Placement,
			name: str, built: _Fast,
			chosen: dict[str, dict[str, int]]) -> list[str]:
		if member.skip:
			raise Refused(f"{member.path} recurses behind a lead")
		held = self.structs.get(member.type_name or "")
		if member.array_count is not None or member.sized_by is not None \
				or member.repeat_while is not None \
				or self._is_run(struct, name):
			return self._run(struct, member, name, built)
		if held is not None and held.name in self.cycle \
				and (member.kind != "variant" if self.flat
				     else not self._arms(struct, member)):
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
		owner = class_name(struct)
		chosen[name] = {}
		# One that runs to a delimiter has a form handed its base only where
		# the cursor's pass wants it: called all the same, neither language
		# compiled (26.2110). C's refuses it as what finds its own base.
		for arm in arms:
			if arm.delimiters and arm.type_name not in self.structs \
					and _method(self.module, class_name(struct),
					            bare_name(traverse.local_name(struct, arm)) + "_span_from") is None:
				raise Refused(f"{arm.path} has no form handed its base")
		for index, arm in enumerate(arms):
			held = self.structs.get(arm.type_name or "")
			if held is not None and held.name not in self.cycle:
				length = self._leaf_arm(struct, name, arm, held, index,
				                        length, built, chosen)
				continue
			if held is None:
				continue
			armed = bare_name(traverse.local_name(struct, arm))
			chosen[name][armed] = index
			helper = f"{armed}_fast"
			# A flat struct's arm is measured with no depth to carry.
			form = rf"(?<![\w.>]){armed}_extent(?:_from\(at\)|\(\))" \
				if self.flat else \
				rf"(?<![\w.>]){armed}_extent(?:_from)?_at\((?:at, )?depth\)"
			length, found = re.subn(form,
			                        f"{helper}(at, &ok, &sel_{name}, depth)",
			                        length)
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

	def _leaf_arm(self, struct: ResolvedStruct, name: str, arm: Placement,
			held: ResolvedStruct, index: int, length: str, built: _Fast,
			chosen: dict[str, dict[str, int]]) -> str:
		"""An arm outside the set, measured and validated where the walk
		measures it: C's 26.1223."""
		if self.emitter._child_args(struct, arm, index="n"):
			return length
		armed = bare_name(traverse.local_name(struct, arm))
		form = rf"(?<![\w.>]){armed}_extent(?:_from\(at\)|\(\))"
		helper = f"{armed}_fast"
		replaced, found = re.subn(
			form, f"{helper}(at, &ok, &sel_{name}, depth)", length)
		if found != 1:
			return length
		owner = class_name(struct)
		kind = f"{self.space}{class_name(held)}"
		built.declarations.append(
			f"\t[[nodiscard]] std::uint32_t {helper}(std::uint32_t at,"
			" ::situ::rt::err *ok, std::uint32_t *selected,"
			" std::uint32_t depth) const noexcept;")
		if not self.flat and held.name in self.leaves:
			# The leaf's own one-pass check, narrowed, as a run's element
			# is: C's 26.1228.
			built.definitions.extend([
				f"inline std::uint32_t {owner}::{helper}(std::uint32_t at,"
				" ::situ::rt::err *ok, std::uint32_t *selected,"
				" std::uint32_t depth) const noexcept",
				"{",
				"\tsitu_view_t rest;",
				"\tstd::uint32_t span = 0u;",
				"\t::situ::rt::err ok_ = ::situ::rt::err::ok;",
				"",
				"\t(void)depth;",
				f"\t*selected = {index}u;",
				"\t(void)situ_view_sub(raw_, at,"
				" situ_remaining_u32(raw_.limit, at), &rest);",
				*("\t" + line for line in
				  self._call(held.name, "rest", "&span", "0u", "ok_")),
				"\t*ok = ok_;",
				"\treturn span;",
				"}", ""])
			chosen[name][armed] = index
			self.leaf_checked.append(armed)
			self.leaf_classes.add(held.name)
			self.leaves_used.add(held.name)
			return replaced
		built.definitions.extend([
			f"inline std::uint32_t {owner}::{helper}(std::uint32_t at,"
			" ::situ::rt::err *ok, std::uint32_t *selected,"
			" std::uint32_t depth) const noexcept",
			"{",
			"\tsitu_view_t rest;",
			"\tsitu_view_t one;",
			"",
			"\t(void)depth;",
			f"\t*selected = {index}u;",
			"\t(void)situ_view_sub(raw_, at,"
			" situ_remaining_u32(raw_.limit, at), &rest);",
			f"\tconst std::uint32_t span = {kind}(rest).extent();",
			"\tif (situ_view_sub(raw_, at, span, &one) != SITU_OK) {",
			"\t\t*ok = ::situ::rt::err::bounds;",
			"\t\treturn span;",
			"\t}",
			f"\t*ok = {kind}(one).validate();",
			"\treturn span;",
			"}", ""])
		chosen[name][armed] = index
		self.leaf_checked.append(armed)
		self.leaf_classes.add(held.name)
		return replaced

	def _run(self, struct: ResolvedStruct, member: Placement, name: str,
			built: _Fast) -> list[str]:
		"""A run of the cycle's classes: its span walk with each element
		measured by its fast check, the run's ending asked of the exit the
		walk took (C's `_run`)."""
		owner = class_name(struct)
		element = self.structs.get(member.type_name or "")
		if element is None or element.name not in self.cycle:
			raise Refused(f"{member.path} is a run of something else")
		walk = _method(self.module, owner, f"{name}_span_from_at")
		if walk is None and self.flat:
			walk = _method(self.module, owner, f"{name}_span_from")
		if walk is None:
			raise Refused(f"no {name}_span_from_at")
		shape = re.compile(r"\t\tconst std::uint32_t size = (element|"
		                   + re.escape(f"{self.space}{class_name(element)}")
		                   + r"\(raw\))\.extent(?:_marked)?(?:_at)?\((?:depth \+ 1(?:u)?)?"
		                   r"(, read|read)?\);")
		measured = [at for at, line in enumerate(walk) if shape.fullmatch(line)]
		if len(measured) != 1:
			raise Refused(f"{name}_span_from_at does not measure once")
		matched = shape.fullmatch(walk[measured[0]])
		assert matched is not None
		read = ", read" if matched.group(2) else ""
		unread = 0
		if self.flat and not read and self._marks(element.name):
			# A plain run's walk reads none of the element's marks; its fast
			# check writes them somewhere unread.
			unread = self._marks(element.name)
			read = ", inner"
		elif bool(read) != bool(self._marks(element.name)):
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
		counted = re.fullmatch(r"\twhile \((n|sum) < (.+) && at < raw_\.limit\) \{",
		                       walk[loop])
		framed = counted is None \
			and walk[loop] == "\twhile (at < raw_.limit) {" \
			and _method(self.module, owner, f"{name}_ended") is None \
			and _method(self.module, owner, f"{name}_fits") is not None
		if counted is not None:
			# Or a sum it has to reach (26.1980).
			asked = "!=" if counted.group(1) == "n" else "<"
			walk[end + 1:end + 1] = [f"\tif ({counted.group(1)} {asked} "
			                         f"{counted.group(2)}) {{",
			                         "\t\treturn ::situ::rt::err::constraint;",
			                         "\t}"]
		elif framed:
			# A `[remaining]` run ends where the frame does, which is what
			# `_fits` asks (26.1219, Python's 26.1216).
			walk[end + 1:end + 1] = ["\tif (at < raw_.limit) {",
			                         "\t\treturn ::situ::rt::err::constraint;",
			                         "\t}"]
			# And no more than its `max N` elements (26.1802).
			most = traverse.cap_count(self.structs, member)
			if most is not None:
				walk[loop:loop + 1] = [
					"\tstd::uint32_t seen = 0;", walk[loop],
					f"\t\tif (seen == {most}u) {{",
					"\t\t\treturn ::situ::rt::err::constraint;", "\t\t}",
					"\t\tseen += 1;"]
		else:
			for at in reversed(self._ended(owner, name, walk[loop:end + 1])):
				walk[loop + at:loop + at + 1] = [
					walk[loop + at].replace("break;", "ended = true;"),
					walk[loop + at]]
			end = walk.index("\t}", loop)
			walk[end + 1:end + 1] = [
				*([f"\tif ({self.ended_tail}) {{", "\t\tended = true;", "\t}"]
				  if self.ended_tail else []),
				"\tif (!ended) {",
				"\t\treturn ::situ::rt::err::constraint;", "\t}"]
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
			*([] if counted or framed else ["\tbool ended = false;"]),
			*([f"\tstd::uint32_t inner[{unread}];"] if unread else []),
			*walk, "}", ""])
		return [f"\tok = {helper}(at, &term, depth);",
		        "\tif (ok != ::situ::rt::err::ok) {", "\t\treturn ok;", "\t}",
		        f"\te_{name} = term;"]

	def _ended(self, owner: str, name: str, loop: list[str]) -> list[int]:
		ended = _method(self.module, owner, f"{name}_ended")
		if ended is None:
			raise Refused(f"no {name}_ended")
		start = next(at for at, line in enumerate(ended)
		             if line.startswith("\twhile ("))
		finish = ended.index("\t}", start)
		answers = [line.strip() for line in ended[start:finish + 1]
		           if line.strip() in ("return false;", "return true;")]
		exits = [at for at, line in enumerate(loop) if line.strip() == "break;"]
		tail = [line.strip() for line in ended[finish + 1:] if line.strip()]
		self.ended_tail = None
		capped = re.fullmatch(r"return (n >= \d+u);", tail[-1]) \
			if self.flat and tail else None
		if capped is not None and tail[:-1] in ([], ["(void)n;"]):
			# A `while` run with a `max`: reaching it ends the run (C's
			# 26.1206), and the walk's loop stops there too.
			self.ended_tail = capped.group(1)
		elif len(answers) != len(exits) \
				or tail not in (["(void)n;", "return false;"],
				                ["return false;"]):
			raise Refused(f"{name}_ended and its span disagree")
		if len(answers) != len(exits):
			raise Refused(f"{name}_ended and its span disagree")
		return [at for at, answer in zip(exits, answers)
		        if answer == "return true;"]

	# -- the checks ------------------------------------------------------

	def _checks(self, struct: ResolvedStruct, below: list[str],
			recursing: list[Placement], local: dict[str, str],
			chosen: dict[str, dict[str, int]], known: list[str],
			measured: list[Placement] | None = None,
			built: _Fast | None = None) -> list[str]:
		"""`check_below`'s body with each recursing member's extent handed in."""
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
		if "()" not in line and "walked_(" not in line:
			return line
		# Each call looked up by its name, where a pattern per member made a
		# struct's check cost its members times its lines (26.1410). What is
		# put in is a local and no call, so one answer cannot meet another.
		held = {local[member.path] for member in recursing}
		ends = {armed: name for name in held for armed in chosen.get(name, {})}
		if self.flat:
			# A plain member's span, and where the members the lengths read
			# are: the walk has both (26.1209).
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

		line = re.sub(r"(?<![\w.>])(?:this->)?(\w+)_(extent|span|ended|fits)"
		              r"\(\)", answer, line)
		if self.flat:
			line = re.sub(r"(?<![\w.>])(?:this->)?walked_\((\d+)u\)",
			              r"marks[\1]", line)
		return line

	def _lift(self, struct: ResolvedStruct, line: str,
			recursing: list[Placement], local: dict[str, str],
			chosen: dict[str, dict[str, int]], measured: list[Placement],
			built: _Fast, deep: int = 0) -> str:
		"""A method the checks still call the slow way -- a field behind a
		name, an arm's view -- rewritten as C's `_lift` (26.1206) does:
		its body with the same replacements, and what it reads passed in."""
		owner = class_name(struct)
		for found in sorted(set(re.findall(
				r"(?<![\w.>:])(?:this->)?([a-z]\w*)\((\w*)\)", line))):
			called, argument = found
			if called.endswith("_fast") or re.search(r"_lifted(?:_\d+)?$", called):
				continue
			text = self._declared(owner, called)
			if text is None:
				continue
			returns, parameters, body = text
			if bool(argument) != bool(parameters):
				continue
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
			# Not `_fast`: an arm's measure is `<arm>_fast` already.
			helper = f"{called}_lifted"
			taken = ", ".join(["const std::uint32_t *marks" if one == "marks"
			                   else f"std::uint32_t {one}" for one in read]
			                  + ([parameters] if parameters else []))

			def declared(name: str) -> str:
				return f"\t[[nodiscard]] {returns} {name}({taken}) const noexcept;"

			# Lifted again where the depth ran out, it reads less than the
			# first did: another function, and so another name (26.1413).
			again = 1
			while built.lifted.get(helper, declared(helper)) \
					!= declared(helper):
				again += 1
				helper = f"{called}_lifted_{again}"
			signature   = f"{helper}({taken}) const noexcept"
			declaration = declared(helper)
			if helper not in built.lifted:
				built.lifted[helper] = declaration
				built.declarations.append(declaration)
				built.definitions.extend([
					f"inline {returns} {owner}::{signature}", "{",
					*lines, "}", ""])
			given = ", ".join([*read, *([argument] if argument else [])])
			line = re.sub(rf"(?<![\w.>:])(?:this->)?{called}\({argument}\)",
			              f"{helper}({given})", line)
		return line

	def _declared(self, owner: str, name: str
			) -> tuple[str, str, list[str]] | None:
		"""An in-class method's return type, parameters and body."""
		lines = self.module.lines
		for at, inside in self.module.declared(name):
			if inside != owner:
				continue
			head = re.fullmatch(
				rf"\t\[\[nodiscard\]\] ([\w:<>]+) {name}\(([^()]*)\)"
				r" const noexcept", lines[at])
			if head is None or at + 1 >= len(lines) \
					or lines[at + 1] != "\t{":
				continue
			end = lines.index("\t}", at + 2)
			return head.group(1), head.group(2), [
				one[1:] if one.startswith("\t") else one
				for one in lines[at + 2:end]]
		return None

	def _walked_into(self, block: list[str], before: list[str]) -> bool:
		"""Whether a block checks a member the flat walk descended into:
		read off the comment above it where there is one -- an arm by its
		own name -- and else off the first member the block calls."""
		if not any(".validate()" in one or ".check(" in one for one in block):
			return False
		said = before[-1] if before else ""
		commented = re.match(r"\t/\* `?(\w+)\.(\w+)(?:\.(\w+))?", said)
		if commented is not None:
			if " holds a `" in said:
				return False
			attr = commented.group(2) if commented.group(3) is None \
				else f"{commented.group(2)}_{commented.group(3)}"
			return attr in self.descended
		if said.lstrip("\t ").startswith(("*", "/*")):
			return False
		named = re.search(r"(?<![\w.>:])(?:this->)?([a-z]\w*?)"
		                  r"(?:_offset|_count|_fast|_lifted)?\(",
		                  "\n".join(block[1:]))
		if named is None:
			return False
		attr = named.group(1)
		return any(attr == name or attr.startswith(name + "_")
		           for name in self.descended)

	@staticmethod
	def _comment(out: list[str]) -> list[str]:
		"""The first line of the comment ending just above, if one does."""
		at = len(out)
		while at > 0 and out[at - 1].lstrip("\t ").startswith(("*", "/*")):
			at -= 1
			if out[at].lstrip("\t ").startswith("/*"):
				return [out[at]]
		return []

	@staticmethod
	def _uncomment(out: list[str]) -> None:
		"""Takes away the comment ending just above, whole. A line of one
		begins with a space and a star, and the run's was left behind: the
		block after it was read as the run's own and its check dropped, so
		`validate` took what the member behind the run refuses (26.1597)."""
		if not out or not out[-1].rstrip().endswith("*/"):
			return
		while out:
			if out.pop().lstrip("\t ").startswith("/*"):
				return

	def _drop(self, lines: list[str]) -> list[str]:
		"""Without the blocks that check a child of the cycle, which phase one
		has done, nor the guards true by having got here."""
		out: list[str] = []
		at = 0
		while at < len(lines):
			line = lines[at]
			if line in ("\tif (!true) {", "\tif (!(true)) {"):
				self._uncomment(out)
				at = lines.index("\t}", at) + 1
				continue
			if line != "\t{":
				out.append(line)
				at += 1
				continue
			end = lines.index("\t}", at)
			block = lines[at:end + 1]
			text = "\n".join(block)
			if any(re.search(rf"\? {armed}\(arm\) :|= {armed}\(arm\);", text)
			       and "arm.validate()" in text
			       for armed in self.leaf_checked):
				# An arm the walk validated where it measured it (26.1223).
				self._uncomment(out)
				at = end + 1
				continue
			if not any(".check_below(nullptr)" in one
			           or ".validate_below()" in one for one in block) \
					and not (self.flat and self._walked_into(
					         block, self._comment(out))):
				out.extend(block)
				at = end + 1
				continue
			for one in block:
				code = one.strip()
				if code.startswith("return ") and code not in (
						"return e;", "return got;", "return inner;"):
					raise Refused(f"a child's block refuses otherwise: {code}")
			self._uncomment(out)
			at = end + 1
		return out

	def _cheap(self, struct: ResolvedStruct, called: str,
			behind: list[str]) -> bool:
		"""Whether a method reads only what is in front of the recursion: a
		counted run's `_count`, which reads its count field."""
		text = _method(self.module, class_name(struct), called)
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
		names = sorted((local[member.path] for member in behind
		                if not self.flat or self._recurses(struct, member)),
		               key=len, reverse=True)
		every = sorted(local.values(), key=len, reverse=True)
		first = behind[0]
		leaf_arms = [bare_name(traverse.local_name(struct, arm))
		             for arm in self._arms(struct, first)
		             if arm.type_name not in self.cycle] \
			if self._recurses(struct, first) else []
		for found in re.finditer(r"(?<![\w.>:])(?:this->)?(\w+)\(", text):
			called = found.group(1)
			owner = next((name for name in every
			              if called == name or called.startswith(name + "_")),
			             None)
			if owner is None or owner not in names:
				continue
			suffix = called[len(owner):]
			if suffix.endswith(("_from", "_lead", "_fast", "_lifted", "_from_at")) \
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
		# A leaf arm's helper measures and validates a class outside the
		# cycle, which is the point of it (26.1223).
		text = "\n".join(line for line in text.split("\n")
		                 if not any(f"{self.space}{class_name(self.structs[one])}(" in line
		                            for one in self.leaf_classes))
		for name in self.cycle:
			cls = re.escape(f"{self.space}{class_name(self.structs[name])}")
			slow = r"\.(?:nesting|nesting_at|check_below|validate_below)\(" \
				if self.flat else \
				(r"\.(?:extent|extent_at|extent_marked_at|nesting"
				 r"|nesting_at|check_below|validate_below)\(")
			if re.search(slow, text) \
					or re.search(rf"{cls}\([^()]*\)\.(?:check|validate)\(", text):
				raise Refused(f"{struct.name}'s fast check still measures a"
				              " child")
