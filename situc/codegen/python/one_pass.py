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

#: What a fast check found, in the text of one: its own locals, and not the
#: accessors of a member the schema called `e` or `o`, which are reached
#: through the view or called (26.1413).
LOCALS = r"(?<![\w.>])(marks|e_\w+|o_\w+)\b(?!\()"


class Refused(Exception):
	"""This class's fast check cannot be derived; the cycle keeps its form."""


@dataclass
class _Fast:
	name: str
	methods: list[str] = field(default_factory=list)
	#: A flat struct's `validate` tries it first (26.1208); one that is only
	#: a parent's callee does not.
	worth: bool = True
	#: What each method lifted into this check is declared as, by its name.
	lifted: dict[str, str] = field(default_factory=dict)


def _class(lines: list[str], owner: str) -> tuple[int, int] | None:
	head = f"class {owner}(View):"
	if head not in lines:
		return None
	start = lines.index(head)
	end = next((at for at in range(start + 1, len(lines))
	            if lines[at] and not lines[at].startswith(("\t", "#"))),
	           len(lines))
	return start, end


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
		"""Where each method of the class is declared, the first of a name."""
		if owner not in self._methods:
			named: dict[str, int] = {}
			for at in range(*(_class(self.lines, owner) or (0, 0))):
				head = re.match(r"\tdef (\w+)\(", self.lines[at])
				if head is not None:
					named.setdefault(head.group(1), at)
			self._methods[owner] = named
		return self._methods[owner]


def _method(module: _Module, owner: str, name: str) -> list[str] | None:
	"""A method's body, one tab less deep, docstring and all."""
	begin = module.methods(owner).get(name)
	if begin is None:
		return None
	lines = module.lines
	# A signature may run on: the body starts after its colon.
	while not lines[begin].rstrip().endswith(":"):
		begin += 1
	# Anything less deep ends it, the class's own end included.
	end = next((one for one in range(begin + 1, len(lines))
	            if lines[one] and not lines[one].startswith("\t\t")),
	           len(lines))
	while end > begin + 1 and not lines[end - 1].strip():
		end -= 1
	return [one[1:] for one in lines[begin + 1:end]]


def _property(module: _Module, owner: str, name: str) -> list[str] | None:
	"""A property's getter body, as `_method` gives a method's."""
	at = module.methods(owner).get(name)
	if at is None or module.lines[at - 1] != "\t@property" \
			or not module.lines[at].startswith(f"\tdef {name}(self)"):
		return None
	return _method(module, owner, name)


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
		self.module  = _Module(lines)
		self.refused = ""
		self.cycle: set[str] = set()
		#: A flat set (26.1208): structs nothing recurses through, each a
		#: child's fast check where its parent's walk descends into it.
		self.flat = False
		self.descended: set[str] = set()
		#: The members whose offset the flat walk holds, as `o_<name>`.
		self.offsets: list[str] = []
		#: Arms outside the set the walk validated where it measured them.
		self.leaf_checked: set[str] = set()
		#: Structs of the flat set a cycle's leaf arm may be checked by:
		#: C's 26.1228.
		self.leaves: set[str] = set()
		#: Each held offset as the checks spell it inline, latest first:
		#: a later member's chain holds an earlier one's.
		self.spelled: list[tuple[str, str]] = []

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

	def _recurses(self, struct: ResolvedStruct, member: Placement) -> bool:
		"""Whether a member is measured by a fast check of the set."""
		if not self.flat:
			return traverse.member_recurses(self.structs, struct, member)
		if member.kind == "variant":
			return any(arm is not None and arm.type_name in self.cycle
			           for _, arm in traverse.arm_members(struct, member))
		return member.type_name in self.cycle \
			or self._leaf_run(struct, member)

	def _leaf_run(self, struct: ResolvedStruct, member: Placement) -> bool:
		"""A run of a struct outside the set, which the walk measures and
		validates element by element (26.1212): measured by its span, it
		was walked twice more by `_ended` and `validate`'s own loop -- a
		DNS name's labels three times."""
		element = self.structs.get(member.type_name or "")
		if element is None or element.name in self.cycle \
				or member.kind == "variant" or member.skip \
				or self.emitter._arguments(element):
			return False
		name = self._ident(struct, member)
		return _method(self.module, struct.name, f"_{name}_walk_from") is not None \
			and _method(self.module, element.name, "validate") is not None

	def _placed_after_a_struct(self, own: list[Placement],
			struct: ResolvedStruct) -> bool:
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
		below = _method(self.module, owner,
		                "validate" if self.flat else "validate_below")
		if below is None:
			raise Refused(f"{struct.name} has no validate_below")
		below = _without_docstring(below)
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
		self.offsets = []
		self.spelled = []
		self.leaf_checked = set()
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
			if step.kind == "align":
				unit = self.emitter._alignment(struct, member) \
					if hasattr(self.emitter, "_alignment") else None
				if unit is None:
					raise Refused(f"{member.path} aligns by nothing here")
				walked.append(f"\t\tat = align_up(at, {unit}, self._len)")
				continue
			if step.kind == "read":
				where = "at"
				if member.skip:
					where = f"advance(at, self.{name}_lead(at), self._len)"
				walked.append(f"\t\tmarks[{reads.index(member)}] = {where}")
				continue
			if step.kind != "term":
				raise Refused(f"a {step.kind} step")
			if self.flat and member in behind:
				# Where it starts, which every check placing it asks again:
				# radiotap's chained every presence bit before it (26.1213).
				walked.append(f"\t\to_{name} = at")
				self.offsets.append(name)
				chain = emitter._offset_expression(struct, member)
				if chain is not None and "(" in chain \
						and not chain.startswith("self._walked()"):
					self.spelled.insert(0, (chain, name))
			if member in recursing:
				descended.add(member.path)
				walked.extend(self._recursing(struct, member, name, built,
				                              chosen))
			else:
				walked.append(f"\t\tterm = {self._plain(struct, member)}")
				if self.flat and member in behind:
					measured.append(member)
					walked.append(f"\t\te_{name} = term")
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
			walked.extend([f"\t\tif {tail} > self._len - at:",
			               "\t\t\treturn -1", f"\t\tat += {tail}"])

		extents = [f"e_{local[member.path]}"
		           for member in [*recursing, *measured]]
		chosen_by = [f"sel_{variant}" for variant in chosen]
		known = [*extents, *chosen_by, *(f"o_{one}" for one in self.offsets)]
		# What the walk checked: a member it descended into, or for a
		# variant only the arms of the set -- CBOR's `any_bytes` lost its
		# counted arm's check when the variant's name stood for both.
		self.descended = set()
		for member in own:
			if member.path not in descended:
				continue
			if member.kind != "variant":
				self.descended.add(local[member.path])
				continue
			self.descended.update(
				self._ident(struct, arm) for arm in self._arms(struct, member)
				if arm.type_name in self.cycle
				or self._ident(struct, arm) in self.leaf_checked)
		rest = self._checks(struct, below, recursing, local, chosen,
		                    measured, built)
		bounds = [int(found) for line in emitter._depth_checks(struct)
		          for found in re.findall(r"self\.nesting > (\d+)", line)]
		if not bounds and not self.flat:
			raise Refused("no bound to keep")
		# Whether `validate` gains by trying this first. C's answer (a run
		# of the set's structs, or a member behind any struct) is too
		# generous here, where a child's fast check costs a view, a call and
		# a caught exception: FLAC's stream head, a run with nothing after
		# it, ran at 0.66, and pcapng's block, its trailer behind a packet
		# the set does not hold, at 0.79. What gains is a member placed
		# behind one the walk descended into (26.1208).
		measures = re.compile(
			r"\bself\.\w*(?:_extent|_span|_offset|_len|_walked|_terminated"
			r"|_ended|_fits)\w*|\badvance\(|\balign_up\(|\bscan\w*\(")
		spared = len(measures.findall("\n".join(below))) \
			- len(measures.findall("\n".join(rest)))
		behind_one = False
		built.worth = False
		for member in own:
			if behind_one and member.offset_bits is None:
				built.worth = True
				break
			# Or measured, where that spares the checks enough measuring:
			# radiotap's spelled 924 and its walk's 28, and it ran 6 to 11
			# times faster; ogg's page 7 and 5, and the walk cost it 0.53.
			# Over the corpus every loser spared 8 or fewer and every gain
			# past the noise 13 or more (26.1213).
			behind_one = behind_one or member.path in descended \
				or member in measured and spared >= 10
		# And a run of structs outside the set it validated on the way,
		# which `validate` walks twice more (26.1212).
		if any(member.path in descended and self._leaf_run(struct, member)
		       for member in own):
			built.worth = True
		if self.flat:
			known = ["marks", *known]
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
			*(f"\t\to_{one} = 0" for one in self.offsets),
			*(f"\t\t{one} = -1" for one in chosen_by),
			*([f"\t\tif depth > {min(bounds)}:", "\t\t\treturn -1"]
			  if bounds else []),
		]
		if struct.layout.size_bytes and struct.layout.register is None:
			body.extend([f"\t\tif self._len < {struct.layout.size_bytes}:",
			             "\t\t\treturn -1"])
		body.extend(f"\t\tmarks[{index}] = self._len"
		            for index in range(len(reads)))
		cut = f"{owner}(self._msg, self._at, at)"
		# Ending in its frame, it spans the view and not what its last run
		# reached: narrowed to that, a record the frame cut was outside the
		# struct, and a parent's fast check accepted it (26.1376).
		if traverse.ends_in_the_frame(self.structs, struct, always=True):
			walked.append("\t\tat = self._len")
		body.extend([
			*walked,
			"\t\ttry:",
			f"\t\t\t({cut} if narrow else self)._check_fast_rest({handed})",
			"\t\texcept SituError:",
			"\t\t\treturn -1",
			"\t\treturn at",
			"",
			f"\tdef _check_fast_rest(self"
			f"{''.join(f', {one}: _situ_list[int]' if one == 'marks' else f', {one}: int' for one in known)})"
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
		# Measured from a base it is handed where the class has that form;
		# where not, the member finds its base itself, a walk of this
		# struct's bytes (C's `_plain`).
		for found in sorted(set(re.findall(r"\bself\.(\w+)_from\(at\)", length))):
			if _method(self.module, struct.name, f"{found}_from") is None:
				length = length.replace(f"self.{found}_from(at)",
				                        f"self.{found}")
		if re.search(r"\bdepth\b", length):
			raise Refused(f"{member.path} carries the depth")
		# A measure the class declined to emit -- a run of elements no one
		# can measure has no `_span` -- is no length: the suite's
		# unmeasurable `name` raised AttributeError here (26.1208).
		for called in sorted(set(re.findall(r"\bself\.([a-z]\w*)", length))):
			if _method(self.module, struct.name, called) is None:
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
			view = f"{held.name}(self._msg, self._at + at, self._len - at)"
			return [f"\t\tterm = {self._call(held.name, view, self._deeper(struct, held.name))}",
			        f"\t\te_{name} = term"]
		return self._variant(struct, member, name, built, chosen)

	def _is_run(self, struct: ResolvedStruct, name: str) -> bool:
		"""Whether `name` is a run, by its walk: a flat struct's walks
		take no depth (C's 26.1206 found HTTP's fields taken for one)."""
		forms = [f"_{name}_walk_from_at"]
		if self.flat:
			forms.extend([f"_{name}_walk_from", f"{name}_span_from"])
		return any(_method(self.module, struct.name, form) is not None
		           for form in forms)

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
			if held is not None and held.name not in self.cycle:
				length = self._leaf_arm(struct, name, arm, held, index,
				                        length, built, chosen)
				continue
			if held is None:
				continue
			armed = self._ident(struct, arm)
			chosen[name][armed] = index
			helper = f"_{armed}_fast"
			# A flat struct's arm is measured with no depth to carry.
			form = rf"\bself\.{armed}_extent(?:_from\(at\)|\b(?![(_]))" \
				if self.flat else \
				rf"\bself\.{armed}_extent(?:_from)?_at\((?:at, )?depth\)"
			length, found = re.subn(form, f"self.{helper}(at, chose, depth)",
			                        length)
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
		for found in sorted(set(re.findall(r"\bself\.(\w+_extent)_from\(at\)",
		                                   length))):
			if _method(self.module, struct.name, f"{found}_from") is None:
				length = length.replace(f"self.{found}_from(at)",
				                        f"self.{found}")
		if re.search(r"\bdepth\b", re.sub(r"\w+_fast\([^()]*\)", "", length)):
			raise Refused(f"{member.path} still carries the depth")
		return ["\t\tchose = [-1]", f"\t\tterm = {length}",
		        f"\t\tsel_{name} = chose[0]", f"\t\te_{name} = term"]

	def _leaf_arm(self, struct: ResolvedStruct, name: str, arm: Placement,
			held: ResolvedStruct, index: int, length: str, built: _Fast,
			chosen: dict[str, dict[str, int]]) -> str:
		"""An arm outside the set, measured and validated where the walk
		measures it: C's 26.1223."""
		if self.emitter._arguments(held) or arm.located is not None \
				or _method(self.module, held.name, "validate") is None:
			return length
		armed = self._ident(struct, arm)
		form = rf"\bself\.{armed}_extent(?:_from\(at\)|\b(?![(_]))"
		helper = f"_{armed}_fast"
		replaced, found = re.subn(form, f"self.{helper}(at, chose, depth)",
		                          length)
		if found != 1:
			return length
		if not self.flat and held.name in self.leaves:
			# The leaf's own one-pass check, narrowed, as a run's element
			# is: C's 26.1228. Its span, or -1 where it refuses.
			view = f"{held.name}(self._msg, self._at + at, self._len - at)"
			built.methods.extend([
				"",
				f"\tdef {helper}(self, at: int, chose: _situ_list[int],"
				" depth: int) -> int:",
				f"\t\tchose[0] = {index}",
				f"\t\treturn {self._call(held.name, view, '0')}",
			])
			chosen[name][armed] = index
			self.leaf_checked.add(armed)
			return replaced
		built.methods.extend([
			"",
			f"\tdef {helper}(self, at: int, chose: _situ_list[int],"
			" depth: int) -> int:",
			f"\t\tchose[0] = {index}",
			f"\t\tspan = {held.name}(self._msg, self._at + at,"
			" self._len - at)._extent",
			"\t\tif span > self._len - at:",
			"\t\t\treturn -1",
			"\t\ttry:",
			f"\t\t\t{held.name}(self._msg, self._at + at, span).validate()",
			"\t\texcept SituError:",
			"\t\t\treturn -1",
			"\t\treturn span",
		])
		chosen[name][armed] = index
		self.leaf_checked.add(armed)
		return replaced

	def _run(self, struct: ResolvedStruct, member: Placement, name: str,
			built: _Fast) -> list[str]:
		element = self.structs.get(member.type_name or "")
		if element is None:
			raise Refused(f"{member.path} is a run of something else")
		if element.name not in self.cycle:
			return self._leaves(struct, member, name, element, built)
		walk = _method(self.module, struct.name, f"_{name}_walk_from_at")
		if walk is None:
			walk = _method(self.module, struct.name, f"_{name}_walk_from")
		if walk is None:
			# A counted run walks by its span, not by a list of starts.
			walk = _method(self.module, struct.name, f"{name}_span_from_at")
		if walk is None and self.flat:
			walk = _method(self.module, struct.name, f"{name}_span_from")
		if walk is None:
			raise Refused(f"no _{name}_walk_from_at")
		walk = _without_docstring(walk)
		shape = re.compile(r"\t\tsize\s+= _element\._extent(?:_marked)?_at"
		                   r"\(depth \+ 1(, read)?\)") if not self.flat else \
			re.compile(r"\t\tsize\s+= _element\._extent(?:(?:_marked)?_at"
			           r"\(depth \+ 1(, read)?\)|_marked\((read)\))?")
		measured = [at for at, line in enumerate(walk) if shape.fullmatch(line)]
		if len(measured) != 1:
			raise Refused(f"_{name}_walk_from_at does not measure once")
		matched = shape.fullmatch(walk[measured[0]])
		assert matched is not None
		reads = any(matched.groups())
		if self.flat and not reads and self._marks(element.name):
			# A plain run's walk measures the element whole and reads none
			# of its marks; the fast check writes them somewhere unread.
			marks = f"[0] * {self._marks(element.name)}"
		elif reads != bool(self._marks(element.name)):
			raise Refused(f"_{name}_walk_from_at reads what is not marked")
		else:
			marks = "read" if reads else "[]"
		walk[measured[0]:measured[0] + 1] = [
			f"\t\tsize = _element._check_fast(True, {marks},"
			f" {self._deeper(struct, element.name)})",
			"\t\tif size < 0:", "\t\t\treturn -1"]
		loop = next(at for at, line in enumerate(walk)
		            if line.startswith("\twhile "))
		end = _blocks(walk, loop)
		counted = re.fullmatch(r"\twhile (n|so_far) < (.+) and at < self\._len:",
		                       walk[loop])
		exits = [at for at in range(loop, end) if walk[at].strip() == "break"]
		if counted is not None:
			if exits != [at for at in range(loop, end)
			             if walk[at].strip() == "break"] \
					or walk[-1].strip() != "return n if count_only else at - start":
				raise Refused(f"{name}_span_from_at is not a counted walk")
			# Or a sum it has to reach (26.1980).
			asked = "!=" if counted.group(1) == "n" else "<"
			walk[end:end] = [f"\tif {counted.group(1)} {asked}"
			                 f" {counted.group(2)}:", "\t\treturn -1"]
			walk[-1] = "\treturn at - start"
			return self._helper(struct, name, walk, built, ended=False)
		if walk[loop] == "\twhile at < self._len:" \
				and walk[-1].strip() == "return n if count_only else at - start" \
				and _method(self.module, struct.name, f"_{name}_ended") is None \
				and _method(self.module, struct.name, f"{name}_fits") is not None:
			# A `[remaining]` run ends where the frame does, which is what
			# `_fits` asks: a Matroska document's children were measured,
			# then fitted, then validated, three walks (26.1216).
			walk[end:end] = ["\tif at < self._len:", "\t\treturn -1"]
			# And no more than its `max N` elements (26.1802).
			most = traverse.cap_count(self.structs, member)
			if most is not None:
				walk[loop:loop + 1] = [
					"\tseen = 0", walk[loop],
					f"\t\tif seen == {most}:", "\t\t\treturn -1",
					"\t\tseen += 1"]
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

	def _leaves(self, struct: ResolvedStruct, member: Placement, name: str,
			element: ResolvedStruct, built: _Fast) -> list[str]:
		"""A run of structs outside the set: its walk, each element
		validated where it is measured, ended where `_ended` says."""
		walk = _method(self.module, struct.name, f"_{name}_walk_from")
		if walk is None:
			raise Refused(f"no _{name}_walk_from")
		walk = _without_docstring(walk)
		measured = [at for at, line in enumerate(walk)
		            if re.fullmatch(r"\t\tsize\s+= _element\._extent", line)]
		if len(measured) != 1 or walk[measured[0] + 1].strip() != \
				"if size == 0 or size > self._len - at:" \
				or walk[measured[0] + 2].strip() != "break":
			raise Refused(f"_{name}_walk_from does not measure once")
		at = measured[0] + 3
		walk[at:at] = [
			"\t\ttry:",
			f"\t\t\t{element.name}(self._msg, self._at + at, size).validate()",
			"\t\texcept SituError:",
			"\t\t\treturn -1"]
		loop = next(at for at, line in enumerate(walk)
		            if line.startswith("\twhile "))
		end = _blocks(walk, loop)
		exits = [at for at in range(loop, end) if walk[at].strip() == "break"]
		framed: list[str] = []
		if member.repeat_while is not None:
			# A `while` run ends at its condition's break, as a cycle's does.
			success = [at for at in exits
			           if walk[at - 1].lstrip("\t").startswith("if not (")]
			if len(success) != 1:
				raise Refused(f"_{name}_walk_from has no condition break")
			# `while (...) | end`: a run the frame ends has ended too --
			# netlink's attributes, refused here and judged twice (0.60).
			asked = _method(self.module, struct.name, f"_{name}_ended") or []
			if "\tif starts[-1] >= self._len:" in asked:
				framed = ["\tif at >= self._len:", "\t\tended = True"]
		else:
			success = self._ended(struct.name, name, walk[loop:end], exits,
			                      loop)
		for at in reversed(success):
			indent = walk[at][:len(walk[at]) - len(walk[at].lstrip("\t"))]
			walk[at:at + 1] = [f"{indent}ended = True", walk[at]]
		end = _blocks(walk, loop)
		walk[end:end] = [*framed, "\tif not ended:", "\t\treturn -1"]
		ret = [at for at, line in enumerate(walk)
		       if line.strip() == "return starts"]
		if len(ret) != 1:
			raise Refused(f"_{name}_walk_from does not end as a walk")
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
		ended = _method(self.module, owner, f"_{name}_ended")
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
			out.append("\t" + line if line else line)
		return self._drop(out)

	def _substitute(self, line: str, recursing: list[Placement],
			local: dict[str, str], chosen: dict[str, dict[str, int]],
			measured: list[Placement]) -> str:
		"""One line with what the walk found put in."""
		if self.flat:
			# radiotap's checks spell each field's offset out, a chain of
			# every presence bit before it (26.1213). First, while a chain
			# from a noted field still reads as it was written (26.1978).
			for chain, name in self.spelled:
				line = line.replace(chain, f"o_{name}")
		for member in recursing:
			name = local[member.path]
			line = re.sub(rf"\bself\.{name}_(?:extent|span)\b(?![(_])",
			              f"e_{name}", line)
			line = re.sub(rf"\bself\._?{name}_(?:ended|fits)\(\)", "True",
			              line)
			for armed in chosen.get(name, {}):
				line = re.sub(rf"\bself\.{armed}_extent\b(?![(_])",
				              f"e_{name}", line)
		if self.flat:
			# A plain member's span, and where the members the lengths read
			# are: the walk has both (26.1208).
			for member in measured:
				name = local[member.path]
				line = re.sub(rf"\bself\.{name}_(?:extent|span)\b(?![(_])",
				              f"e_{name}", line)
			line = re.sub(r"\bself\._walked\(\)", "marks", line)
			for name in self.offsets:
				line = re.sub(rf"\bself\.{name}_offset\b(?![(_])",
				              f"o_{name}", line)
		return line

	def _lift(self, struct: ResolvedStruct, line: str,
			recursing: list[Placement], local: dict[str, str],
			chosen: dict[str, dict[str, int]], measured: list[Placement],
			built: _Fast, deep: int = 0) -> str:
		"""A property the checks still read the slow way, rewritten to read
		what the walk found: C's `_lift` (26.1206). A resource's `rtype`
		asks `_walked()`, a walk of its owner name, every time."""
		for found in sorted(set(re.findall(r"\bself\.([a-z]\w*)\b(?![\w(])", line))):
			body = _property(self.module, struct.name, found)
			if body is None:
				continue
			lines = [self._substitute(one, recursing, local, chosen, measured)
			         for one in _without_docstring(body)]
			if deep < 3:
				# What the property reads in turn: an arm's view asks the
				# discriminant, itself a walk to find.
				lines = [self._lift(struct, one, recursing, local, chosen,
				                    measured, built, deep + 1)
				         for one in lines]
			read = sorted(set(re.findall(LOCALS,
			                             "\n".join(lines))))
			if not read:
				continue
			# Not `_fast`: an arm's measure is `_<arm>_fast` already, and the
			# later `def` of a name silently replaces the earlier.
			helper = f"_{found}_lifted"
			taken = "".join(f", {one}: _situ_list[int]" if one == "marks"
			                else f", {one}: int" for one in read)
			# Lifted again where the depth ran out, it reads less than the
			# first did: another function, and so another name (26.1413).
			again = 1
			while built.lifted.get(helper, taken) != taken:
				again += 1
				helper = f"_{found}_lifted_{again}"
			if helper not in built.lifted:
				built.lifted[helper] = taken
				built.methods.extend([
					"", f"\tdef {helper}(self{taken}):  # type: ignore[no-untyped-def]",
					*("\t" + one if one else one for one in lines)])
			line = re.sub(rf"\bself\.{found}\b(?![\w(])",
			              f"self.{helper}({', '.join(read)})", line)
		return line

	def _walked_into(self, block: list[str]) -> bool:
		"""Whether a block validates a member the flat walk descended into:
		read off the first member the block names."""
		if not any(".validate()" in one or "_check_fast(" in one
		           for one in block):
			return False
		# A run's loop is named by its element, not by its first `self.`,
		# which is `self._len` or a count's read: message's questions and
		# resources were validated twice, once in the walk (26.1212).
		element = re.search(r"\b_([a-z]\w*)_element\.validate\(\)",
		                    "\n".join(block))
		if element is not None:
			return element.group(1) in self.descended
		# An arm's, behind the test that it is present (26.1214).
		arm = re.search(r"\b_arm_([a-z]\w*) = self\.", "\n".join(block))
		if arm is not None:
			return arm.group(1) in self.descended
		named = re.search(r"\bself\._?([a-z]\w*?)"
		                  r"(?:_offset|_walk\w*|_count\w*|_fast|_lifted)?\b",
		                  "\n".join(block))
		if named is None:
			return False
		attr = named.group(1)
		return any(attr == name or attr.startswith(name + "_")
		           for name in self.descended)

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
			if not line.startswith(("\t\ttry:", "\t\twhile ")) and not (
					line.startswith("\t\tif ") and at + 1 < len(lines)
					and lines[at + 1] == "\t\t\ttry:"):
				out.append(line)
				at += 1
				continue
			end = _blocks(lines, at)
			block = lines[at:end]
			armed = re.search(r"\b_arm_([a-z]\w*) = self\.", "\n".join(block))
			leaf = armed is not None and armed.group(1) in self.leaf_checked
			if not leaf and not any(".validate_below()" in one for one in block) \
					and not (self.flat and self._walked_into(block)):
				out.extend(block)
				at = end
				continue
			for one in block:
				code = one.strip()
				if code.startswith("raise") and code != "raise":
					raise Refused(f"a child's block refuses otherwise: {code}")
			# A run's loop starts its cursor and count on the lines above.
			loop = re.search(r"\b(_[a-z]\w*)_element\.validate\(\)",
			                 "\n".join(block))
			while out and (comment(out[-1]) or loop is not None and re.match(
					rf"\t\t{loop.group(1)}_(?:at|n|total) = ", out[-1])):
				out.pop()
			at = end
		return out

	def _unread(self, struct: ResolvedStruct, body: list[str],
			behind: list[Placement], local: dict[str, str]) -> None:
		text = "\n".join(body)
		names = sorted((local[member.path] for member in behind
		                if not self.flat or self._recurses(struct, member)),
		               key=len, reverse=True)
		first = behind[0]
		leaf_arms = [self._ident(struct, arm)
		             for arm in self._arms(struct, first)
		             if arm.type_name not in self.cycle] \
			if self._recurses(struct, first) else []
		every = sorted(local.values(), key=len, reverse=True)
		for found in re.finditer(r"\bself\._?(\w+)\b", text):
			called = found.group(1)
			owner = next((name for name in every
			              if called == name or called.startswith(name + "_")),
			             None)
			if owner is None or owner not in names:
				continue
			suffix = called[len(owner):]
			if suffix.endswith(("_from", "_lead", "_fast", "_lifted")):
				continue
			if owner == local[first.path] and any(
					called == arm or called.startswith(arm + "_")
					for arm in leaf_arms):
				continue
			raise Refused(f"{struct.name}'s fast check still reads {called}")
		# A flat walk may still measure a struct outside the set, whose
		# class this text cannot tell from one inside it; what it may not
		# do is probe a cycle or check below one.
		slow = r"\.(?:nesting|_nesting_at|validate_below)\b" if self.flat \
			else (r"\.(?:_extent|_extent_at|_extent_marked_at|nesting"
			      r"|_nesting_at|validate_below)\b")
		# A leaf arm's helper measures and validates a struct outside the
		# set, which is the point of it (26.1223).
		text = re.sub(r"\b(\w+)\(self\._msg, self\._at \+ at, (?:self\._len - at|span)\)"
		              r"\.(?:_extent|validate\(\))",
		              lambda found: "" if found.group(1) not in self.cycle
		              else found.group(0), text)
		if re.search(slow, text):
			raise Refused(f"{struct.name}'s fast check still measures a child")
