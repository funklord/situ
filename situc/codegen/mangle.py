"""Which members take a trailing `_` in C++ and Rust (0062, amended).

C++ and Rust put a member's accessor in the same scope as the names the
backend gives a class for itself -- `validate`, `required`, a run's `x_count`
-- so `u8 x_count; inner x[x_count]` emitted two `x_count()` and neither
compiler would take it. Decision 0062 kept that refusal; the holder settled it
the other way on 2026-12-12: the schema keeps its names, and what moves is the
generated spelling. The MEMBER's accessor is the one mangled rather than the
backend's own method, because the backend's names are what every caller,
every generated test and every driver writes, and a member's spelling moving
is the one change confined to the schema that asked for it -- the same
trailing underscore `bare_name` gives a keyword, in every place that spells
the member.

**Which names move is asked of the generated code, not of a list.** A list
cannot be exact: whether `entries_count` beside `entries` collides depends on
how `entries` is counted, and tiff's compiles today. An over-approximating list
would rename members of schemas that build, which breaks every caller of them.
So the backend's own emission is read back, a name a class binds twice where
the language refuses it is traced to the member responsible -- the member of
that name, or the member whose derived accessor it is -- and that member is
mangled and the emission repeated until nothing collides. A schema that
compiled before has no such name, so its output is the first emission, byte
for byte, at no extra cost.

Per language: each moves exactly what it refuses. `required` beside the
static `required(data, len, need)` is an overload C++ accepts and a duplicate
Rust does not, so such a member is `required()` in C++ and `required_()` in
Rust -- as a keyword is `type_()` in C++ and `r#type()` in Rust.

Python too, by the holder's word of the same day (26.1451): a class scope is
one namespace, so `at`, `validate` and a run's `x_count` move to `at_`,
`validate_` and `x_count_`, read back by 0062's own guard, which stays for
what no rename mends -- a member sharing a word with a type or an enum
value, which `py_name` spells as well. Not C, whose accessors all carry a
suffix.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from typing import TYPE_CHECKING, TypeVar

if TYPE_CHECKING:
	from situc import ast
	from situc.resolve import ResolvedSchema, ResolvedStruct

Emitted = TypeVar("Emitted")

#: The schema whose names are being spelled.
_current: tuple[ast.Schema, ResolvedSchema] | None = None

#: While a backend's emission is read back: the names each target mangles
#: for that emission. Any target absent from it mangles nothing meanwhile.
_probing: dict[str, frozenset[str]] | None = None

#: The targets whose generation is under way. A name such a target spells
#: before its set is known -- `check_collisions` asks for every class name
#: ahead of the emission -- is spelled as it was before this module, rather
#: than starting the emission again from inside itself.
_busy: set[str] = set()

#: Rounds of emit-and-read before giving up. Each round mangles at least one
#: more member, so this bounds the schemas with more colliding members than
#: it; past it the rest still fail at the compiler, as before.
_ROUNDS = 16


def use(schema: ast.Schema, resolved: ResolvedSchema) -> None:
	"""Make this the schema `mangled` answers for. Cheap: a target's set is
	computed the first time something spells one of its names."""
	global _current
	if _probing is None:
		_current = (schema, resolved)


def _known(resolved: ResolvedSchema) -> dict[str, frozenset[str]]:
	sets: dict[str, frozenset[str]] | None = getattr(resolved, "_mangled",
	                                                 None)
	if sets is None:
		sets = {}
		setattr(resolved, "_mangled", sets)
	return sets


def mangled(name: str, target: str) -> bool:
	"""Whether a member's C identifier takes a trailing `_` in `target`."""
	if _probing is not None:
		return name in _probing.get(target, frozenset())
	if _current is None or target in _busy:
		return False
	schema, resolved = _current
	sets = _known(resolved)
	if target not in sets:
		_busy.add(target)
		try:
			if target == "cpp":
				from situc.codegen.cpp import generate as generate_cpp
				generate_cpp(schema, resolved, "probe")
			elif target == "python":
				from situc.codegen.python import generate as generate_py
				generate_py(schema, resolved, "probe")
			else:
				from situc.codegen.rust import generate as generate_rust
				generate_rust(schema, resolved, "probe")
		finally:
			_busy.discard(target)
	return name in sets.get(target, frozenset())


@contextmanager
def ahead(target: str) -> Iterator[None]:
	"""Spell names unmangled meanwhile, without computing the set: for the
	checks a generator makes before its emission, which would otherwise
	start a second emission to learn it."""
	busy = target in _busy
	_busy.add(target)
	try:
		yield
	finally:
		if not busy:
			_busy.discard(target)


@contextmanager
def _probe(target: str, names: frozenset[str]) -> Iterator[None]:
	global _probing
	held = _probing
	_probing = {target: names}
	try:
		yield
	finally:
		_probing = held


def generated(schema: ast.Schema, resolved: ResolvedSchema, target: str,
		emit: Callable[[], Emitted],
		text: Callable[[Emitted], str]) -> Emitted:
	"""A backend's emission, with the members it needs mangled mangled.

	`emit` runs the backend and `text` reads what it wrote. The set is kept
	on the resolved schema, so the drivers and checks generated beside the
	accessors spell every member as the accessors do."""
	use(schema, resolved)
	busy = target in _busy
	_busy.add(target)
	try:
		return _generated(schema, resolved, target, emit, text)
	finally:
		if not busy:
			_busy.discard(target)


def _generated(schema: ast.Schema, resolved: ResolvedSchema, target: str,
		emit: Callable[[], Emitted],
		text: Callable[[Emitted], str]) -> Emitted:
	sets = _known(resolved)
	# A set already known is where the reading starts, not its answer: the
	# flags change what a class binds -- `--materialize` gives a Rust or
	# Python view `resolve_offsets` -- so one generation's set can be short
	# for the next. It only grows, and a name spelled before it grew was
	# spelled for output that did not bind the name.
	names: frozenset[str] = sets.get(target, frozenset())
	# A class named `cls` is what every classmethod calls its own class, so
	# no reading of one tells the two apart; it moves whole (26.2054).
	if target == "python" and any(getattr(decl, "name", None) == "cls"
	                              for decl in schema.decls):
		names = names | {"cls"}
	# C++'s alone is asked: Rust's and Python's classes bind names of their
	# own C++'s affixes do not know -- a terminated run's `x_raw` and
	# `x_len_from`, Python's `at` and `nesting_at` -- and reading their
	# output back is a line scan for Rust and, for Python, one parse its
	# generator made anyway for 0062.
	if target == "cpp" and not _candidates(schema, resolved):
		sets[target] = names
		with _probe(target, names):
			return emit()
	scan = {"cpp": _cpp_twice, "rust": _rust_twice,
	        "python": python_twice}[target]
	for _ in range(_ROUNDS):
		with _probe(target, names):
			done = emit()
		more = _responsible(schema, resolved, scan(text(done)),
		                    target) - names
		if not more:
			break
		names |= more
		if target == "cpp":
			# A class is named past its members, which have just moved:
			# `extent` holding an `extent` was `extent_`, as that is.
			for struct in resolved.structs.values():
				struct.facts.pop("class_name", None)
	else:
		with _probe(target, names):
			done = emit()
	sets[target] = names
	return done


#: Names a class binds for itself beyond `STRUCTURAL`, which is C++'s list
#: for renaming a CLASS and so cannot grow without renaming classes: a
#: register's word type has `raw()`, and Rust's views `new`, `as_ref`,
#: `check_which` and, materialized, `resolve_offsets` (26.1450).
_ALSO = frozenset({"raw", "new", "as_ref", "check_which", "resolve_offsets"})


def _lets(schema: ast.Schema) -> dict[str, list[str]]:
	"""Each struct's `let`s, which have accessors too."""
	from situc.codegen.c.names import c_name
	return {decl.name: [c_name(let.name) for let in decl.lets]
	        for decl in schema.structs()}


def _members(struct: ResolvedStruct, lets: dict[str, list[str]]) -> set[str]:
	"""What a struct's class spells after the schema: its members, flattened
	as C flattens them, and its `let`s."""
	from situc.codegen.c.names import c_name
	from situc.traverse import local_name

	names = {c_name(local_name(struct, entry.placement))
	         for entry in struct.entries}
	names.update(lets.get(struct.name, ()))
	names.discard("")
	return names


def _affixed(name: str, names: set[str]) -> str | None:
	"""The other member `name` is an affixed form of, where it is one.

	Split at each underscore and looked up, rather than every sibling tried
	against every affix: a struct's members include every arm's, which
	double with each level of nested variants, and the pairwise form made
	`test_a_level_of_arms_costs_what_its_rows_do` quadratic."""
	from situc.codegen.cpp.names import PREFIXES, SUFFIXES

	at = name.find("_")
	while at > 0:
		head, tail = name[:at], name[at + 1:]
		if tail in SUFFIXES and head in names:
			return head
		if head in PREFIXES and tail in names:
			return tail
		at = name.find("_", at + 1)
	return None


def _candidates(schema: ast.Schema, resolved: ResolvedSchema) -> bool:
	"""Whether any member's name could collide at all: one of the names
	every class has, or a sibling's name under an affix the C++ emitter
	derives.

	An over-approximation that decides whether C++'s emission is read back
	at all, which is the one reading that costs: its scan follows each
	class's overloads. A collision outside it is left to the compiler, as
	every one was before. The sweeps in `test_a_member_named_like_an_
	accessor_compiles` hold it to what they find. Rust and Python are read
	back always: built for C++'s names, this missed Rust's `x_raw` beside a
	terminated run (26.1451)."""
	from situc.codegen.cpp.names import STRUCTURAL

	lets = _lets(schema)
	for struct in resolved.structs.values():
		names = _members(struct, lets)
		for name in names:
			if name in STRUCTURAL or name in _ALSO \
					or _affixed(name, names) is not None:
				return True
	return False


def _responsible(schema: ast.Schema, resolved: ResolvedSchema,
		twice: dict[str, set[str]], target: str) -> set[str]:
	"""The members whose spelling causes each name a class binds twice.

	The member OF that name where there is one: its accessor is what the
	schema chose, and the other binding is the backend's. Otherwise the member
	whose derived accessor it is (`no` for `no_check`). A name no member
	explains is the backend binding its own name twice, a defect this cannot
	mend, and it is left to the compiler as before."""
	from situc.codegen.cpp.names import class_name
	from situc.codegen.python.emit import py_composed
	from situc.codegen.rust.emit import _pascal

	found: set[str] = set()
	if not twice:
		return found
	lets = _lets(schema)
	for struct in resolved.structs.values():
		held = (_pascal(struct.name) if target == "rust"
		        else py_composed(struct.name) if target == "python"
		        else class_name(struct))
		names = twice.get(held, set())
		if target == "rust":
			# The writable view, and a register's word type.
			names = names | twice.get(f"{held}Mut", set()) \
				| twice.get(f"{held}Word", set())
		if not names:
			continue
		members = _members(struct, lets)
		for name in names:
			bare = name.removeprefix("r#").rstrip("_")
			if bare in members:
				found.add(bare)
				continue
			other = _affixed(bare, members)
			if other is not None:
				found.add(other)
	if target == "python":
		found -= _python_kept(schema)
	return found


def _python_kept(schema: ast.Schema) -> set[str]:
	"""Names Python spells for something other than a member: a type, an
	enum's value. `py_name` spells them too, and one renamed beside the
	member it shares a word with would rename a class or change what a
	reader prints for an enum, so a member of such a name is left to 0062's
	refusal rather than moved."""
	from situc.codegen.c.names import c_name

	kept = {c_name(name) for name in (getattr(decl, "name", None)
	                                  for decl in schema.decls)
	        if isinstance(name, str)}
	for decl in schema.enums():
		kept.update(c_name(member.name) for member in decl.members)
	return kept


def python_twice(text: str) -> dict[str, set[str]]:
	"""Each class's names bound more than once, as 0062's guard reads them:
	a class scope is one namespace and the later binding wins silently.

	A class nested in one -- a register's `word` -- is read too, and its
	names are filed under the class it is in, which is the one `_responsible`
	knows; and a name `__slots__` lists is a binding, since Python refuses a
	class attribute of a slot's name. A register field named `raw` made a
	property beside the word's `__slots__ = ("raw",)`, and importing the
	module raised (26.1461)."""
	import ast as pyast

	from situc.codegen.python.emit import Emitter

	def slots(item: pyast.stmt) -> list[str]:
		if not (isinstance(item, pyast.Assign) and any(
				isinstance(target, pyast.Name) and target.id == "__slots__"
				for target in item.targets)):
			return []
		listed = item.value.elts if isinstance(
			item.value, (pyast.Tuple, pyast.List)) else []
		return [one.value for one in listed
		        if isinstance(one, pyast.Constant)
		        and isinstance(one.value, str)]

	found: dict[str, set[str]] = {}

	def read(node: pyast.ClassDef, owner: str) -> None:
		seen: set[str] = set()
		for item in node.body:
			if isinstance(item, pyast.ClassDef):
				read(item, owner)
			for name in [*Emitter._bound_by(item), *slots(item)]:
				if name in seen:
					found.setdefault(owner, set()).add(name)
				seen.add(name)

	for node in pyast.parse(text).body:
		if isinstance(node, pyast.ClassDef):
			read(node, node.name)
	return found


_RUST_IMPL = re.compile(r"impl(?:<[^>]*>)? (\w+)(?:<[^>]*>)? \{$")
_RUST_FN = re.compile(r"\t(?:pub(?:\([a-z]+\))? )?(?:const )?(?:unsafe )?"
                      r"fn ((?:r#)?\w+)")


def _rust_twice(text: str) -> dict[str, set[str]]:
	"""Each type's inherent methods bound more than once.

	Rust has no overloading, so any second `fn` of one name across a type's
	inherent impls is an error; trait impls are their own namespace and are
	skipped."""
	seen: dict[str, list[str]] = {}
	held: str | None = None
	for line in text.splitlines():
		start = _RUST_IMPL.match(line)
		if start:
			held = start.group(1)
			continue
		if line.startswith("impl"):
			held = None
			continue
		if line == "}":
			held = None
			continue
		named = _RUST_FN.match(line)
		if held and named:
			seen.setdefault(held, []).append(named.group(1))
	return {held: {one for one in names if names.count(one) > 1}
	        for held, names in seen.items() if len(set(names)) < len(names)}


_CPP_CLASS = re.compile(r"(?:class|struct) (\w+)\b[^;]*\{$")
_CPP_DATA = re.compile(r"\t(?:static )?(?:constexpr |inline )*[\w:<>, ]+?"
                       r"\b(\w+)(?: = [^;]*)?;$")
_CPP_FUNCTION = re.compile(r"\t(?:\[\[nodiscard\]\] )?(static )?"
                           r"(?:constexpr )?(?:explicit )?[\w:<>,&* ]*?"
                           r"\b(\w+)\(([^)]*)\)?(.*)$")


def _cpp_twice(text: str) -> dict[str, set[str]]:
	"""Each class's names bound twice in a way C++ refuses.

	Read of the declarations one tab into a class at the left margin, which is
	where this backend writes them. Overloading is legal, so only the two
	shapes the compiler refuses count: a data member beside any other binding
	of its name, and two functions of one name taking the same arguments -- a
	member's getter and the backend's `validate()` or `x_count()`, or an
	arm's `x_count(std::uint32_t &)` and the count of the run `x` beside it
	(26.2064) -- unless they differ in `const` while neither is static.

	And one shape one class deeper: a register's word type is a class
	nested in the register's, and a field named for it gives the nested
	class a method of its own name, which C++ reads as a constructor with a
	return type. Charged to the outer class, whose struct holds the field."""
	classes: dict[str, list[tuple[str, str, bool, bool]]] = {}
	found: dict[str, set[str]] = {}
	held: str | None = None
	nested: str | None = None
	for line in text.splitlines():
		start = _CPP_CLASS.match(line)
		if start:
			held, nested = start.group(1), None
			continue
		if line.startswith("};"):
			held = None
			continue
		if held is not None:
			inner = _CPP_CLASS.match(line[1:]) if line.startswith("\t") \
				and not line.startswith("\t\t") else None
			if inner:
				nested = inner.group(1)
				continue
			if line.startswith("\t};"):
				nested = None
				continue
			if nested:
				if line.startswith("\t\t") \
						and not line.startswith("\t\t\t"):
					method = _CPP_FUNCTION.match(line[1:])
					if method and method.group(2) == nested \
							and ") const" in line:
						found.setdefault(held, set()).add(nested)
					else:
						_cpp_declared(classes, f"{held} {nested}", line[1:])
				continue
		if held is None or not line.startswith("\t") \
				or line.startswith("\t\t") or line.startswith("\t//") \
				or line.startswith("\t/*") or line.startswith("\t *"):
			continue
		_cpp_declared(classes, held, line)
	for key, bound in classes.items():
		held = key.split(" ")[0]
		for index, (name, arguments, static, const) in enumerate(bound):
			for other in bound[index + 1:]:
				if other[0] != name:
					continue
				if "=" in (arguments, other[1]):
					found.setdefault(held, set()).add(name)
				elif arguments != "..." and arguments == other[1] and (
						static or other[2] or const == other[3]):
					found.setdefault(held, set()).add(name)
	return found


def _cpp_taken(arguments: str) -> str:
	"""A function's argument types, without the names it gives them."""
	return ",".join(re.sub(r"(?<=[\s&*])\w+$", "", one.strip()).replace(" ", "")
	                for one in arguments.split(","))


def _cpp_declared(classes: dict[str, list[tuple[str, str, bool, bool]]],
		key: str, line: str) -> None:
	"""Record what one declaration line, one tab into class `key`, binds."""
	if line.startswith("\t//") or line.startswith("\t/*") \
			or line.startswith("\t *"):
		return
	held = key.split(" ")[-1]
	function = _CPP_FUNCTION.match(line)
	if function and "operator" not in line:
		static, name, arguments, rest = function.groups()
		if name == held or name in {"if", "return", "for", "while"}:
			return
		closed = ")" in line[line.index(name):]
		classes.setdefault(key, []).append(
			(name, _cpp_taken(arguments) if closed else "...",
			 bool(static), "const" in rest))
		return
	data = _CPP_DATA.match(line)
	if data and "(" not in line:
		classes.setdefault(key, []).append((data.group(1), "=", True, True))
