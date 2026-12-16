"""A C view that holds its struct's arguments (26.1521).

A struct that takes `parameter`s is read with facts its bytes do not carry
(0050), and C took them one by one behind every call: five on each of
qtview's HEIF accessors, all of them `uint8_t`, so two swapped compiled and
read the wrong bytes. C++, Rust and Python carry them in the view. So does
C now: `<s>_view_t` is a `situ_view_t` and the arguments, `<s>_view` makes
one, a parent hands its child's out filled in from what the schema says it
passes, and every other function of the struct takes it and nothing more.

A LAST PASS OVER THE TEXT, and that is the design. The functions the rest
of this backend writes keep their trailing arguments and gain the suffix
`_given`; each public name is a `static inline` over one of them. Measured
over qtview's schema with callgrind: at most 2.2% more instructions than
the trailing arguments, where rewriting every body was 5%. And the emitters
stay as they are, a hundred-odd functions whose bodies all say `view`.

What keeps its arguments: a function handed bytes rather than a view --
`_required`, a builder, a framing reader -- where there is no view yet to
hold them.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

from situc import ast, traverse
from situc.codegen.c.names import c_name, ident
from situc.layout import Placement
from situc.resolve import ResolvedSchema, ResolvedStruct
from situc.codegen.c.owned import storage_width

INNER = "_given"

_COMMENT = re.compile(r"/\*.*?\*/|//[^\n]*|\"(?:\\.|[^\"\\])*\"", re.S)
_FUNCTION = re.compile(
	r"^(?:static )?(?:inline )?((?:const )?[A-Za-z_][\w ]*?[ \*]+)"
	r"(\w+)\(([^(){};]*)\)\s*[;{]", re.M)


def view_of(resolved: ResolvedSchema | None, struct: str | None,
		prefix: str) -> str:
	"""What C calls a view of `struct`: its own type where it takes
	arguments, the runtime's otherwise."""
	held = resolved.structs.get(struct or "") if resolved is not None else None
	if held is not None and traverse.arguments(held):
		return ident(prefix, held.name, "view_t")
	return "situ_view_t"


#: Written against the public functions rather than the inner ones, as a
#: caller would be: what reads two messages through the views it is handed.
CALLERS = ("_relate.h", "_relate.c", "_converse.h")


@dataclass(frozen=True)
class Function:
	"""One declaration: what it returns, its name and its parameters."""

	returns: str
	name: str
	params: tuple[str, ...]

	def named(self, param: str) -> str:
		return re.sub(r"\[.*", "", param).split()[-1].lstrip("*")


def _code(text: str) -> str:
	"""`text` with its comments and strings blanked, lengths kept."""
	return _COMMENT.sub(lambda held: re.sub(r"[^\n]", " ", held.group(0)), text)


def _functions(text: str) -> list[Function]:
	found: dict[str, Function] = {}
	for held in _FUNCTION.finditer(_code(text)):
		params = tuple(" ".join(one.split())
		               for one in held.group(3).split(",") if one.strip())
		found.setdefault(held.group(2), Function(held.group(1).strip(),
		                                         held.group(2), params))
	return list(found.values())


class Typed:
	"""Which functions are the typed layer's, worked out from one build's
	files."""

	def __init__(self, resolved: ResolvedSchema, prefix: str,
			texts: list[str]) -> None:
		self.resolved = resolved
		self.prefix   = prefix
		self.held     = {name: traverse.arguments(struct)
		                 for name, struct in resolved.structs.items()
		                 if traverse.arguments(struct)}
		#: A member's accessor base to the argued struct it hands out.
		self.children: dict[str, str] = {}
		for name, struct in resolved.structs.items():
			self._members(name, struct)
		self.known: dict[str, Function] = {}
		for text in texts if self.held else []:
			for one in _functions(text):
				self.known.setdefault(one.name, one)
		self.public = {one.name for one in self.known.values()
		               if self._is_ours(one)}

	def _members(self, name: str, struct: ResolvedStruct) -> None:
		for placement in struct.layout.placements:
			if placement.type_name in self.held \
					and placement.path.startswith(f"{name}."):
				base = ident(self.prefix, name, c_name(
					traverse.local_name(struct, placement).replace("[]", "")))
				self.children.setdefault(base, placement.type_name)

	def view_type(self, struct: str) -> str:
		return ident(self.prefix, struct, "view_t")

	def owner(self, one: Function) -> str | None:
		"""The argued struct this function is of: the longest whose name
		leads the function's and whose arguments are all it takes."""
		taken = {one.named(param) for param in one.params
		         if one.named(param).startswith("arg_")}
		for name in sorted(self.held, key=len, reverse=True):
			if one.name.startswith(ident(self.prefix, name) + "_"):
				own = {traverse.argument_name(held) for held in self.held[name]}
				if taken <= own:
					return name
		return None

	def child(self, one: Function) -> tuple[str, str] | None:
		"""`(member base, struct)` where this hands out an argued child."""
		if "situ_view_t *out" not in one.params:
			return None
		for suffix in ("_view", "_at", "_next"):
			base = one.name.removesuffix(suffix)
			if base != one.name and base in self.children:
				struct = self.children[base]
				if all(f"{base}_{traverse.argument_name(held)}" in self.known
				       for held in self.held[struct]):
					return base, struct
		return None

	def _is_ours(self, one: Function) -> bool:
		if self._acquires(one) is not None:
			return True
		if "situ_view_t view" not in one.params:
			return False
		return self.owner(one) is not None or self.child(one) is not None

	def _acquires(self, one: Function) -> str | None:
		return next((name for name in self.held
		             if one.name == ident(self.prefix, name, "view")
		             and "const situ_msg_t *msg" in one.params), None)

	def inner(self, text: str) -> str:
		"""`text` calling and defining the functions under their inner
		names; its comments keep the public ones, which they describe."""
		if not self.public:
			return text
		code, out, at = _code(text), [], 0
		for held in re.finditer(r"\b(\w+)(?=\()", code):
			if held.group(1) in self.public:
				out += [text[at:held.end()], INNER]
				at = held.end()
		return "".join([*out, text[at:]])

	def _call(self, name: str, view: str, struct: str | None) -> str:
		"""A call of one known function over `view`, for an argument."""
		one = self.known[name]
		parts = []
		for param in one.params:
			said = one.named(param)
			parts.append(f"{view}.view" if said == "view" and struct else
			             view if said == "view" else f"{view}.{said}")
		return (f"{name}{INNER if name in self.public else ''}"
		        f"({', '.join(parts)})")

	def types(self) -> list[str]:
		lines: list[str] = []
		for name, arguments in self.held.items():
			lines += [
				f"/** A {name} and the arguments it is read with, which its"
				" bytes do not",
				f" * carry. `{ident(self.prefix, name, 'view')}` makes one, and"
				" a parent hands one out filled in. */",
				"typedef struct {",
				"\tsitu_view_t view;",
				*(f"\t{self._ctype(held)} {traverse.argument_name(held)};"
				  for held in arguments),
				f"}} {self.view_type(name)};",
				"",
			]
		return lines

	@staticmethod
	def _ctype(held: Placement) -> str:
		assert held.scalar is not None
		return (f"{'int' if held.scalar.signed else 'uint'}"
		        f"{storage_width(held.scalar.bits)}_t")

	def wrapper(self, one: Function) -> list[str]:
		acquired = self._acquires(one)
		struct   = None if acquired else self.owner(one)
		child    = None if acquired else self.child(one)
		takes, passes = [], []
		for param in one.params:
			said = one.named(param)
			if param == "situ_view_t view" and struct is not None:
				takes.append(f"{self.view_type(struct)} view")
				passes.append("view.view")
			elif said.startswith("arg_") and struct is not None:
				passes.append(f"view.{said}")
			elif param == "situ_view_t *out" and (acquired or child):
				if acquired:
					takes += [f"{self._ctype(held)} "
					          f"{traverse.argument_name(held)}"
					          for held in self.held[acquired]]
				made = acquired or (child[1] if child else "")
				takes.append(f"{self.view_type(made)} *out")
				passes.append("&out->view")
			else:
				takes.append(param)
				passes.append(said)
		call = f"{one.name}{INNER}({', '.join(passes)})"
		head = f"static inline {one.returns}".rstrip()
		gap  = "" if head.endswith("*") else " "
		lines = [f"{head}{gap}{one.name}({', '.join(takes)})", "{"]
		if acquired:
			lines += [f"\tout->{traverse.argument_name(held)} = "
			          f"{traverse.argument_name(held)};"
			          for held in self.held[acquired]]
			lines.append(f"\treturn {call};")
		elif child is not None:
			base, made = child
			lines += [f"\tconst situ_err_t err = {call};", "",
			          "\tif (err == SITU_OK) {"]
			for held in self.held[made]:
				name = traverse.argument_name(held)
				lines.append(f"\t\tout->{name} = "
				             f"{self._call(f'{base}_{name}', 'view', struct)};")
			lines += ["\t}", "\treturn err;"]
		elif one.returns == "void":
			lines.append(f"\t{call};")
		else:
			lines.append(f"\treturn {call};")
		return [*lines, "}", ""]


def finish(files: dict[str, str], resolved: ResolvedSchema, basename: str,
		prefix: str = "situ") -> dict[str, str]:
	"""A build's C files with the typed layer over the inner functions.

	Each header gets the public functions of its own, at its end: the
	struct's in the ordinary header, its setters in the edit one.
	"""
	ours = {name: text for name, text in files.items()
	        if name.endswith((".h", ".c")) and not name.endswith(CALLERS)}
	typed = Typed(resolved, prefix, [text for name, text in ours.items()
	                                 if name.endswith(".h")])
	if not typed.held:
		return files
	out = dict(files)
	for name, text in ours.items():
		out[name] = typed.inner(text)
		if not name.endswith(".h"):
			continue
		mine = [one for one in _functions(text) if one.name in typed.public]
		lines = [
			"/* The functions above ending in `_given` take a struct's arguments",
			" * one by one; these take the view that holds them, and are the ones",
			" * to call (26.1521). */",
			"",
			*(typed.types() if name == f"{basename}.h" else []),
		]
		for one in mine:
			lines += typed.wrapper(one)
		if not mine and name != f"{basename}.h":
			continue
		end = out[name].rindex("#ifdef __cplusplus\n}") \
			if "#ifdef __cplusplus\n}" in out[name] \
			else out[name].rindex("#endif")
		out[name] = (out[name][:end] + "\n".join(lines) + "\n"
		             + out[name][end:])
	return out


def calls(text: str, schema: ast.Schema, resolved: ResolvedSchema,
		basename: str, prefix: str = "situ") -> str:
	"""C written apart from the build -- a suite, a harness -- calling the
	inner functions, whose arguments its generator passes one by one."""
	if not any(traverse.arguments(struct)
	           for struct in resolved.structs.values()):
		return text
	from situc.codegen.c import build, edit, emit, frame

	header = emit.generate(schema, resolved, basename, prefix).header
	beside = [edit.generate(schema, resolved, basename, prefix),
	          build.generate(schema, resolved, basename, prefix,
	                         header = header),
	          frame.generate(schema, resolved, basename, prefix)]
	return Typed(resolved, prefix, [header, *(
		one for files in beside for name, one in files.items()
		if name.endswith(".h"))]).inner(text)
