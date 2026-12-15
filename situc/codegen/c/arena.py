"""Decode into an owned C struct whose variable members live in an arena
(26.1510, plan H of 26.1464).

The owned form (`owned.py`) refuses any struct a length the data decides:
an owned field for a run has to be a pointer, which brings back the
lifetime the caller wanted to escape, or a worst-case array, which is a
decision about memory nobody asked for. An arena is the third answer the
holder settled on (2026-12-14): the caller supplies it and frees it whole,
every byte copied out of one message comes from it, and so there is no
individual free to get wrong. It is asked for by name, `--arena`, and the
view and the owned form are unchanged beside it.

A struct gets a form where every member is one of: a scalar with a getter;
a run of bytes, copied; a nested struct that has a form, filled in place;
a run of structs that have one, an array taken from the arena (26.1513).
It takes no arguments. `<s>_decode_arena(buf, len, arena, out)` validates
the message through the view and then fills; `<s>_fill_arena(view, arena,
out)` is the fill alone, which a parent's fill calls for its children. A
struct with anything else -- a variant, a region, a struct with no form --
is refused in words, as the owned form refuses.

It is built from the view header's own text, so it calls exactly the
functions the view emitted and cannot name one that is not there.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

from situc import __version__, ast
from situc.codegen.c.emit import generate as generate_view
from situc.codegen.c.names import c_name, header_guard, ident
from situc.codegen.c.names import keyword_safe as bare_name
from situc.resolve import ResolvedSchema, ResolvedStruct
from situc.traverse import local_name


@dataclass
class Emitted:
	header: str
	name: str
	declined: list[tuple[str, str]]

	def files(self) -> dict[str, str]:
		return {f"{self.name}_arena.h": self.header}


@dataclass(frozen=True)
class Member:
	"""One member of an arena form: `scalar` (with its C type), `bytes`,
	`nested` or `run` (with the struct it holds)."""

	local: str
	shape: str
	ctype: str = ""
	held: str = ""


class Forms:
	"""Which structs have an arena form, worked out once each, children
	before parents (a parent's form is its children's)."""

	def __init__(self, resolved: ResolvedSchema, view: str,
			prefix: str) -> None:
		self.resolved = resolved
		self.view = view
		self.prefix = prefix
		self.found: dict[str, list[Member] | str] = {}
		self.order: list[str] = []

	def has(self, signature: str) -> bool:
		return re.search(signature, self.view, re.M) is not None

	def arguments(self, name: str) -> str:
		"""The struct's arguments as C parameters, `, uint16_t arg_count`,
		as its `_validate` takes them (0050); empty where it takes none."""
		found = re.search(
			rf"\b{re.escape(ident(self.prefix, name, 'validate'))}"
			r"\(situ_view_t view((?:, [^)]*)?)\)", self.view)
		return found.group(1) if found else ""

	def only_arguments(self, extra: str | None, struct: str) -> bool:
		"""Whether an accessor's parameters past the view, `extra`, are
		the struct's own arguments and nothing else -- an index makes it
		a run's, not one value's."""
		ours = set(self.arguments(struct).split(", ")) - {""}
		return not extra or set(extra.split(", ")) - {""} <= ours

	def call(self, function: str, first: str, struct: str) -> str:
		"""`function(first...)`, with the struct's arguments appended where
		the view's declaration of it takes them (26.1513)."""
		params = self.arguments(struct)
		if not params:
			return f"{function}({first})"
		ours = {one.split()[-1] for one in params.split(", ") if one}
		declared = re.search(rf"\b{re.escape(function)}\(([^)]*)\)",
		                     self.view)
		taken = [one.split()[-1] for one in
		         (declared.group(1).split(", ") if declared else [])
		         if one.split()[-1] in ours]
		return f"{function}({first}{''.join(f', {one}' for one in taken)})"

	def of(self, name: str) -> list[Member] | str:
		if name in self.found:
			return self.found[name]
		self.found[name] = "it holds itself"	# a recursive struct
		struct = self.resolved.structs[name]
		made = self._members(struct)
		self.found[name] = made
		if not isinstance(made, str):
			self.order.append(name)
		return made

	def _members(self, struct: ResolvedStruct) -> list[Member] | str:
		found: list[Member] = []
		seen: set[str] = set()
		for placement in struct.layout.placements:
			# Its own members, not the element template of a run of
			# structs (`dir.entries[]`), which is the run's.
			if placement.path.count(".") != 1 or "[" in placement.path \
					or placement.path in seen:
				continue
			seen.add(placement.path)
			if placement.parameter:
				if placement.scalar is None:
					return "it takes arguments that are not numbers"
				continue	# handed in, as the view's accessors take it
			local = c_name(local_name(struct, placement))
			name  = re.escape(ident(self.prefix, struct.name, local))
			getter = re.search(
				rf"^static inline (\w+) {name}_get\(situ_view_t view(?:, ([^)]*))?\)$",
				self.view, re.M)
			if getter is not None and self.only_arguments(getter.group(2),
			                                              struct.name):
				found.append(Member(local, "scalar", getter.group(1)))
				continue
			held = placement.type_name or ""
			if held in self.resolved.structs:
				if self.has(rf"\b{name}_view\(situ_view_t view, "
				            r"situ_view_t \*out[,)]"):
					shape = "nested"
				elif self.has(rf"\b{name}_count\(situ_view_t view[,)]") \
						and self.has(rf"\b{name}_at\(situ_view_t view, "
						             r"uint32_t index, situ_view_t \*out[,)]"):
					shape = "run"
				else:
					return (f"`{placement.name}` is a `{held}` its view "
					        "hands out no way to reach")
				inner = self.of(held)
				if not isinstance(inner, str) and self.arguments(held):
					inner = "it takes arguments its parent states"
				if isinstance(inner, str):
					return f"`{placement.name}`'s `{held}` has none: {inner}"
				found.append(Member(local, shape, held=held))
				continue
			pointer = re.search(rf"\b{name}_ptr\(situ_view_t view(?:, ([^)]*))?\)$",
			                    self.view, re.M)
			length = re.search(rf"\b{name}_len\(situ_view_t view(?:, ([^)]*))?\)$",
			                   self.view, re.M)
			if pointer and length \
					and self.only_arguments(pointer.group(1), struct.name) \
					and self.only_arguments(length.group(1), struct.name):
				found.append(Member(local, "bytes"))
				continue
			return (f"`{placement.name}` is not a scalar with a getter, a run "
			        "of bytes, or a struct with a form")
		if not found:
			# An empty C struct is not ISO C, and there is nothing to own.
			return "it has no members to own"
		return found


def _fill(struct: str, members: list[Member], forms: Forms,
		prefix: str) -> list[str]:
	"""Each member read, copied or filled from `view` into `*out`."""
	body: list[str] = []
	for member in members:
		name  = ident(prefix, struct, member.local)
		field = bare_name(member.local)
		def call(suffix: str, first: str = "view") -> str:
			return forms.call(f"{name}_{suffix}", first, struct)

		if member.shape == "scalar":
			body.append(f"\tout->{field} = {call('get')};")
		elif member.shape == "bytes":
			body += [
				f"\tout->{field}.len = {call('len')};",
				f"\tout->{field}.ptr = situ_arena_copy(arena,"
				f" {call('ptr')}, out->{field}.len);",
				f"\tif (out->{field}.ptr == NULL) {{",
				"\t\treturn SITU_ERR_BOUNDS;",
				"\t}",
			]
		elif member.shape == "nested":
			body += [
				"\t{",
				"\t\tsitu_view_t inner;",
				"\t\tsitu_err_t  err;",
				"",
				f"\t\terr = {call('view', 'view, &inner')};",
				"\t\tif (err == SITU_OK) {",
				f"\t\t\terr = {ident(prefix, member.held, 'fill_arena')}"
				f"(inner, arena, &out->{field});",
				"\t\t}",
				"\t\tif (err != SITU_OK) {",
				"\t\t\treturn err;",
				"\t\t}",
				"\t}",
			]
		else:
			element = ident(prefix, member.held, "arena_t")
			cursor  = forms.has(rf"\b{re.escape(name)}_next\(situ_view_t view, "
			                    r"situ_cursor_t \*cursor")
			body += [
				"\t{",
				f"\t\tconst uint32_t count = {call('count')};",
				f"\t\t{element} *items;",
				*(["\t\tsitu_cursor_t cursor = {0u, 0u, 0u};"] if cursor
				  else []),
				"",
				f"\t\titems = ({element} *)situ_arena_take(arena, count,"
				f" (uint32_t)sizeof({element}),",
				f"\t\t                         (uint32_t)_Alignof({element}));",
				"\t\tif (items == NULL && count != 0u) {",
				"\t\t\treturn SITU_ERR_BOUNDS;",
				"\t\t}",
				"\t\tfor (uint32_t i = 0u; i < count; i++) {",
				"\t\t\tsitu_view_t element;",
				(f"\t\t\tsitu_err_t  err = "
				 f"{call('next', 'view, &cursor, &element')};"
				 if cursor else
				 f"\t\t\tsitu_err_t  err = {call('at', 'view, i, &element')};"),
				"",
				"\t\t\tif (err == SITU_OK) {",
				f"\t\t\t\terr = {ident(prefix, member.held, 'fill_arena')}"
				"(element, arena, &items[i]);",
				"\t\t\t}",
				"\t\t\tif (err != SITU_OK) {",
				"\t\t\t\treturn err;",
				"\t\t\t}",
				"\t\t}",
				f"\t\tout->{field}.items = items;",
				f"\t\tout->{field}.count = count;",
				"\t}",
			]
	return body


def _decoded(struct: str, forms: Forms, prefix: str) -> list[str]:
	"""For each coded member of `struct` the view decodes, its decoded
	bytes into the arena (26.1514): the arena's free room handed to the
	decode as its buffer, and only what the decode wrote kept. The arena
	is then the bound the caller chose -- 0031's row E, a region with no
	stated bound, gets one -- and a `[max]` larger than the room left is
	the decode's own SITU_ERR_BOUNDS, nothing taken."""
	lines: list[str] = []
	held = forms.resolved.structs[struct]
	members = {c_name(local_name(held, placement))
	           for placement in held.layout.placements
	           if placement.path.count(".") == 1 and "[" not in placement.path}
	for member in sorted(members):
		decode = ident(prefix, struct, member, "decode")
		found = re.search(
			rf"^static inline situ_err_t {re.escape(decode)}\(situ_view_t view,"
			r" uint8_t \*out, uint32_t cap, uint32_t \*len((?:, [^)]*)?)\)$",
			forms.view, re.M)
		if found is None:
			continue
		params = found.group(1)
		names = "".join(f", {one.split()[-1]}" for one in params.split(", ")
		                if one)
		lines += [
			f"/** `{member}` decoded into the arena: the arena's free room is",
			" * the decode's buffer, and only what it wrote is kept. SITU_OK,",
			" * or the decode's refusal -- BOUNDS where the room is short of",
			" * what the region may decode to -- and then nothing is taken. */",
			f"static inline situ_err_t {ident(prefix, struct, member, 'decode_arena')}"
			"(situ_view_t view,",
			f"\t\tsitu_arena_t *arena, situ_arena_bytes_t *out{params})",
			"{",
			"\tuint8_t   *into;",
			"\tuint32_t   len = 0u;",
			"\tsitu_err_t err;",
			"",
			"\tif (arena == NULL || arena->base == NULL || out == NULL) {",
			"\t\treturn SITU_ERR_BOUNDS;",
			"\t}",
			"\tinto = arena->base + arena->used;",
			f"\terr = {decode}(view, into, arena->cap - arena->used, &len{names});",
			"\tif (err != SITU_OK) {",
			"\t\treturn err;",
			"\t}",
			"\tif (len > arena->cap - arena->used) {",
			"\t\treturn SITU_ERR_BOUNDS;",
			"\t}",
			"\tarena->used += len;",
			"\tout->ptr = into;",
			"\tout->len = len;",
			"\treturn SITU_OK;",
			"}",
			"",
		]
	return lines


def generate(schema: ast.Schema, resolved: ResolvedSchema, basename: str,
		prefix: str = "situ") -> Emitted:
	view  = generate_view(schema, resolved, basename, prefix).header
	guard = header_guard(prefix, basename, "arena")
	forms = Forms(resolved, view, prefix)
	declined: list[tuple[str, str]] = []
	for name in resolved.structs:
		made = forms.of(name)
		if isinstance(made, str):
			declined.append((name, made))
	runs: set[str] = set()
	for name in forms.order:
		made = forms.found[name]
		assert not isinstance(made, str)	# `order` holds forms only
		runs |= {member.held for member in made if member.shape == "run"}

	lines = [
		f"/* Generated by situc {__version__} from {basename}.situ: owned"
		" structs whose",
		" * variable members are copied into an arena the caller supplies"
		" (26.1510).",
		" * Do not edit. */",
		f"#ifndef {guard}",
		f"#define {guard}",
		"",
		f'#include "{basename}.h"',
		"",
	]
	for name, why in declined:
		lines += [f"/* No arena form for `{name}`: {why}. */", ""]
	for name in forms.order:
		members = forms.found[name]
		assert not isinstance(members, str)
		kind = ident(prefix, name, "arena_t")
		fields = []
		for member in members:
			field = bare_name(member.local)
			if member.shape == "scalar":
				fields.append(f"\t{member.ctype} {field};")
			elif member.shape == "bytes":
				fields.append(f"\tsitu_arena_bytes_t {field};")
			elif member.shape == "nested":
				fields.append(f"\t{ident(prefix, member.held, 'arena_t')}"
				              f" {field};")
			else:
				fields.append(f"\t{ident(prefix, member.held, 'arena_run_t')}"
				              f" {field};")
		lines += [
			f"/** {name}, owned: its runs are the arena's, which the caller"
			" frees whole. */",
			"typedef struct {",
			*fields,
			f"}} {kind};",
			"",
		]
		if name in runs:
			lines += [
				f"/** A run of {name}, owned: `count` of them, in the arena. */",
				"typedef struct {",
				f"\tconst {kind} *items;",
				"\tuint32_t count;",
				f"}} {ident(prefix, name, 'arena_run_t')};",
				"",
			]
		sized = re.search(
			rf"{re.escape(ident(prefix, name, 'view'))}\(const situ_msg_t"
			r" \*msg, uint32_t offset, uint32_t length", view) is not None
		lines += [
			f"/** `view`, already validated, copied out into `*out`: SITU_OK,"
			" or SITU_ERR_BOUNDS",
			" * where the arena is full. */",
			f"static inline situ_err_t {ident(prefix, name, 'fill_arena')}"
			"(situ_view_t view,",
			f"\t\tsitu_arena_t *arena, {kind} *out{forms.arguments(name)})",
			"{",
			*_fill(name, members, forms, prefix),
			"\t(void)view;",
			"\t(void)arena;",
			*(f"\t(void){one.split()[-1]};"
			  for one in forms.arguments(name).split(", ") if one),
			"\treturn SITU_OK;",
			"}",
			"",
			f"/** `buf` validated as a {name} and copied out: SITU_OK, or",
			" * the view's refusal, or SITU_ERR_BOUNDS where the arena is full"
			" -- and",
			" * then what this call took stays taken until the caller resets"
			" it. */",
			f"static inline situ_err_t {ident(prefix, name, 'decode_arena')}"
			"(const uint8_t *buf,",
			f"\t\tuint32_t len, situ_arena_t *arena, {kind} *out"
			f"{forms.arguments(name)})",
			"{",
			"\tsitu_msg_t  msg;",
			"\tsitu_view_t view;",
			"\tsitu_err_t  err;",
			"",
			"\tif (buf == NULL || arena == NULL || out == NULL) {",
			"\t\treturn SITU_ERR_BOUNDS;",
			"\t}",
			"\tsitu_msg_init(&msg, (uint8_t *)(uintptr_t)buf, len);",
			f"\terr = {ident(prefix, name, 'view')}(&msg, 0u,"
			f"{' len,' if sized else ''} &view);",
			"\tif (err != SITU_OK) {",
			"\t\treturn err;",
			"\t}",
			f"\terr = {forms.call(ident(prefix, name, 'validate'), 'view', name)};",
			"\tif (err != SITU_OK) {",
			"\t\treturn err;",
			"\t}",
			f"\treturn {ident(prefix, name, 'fill_arena')}(view, arena, out"
			+ "".join(f", {one.split()[-1]}"
			          for one in forms.arguments(name).split(", ") if one)
			+ ");",
			"}",
			"",
		]
	for name in forms.order:
		lines += _decoded(name, forms, prefix)
	lines.append(f"#endif /* {guard} */")
	return Emitted("\n".join(lines) + "\n", basename, declined)
