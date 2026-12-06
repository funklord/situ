"""C accessors for the MMIO target (project.md section 15).

The surface looks like the buffer backend's and the code underneath is entirely
different, which is exactly what 15.1 warns about: a register is a bus
transaction, not bytes in memory. Three things follow, and they shape every
function here.

**A read is an event.** A field getter takes a word the caller has already
read, never the register. A register with `on_read = pop` yields something
different each time it is read, so an API that read once per field would drain
a FIFO to decode a status word. Read once, decode as many fields as you like.

**A write is the whole word.** Where a field is narrower than `access_width`
and the register cannot be read safely, there is no setter at all -- section
15.3's headline. What there is instead is a builder: pure functions that place
a field into a word, and one write that issues the transaction.

**The volatile qualifier is load-bearing.** It is what stops the compiler
caching a status register or reordering a trigger, so it is on the pointer type
rather than on a comment.
"""

from __future__ import annotations

from situc import ast
from situc.capability import Axis
from situc.codegen import register_action
from situc.codegen.c.names import c_name, ident, macro
from situc.propagate import Resolved
from situc.resolve import ResolvedSchema, ResolvedStruct

WORD_WIDTHS = (8, 16, 32, 64)


def word_type(width: int) -> str:
	return f"uint{width}_t"


class RegisterEmitter:
	def __init__(self, resolved: ResolvedSchema, prefix: str) -> None:
		self.resolved = resolved
		self.prefix   = prefix

	def register(self, struct: ResolvedStruct) -> list[str]:
		info = struct.layout.register
		assert info is not None

		lines = ["", f"/* ---- register {struct.name} ---- */", ""]

		if info.access_width not in WORD_WIDTHS:
			lines.extend([
				f"/* No accessors: `access_width = {info.access_width}` is not a",
				" * width C can name. The bus offers transactions of some size;",
				" * declare that size.",
				" */",
			])
			return lines

		lines.extend(self._constants(struct, info))
		lines.extend(self._word_access(struct, info))
		lines.extend(self._validate(struct, info))

		for entry in struct.entries:
			lines.extend(self._field(struct, info, entry))

		return lines

	# -- the register as a whole ----------------------------------------

	def _constants(self, struct: ResolvedStruct, info: ast.RegisterInfo) -> list[str]:
		name  = struct.name
		lines = []

		if info.address is not None:
			lines.append(f"#define {macro(self.prefix, name, 'ADDR')} "
			             f"0x{info.address:02X}u")
		if info.reset is not None:
			# What the register holds after reset (26.1268).
			suffix = "ull" if info.width > 32 else "u"
			lines.append(f"#define {macro(self.prefix, name, 'RESET')} "
			             f"0x{info.reset:0{(info.width + 3) // 4}X}{suffix}")
		quiet = register_action.quiet(struct)
		if quiet:
			# The word to compose a whole word from (26.1282).
			suffix = "ull" if info.width > 32 else "u"
			lines.append(f"#define {macro(self.prefix, name, 'QUIET')} "
			             f"0x{quiet:0{(info.width + 3) // 4}X}{suffix}")

		lines.extend([
			f"#define {macro(self.prefix, name, 'WIDTH')}        {info.width}u",
			f"#define {macro(self.prefix, name, 'ACCESS_WIDTH')} {info.access_width}u",
			"",
		])
		return lines

	def _validate(self, struct: ResolvedStruct,
			info: ast.RegisterInfo) -> list[str]:
		"""A word held to its reserved runs' policies (26.1280), as a
		message's `validate` holds its reserved bytes: a read that came
		back from no device -- all ones, often -- or a composed word with
		a must-be-zero bit set is refused before anything believes it."""
		held, ones = register_action.reserved_masks(struct)
		if not held:
			return []
		word = word_type(info.access_width)
		return [
			"/* Whether `word` holds the reserved bits at their policy:",
			f" * 0x{held & ~ones:X} zero, 0x{ones:X} one. SITU_ERR_CONSTRAINT"
			" where not. */",
			f"static inline situ_err_t {ident(self.prefix, struct.name, 'validate')}"
			f"({word} word)",
			"{",
			f"	return (word & ({word})0x{held:X}u) == ({word})0x{ones:X}u",
			"	       ? SITU_OK : SITU_ERR_CONSTRAINT;",
			"}",
		]

	def _word_access(self, struct: ResolvedStruct,
			info: ast.RegisterInfo) -> list[str]:
		"""The transaction the bus actually offers.

		Everything else in this section composes or decomposes what these two
		move. `block` is the base of the region the register sits in, so a
		caller holds one pointer for a peripheral rather than one per register.
		"""
		name  = struct.name
		word  = word_type(info.access_width)
		at    = ident(self.prefix, name, "at")
		off   = (macro(self.prefix, name, "ADDR") if info.address is not None
		         else "0u")

		order = byte_order(struct, info)
		lines = [
			"/* The register itself. `volatile` is not decoration here: it is",
			" * what stops the compiler caching a status word or reordering a",
			" * write that triggers something (section 15.3).",
			" */",
			f"static inline volatile {word} *{at}(volatile uint8_t *block)",
			"{",
			# Through `volatile void *`, not `void *`: the intermediate
			# cast dropped the qualifier for a moment, which -Wcast-qual
			# reports in a consumer's build (26.1238). `void` at all is
			# for -Wcast-align, a byte pointer widened to a word's.
			f"\treturn (volatile {word} *)(volatile void *)(block + {off});",
			"}",
			f"static inline {word} {ident(self.prefix, name, 'read')}"
			"(volatile uint8_t *block)",
			"{",
			*([f"\treturn *{at}(block);"] if order is None else [
			   f"\tconst {word} raw = *{at}(block);",
			   "",
			   f"\treturn {order.format('raw')};"]),
			"}",
		]

		if self._is_writable(struct):
			lines.extend([
				f"static inline void {ident(self.prefix, name, 'write')}"
				f"(volatile uint8_t *block, {word} word)",
				"{",
				f"\t*{at}(block) = "
				f"{'word' if order is None else order.format('word')};",
				"}",
			])
		else:
			lines.extend([
				f"/* No {ident(self.prefix, name, 'write')}(): every field in this",
				" * register is read-only, so there is no word a caller could",
				" * compose that the hardware would accept. */",
			])

		return lines

	def _is_writable(self, struct: ResolvedStruct) -> bool:
		return any(entry.placement.access_mode is not None
		           and entry.placement.access_mode.writable
		           for entry in struct.entries)

	# -- one field ------------------------------------------------------

	def _field(self, struct: ResolvedStruct, info: ast.RegisterInfo,
			entry: Resolved) -> list[str]:
		placement = entry.placement

		if placement.kind == "reserved":
			return ["", f"/* {placement.path} -- reserved, no accessor. */"]

		mode = placement.access_mode
		assert mode is not None

		lines = ["", *self._comment(entry, mode)]

		if mode.readable:
			lines.extend(self._getter(struct, info, entry))
		else:
			lines.extend([
				f"/* No getter: `{placement.name}` is `{mode.value}`. The bus does",
				" * not return a value for it, so there is nothing to decode",
				" * out of a word that was read. */",
			])

		lines.extend(self._writer(struct, info, entry, mode))
		return lines

	def _comment(self, entry: Resolved, mode: ast.AccessMode) -> list[str]:
		placement = entry.placement
		vector    = entry.vector
		effects   = []
		if placement.on_read is not ast.SideEffect.NONE:
			effects.append(f"on_read = {placement.on_read.value}")
		if placement.on_write is not ast.SideEffect.NONE:
			effects.append(f"on_write = {placement.on_write.value}")

		detail = f" [{', '.join(effects)}]" if effects else ""
		return [
			f"/* {placement.path} : {mode.value}{detail}",
			f" * bits {self._bit_range(placement)}, "
			f"mutate={vector.get(Axis.MUTATE).render()}, "
			f"effect={vector.get(Axis.EFFECT).render()}",
			" */",
		]

	def _bit_range(self, placement: object) -> str:
		start = getattr(placement, "offset_bits", None) or 0
		width = getattr(placement, "size_bits", 0)
		return f"{start}" if width == 1 else f"{start}..{start + width - 1}"

	def _getter(self, struct: ResolvedStruct, info: ast.RegisterInfo,
			entry: Resolved) -> list[str]:
		"""Decode a field out of a word the caller already read.

		Never out of the register. A read is an event, and a getter that
		performed one would make decoding a status word cost as many
		transactions as it has fields -- which for `on_read = pop` is not a
		performance question but a correctness one.
		"""
		placement = entry.placement
		local     = c_name(placement.path[len(struct.name) + 1:])
		word      = word_type(info.access_width)
		shift     = placement.offset_bits or 0
		mask      = (1 << placement.size_bits) - 1

		body = f"word >> {shift}u" if shift else "word"
		if placement.size_bits != info.access_width:
			body = f"({body}) & 0x{mask:X}u"

		return [
			f"static inline {word} {ident(self.prefix, struct.name, local, 'get')}"
			f"({word} word)",
			"{",
			f"\treturn ({word})({body});",
			"}",
		]

	def _writer(self, struct: ResolvedStruct, info: ast.RegisterInfo,
			entry: Resolved, mode: ast.AccessMode) -> list[str]:
		placement = entry.placement

		if not mode.writable:
			return [
				f"/* No setter: `{placement.name}` is `{mode.value}`. The hardware",
				" * drives this field; a write either does nothing or does",
				" * something other than what it looks like. */",
			]

		if not mode.is_assignment:
			return self._bit_operation(struct, info, entry, mode)

		lines = self._builder(struct, info, entry)
		if placement.on_write is ast.SideEffect.TRIGGER:
			lines.extend(self._trigger(struct, info, entry))
		elif mode is ast.AccessMode.RW:
			lines.extend(self._update(struct, info, entry))
		return lines

	def _update(self, struct: ResolvedStruct, info: ast.RegisterInfo,
			entry: Resolved) -> list[str]:
		"""Assign one field and leave the rest of the register alone
		(26.1271): the read-modify-write a caller would spell with `read`,
		`_with` and `write`, except that the write-to-act fields are written
		at the value that leaves them alone rather than at what they read."""
		placement = entry.placement
		held = register_action.update(struct, placement.name)
		if held is None:
			return []
		local = c_name(placement.path[len(struct.name) + 1:])
		word  = word_type(info.access_width)
		start = (f"({word})((word & ({word})0x{held.keep:X}u) | ({word})0x{held.ones:X}u)"
		         if held.read else f"({word})0x{held.ones:X}u")
		return [
			f"/* Assign {placement.name} and leave every other field as it is:",
			" * `write(with(read()))` would write each pending write-one-to-clear",
			" * flag back, and clear it. */",
			f"static inline void {ident(self.prefix, struct.name, local, 'update')}"
			f"(volatile uint8_t *block, {word} value)",
			"{",
			*([f"\tconst {word} word = {ident(self.prefix, struct.name, 'read')}(block);"]
			  if held.read else []),
			f"\t{ident(self.prefix, struct.name, 'write')}(block, "
			f"{ident(self.prefix, struct.name, local, 'with')}({start}, value));",
			"}",
		]

	def _builder(self, struct: ResolvedStruct, info: ast.RegisterInfo,
			entry: Resolved) -> list[str]:
		"""Place a field into a word, without touching the bus.

		This is what section 15.3 means by "only `write(builder)` where the
		caller constructs the whole word". The composition is pure, so it can
		be folded, reordered and constant-evaluated; only the write is an
		event.
		"""
		placement = entry.placement
		local     = c_name(placement.path[len(struct.name) + 1:])
		word      = word_type(info.access_width)
		shift     = placement.offset_bits or 0
		mask      = (1 << placement.size_bits) - 1
		refusal   = self._setter_refusal(entry)

		lines = [
			f"static inline {word} {ident(self.prefix, struct.name, local, 'with')}"
			f"({word} word, {word} value)",
			"{",
			f"\tword &= ({word})~(({word})0x{mask:X}u << {shift}u);",
			f"\tword |= ({word})((value & 0x{mask:X}u) << {shift}u);",
			"\treturn word;",
			"}",
		]
		return refusal + lines

	def _setter_refusal(self, entry: Resolved) -> list[str]:
		"""Say why there is no direct setter, where one would be looked for.

		The whole point of the chapter: setting one bit becomes a compile error
		rather than a runtime hazard, and the header explains it.
		"""
		if entry.vector.get(Axis.MUTATE).base != "RewriteRequired":
			return []

		local = entry.placement.name
		lines = [f"/* No {local}_set(): mutate is RewriteRequired."]
		for weakening in entry.blame(Axis.MUTATE):
			lines.append(f" *   caused by: {weakening.rule.construct}")
			lines.append(f" *              {weakening.effect.because}")
			if weakening.rule.remedy:
				lines.append(f" *   remedy:    {weakening.rule.remedy}")
		lines.append(" *")
		lines.append(" * Compose a word with the function below and write it once.")
		lines.append(" */")
		return lines

	def _bit_operation(self, struct: ResolvedStruct, info: ast.RegisterInfo,
			entry: Resolved, mode: ast.AccessMode) -> list[str]:
		"""`clear_error()` rather than `set_error(false)` (section 15.3).

		A `w1c` field is cleared by writing a one to it. Offering assignment
		would describe an operation the bus does not have, and `set(false)`
		would be exactly backwards from what the write does.
		"""
		placement = entry.placement
		local     = c_name(placement.path[len(struct.name) + 1:])
		word      = word_type(info.access_width)

		writes_one = mode in (ast.AccessMode.W1C, ast.AccessMode.W1S)
		verb       = "clear" if mode in (ast.AccessMode.W1C,
		                                 ast.AccessMode.W0C) else "set"
		held       = register_action.action(struct, placement.name, writes_one)

		return [
			f"/* `{mode.value}`: the write is not an assignment, so this is a",
			f" * {verb} rather than a setter. Writing "
			f"{'1' if writes_one else '0'} to the field is what the",
			" * hardware acts on.",
			*(f" * {line}" for line in register_action.note(held)),
			" */",
			f"static inline void {ident(self.prefix, struct.name, local, verb)}"
			"(volatile uint8_t *block)",
			"{",
			*self._action_body(struct, word, held),
			"}",
		]

	def _action_body(self, struct: ResolvedStruct, word: str,
			held: "register_action.Action") -> list[str]:
		"""Write the action's word: read first where it keeps fields."""
		write = ident(self.prefix, struct.name, "write")
		if not held.read:
			return [f"\t{write}(block, ({word})0x{held.ones:X}u);"]
		read = ident(self.prefix, struct.name, "read")
		return [f"\tconst {word} word = {read}(block);",
		        f"\t{write}(block, ({word})((word & ({word})0x{held.keep:X}u)"
		        f" | ({word})0x{held.ones:X}u));"]

	def _trigger(self, struct: ResolvedStruct, info: ast.RegisterInfo,
			entry: Resolved) -> list[str]:
		"""A write-to-start field, which is an action rather than a value."""
		placement = entry.placement
		local     = c_name(placement.path[len(struct.name) + 1:])
		word      = word_type(info.access_width)

		held = register_action.action(struct, placement.name, True)
		return [
			f"/* `on_write = trigger`: writing this field starts something, so",
			" * the operation is named for what it does.",
			*(f" * {line}" for line in register_action.note(held)),
			" */",
			f"static inline void {ident(self.prefix, struct.name, local, 'trigger')}"
			"(volatile uint8_t *block)",
			"{",
			*self._action_body(struct, word, held),
			"}",
		]


def byte_order(struct: ResolvedStruct,
		info: ast.RegisterInfo) -> str | None:
	"""How the word the bus moved becomes the register's value, as a
	format over the word's name, or None where it already is.

	`endian` on a register block is the order of the register's bytes
	in the block (15.2), and this ignored it: a big-endian CR space
	read natively on x86 put BUSY at bit 6 of the low byte, so a poll
	read "done" at once and a composed command landed it in the wrong
	byte (openmlx4, inbox 20261205T1938Z; 26.1257). One volatile load
	stays one, and the swap happens on the value."""
	if info.access_width <= 8:
		return None
	endian = next((entry.placement.endian for entry in struct.entries
	               if entry.placement.endian is not None), None)
	if endian not in (ast.Endian.BIG, ast.Endian.LITTLE):
		return None
	swap = f"situ_swap{info.access_width}({{}})"
	host = "SITU_HOST_BIG" if endian is ast.Endian.BIG else "!SITU_HOST_BIG"
	return f"({host} ? {{}} : {swap})".replace("{}", "{0}")


def is_mmio(schema: ast.Schema) -> bool:
	"""Whether this compilation targets memory-mapped registers.

	The ROOT file's directive, like every other reader of `target`. It took
	the first in the merged list, and `import` splices another file's
	declarations in ahead -- so an imported `target mmio` decided whether
	this backend emitted volatile reads and access-width rules for a schema
	that had said nothing of the kind.

	`check_imported_directives` refuses an imported target that disagrees
	with the root's, so the two cannot differ today. This does not rely on
	that: a rule that is right because another check happens to hold is one
	that breaks silently when the other is relaxed.
	"""
	for decl in schema.decls:
		if isinstance(decl, ast.TargetDirective) \
				and decl.span.source.path == schema.root:
			return decl.kind is ast.TargetKind.MMIO
	return False
