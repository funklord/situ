"""CMSIS-SVD in and out: a device description as a `target mmio` schema
(26.1266), and a schema's registers as one (26.1269).

Section 3 says situ does what SystemRDL and SVD do. SVD is the form a
microcontroller's registers actually arrive in -- ARM's vendors ship one
per device -- so an importer is what turns that claim into a schema
somebody can build: every peripheral a `namespace`, every register at its
absolute address, every field at its bits with its access mode and its
side effects, every enumerated value set an `enum`.

The vocabulary maps nearly one to one, since situ's access modes were taken
from SystemRDL and SVD in the first place (section 15.2):

    access read-only / write-only / read-write / writeOnce   ro / wo / rw / wo_once
    modifiedWriteValues oneToClear / oneToSet                w1c / w1s
                        zeroToClear / zeroToSet              w0c / w0s
    readAction clear / set                                   on_read = clear / set
    resetValue, under a resetMask covering every bit         reset = N

What does not map is the fidelity report, as `import-proto` keeps one: a
`modifiedWriteValues` of toggle or modify, a `readAction` of modify, an
enumerated value with don't-care bits, overlapping fields. Each is named
with where it was, and the command refuses to write the schema unless the
caller accepts the loss. Bits no field claims become `reserved ... [preserve]`,
which is what a datasheet asks of them.

The XML is read with the standard library's parser, which resolves no
external entity, and Debian's expat refuses entity expansion attacks.
"""

from __future__ import annotations

import re
import xml.etree.ElementTree as ElementTree
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

if TYPE_CHECKING:
	from situc import ast
	from situc.layout import Placement
	from situc.resolve import ResolvedSchema, ResolvedStruct

__all__ = ["Device", "export", "read", "translate", "report"]


@dataclass
class Field:
	name: str
	low: int
	width: int
	mode: str
	on_read: str | None = None
	description: str = ""
	#: (name, value) pairs, when the field's values are enumerated.
	values: list[tuple[str, int]] = field(default_factory=list)
	#: As the SVD spells it, for the report.
	written: str = ""


@dataclass
class Register:
	name: str
	address: int
	size: int
	description: str
	fields: list[Field]
	#: After reset, where the SVD says for every bit (26.1268).
	reset: int | None = None


@dataclass
class Peripheral:
	name: str
	description: str
	registers: list[Register]


@dataclass
class Device:
	name: str
	little: bool
	peripherals: list[Peripheral]
	#: What the schema cannot say, each with where it was.
	lossy: list[str] = field(default_factory=list)


#: Words the importer must not use as a name as they are. The compiler
#: reading the schema back is the real test; this is what it met.
_TAKEN = frozenset({
	"namespace", "register", "register_block", "target", "endian",
	"bit_order", "encoding", "whitespace", "strictness", "import", "const",
	"enum", "tokens", "struct", "endian_marker", "varint_type", "codec",
	"impl", "require", "assert", "invariant", "when", "relation", "replay",
	"reassemble", "identify", "policy", "registry", "sequence",
	"width", "access_width", "volatile", "no_rmw", "reserved", "padding",
	"bit", "bool", "bytes", "default", "error", "pass", "max", "until",
	"while", "if", "else", "match", "case", "true", "false", "self", "at",
	"in", "and", "or", "not", "let", "must", "by", "covers", "size",
	"count", "len", "end", "type", "string", "lock", "unlock", "read",
	"write", "poll", "decimal", "hex", "octal",
})

_ACCESS = {
	"read-only": "ro", "write-only": "wo", "read-write": "rw",
	"writeOnce": "wo_once", "read-writeOnce": "rw",
}

_WRITE_MODES = {
	"oneToClear": "w1c", "oneToSet": "w1s",
	"zeroToClear": "w0c", "zeroToSet": "w0s",
}


def _backend_keywords() -> frozenset[str]:
	"""Names a backend cannot spell: the compiler refuses an enumerator
	named after a C++ keyword (decision 0025), and the generated C, Rust
	and Python each keep their own."""
	from situc.codegen.c.names import KEYWORDS as C_WORDS
	from situc.codegen.rust.emit import KEYWORDS as RUST_WORDS
	from situc.wellformed import CPP_KEYWORDS
	import keyword
	return (C_WORDS | RUST_WORDS | CPP_KEYWORDS
	        | frozenset(keyword.kwlist) | frozenset(keyword.softkwlist))


def _name(text: str) -> str:
	"""An SVD name as a situ identifier: lower case, `_` for anything else,
	and a trailing `_` on a word the language keeps."""
	name = re.sub(r"[^a-z0-9_]", "_", text.strip().lower())
	if not name or name[0].isdigit():
		name = "_" + name
	if (name in _TAKEN or name in _backend_keywords()
	    or re.fullmatch(r"[ui][0-9]+|f(16|32|64)", name)):
		name += "_"
	return name


def _number(text: str | None) -> int | None:
	"""An SVD scaledNonNegativeInteger: decimal, 0x, or # binary."""
	if text is None:
		return None
	text = text.strip().lower()
	if text.startswith("#"):
		return int(text[1:], 2)
	if text.startswith("0b"):
		return int(text[2:], 2)
	scale = {"k": 1 << 10, "m": 1 << 20, "g": 1 << 30}.get(text[-1:], 1)
	if scale != 1:
		text = text[:-1]
	# Digits with no prefix are decimal, leading zeros and all: ST writes
	# `<resetValue>00000010</resetValue>`, which `int(text, 0)` refuses.
	if text.startswith("0x"):
		return int(text[2:], 16) * scale
	return int(text, 10) * scale


def _text(node: ElementTree.Element, tag: str) -> str | None:
	child = node.find(tag)
	return None if child is None or child.text is None else child.text


def _description(node: ElementTree.Element) -> str:
	text = _text(node, "description") or ""
	text = " ".join(text.split())
	return text.encode("ascii", "replace").decode("ascii").replace("*/", "* /")


def _expand(node: ElementTree.Element, name: str) -> list[tuple[str, int]]:
	"""A `dim` element's instances: each name and its offset from the first."""
	dim = _number(_text(node, "dim"))
	if dim is None:
		return [(name, 0)]
	step  = _number(_text(node, "dimIncrement")) or 0
	index = _text(node, "dimIndex")
	if index is None:
		labels = [str(number) for number in range(dim)]
	elif re.fullmatch(r"\s*\d+\s*-\s*\d+\s*", index):
		first, last = (int(one) for one in index.split("-"))
		labels = [str(number) for number in range(first, last + 1)]
	else:
		labels = [one.strip() for one in index.split(",")]
	name = name.replace("[%s]", "%s")
	return [(name.replace("%s", label), number * step)
	        for number, label in enumerate(labels[:dim])]


def _bits(node: ElementTree.Element) -> tuple[int, int] | None:
	"""A field's lowest bit and width, in any of SVD's three spellings."""
	offset = _number(_text(node, "bitOffset"))
	if offset is not None:
		return offset, _number(_text(node, "bitWidth")) or 1
	low = _number(_text(node, "lsb"))
	if low is not None:
		return low, (_number(_text(node, "msb")) or low) - low + 1
	span = _text(node, "bitRange")
	held = span and re.fullmatch(r"\s*\[(\d+):(\d+)\]\s*", span)
	if held:
		return int(held.group(2)), int(held.group(1)) - int(held.group(2)) + 1
	return None


def _field(node: ElementTree.Element, where: str, access: str,
		lossy: list[str]) -> Field | None:
	name = _text(node, "name") or "field"
	bits = _bits(node)
	if bits is None:
		lossy.append(f"{where}.{name}: no bit position")
		return None
	low, width = bits
	written = _text(node, "access") or access
	mode = _ACCESS.get(written.strip(), "rw")
	if written.strip() == "read-writeOnce":
		lossy.append(f"{where}.{name}: read-writeOnce is imported as rw")
	modified = (_text(node, "modifiedWriteValues") or "").strip()
	if modified in _WRITE_MODES:
		mode = _WRITE_MODES[modified]
	elif modified and modified != "modify":
		lossy.append(f"{where}.{name}: modifiedWriteValues {modified} has no "
		             "access mode; imported as written")
	on_read = None
	action = (_text(node, "readAction") or "").strip()
	if action in ("clear", "set"):
		if mode == "ro":
			mode, on_read = ("rc" if action == "clear" else "rs"), None
		else:
			on_read = action
	elif action:
		lossy.append(f"{where}.{name}: readAction {action} is not described")
	held = Field(_name(name), low, width, mode, on_read, _description(node))
	for group in node.findall("enumeratedValues"):
		if group.get("derivedFrom") is not None:
			lossy.append(f"{where}.{name}: derived enumerated values are not "
			             "followed")
			break
		seen: set[str] = set()
		values: list[tuple[str, int]] = []
		for value in group.findall("enumeratedValue"):
			label = _text(value, "name")
			text  = _text(value, "value")
			if label is None or text is None:
				continue		# isDefault: says nothing a value names
			if "x" in text.lower().lstrip("0").lstrip("x#"):
				lossy.append(f"{where}.{name}.{label}: a value with "
				             "don't-care bits is left out")
				continue
			number = _number(text)
			label  = _name(label)
			if number is None or number >= (1 << width) or label in seen \
					or any(number == held_at for _, held_at in values):
				lossy.append(f"{where}.{name}.{label}: left out of the enum")
				continue
			seen.add(label)
			values.append((label, number))
		if values and not held.values:
			held.values = values
	return held


def _registers(node: ElementTree.Element, base: int, prefix: str,
		defaults: dict[str, str | None], where: str,
		lossy: list[str]) -> list[Register]:
	found: list[Register] = []
	inner  = {key: _text(node, key) or defaults[key]
	          for key in ("size", "access", "resetValue", "resetMask")}
	for child in node:
		if child.tag == "cluster":
			name   = _text(child, "name") or "cluster"
			offset = _number(_text(child, "addressOffset")) or 0
			for label, step in _expand(child, name):
				found.extend(_registers(child, base + offset + step,
				                        prefix + _name(label) + "_", inner,
				                        f"{where}.{label}", lossy))
		elif child.tag == "register":
			found.extend(_register(child, base, prefix, inner, where, lossy))
	return found


def _register(node: ElementTree.Element, base: int, prefix: str,
		defaults: dict[str, str | None], where: str,
		lossy: list[str]) -> list[Register]:
	name   = _text(node, "name") or "register"
	offset = _number(_text(node, "addressOffset")) or 0
	size   = _number(_text(node, "size") or defaults["size"]) or 32
	access = (_text(node, "access") or defaults["access"] or "read-write")
	place  = f"{where}.{name}"
	reset  = _number(_text(node, "resetValue") or defaults["resetValue"])
	mask   = _number(_text(node, "resetMask") or defaults["resetMask"])
	whole  = (1 << size) - 1 if size in (8, 16, 32, 64) else 0
	if reset is not None and mask is not None and mask & whole != whole:
		lossy.append(f"{place}: bits outside resetMask {mask:#x} have no "
		             "reset value; none is imported")
		reset = None
	if reset is not None and reset > whole:
		lossy.append(f"{place}: resetValue {reset:#x} is wider than the "
		             "register; none is imported")
		reset = None
	if size not in (8, 16, 32, 64):
		lossy.append(f"{place}: a {size}-bit register is left out")
		return []
	fields: list[Field] = []
	holder = node.find("fields")
	for child in [] if holder is None else holder.findall("field"):
		for label, step in _expand(child, _text(child, "name") or "field"):
			got = _field(child, place, access, lossy)
			if got is not None:
				got.name, got.written = _name(label), label
				got.low += step
				fields.append(got)
	fields.sort(key=lambda one: one.low)
	kept: list[Field] = []
	for one in fields:
		if kept and one.low < kept[-1].low + kept[-1].width:
			lossy.append(f"{place}.{one.written}: overlaps "
			             f"{kept[-1].written} and is left out")
			continue
		if one.low + one.width > size:
			lossy.append(f"{place}.{one.written}: past the register's "
			             f"{size} bits and is left out")
			continue
		kept.append(one)
	if not kept:
		kept = [Field("value", 0, size, _ACCESS.get(access.strip(), "rw"))]
	description = _description(node)
	return [Register(prefix + _name(label), base + offset + step, size,
	                 description, kept, reset)
	        for label, step in _expand(node, name)]


def read(text: str) -> Device:
	"""The device an SVD file describes."""
	root  = ElementTree.fromstring(text)
	lossy: list[str] = []
	endian = (_text(root, "cpu/endian") or "little").strip()
	if endian not in ("little", "big"):
		lossy.append(f"cpu: {endian} byte order is imported as little")
	defaults = {key: _text(root, key)
	            for key in ("size", "access", "resetValue", "resetMask")}
	nodes = {(_text(one, "name") or ""): one
	         for one in root.findall("peripherals/peripheral")}
	peripherals: list[Peripheral] = []
	taken: set[str] = set()
	for name, node in nodes.items():
		base   = _number(_text(node, "baseAddress")) or 0
		source = node
		parent = node.get("derivedFrom")
		if node.find("registers") is None and parent is not None:
			source = nodes.get(parent, node)
		inherited = {key: _text(node, key) or _text(source, key)
		             or defaults[key]
		             for key in ("size", "access", "resetValue", "resetMask")}
		holder = source.find("registers")
		registers = ([] if holder is None else
		             _registers(holder, base, "", inherited, name, lossy))
		seen: set[str] = set()
		unique = []
		for register in registers:
			if register.name in seen:
				lossy.append(f"{name}.{register.name}: a second register of "
				             "that name is left out")
				continue
			seen.add(register.name)
			unique.append(register)
		label = _name(name)
		if label in taken or not unique:
			continue
		taken.add(label)
		peripherals.append(Peripheral(label, _description(node), unique))
	return Device(_text(root, "name") or "device", endian != "big",
	              peripherals, lossy)


def _comment(text: str, indent: str) -> list[str]:
	if not text:
		return []
	lines, line = [], ""
	for word in text.split():
		if len(line) + len(word) > 72 - len(indent) and line:
			lines.append(f"{indent}// {line}")
			line = ""
		line = f"{line} {word}" if line else word
	return lines + [f"{indent}// {line}"]


def _enum_name(register: Register, held: Field) -> str:
	"""`<register>_<field>_values`: the field's own name is already an
	accessor's, and an escaped keyword's `_` would put two together."""
	return f"{register.name.rstrip('_')}_{held.name.rstrip('_')}_values"


def _type(width: int) -> str:
	return "bit" if width == 1 else f"u{width}"


def translate(device: Device, source: str) -> str:
	"""The schema, as text."""
	lines = [f"// Imported from {source} by `situc import-svd` (CMSIS-SVD),",
	         f"// device {device.name}. Every register is at its absolute "
	         "address.",
	         "",
	         "target mmio;",
	         f"endian {'little' if device.little else 'big'};",
	         "bit_order lsb_first;", ""]
	for peripheral in device.peripherals:
		lines.extend(_comment(peripheral.description, ""))
		lines.append(f"namespace {peripheral.name} {{")
		for register in peripheral.registers:
			lines.append("")
			for held in register.fields:
				if held.values:
					lines.append(f"\tenum {_enum_name(register, held)} : "
					             f"{_type(held.width).replace('bit', 'u1')} {{")
					lines.extend(f"\t\t{label} = {value:#x},"
					             for label, value in held.values)
					lines.append("\t}")
			lines.extend(_comment(register.description, "\t"))
			lines.append(f"\tregister {register.name} @ "
			             f"{register.address:#010x} {{")
			lines.append(f"\t\twidth        = {register.size};")
			lines.append(f"\t\taccess_width = {register.size};")
			if register.reset is not None:
				lines.append(f"\t\treset        = "
				             f"{register.reset:#0{register.size // 4 + 2}x};")
			at = 0
			for held in register.fields:
				if held.low > at:
					lines.append(f"\t\treserved u{held.low - at} [preserve];")
				kind = (_enum_name(register, held) if held.values
				        else _type(held.width))
				attrs = held.mode + (f", on_read = {held.on_read}"
				                     if held.on_read else "")
				lines.append(f"\t\t{kind} {held.name} [{attrs}];")
				at = held.low + held.width
			if at < register.size:
				lines.append(f"\t\treserved u{register.size - at} [preserve];")
			lines.append("\t}")
		lines.extend(["}", ""])
	return "\n".join(lines)


def report(device: Device, path: str) -> str:
	"""What the schema could not say, one line each."""
	return "\n".join([f"{path}: {len(device.lossy)} thing(s) the schema "
	                  "cannot say:"] + [f"  {one}" for one in device.lossy])


# ---------------------------------------------------------------------------
# The other direction: a schema's registers as an SVD file (26.1269)
# ---------------------------------------------------------------------------

#: situ's access mode as SVD spells it: `access`, and what a write or a
#: read does besides.
_TO_SVD: dict[str, tuple[str, str | None, str | None]] = {
	"rw": ("read-write", None, None), "ro": ("read-only", None, None),
	"wo": ("write-only", None, None), "wo_once": ("writeOnce", None, None),
	"w1c": ("read-write", "oneToClear", None),
	"w1s": ("read-write", "oneToSet", None),
	"w0c": ("read-write", "zeroToClear", None),
	"w0s": ("read-write", "zeroToSet", None),
	"rc": ("read-only", None, "clear"), "rs": ("read-only", None, "set"),
}


def export(schema: "ast.Schema", resolved: "ResolvedSchema",
		name: str) -> tuple[str, list[str]]:
	"""The schema's registers as a CMSIS-SVD device, and what it left out.

	A `namespace` is a peripheral, as `import-svd` makes one, based at its
	lowest register; registers outside any namespace are one peripheral
	named after the schema. A register with no address has no place in a
	memory map and is left out, as are a field side effect SVD has no word
	for and a `rsvd` field; each is in the list returned."""
	from situc import ast as situ_ast

	left: list[str] = []
	enums = {decl.name: decl for decl in schema.enums()}
	little = not any(isinstance(decl, situ_ast.EndianDirective)
	                 and decl.endian is situ_ast.Endian.BIG
	                 for decl in schema.decls)
	groups: dict[str, list[tuple[str, int, "ast.RegisterInfo",
	                             "ResolvedStruct"]]] = {}
	for full, struct in resolved.structs.items():
		info = struct.layout.register
		if info is None:
			continue
		if info.address is None:
			left.append(f"{full}: no address, so no place in a memory map")
			continue
		group, _, short = full.rpartition("::")
		groups.setdefault(group or name, []).append(
			(short, info.address, info, struct))

	device = ElementTree.Element("device", schemaVersion="1.3")
	_sub(device, "name", name)
	_sub(device, "version", "1.0")
	_sub(device, "description", f"{name}, from situc gen-svd")
	cpu = _sub(device, "cpu")
	_sub(cpu, "name", "other")
	_sub(cpu, "revision", "r0p0")
	_sub(cpu, "endian", "little" if little else "big")
	_sub(cpu, "mpuPresent", "false")
	_sub(cpu, "fpuPresent", "false")
	_sub(cpu, "nvicPrioBits", "4")
	_sub(cpu, "vendorSystickConfig", "false")
	_sub(device, "addressUnitBits", "8")
	_sub(device, "width", "32")
	peripherals = _sub(device, "peripherals")
	for group, members in groups.items():
		base = min(address for _, address, _, _ in members)
		peripheral = _sub(peripherals, "peripheral")
		_sub(peripheral, "name", group)
		_sub(peripheral, "baseAddress", f"{base:#010x}")
		top = max(address + info.width // 8
		          for _, address, info, _ in members)
		block = _sub(peripheral, "addressBlock")
		_sub(block, "offset", "0x0")
		_sub(block, "size", f"{top - base:#x}")
		_sub(block, "usage", "registers")
		registers = _sub(peripheral, "registers")
		# In the schema's order, which is the file's: ST lists BKP's data
		# registers out of address order, and sorting broke the round trip.
		for short, address, info, struct in members:
			register = _sub(registers, "register")
			_sub(register, "name", short)
			_sub(register, "description", short)
			_sub(register, "addressOffset",
			     f"{address - base:#x}")
			_sub(register, "size", str(info.width))
			if info.reset is not None:
				_sub(register, "resetValue",
				     f"{info.reset:#0{info.width // 4 + 2}x}")
				_sub(register, "resetMask",
				     f"{(1 << info.width) - 1:#0{info.width // 4 + 2}x}")
			fields = _sub(register, "fields")
			where = f"{group}.{short}"
			left.extend(_register_left(where, info, struct))
			for entry in struct.entries:
				_export_field(fields, entry.placement, enums, where, left)
	ElementTree.indent(device, space="  ")
	text = ElementTree.tostring(device, encoding="unicode")
	return '<?xml version="1.0" encoding="utf-8"?>\n' + text + "\n", left


def _register_left(where: str, info: "ast.RegisterInfo",
		struct: "ResolvedStruct") -> list[str]:
	"""What a register says that its SVD `<register>` cannot (26.1462).

	`volatile` is not among them: it is implicit under `target mmio`, and
	an SVD register is a device's. `no_rmw`, a bus access narrower than the
	register, and reserved bits held at a policy were dropped without a
	word, so a register imported back lost them and nothing said so."""
	from situc.codegen.register_action import reserved_masks

	left: list[str] = []
	if info.no_rmw:
		left.append(f"{where}: `no_rmw` has no SVD word, so a reader may "
		            f"read-modify-write it")
	if info.access_width != info.width:
		left.append(f"{where}: a {info.width}-bit register accessed "
		            f"{info.access_width} bits at a time; SVD's `size` says "
		            f"only the first")
	held, ones = reserved_masks(struct)
	if held:
		left.append(f"{where}: reserved bits {held:#x} held at "
		            f"{ones:#x}; SVD's gaps hold no value")
	return left


def _sub(parent: ElementTree.Element, tag: str,
		text: str | None = None) -> ElementTree.Element:
	child = ElementTree.SubElement(parent, tag)
	if text is not None:
		child.text = text
	return child


def _export_field(fields: ElementTree.Element, placement: "Placement",
		enums: dict[str, "ast.EnumDecl"], where: str,
		left: list[str]) -> None:
	from situc import ast as situ_ast
	from situc.parser import evaluate_literal

	name = placement.name
	mode = placement.access_mode
	if mode is None or name.startswith("<"):
		return				# reserved: SVD's gaps say the same
	if mode is situ_ast.AccessMode.RSVD:
		left.append(f"{where}.{name}: `rsvd` has no SVD access")
		return
	if placement.offset_bits is None or placement.size_bits is None:
		return
	access, written, read = _TO_SVD[mode.value]
	effect = placement.on_read
	if effect is situ_ast.SideEffect.CLEAR:
		read = "clear"
	elif effect is situ_ast.SideEffect.SET:
		read = "set"
	elif effect is situ_ast.SideEffect.POP:
		# SVD's "modified in some way after a read": true of a FIFO's pop,
		# though less than situ says.
		read = "modify"
	elif effect is not situ_ast.SideEffect.NONE:
		left.append(f"{where}.{name}: on_read = {effect.value} has no SVD "
		            "readAction")
	if placement.on_write is not situ_ast.SideEffect.NONE:
		left.append(f"{where}.{name}: on_write = "
		            f"{placement.on_write.value} has no SVD word")
	register = placement.register
	low = placement.offset_bits
	if register is not None and placement.bit_order is situ_ast.BitOrder.MSB_FIRST:
		low = register.width - placement.offset_bits - placement.size_bits
	field = _sub(fields, "field")
	_sub(field, "name", name)
	_sub(field, "bitOffset", str(low))
	_sub(field, "bitWidth", str(placement.size_bits))
	_sub(field, "access", access)
	if written is not None:
		_sub(field, "modifiedWriteValues", written)
	if read is not None:
		_sub(field, "readAction", read)
	declared = enums.get(placement.type_name or "")
	if declared is not None:
		values = _sub(field, "enumeratedValues")
		for member in declared.members:
			number = evaluate_literal(member.value)
			if number is None:
				continue
			value = _sub(values, "enumeratedValue")
			_sub(value, "name", member.name)
			_sub(value, "value", f"{number:#x}")
