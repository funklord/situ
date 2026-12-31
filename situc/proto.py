"""Import a `.proto` file as a description of its wire format (section 19.2).

A transpiler to a description of an encoding, not an attempt to preserve
protobuf semantics. The output describes the bytes a protobuf encoder produces,
in the style of section 9.7 -- which is why the capability map it yields is so
unflattering: those are the properties of the wire format, and situ's job is to
report them rather than to soften them.

**The fidelity report is the feature.** Section 19.2 is blunt about it: an
importer that silently produces a plausible-looking schema is worse than no
importer, because the user will trust it. So every construct that cannot be
represented is listed with its location and its reason, and the run exits
non-zero unless the user says `--accept-lossy` -- which downgrades to warnings
rather than hiding them.

The whole of the `.proto` language is read, proto2, proto3 and the editions, with
the files it imports, and what has no wire-format meaning is dropped knowingly. A
file that does not read is refused where it stops: passing over what was not
understood lost fields and said nothing (26.1953).
"""

from __future__ import annotations

import itertools
import re
from collections.abc import Callable
from dataclasses import dataclass, field

# Protobuf wire types, which decide how a value's extent is found.
WIRE_VARINT   = 0
WIRE_64BIT    = 1
WIRE_LENGTH   = 2
WIRE_START    = 3	# groups: not translatable
WIRE_END      = 4
WIRE_32BIT    = 5

# Scalar type -> (wire type, the situ type that describes the value).
SCALARS: dict[str, tuple[int, str]] = {
	"int32":    (WIRE_VARINT, "pb_varint"),
	"int64":    (WIRE_VARINT, "pb_varint"),
	"uint32":   (WIRE_VARINT, "pb_varint"),
	"uint64":   (WIRE_VARINT, "pb_varint"),
	"bool":     (WIRE_VARINT, "pb_varint"),
	"sint32":   (WIRE_VARINT, "pb_zigzag"),
	"sint64":   (WIRE_VARINT, "pb_zigzag"),
	"fixed64":  (WIRE_64BIT,  "u64"),
	"sfixed64": (WIRE_64BIT,  "i64"),
	"double":   (WIRE_64BIT,  "f64"),
	"fixed32":  (WIRE_32BIT,  "u32"),
	"sfixed32": (WIRE_32BIT,  "i32"),
	"float":    (WIRE_32BIT,  "f32"),
	"string":   (WIRE_LENGTH, "u8"),
	"bytes":    (WIRE_LENGTH, "u8"),
}

#: What a wire of a fixed width carries: many in one value are a run of
#: them, which a schema says with `form`.
FIXED = frozenset(situ_type for wire, situ_type in SCALARS.values()
                  if wire in (WIRE_64BIT, WIRE_32BIT))

#: What one of them is once its varint is read: -1 is ten bytes of 64 bits
#: on the wire, and a reader takes the low 32 or 64 as the field's own type.
#: A repeated one stays the varint it is written as: a packed field's value
#: is a run of varints, where `i32[]` would be a run of four bytes.
NARROWED = {"int32": "i32", "int64": "i64", "uint32": "u32"}

#: Scalars a `repeated` field may pack: many values in one length-delimited
#: item. Everything but strings, bytes and messages, and enums with them.
PACKABLE = frozenset(name for name, (wire, _) in SCALARS.items()
                     if wire != WIRE_LENGTH)


@dataclass(frozen=True)
class Loss:
	"""One construct the translation could not represent."""

	line: int
	construct: str
	reason: str
	remedy: str = ""
	#: The file it is in, where that is not the one asked for.
	path: str = ""

	def render(self, path: str) -> str:
		lines = [f"{self.path or path}:{self.line}: {self.construct}",
		         f"    {self.reason}"]
		if self.remedy:
			lines.append(f"    remedy: {self.remedy}")
		return "\n".join(lines)


@dataclass
class Field:
	number: int
	name: str
	proto_type: str
	repeated: bool = False
	line: int = 0
	#: Many values in one item: `repeated int32` of proto3.
	packed: bool = False
	#: What an absent field reads as, where the file states it.
	default: str = ""
	#: The declaration `proto_type` names, once `resolve_types` has run: its
	#: whole name. Empty for a scalar and for a type nobody declared.
	target: str = ""


@dataclass
class Message:
	name: str
	line: int
	fields: list[Field]          = field(default_factory=list)
	oneofs: dict[str, list[int]] = field(default_factory=dict)
	#: `.package.Outer.Inner`, which is what tells two `Inner` apart.
	whole: str = ""
	#: How the schema spells it.
	spelled: str = ""
	#: What it was imported from, for the comment above it.
	origin: str = "message"
	path: str = ""


@dataclass
class Enum:
	name: str
	line: int
	values: list[tuple[str, int]] = field(default_factory=list)
	whole: str = ""
	spelled: str = ""
	path: str = ""


@dataclass
class Imported:
	"""Everything the translation needs, plus everything it had to give up."""

	syntax: str                = "proto2"
	package: str               = ""
	messages: list[Message]    = field(default_factory=list)
	enums: list[Enum]          = field(default_factory=list)
	#: Bytes this schema does not describe, or describes by a guess.
	losses: list[Loss]         = field(default_factory=list)
	#: What the file says that no byte carries: a service, a default, the
	#: zero proto3 does not send. The schema is as good without them, so
	#: they are said and refuse nothing (26.1953).
	notes: list[Loss]          = field(default_factory=list)

	@property
	def lossy(self) -> bool:
		return bool(self.losses)


# ---------------------------------------------------------------------------
# Reading the .proto
# ---------------------------------------------------------------------------


class ProtoError(Exception):
	"""A `.proto` that does not read, and where."""

	def __init__(self, path: str, line: int, message: str) -> None:
		super().__init__(f"{path}:{line}: {message}")


#: Finds an imported file: its name as the `import` spells it to its text, or
#: None where it is nowhere.
Finder = Callable[[str], "str | None"]

_TOKEN = re.compile(
	r"""(?P<space>\s+|//[^\n]*|/\*.*?\*/)
	|(?P<string>"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*')
	|(?P<number>\d[\w.]*(?:(?<=[eE])[+-]\d+)?|\.\d\w*)
	|(?P<name>\.?[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)
	|(?P<symbol>.)""", re.S | re.X)


@dataclass(frozen=True)
class _Token:
	text: str
	line: int


def _tokens(text: str) -> list[_Token]:
	"""The words of the file with their lines.

	A statement is what ends in `;` or opens a brace, wherever its lines
	break: `optional string name` over `= 1;` was read a line at a time and
	the field went missing with nothing said (26.1953).
	"""
	found: list[_Token] = []
	line = 1
	for match in _TOKEN.finditer(text):
		if match.lastgroup != "space":
			found.append(_Token(match.group(), line))
		line += match.group().count("\n")
	return found


@dataclass
class _Scope:
	"""What a declaration inherits from what it is in."""

	prefix: str
	packs: bool
	delimited: bool = False


@dataclass
class _Extension:
	target: str
	scope: str
	fields: list[Field]
	line: int
	path: str


class _Reader:
	"""One file. What it declares goes into `declared`, shared by them all."""

	def __init__(self, text: str, path: str,
			declared: dict[str, Message | Enum]) -> None:
		self.path       = path
		self.words      = _tokens(text)
		self.at         = 0
		self.declared   = declared
		self.syntax     = "proto2"
		self.package    = ""
		self.imports: list[tuple[str, int]]  = []
		self.losses: list[Loss]              = []
		self.notes: list[Loss]               = []
		self.extensions: list[_Extension]    = []

	# -- words

	@property
	def word(self) -> str:
		return self.words[self.at].text if self.at < len(self.words) else ""

	@property
	def line(self) -> int:
		if not self.words:
			return 1
		return self.words[min(self.at, len(self.words) - 1)].line

	def fail(self, wanted: str) -> ProtoError:
		return ProtoError(self.path, self.line, f"expected {wanted}, found "
		                  + (f"`{self.word}`" if self.word else "the end"))

	def take(self) -> str:
		if self.at >= len(self.words):
			raise self.fail("more")
		self.at += 1
		return self.words[self.at - 1].text

	def accept(self, word: str) -> bool:
		if self.word != word:
			return False
		self.at += 1
		return True

	def expect(self, word: str) -> None:
		if not self.accept(word):
			raise self.fail(f"`{word}`")

	def named(self, what: str) -> str:
		if not re.fullmatch(r"\.?[A-Za-z_][\w.]*", self.word):
			raise self.fail(what)
		return self.take()

	def integer(self) -> int:
		sign = -1 if self.accept("-") else 1
		try:
			word = self.take()
			return sign * (int(word, 8) if re.fullmatch(r"0[0-7]+", word)
			               else int(word, 0))
		except ValueError:
			self.at -= 1
			raise self.fail("a number") from None

	def text(self) -> str:
		"""A string, or several beside each other, which are one."""
		if self.word[:1] not in ("'", '"') or not self.word:
			raise self.fail("a string")
		said = ""
		while self.word[:1] in ("'", '"') and self.word:
			said += self.take()[1:-1]
		return said

	def rest(self) -> str:
		"""What is left of a statement, past its `;`, as one line."""
		said: list[str] = []
		depth = 0
		while depth or self.word != ";":
			word = self.take()
			depth += (word in "{[(") - (word in "}])")
			said.append(word)
		self.expect(";")
		return " ".join(said)

	# -- declarations

	def file(self) -> None:
		scope = _Scope("", False)
		while self.word:
			if self.accept(";"):
				continue
			line, word = self.line, self.take()
			if word in ("syntax", "edition"):
				self.expect("=")
				self.syntax = self.text()
				self.expect(";")
				# proto3 and every edition pack unless told otherwise.
				scope.packs = self.syntax != "proto2"
			elif word == "package":
				self.package = self.named("a package")
				scope.prefix = f".{self.package}"
				self.expect(";")
			elif word == "import":
				if self.word in ("public", "weak", "option"):
					self.take()
				self.imports.append((self.text(), line))
				self.expect(";")
			elif word == "service":
				self.service(line)
			else:
				self.declaration(word, line, scope, None)

	def declaration(self, word: str, line: int, scope: _Scope,
			message: Message | None) -> None:
		"""What may stand in a file and in a message alike."""
		if word == "option":
			self.option(self.rest(), scope, line)
		elif word == "message":
			self.message(self.named("a message's name"), line, scope)
		elif word == "enum":
			self.enum(line, scope)
		elif word == "extend":
			self.extend(line, scope)
		elif message is None:
			self.at -= 1
			raise self.fail("a declaration")
		else:
			self.in_message(word, line, scope, message)

	def option(self, said: str, scope: _Scope, line: int) -> None:
		"""The two that decide bytes: how `repeated` and messages are laid."""
		plain = said.replace(" ", "")
		if "repeated_field_encoding" in plain:
			scope.packs = "EXPANDED" not in plain
		if "message_encoding" in plain:
			scope.delimited = "DELIMITED" in plain
		if plain == "message_set_wire_format=true":
			self.losses.append(Loss(
				line, "option message_set_wire_format",
				"a message set's items are groups, wire types 3 and 4, which "
				"have no length prefix",
				"none: the format is older than protobuf's own extensions",
				self.path))

	def message(self, name: str, line: int, outer: _Scope,
			origin: str = "message") -> Message:
		whole = f"{outer.prefix}.{name}"
		made  = Message(name, line, whole = whole, path = self.path,
		                origin = origin)
		self.declared[whole] = made
		scope = _Scope(whole, outer.packs, outer.delimited)
		self.expect("{")
		while not self.accept("}"):
			if self.accept(";"):
				continue
			at, word = self.line, self.take()
			self.declaration(word, at, scope, made)
		return made

	def in_message(self, word: str, line: int, scope: _Scope,
			message: Message) -> None:
		if word == "reserved":
			self.rest()			# numbers and names nobody may use
		elif word == "extensions":
			said = self.rest().split(" [")[0]
			self.notes.append(Loss(
				line, f"extensions {said}",
				"the range is reserved for fields declared in other files, "
				"so a message may carry fields this schema does not list",
				"the tlv region keeps unknown fields; what is lost is their "
				"names and types, not their bytes", self.path))
		elif word == "oneof":
			name = self.named("a oneof's name")
			message.oneofs[name] = []
			self.expect("{")
			while not self.accept("}"):
				if self.accept(";"):
					continue
				at, inner = self.line, self.take()
				if inner == "option":
					self.rest()
					continue
				held = self.field(inner, at, scope)
				message.fields.append(held)
				message.oneofs[name].append(held.number)
		else:
			message.fields.append(self.field(word, line, scope))

	def field(self, word: str, line: int, scope: _Scope) -> Field:
		label = ""
		if word in ("optional", "required", "repeated") and self.word != "=":
			label, word = word, self.take()
		if word == "group":
			return self.group(label, line, scope)
		if word == "map" and self.accept("<"):
			return self.map(line, scope)
		if not re.fullmatch(r"\.?[A-Za-z_][\w.]*", word):
			self.at -= 1
			raise self.fail("a field")
		name = self.named("a field's name")
		self.expect("=")
		held = Field(self.integer(), name, word, label == "repeated", line)
		held.packed = held.repeated and scope.packs
		delimited   = scope.delimited
		if self.accept("["):
			said  = self.bracketed()
			plain = said.replace(" ", "")
			if re.search(r"(^|,)packed=true", plain):
				held.packed = held.repeated
			if re.search(r"(^|,)packed=false", plain) \
					or "repeated_field_encoding=EXPANDED" in plain:
				held.packed = False
			elif "repeated_field_encoding=PACKED" in plain:
				held.packed = held.repeated
			if "message_encoding" in plain:
				delimited = "DELIMITED" in plain
			stated = re.search(r"(?:^|, )default = (\"[^\"]*\"|[^,]+)", said)
			held.default = stated.group(1).strip() if stated else ""
		self.expect(";")
		if delimited and word not in SCALARS:
			self.no_group(line, f"field `{name}`, encoded DELIMITED")
		return held

	def bracketed(self) -> str:
		said: list[str] = []
		depth = 1
		while True:
			word = self.take()
			depth += (word in "{[(") - (word in "}])")
			if not depth:
				return " ".join(said).replace(" ,", ",")
			said.append(word)

	def no_group(self, line: int, what: str) -> None:
		self.losses.append(Loss(
			line, what,
			"groups use wire types 3 and 4, which have no length prefix: "
			"an unknown group cannot be skipped without parsing it",
			"groups are deprecated in protobuf; replace it with a nested "
			"message", self.path))

	def group(self, label: str, line: int, scope: _Scope) -> Field:
		"""Its fields are a message's; the item that holds them is not."""
		name = self.named("a group's name")
		self.expect("=")
		number = self.integer()
		if self.accept("["):
			self.bracketed()
		self.no_group(line, f"group `{name}`")
		made = self.message(name, line, scope, "group")
		return Field(number, name.lower(), made.whole, label == "repeated",
		             line)

	def map(self, line: int, scope: _Scope) -> Field:
		"""`map<K, V> m = 1` IS `repeated MEntry m = 1` of a key and a value:
		protobuf defines it so, and every encoder writes that."""
		key = self.named("a map's key type")
		self.expect(",")
		value = self.named("a map's value type")
		self.expect(">")
		name = self.named("a map's name")
		self.expect("=")
		number = self.integer()
		if self.accept("["):
			self.bracketed()
		self.expect(";")
		entry = Message(f"{_camel(name)}Entry", line, path = self.path,
		                origin = f"map<{key}, {value}> {name}")
		entry.whole  = f"{scope.prefix}.{entry.name}"
		entry.fields = [Field(1, "key", key, line = line),
		                Field(2, "value", value, line = line)]
		self.declared[entry.whole] = entry
		return Field(number, name, entry.whole, True, line)

	def enum(self, line: int, scope: _Scope) -> None:
		name = self.named("an enum's name")
		made = Enum(name, line, whole = f"{scope.prefix}.{name}",
		            path = self.path)
		self.declared[made.whole] = made
		self.expect("{")
		while not self.accept("}"):
			if self.accept(";"):
				continue
			word = self.named("a value's name")
			if word in ("option", "reserved") and self.word != "=":
				self.rest()
				continue
			self.expect("=")
			made.values.append((word, self.integer()))
			if self.accept("["):
				self.bracketed()
			self.expect(";")

	def extend(self, line: int, scope: _Scope) -> None:
		target = self.named("what is extended")
		self.expect("{")
		fields: list[Field] = []
		while not self.accept("}"):
			if self.accept(";"):
				continue
			at = self.line
			fields.append(self.field(self.take(), at, scope))
		self.extensions.append(_Extension(target, scope.prefix, fields, line,
		                                  self.path))

	def service(self, line: int) -> None:
		name = self.named("a service's name")
		said = [("service", name, line)]
		self.expect("{")
		depth = 1
		while depth:
			at, word = self.line, self.take()
			depth += (word == "{") - (word == "}")
			if word == "rpc" and depth == 1:
				said.append(("rpc", self.named("a method's name"), at))
		for what, name, at in said:
			self.notes.append(Loss(
				at, f"{what} `{name}`",
				"services and RPC definitions describe behaviour, not bytes, "
				"and are out of scope entirely",
				"none needed; the messages it carries are imported",
				self.path))


def _camel(name: str) -> str:
	"""`by_name` -> `ByName`, as protoc names a map's entry."""
	return "".join(part[:1].upper() + part[1:] for part in name.split("_"))


def _nowhere(_name: str) -> str | None:
	return None


def read(text: str, path: str = "", find: Finder = _nowhere) -> Imported:
	"""Parse a `.proto` and every file it imports that `find` has.

	What is kept is what the file's own messages hold: a type of another
	file is translated where one of them reaches it, and `descriptor.proto`
	is not dragged in by an annotation.
	"""
	declared: dict[str, Message | Enum] = {}
	first   = _Reader(text, path, declared)
	first.file()
	result  = Imported(first.syntax, first.package,
	                   losses = list(first.losses), notes = list(first.notes))
	readers = [first]
	seen: set[str] = set()
	waiting = [(name, line, "") for name, line in first.imports]
	while waiting:
		name, line, by = waiting.pop(0)
		if name in seen:
			continue
		seen.add(name)
		found = find(name)
		if found is None:
			result.losses.append(Loss(
				line, f'import "{name}"',
				"the file was not found, so the types it defines "
				"are not resolved, and a field using one is described by a "
				"guess rather than by its declaration",
				"name the directory it is in with `-I`", by))
			continue
		reader = _Reader(found, name, declared)
		reader.file()
		readers.append(reader)
		waiting += [(more, at, name) for more, at in reader.imports]

	own = [held for held in declared.values() if held.path == path]
	_extend(result, readers, declared, own)
	_reach(result, declared, own)
	# What another file cannot say matters where its message is here.
	here = {held.path for held in result.messages}
	for reader in readers[1:]:
		if reader.path in here:
			result.losses += reader.losses

	if first.syntax != "proto2":
		result.notes.append(Loss(
			1, f'syntax = "{first.syntax}"'
			if first.syntax.startswith("proto") else
			f'edition = "{first.syntax}"',
			"proto3 cannot distinguish an absent scalar from one set to zero, "
			"and that is a semantic property with no expression in a layout: "
			"both encode as no bytes at all",
			"the wire format still imports; what does not survive is the "
			"distinction, so treat every scalar as present-with-a-default"))
	_spell(result, first.package)
	return result


def _resolved(name: str, scope: str,
		declared: dict[str, Message | Enum]) -> str:
	"""The whole name `name` means in `scope`, looked for from the inside
	out as protoc does, or nothing."""
	if name.startswith("."):
		return name if name in declared else ""
	while True:
		if f"{scope}.{name}" in declared:
			return f"{scope}.{name}"
		if not scope:
			return ""
		scope = scope.rpartition(".")[0]


def _extend(result: Imported, readers: list[_Reader],
		declared: dict[str, Message | Enum],
		own: list[Message | Enum]) -> None:
	"""Put the fields `extend` adds into the message they are added to."""
	for reader in readers:
		for one in reader.extensions:
			target = declared.get(_resolved(one.target, one.scope, declared))
			if isinstance(target, Message):
				taken = {held.number for held in target.fields}
				for held in one.fields:
					held.target = _resolved(held.proto_type, one.scope,
					                        declared)
					if held.number not in taken:
						target.fields.append(held)
				continue
			if reader is not readers[0]:
				continue		# nothing here holds what it extends
			result.losses.append(Loss(
				one.line, f"extend `{one.target}`",
				"the fields it adds appear on the wire in the extended "
				"message, which no file here declares",
				"name the directory that declares it with `-I`"))


def _reach(result: Imported, declared: dict[str, Message | Enum],
		own: list[Message | Enum]) -> None:
	"""The file's own declarations and what their fields name, in turn."""
	waiting = list(own)
	kept: set[str] = {held.whole for held in own}
	while waiting:
		one = waiting.pop(0)
		if isinstance(one, Enum):
			result.enums.append(one)
			continue
		result.messages.append(one)
		for held in one.fields:
			if held.proto_type in SCALARS:
				held.packed = held.packed and held.proto_type in PACKABLE
				continue
			held.target = held.target or _resolved(held.proto_type, one.whole,
			                                       declared)
			target = declared.get(held.target)
			held.packed = held.packed and isinstance(target, Enum)
			if target is None:
				result.losses.append(Loss(
					held.line,
					f"field `{held.name}` of type `{held.proto_type}`",
					"the type is declared in no file read, so its wire type is "
					"a guess: it is described as a length-delimited message, "
					"and an enum or a fixed-width type is neither",
					"name the directory that declares it with `-I`, or check "
					"the guess against the file that does declare it",
					one.path if own and one.path != own[0].path else ""))
			elif target.whole not in kept:
				kept.add(target.whole)
				waiting.append(target)


def _spell(result: Imported, package: str) -> None:
	"""A name of its own for every struct and enum of the schema.

	A nested type is spelled with what it is in, `outer_inner`, always: with
	the short name wherever that was free, a second `Inner` added elsewhere
	would rename the first. Two files' types of one name are told apart by
	their package.
	"""
	from situc.types import lookup
	taken = {"pb_varint", "pb_zigzag"}
	# Rust's name of a type drops an underscore, so two names apart by one
	# alone are one name there: Chromium's `BiddingLogicUrl` and
	# `BiddingLogicURL` (26.1962).
	merged = {_camel(one) for one in taken}
	every: list[Message | Enum] = [*result.enums, *result.messages]
	for held in every:
		inner = held.whole[1:]
		if package and inner.startswith(f"{package}."):
			inner = inner[len(package) + 1:]
		parts = inner.split(".")
		# The packages are lower case by custom and the types are not, which
		# is no rule; what is known is this file's own package.
		short = "_".join(_snake(part) for part in parts
		                 if part[:1].isupper()) or _snake(parts[-1])
		name  = short
		if name in taken:
			name = "_".join(_snake(part) for part in parts)
		if name in taken or _camel(name) in merged:
			name = next(one for count in itertools.count(2)
			            if (one := f"{name}_{count}") not in taken
			            and _camel(one) not in merged)
		if lookup(name) is not None:
			name += "_"
		held.spelled = name
		taken.add(name)
		merged.add(_camel(name))


# ---------------------------------------------------------------------------
# Translating to situ
# ---------------------------------------------------------------------------


PREAMBLE = """// Generated by `situc import-proto` from {source}.
//
// This describes the protobuf *wire format* for those messages, in the style of
// project.md section 9.7. It is a description of an encoding rather than a
// translation of protobuf's semantics, and the capability map it produces is
// unflattering on purpose: those are the properties of the format.
//
// Read the map before trusting the schema. `situc explain` will enumerate every
// reason this format is not canonical, each with a source location here.

target buffer;
endian little;

// No `minimal`: the protobuf wire format accepts non-minimal varint encodings,
// so a value has more than one legal encoding.
varint_type pb_varint {{
	encoding = leb128;
	max_bits = 64;
}}
"""

ZIGZAG = """
varint_type pb_zigzag {
	encoding = leb128;
	transform = zigzag;
	max_bits = 64;
}
"""


def translate(imported: Imported, source: str) -> str:
	"""Render the imported messages as a situ schema.

	Every message becomes a struct holding one `tlv` region, because that is
	what a protobuf message is on the wire: a run of self-describing items with
	no positional structure at all. The `known` map is what recovers the field
	names, and it is the only part of a protobuf encoding that a schema can
	pin down.
	"""
	lines = [PREAMBLE.format(source=source)]

	if _needs_zigzag(imported):
		lines.append(ZIGZAG.rstrip())

	for enum in imported.enums:
		lines.append(_enum(enum))

	for message in imported.messages:
		lines.append(_message(message, imported))

	lines.append(_requirements(imported))
	return "\n".join(lines).rstrip() + "\n"


def _needs_zigzag(imported: Imported) -> bool:
	return any(SCALARS.get(held.proto_type, (0, ""))[1] == "pb_zigzag"
	           for message in imported.messages for held in message.fields)


def _enum(enum: Enum) -> str:
	"""`default = pass`, which is protobuf's semantics and a cost worth naming.

	An unknown enum value is accepted and preserved, so the encoding admits
	values the schema does not name -- which is one of the reasons a protobuf
	message is not canonical.
	"""
	lines = [
		f"// Imported from `enum {enum.name}`. `default = pass` is protobuf's",
		"// semantics: an unknown value is accepted and preserved, which makes",
		"// the enclosing struct NonCanonical. That is a property of protobuf,",
		"// not of this translation.",
		"//",
		"// Backed by `i32` because that is what a protobuf enum value is; on",
		"// the wire it is varint-encoded, which is what the `known` entry says.",
		f"enum {enum.spelled} : i32 {{",
	]
	from situc.wellformed import CPP_KEYWORDS
	named: dict[int, str] = {}
	for name, value in enum.values:
		if value in named:
			lines.append(f"\t// {name} = {value}, an alias of {named[value]}")
			continue
		named[value] = name
		# Neither `default` nor what C++ has taken can name one.
		lines.append(f"\t{name + '_' if name in CPP_KEYWORDS else name}"
		             f" = {value},")
	lines.append("\tdefault = pass,")
	lines.append("}")
	return "\n".join(lines) + "\n"


def _known_name(name: str) -> str:
	"""`name`, or with a `_` where the struct's view has that name already.

	Rust and Python make a `known` name a method beside what is generated for
	the region (26.911), and a message may well have a field `fields`:
	protobuf's own `type.proto` does. The name is not on the wire.
	"""
	from situc.codegen.cpp.names import PREFIXES, SUFFIXES
	from situc.wellformed import VIEW_SURFACE
	taken = ({REGION} | VIEW_SURFACE | {f"{REGION}_{one}" for one in SUFFIXES}
	         | {f"{one}_{REGION}" for one in PREFIXES})
	while name in taken or name.startswith(f"{REGION}_write_"):
		name = f"{name}_" if name in taken else f"_{name}"
	return name


#: The one member of every struct, the region its items are in.
REGION = "fields"


def _message(message: Message, imported: Imported) -> str:
	"""One struct holding one `tlv` region.

	There is nothing positional to describe: a protobuf message is a run of
	self-describing items in any order, so the struct has exactly one member
	and every field name is recovered through the `known` map.
	"""
	known: list[str] = []
	notes: list[str] = []

	for held in sorted(message.fields, key=lambda f: f.number):
		wire, situ_type = _wire_and_type(held, imported)
		many = "[]" if held.repeated else ""
		if held.repeated and situ_type in FIXED:
			many += ", form = run"
		said = [note for note in (
			"packed" if held.packed else "",
			f"each a `{_enum_named(held, imported)}`"
			if held.repeated and _enum_named(held, imported) else "",
			f"default {held.default}".encode("ascii", "backslashreplace")
			.decode("ascii") if held.default else "") if note]
		known.append(f"\t\t\t{held.number} : {{ name = "
		             f"{_known_name(held.name)}, "
		             f"wire = {wire}, type = {situ_type}{many} }},"
		             + (f"\t// {', '.join(said)}" if said else ""))

	if any(held.packed for held in message.fields):
		notes.append(
			"// A packed field is many values in one item, one after another. A\n"
			"// reader has to take them one to an item as well, each with the\n"
			"// wire type of its own, whichever way the file declares it.")
	for name, numbers in message.oneofs.items():
		listed = ", ".join(str(number) for number in sorted(numbers))
		notes.append(
			f"// `oneof {name}` covered fields {listed}. At most one of them is\n"
			"// set, which is a semantic constraint the layout cannot enforce:\n"
			"// on the wire they are ordinary fields, and an encoder that set\n"
			"// two would produce bytes this schema accepts.")

	bound = ""
	if message.whole in _nested_in(message, imported):
		bound = f" [limit = {NESTING}]"
		notes.append(
			"// A message of this type can be inside another of it, as deep as\n"
			f"// the bytes say. `[limit = {NESTING}]` is where protobuf's own\n"
			"// readers stop unless told otherwise, and not a rule of the format.")

	origin = message.origin if message.origin.startswith("map<") \
		else f"{message.origin} {message.name}"
	lines = [
		f"// Imported from `{origin}`.",
		"//",
		"// One `tlv` region and nothing else, because that is what the message",
		"// is on the wire: a run of self-describing items in any order, with no",
		"// positional structure to describe.",
	]
	lines.extend(notes)
	lines.extend([
		f"struct {message.spelled}{bound} {{",
		f"\ttlv {REGION} (",
		"\t\ttag_type       = pb_varint,",
		"\t\ttag_decode     = { field = tag >> 3, wire = tag & 0x7 },",
		"\t\ttag_identity   = field,         // what a `known` key is (0023)",
		"\t\tvalue_size     = switch (wire) {",
		"\t\t\tcase 0: self_delimiting,",
		"\t\t\tcase 1: 8,",
		"\t\t\tcase 2: prefixed(pb_varint),",
		"\t\t\tcase 5: 4,",
		"\t\t\tdefault: error,             // groups (3, 4) unsupported",
		"\t\t},",
	])

	if any(held.repeated for held in message.fields):
		lines.append("\t\tduplicate_tags = allowed,       // `repeated` fields")
	else:
		lines.append("\t\tduplicate_tags = allowed,       // protobuf accepts a")
		lines.append("\t\t                                // repeat of any field")

	if known:
		lines.append("\t\tknown = {")
		lines.extend(known)
		lines.append("\t\t},")

	lines.extend([
		"\t\tunknown = preserve              // protobuf semantics",
		"\t);",
		"}",
	])
	return "\n".join(lines) + "\n"


#: How many messages deep protobuf's own readers go, unless set otherwise.
NESTING = 100


def _nested_in(message: Message, imported: Imported) -> set[str]:
	"""The whole names of what `message` can have inside it, at any depth."""
	fields = {one.whole: one.fields for one in imported.messages}
	found: set[str] = set()
	todo = [message.whole]
	while todo:
		for held in fields.get(todo.pop(), []):
			if held.target in fields and held.target not in found:
				found.add(held.target)
				todo.append(held.target)
	return found


def _enum_named(held: Field, imported: Imported) -> str | None:
	"""The enum a field is of, as the schema spells it."""
	return next((one.spelled for one in imported.enums
	             if one.whole == held.target), None) if held.target else None


def _wire_and_type(held: Field, imported: Imported) -> tuple[int, str]:
	"""The wire type an encoder of this file writes, and the value's type."""
	wire, situ_type = SCALARS.get(held.proto_type, (WIRE_LENGTH, "u8"))
	if not held.repeated:
		situ_type = NARROWED.get(held.proto_type, situ_type)
	if held.target:
		every: list[Message | Enum] = [*imported.enums, *imported.messages]
		target = next(one for one in every if one.whole == held.target)
		situ_type = target.spelled
		if isinstance(target, Enum):
			wire = WIRE_VARINT
			# Each a varint, where `type = color[]` in a value of any
			# length would be a run of the enum's own four bytes.
			if held.repeated:
				situ_type = "pb_varint"
	return (WIRE_LENGTH if held.packed else wire), situ_type


def _requirements(imported: Imported) -> str:
	"""What the schema asserts, and what it can actually require.

	The assertions fail, and are assertions for that reason: each one is a true
	statement about protobuf that the schema exists to record rather than a
	budget the format could meet.
	"""
	if not imported.messages:
		return ""

	first = imported.messages[0].spelled
	return "\n".join([
		"// Every one of these fails, and that is the point: each is a true",
		"// statement about the protobuf wire format, recorded rather than",
		"// wished away. `situc explain` names the cause of each.",
		f"assert canonical({first});",
		f"assert random_access({first}.fields);",
		f"assert stable_address({first}.fields);",
		"",
		"// This one holds, and is the useful half: the region starts where it",
		"// starts, and situ can say so even about a format this hostile.",
		f"require absolute_static({first}.fields);",
	]) + "\n"


def _snake(name: str) -> str:
	"""`UserProfile` -> `user_profile`, matching the tree's convention.

	Casing is not prescribed (decision 0013), but a generated schema has to
	pick one, and the one every other schema here uses is the least surprising.
	"""
	out = re.sub(r"(.)([A-Z][a-z]+)", r"\1_\2", name)
	return re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", out).lower()


def report(imported: Imported, path: str) -> str:
	"""The fidelity report, which is the feature (section 19.2).

	An importer that silently produced a plausible-looking schema would be
	worse than no importer, because the user would trust it.
	"""
	lines: list[str] = []
	if imported.losses:
		lines += [
			f"{len(imported.losses)} construct(s) in {path} have no expression "
			"in a byte layout.", ""]
		for loss in imported.losses:
			lines += [loss.render(path), ""]
	if imported.notes:
		lines += [
			f"{len(imported.notes)} thing(s) {path} says that no byte carries, "
			"so the schema does not.", ""]
		for note in imported.notes:
			lines += [note.render(path), ""]
	if imported.losses:
		lines.append("The generated schema describes everything else "
		             "faithfully. Pass --accept-lossy")
		lines.append("to take it anyway, with these as warnings.")
	return "\n".join(lines).rstrip() + "\n" if lines else ""
