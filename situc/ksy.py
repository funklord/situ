"""Kaitai Struct in: a `.ksy` description as a situ schema (26.1320).

Section 3 puts Kaitai Struct beside situ as the nearest description
language for binary formats, and read-only. Its gallery holds some two
hundred real formats, and somebody who has one of them described in
`.ksy` should not have to describe it again to get situ's writers,
checks and capability map. `import-proto` and `import-svd` already turn
the other two description languages a format arrives in into schemas;
this is the third.

The constructs map closely, because both languages describe the same
thing -- members in order, each with a width or an extent:

    seq                         the members of a struct
    types                       structs, flattened to the top level
    enums                       enums, open: `default = pass`, as
                                Kaitai keeps an unknown value
    u1..u8 s1..s8 f4 f8 [le|be] u8..u64 i8..i64 f32 f64 [endian = ...]
    b1..b64                     uN, bit-packed, padded to the byte the
                                way Kaitai aligns the next byte member
    size / size-eos             u8 x[size] / u8 x[remaining]
    valid                       [min, max, must_eq], else a `when`
                                (26.1905)
    a str asked for its .to_i   decimal u64 x[n] [padded] (26.1906)
    vlq_base128_be, _le         a `varint_type`, by the shape of the type
                                (26.1904)
    size: (- _io.pos) % n       pad_to(n), where the struct starts at a
                                multiple of n wherever used (26.1903)
    str / strz                  bytes: the encoding is a note, not a
                                width
    contents                    preamble
    repeat expr / eos / until   x[n] / x[remaining] / x[] while (!(c))
    if                          a variant with an empty arm
    switch-on                   a variant, over strings by which it is
                                (26.1969)
    x == [1, 2], x == 'ab'      each byte compared (26.1968)
    type with size              a sized variant (26.1040)
    instances: pos              `at`; `_io.size - n`, the last member,
                                behind `u8 before_x[remaining]` (26.1967)
    instances: value            `let`, where it is an integer
    _parent.p, _root.p, params  parameters handed down (0068, 26.1321),
                                `_parent._parent.p` through each type
                                between (26.1781)
    io: _root._io, a parent's   where `at` counts from (26.1781)
    c ? a : b                   (c) * a + (1 - (c)) * b

What does not map is named, as the other importers do, and the command
refuses to write the schema unless the caller accepts the loss: `process`
(a transform situ would have to be told the codec of), the `io` of a
sibling, an import `translate`'s resolver cannot find, a type the switch
cannot name, an expression situ's language has no word for. What
`meta.imports` names is read in as a type of the root under its own
`meta.id`, in its own byte order (26.1324).

**A loss never moves a byte.** A member that cannot be said but has a
size keeps its bytes (`u8 x[size]`), so what follows stays where Kaitai
reads it. One with no size has no known end, so the struct is cut short
there and the report says how many members went unread; a cut struct
has no known extent either, so a member holding one is placed only
where a size frames it, and otherwise cuts its own struct in turn. That
is known only once a struct is written, so `translate` runs to a fixed
point. Dropping such a member instead read ZIP's local file header four
bytes early from its modification time on.

Several shapes situ reads differently are rewritten rather than lost. A
condition that is an expression, a switch on one, a size read before any
number is, and an element with a size or arms go into a struct of their
own, which takes the expression as its parameter (26.1782), and a value a
`let` cannot reach is the parameter of a struct of no bytes (26.1784). A bit
field after a member of no fixed size has no position situ resolves, so
its run is gathered into a struct of its own, whole bytes; and a value
instance of another struct, which no path reaches, is its expression
over that struct's fields (`(hdr.len_total - 12)`).

Last, situ itself is asked: a member it refuses becomes a loss that says
so, rather than a schema that does not compile (26.1782).

The `.ksy` is YAML, and situ takes no dependency (section 22), so it is
read by `load_yaml` below: the block subset Kaitai's files are written
in -- mappings, sequences, flow collections, plain, quoted and block
scalars -- checked against a full YAML parser over the whole gallery.
"""

from __future__ import annotations

import contextlib
import re
from dataclasses import dataclass, field
from collections.abc import Callable, Mapping
from typing import Any

from situc import (ksy_padding, ksy_switch, ksy_text, ksy_varint,
                   ksy_width)
from situc.names import ELEMENT_TOKEN, with_elements

__all__ = ["KsyError", "load_yaml", "translate"]


class KsyError(Exception):
	"""The file is not YAML this reader takes, or not a Kaitai spec."""


# ---------------------------------------------------------------------------
# The YAML subset
# ---------------------------------------------------------------------------

_INT = re.compile(r"[-+]?(0|[1-9][0-9_]*)$")
_HEX = re.compile(r"[-+]?0x[0-9a-fA-F_]+$")
_OCT = re.compile(r"[-+]?0[0-7_]+$")
_BIN = re.compile(r"[-+]?0b[01_]+$")
_FLOAT = re.compile(r"[-+]?([0-9][0-9_]*)?\.[0-9_]*([eE][-+][0-9]+)?$")

_ESCAPES = {
	"0": "\0", "a": "\a", "b": "\b", "t": "\t", "\t": "\t", "n": "\n",
	"v": "\v", "f": "\f", "r": "\r", "e": "\x1b", " ": " ", '"': '"',
	"/": "/", "\\": "\\", "N": "\x85", "_": "\xa0", "L": "\u2028",
	"P": "\u2029"}


_NULL = frozenset({"", "~", "null", "Null", "NULL"})
_TRUE = frozenset({
	"true", "True", "TRUE", "yes", "Yes", "YES", "on", "On", "ON"})
_FALSE = frozenset({
	"false", "False", "FALSE", "no", "No", "NO", "off", "Off", "OFF"})


def _plain(text: str) -> Any:
	"""A plain scalar resolved as YAML 1.1 does, which is what Kaitai's own
	loader and PyYAML both are: `0x10` an integer, `010` octal."""
	if text in _NULL:
		return None
	if text in _TRUE:
		return True
	if text in _FALSE:
		return False
	sign = -1 if text[:1] == "-" else 1
	bare = text.lstrip("+-").replace("_", "")
	if _HEX.match(text):
		return sign * int(bare[2:], 16)
	if _BIN.match(text):
		return sign * int(bare[2:], 2)
	if _OCT.match(text):
		return sign * int(bare, 8)
	if _INT.match(text):
		return sign * int(bare)
	if _FLOAT.match(text) and text not in (".", "-.", "+."):
		return float(text.replace("_", ""))
	return text


def _double(text: str, at: int) -> tuple[str, int]:
	"""A double-quoted scalar from `text[at]`, the opening quote; the value
	and the index after the closing quote."""
	out: list[str] = []
	index = at + 1
	while index < len(text):
		char = text[index]
		if char == '"':
			return "".join(out), index + 1
		if char == "\\":
			code = text[index + 1:index + 2]
			if code in ("x", "u", "U"):
				digits = {"x": 2, "u": 4, "U": 8}[code]
				out.append(chr(int(text[index + 2:index + 2 + digits], 16)))
				index += 2 + digits
				continue
			if code not in _ESCAPES:
				raise KsyError(f"unknown escape \\{code}")
			out.append(_ESCAPES[code])
			index += 2
			continue
		out.append(char)
		index += 1
	raise KsyError("unterminated double-quoted scalar")


def _single(text: str, at: int) -> tuple[str, int]:
	out, index = [], at + 1
	while index < len(text):
		if text[index] == "'":
			if text[index + 1:index + 2] == "'":
				out.append("'")
				index += 2
				continue
			return "".join(out), index + 1
		out.append(text[index])
		index += 1
	raise KsyError("unterminated single-quoted scalar")


def _fold(lines: list[str]) -> str:
	"""Continuation lines of a multi-line flow scalar: a line break is a
	space, an empty line a newline."""
	out = ""
	for number, line in enumerate(lines):
		if number == 0:
			out = line
		elif line == "":
			out += "\n"
		elif out.endswith("\n") or out == "":
			out += line
		else:
			out += " " + line
	return out


def _quoted_multiline(text: str) -> tuple[str, int]:
	"""A quoted scalar that may span lines, already joined with newlines;
	YAML folds the breaks inside it."""
	opener = text[0]
	end = (_double if opener == '"' else _single)
	pieces = text.split("\n")
	folded = pieces[0] + "".join(
		("\n" if piece.strip() == "" else " " + piece.strip())
		for piece in pieces[1:])
	# A blank line is one newline and the break before it is dropped.
	folded = re.sub(r" ?\n", "\n", folded)
	return end(folded, 0)


class _Flow:
	"""`[a, b]` and `{a: b}`, which Kaitai uses for `contents` and short
	mappings."""

	def __init__(self, text: str) -> None:
		self.text = text
		self.at = 0

	def _space(self) -> None:
		while self.at < len(self.text) and self.text[self.at] in " \t\n":
			self.at += 1

	def value(self) -> Any:
		self._space()
		char = self.text[self.at:self.at + 1]
		if char == "[":
			self.at += 1
			items: list[Any] = []
			while True:
				self._space()
				if self.text[self.at:self.at + 1] == "]":
					self.at += 1
					return items
				items.append(self.value())
				self._space()
				if self.text[self.at:self.at + 1] == ",":
					self.at += 1
		if char == "{":
			self.at += 1
			mapping: dict[Any, Any] = {}
			while True:
				self._space()
				if self.text[self.at:self.at + 1] == "}":
					self.at += 1
					return mapping
				key = self.value()
				self._space()
				if self.text[self.at:self.at + 1] != ":":
					raise KsyError("a flow mapping key without ':'")
				self.at += 1
				mapping[key] = self.value()
				self._space()
				if self.text[self.at:self.at + 1] == ",":
					self.at += 1
		if char == '"':
			value, self.at = _double(self.text, self.at)
			return value
		if char == "'":
			value, self.at = _single(self.text, self.at)
			return value
		start = self.at
		while self.at < len(self.text):
			char = self.text[self.at]
			if char in ",]}":
				break
			if char == ":" and self.text[self.at + 1:self.at + 2] in (
					" ", ",", "]", "}", ""):
				break
			self.at += 1
		return _plain(" ".join(self.text[start:self.at].split()))


def _uncomment(line: str) -> str:
	"""The line without a trailing comment; a `#` starts one at the start
	of the line or after a space, and not inside quotes."""
	quote = ""
	for index, char in enumerate(line):
		if quote:
			if char == quote:
				quote = ""
			elif char == "\\" and quote == '"':
				continue
		elif char in "'\"" and (index == 0 or line[index - 1] in " \t[{,:-"):
			quote = char
		elif char == "#" and (index == 0 or line[index - 1] in " \t"):
			return line[:index].rstrip()
	return line.rstrip()


def _closed(text: str) -> bool:
	"""Whether a flow collection's brackets balance yet."""
	depth, quote = 0, ""
	for char in text:
		if quote:
			if char == quote:
				quote = ""
		elif char in "'\"":
			quote = char
		elif char in "[{":
			depth += 1
		elif char in "]}":
			depth -= 1
	return depth <= 0


_KEY = re.compile(r"""("(?:[^"\\]|\\.)*"|'(?:[^']|'')*'|[^\s'"#][^#]*?)\s*:(?:\s|$)""")


class _Block:
	"""The block structure, one logical line at a time."""

	def __init__(self, text: str) -> None:
		self.raw = text.replace("\r\n", "\n").replace("\t", "    ").split("\n")
		self.at = 0

	def _skip_blank(self) -> None:
		while self.at < len(self.raw):
			line = self.raw[self.at]
			stripped = line.strip()
			if stripped == "" or stripped.startswith("#") or stripped == "---":
				self.at += 1
				continue
			break

	def _indent(self) -> int:
		line = self.raw[self.at]
		return len(line) - len(line.lstrip(" "))

	def document(self) -> Any:
		self._skip_blank()
		if self.at >= len(self.raw):
			return None
		return self.node(self._indent(), None)

	def node(self, indent: int, inline: str | None) -> Any:
		"""The node at `indent`, whose first line is `inline` when it began
		after a `- ` on a line already consumed."""
		first = inline if inline is not None else self.raw[self.at][indent:]
		first = _uncomment(first)
		if first == "-" or first.startswith("- "):
			return self._sequence(indent, inline)
		if _KEY.match(first) and not first.startswith(("[", "{")):
			return self._mapping(indent, inline)
		if inline is None:
			self.at += 1
		if first[:1] in ("'", '"', "[", "{", "|", ">"):
			return self._value(first.strip() if first[:1] in "[{|>"
			                   else (inline or self.raw[self.at - 1][indent:]),
			                   indent)
		# A scalar that is the whole node continues on lines at its own
		# column; one after `key: ` or `- ` only on deeper ones.
		return self._scalar(first, indent - 1 if inline is None else indent)

	def _sequence(self, indent: int, inline: str | None) -> list[Any]:
		items: list[Any] = []
		while True:
			if inline is not None:
				line, inline = inline, None
			else:
				self._skip_blank()
				if self.at >= len(self.raw) or self._indent() != indent:
					return items
				line = self.raw[self.at][indent:]
				if not (line.rstrip() == "-" or line.startswith("- ")):
					return items
				self.at += 1
			rest = line[1:]
			pad = len(rest) - len(rest.lstrip(" "))
			rest = rest.lstrip(" ")
			if _uncomment(rest) == "":
				self._skip_blank()
				if self.at < len(self.raw) and self._indent() > indent:
					items.append(self.node(self._indent(), None))
				else:
					items.append(None)
				continue
			items.append(self.node(indent + 1 + pad, rest))

	def _mapping(self, indent: int, inline: str | None) -> dict[Any, Any]:
		mapping: dict[Any, Any] = {}
		while True:
			if inline is not None:
				line, inline = inline, None
			else:
				self._skip_blank()
				if self.at >= len(self.raw) or self._indent() != indent:
					return mapping
				line = self.raw[self.at][indent:]
				if line.startswith("- "):
					return mapping
				self.at += 1
			match = _KEY.match(line)
			if match is None:
				raise KsyError(f"line {self.at}: expected `key: value`")
			key_text = match.group(1)
			key: Any
			if key_text[0] == '"':
				key = _double(key_text, 0)[0]
			elif key_text[0] == "'":
				key = _single(key_text, 0)[0]
			else:
				key = _plain(key_text.strip())
			rest = _uncomment(line[match.end():].strip()) \
				if not line[match.end():].lstrip().startswith(("'", '"')) \
				else line[match.end():].strip()
			mapping[key] = self._value(rest, indent)

	def _value(self, rest: str, indent: int) -> Any:
		if rest == "":
			self._skip_blank()
			if self.at < len(self.raw):
				deeper = self._indent()
				line = self.raw[self.at][deeper:]
				if deeper > indent or (deeper == indent
				                       and line.startswith("- ")):
					return self.node(deeper, None)
			return None
		if rest[0] in "|>":
			return self._literal(rest, indent)
		if rest[0] in "[{":
			text = rest
			while not _closed(text) and self.at < len(self.raw):
				text += "\n" + _uncomment(self.raw[self.at])
				self.at += 1
			return _Flow(text).value()
		if rest[0] in "'\"":
			text = rest
			while True:
				try:
					value, end = _quoted_multiline(text)
				except KsyError:
					if self.at >= len(self.raw):
						raise
					text += "\n" + self.raw[self.at]
					self.at += 1
					continue
				if _uncomment(text[end:]).strip():
					raise KsyError("text after a quoted scalar")
				return value
		return self._scalar(rest, indent)

	def _scalar(self, first: str, indent: int) -> Any:
		"""A plain scalar, and its continuation lines: any deeper line
		that is not a new key or item."""
		lines = [first.strip()]
		while self.at < len(self.raw):
			line = self.raw[self.at]
			stripped = line.strip()
			if stripped == "":
				lines.append("")
				self.at += 1
				continue
			if len(line) - len(line.lstrip(" ")) <= indent:
				break
			if stripped.startswith("#"):
				break
			lines.append(_uncomment(stripped))
			self.at += 1
		while lines and lines[-1] == "":
			lines.pop()
		if len(lines) == 1:
			return _plain(lines[0])
		return _fold(lines)

	def _literal(self, header: str, indent: int) -> str:
		"""`|` keeps the breaks, `>` folds them; `-` strips the final one,
		`+` keeps every trailing one."""
		style, chomp = header[0], ""
		for char in header[1:].split("#")[0].strip():
			if char in "+-":
				chomp = char
		lines: list[str] = []
		body = -1
		while self.at < len(self.raw):
			line = self.raw[self.at]
			if line.strip() == "":
				lines.append("")
				self.at += 1
				continue
			width = len(line) - len(line.lstrip(" "))
			if body < 0:
				if width <= indent:
					break
				body = width
			if width < body:
				break
			lines.append(line[body:])
			self.at += 1
		trailing = 0
		while lines and lines[-1] == "":
			lines.pop()
			trailing += 1
		if style == "|":
			text = "\n".join(lines)
		else:
			text, previous = "", None
			for line in lines:
				if previous is None:
					text = line
				elif line == "":
					text += "\n"
				elif previous == "" or line.startswith(" ") \
						or (previous or "").startswith(" "):
					text += ("\n" if previous != "" else "") + line
				else:
					text += " " + line
				previous = line
		if not lines:
			return ""
		if chomp == "-":
			return text
		if chomp == "+":
			return text + "\n" * (trailing + 1)
		return text + "\n"


def load_yaml(text: str) -> Any:
	"""The document, as `yaml.safe_load` would read it, for the subset a
	`.ksy` is written in."""
	return _Block(text).document()




# ---------------------------------------------------------------------------
# Expressions
# ---------------------------------------------------------------------------

class _Loss(Exception):
	"""Something the schema cannot say where it stands, and why. `remedy`
	names the struct of its own it can be said in, where there is one
	(`_outline`)."""

	def __init__(self, why: str, remedy: str = "") -> None:
		super().__init__(why)
		self.remedy = remedy


_TOKEN = re.compile(r"""
	\s*(?:
	  (?P<number>0[xX][0-9a-fA-F_]+|0[bB][01_]+|0[oO][0-7_]+|[0-9][0-9_]*(?:\.[0-9]+)?)
	| (?P<string>"(?:[^"\\]|\\.)*"|'[^']*')
	| (?P<name>[A-Za-z_][A-Za-z0-9_]*)
	| (?P<op>::|<<|>>|<=|>=|==|!=|[-+*/%&|^~<>().,\[\]?:])
	)""", re.VERBOSE)

#: Kaitai's binary operators, loosest first, and situ's spelling of each.
_LEVELS: list[dict[str, str]] = [
	{"or": "||"}, {"and": "&&"},
	{"==": "==", "!=": "!=", "<": "<", "<=": "<=", ">": ">", ">=": ">="},
	{"|": "|"}, {"^": "^"}, {"&": "&"}, {"<<": "<<", ">>": ">>"},
	{"+": "+", "-": "-"}, {"*": "*", "/": "/", "%": "%"},
]

#: The level `not` binds at: below `and`, above the comparisons.
_NOT_LEVEL = 2


def _unwrapped(text: str) -> str:
	"""`text` without one pair of parentheses around the whole of it."""
	if not (text.startswith("(") and text.endswith(")")):
		return text
	depth = 0
	for index, char in enumerate(text):
		depth += 1 if char == "(" else -1 if char == ")" else 0
		if depth == 0 and index < len(text) - 1:
			return text
	return text[1:-1]


def _without_complements(text: str) -> str:
	"""`text` less each `1 - (a > b)`, which is 0 or 1: how a conditional's
	other arm is spelled."""
	start = 0
	while (at := text.find("(1 - (", start)) >= 0:
		depth, end = 0, at + 5
		while end < len(text):
			depth += {"(": 1, ")": -1}.get(text[end], 0)
			end += 1
			if depth == 0:
				break
		held = text[at + 6:end - 1]
		flat = held
		while (less := re.sub(r"\([^()]*\)", "", flat)) != flat:
			flat = less
		if re.search(r"==|!=|<=|>=|(?<!<)<(?!<)|(?<!>)>(?!>)", flat):
			text = text[:at] + f"({held}" + text[end:]
			start = at
		else:
			start = at + 1
	return text


def _without_elements(text: str) -> tuple[str, list[str]]:
	"""Situ text with each element of a run it reads as 0, and those; an
	index reads numbers alone, or situ refuses it."""
	read: list[str] = []
	out, _ = with_elements(text, lambda one, _index: read.append(one))
	return re.sub(rf"\b{ELEMENT_TOKEN}[0-9]+", "0", out), read


def _literal_bytes(tokens: list[tuple[str, str]], at: int
                   ) -> tuple[bytes | str | None, int]:
	"""The bytes written at `at`, `[1, 0x2f]` or a string, and what follows."""
	if at < len(tokens) and tokens[at][0] == "string":
		said = tokens[at][1]
		held = said[1:-1]
		if said[0] == '"' and "\\" in held:
			return None, at		# an escape Kaitai reads and this does not
		return held, at + 1
	out: list[int] = []
	if at >= len(tokens) or tokens[at][1] != "[":
		return None, at
	at += 1
	while at + 1 < len(tokens) and tokens[at][0] == "number":
		value = _plain(tokens[at][1].replace("0o", "0").replace("0O", "0"))
		if not isinstance(value, int) or value > 255:
			return None, at
		out.append(value)
		at += 1
		if tokens[at][1] == "]":
			return bytes(out), at + 1
		if tokens[at][1] != ",":
			return None, at
		at += 1
	return None, at


#: Kaitai's built-in methods and properties, which read like members.
_METHODS = frozenset({
	"length", "size", "to_i", "to_s", "reverse", "first", "last", "min",
	"max", "substring", "as", "eof", "pos", "sizeof", "to_b",
})


class _Expr:
	"""One Kaitai expression as situ text, or a `_Loss` naming the first
	thing in it situ has no word for. Inside `repeat-until`, `element` is
	the type of the element just read, which Kaitai calls `_` and situ's
	`while` names by its fields alone."""

	def __init__(self, text: Any, scope: "_Scope",
	             element: "_Type | None" = None, until: bool = False) -> None:
		self.tokens: list[tuple[str, str]] = []
		# YAML's `true` is Python's `True`, a member's name to what follows.
		text = str(text).lower() if isinstance(text, bool) else str(text)
		at = 0
		while at < len(text) and text[at:].strip():
			match = _TOKEN.match(text, at)
			if match is None or match.end() == at:
				raise _Loss(f"cannot read the expression `{text}`")
			kind = match.lastgroup or ""
			self.tokens.append((kind, match.group(kind)))
			at = match.end()
		self.at = 0
		self.scope = scope
		self.element = element
		self.until = until
		#: Whether `and`, `or` and `not` are spelled as arithmetic: a `let`
		#: has no logic, and a conditional's arms are multiplied by it.
		self.arithmetic = scope.in_let or ("op", "?") in self.tokens
		#: What was joined by one of `&&` and `||`, and by which.
		self.chains: dict[str, str] = {}
		#: What was spelled as 0 or 1.
		self.truths: set[str] = set()

	def _peek(self) -> str:
		return self.tokens[self.at][1] if self.at < len(self.tokens) else ""

	def _take(self) -> tuple[str, str]:
		if self.at >= len(self.tokens):
			raise _Loss("an expression ends early")
		token = self.tokens[self.at]
		self.at += 1
		return token

	def text(self) -> str:
		out = self._binary(0)
		if self.at != len(self.tokens):
			raise _Loss(f"`{self._peek()}` in an expression")
		return _unwrapped(out)

	def _truth(self, text: str) -> str:
		"""`text` as 0 or 1."""
		text = _unwrapped(text)
		return f"({text})" if text in self.truths else f"(({text}) != 0)"

	def _joined(self, left: str, op: str, right: str) -> str:
		"""`left op right`, its truth remembered, and logic spelled as
		arithmetic where that is all there is."""
		if op in ("&&", "||") and self.arithmetic:
			one, other = self._truth(left), self._truth(right)
			out = (f"{one} * {other}" if op == "&&"
			       else f"({one} + {other}) != 0")
		elif self.chains.get(left) == op:
			out = f"{_unwrapped(left)} {op} {right}"		# `a || b || c`
		else:
			out = f"{left} {op} {right}"
		if op in ("&&", "||"):
			self.chains[f"({out})"] = op
		if op in ("&&", "||", "==", "!=", "<", "<=", ">", ">="):
			self.truths.add(out)
		return f"({out})"

	@staticmethod
	def _below_zero(left: str, right: str) -> bool:
		"""Whether a dividend may be negative, which situ refuses, C and
		Python disagreeing over one. `n - x % n` is not, nor `x + 511 - 1`."""
		text = _without_complements(left)
		if "-" not in text or re.fullmatch(
				rf"\({re.escape(right)} - \(.* % (max\()?{re.escape(right)}"
				r"(, 1\))?\)\)", text):
			return False
		added = re.fullmatch(r"\(\(([^-]*) \+ ([0-9]+)\) - ([0-9]+)\)", text)
		return not (added and int(added.group(2)) >= int(added.group(3)))

	def _divided(self, left: str, op: str, right: str) -> str:
		"""`/` and `%` by what may be zero, which situ refuses and Kaitai
		fails at: held at one, and said."""
		if self.scope.in_let:
			raise _Loss("a `let` dividing by a field")
		self.scope.importer.state.notes.append(
			f"divides by `{_unwrapped(right)}`, held at one, where Kaitai "
			"fails at zero")
		held = f"max({_unwrapped(right)}, 1)"
		less = f"({right} - "
		if op == "%" and left.startswith(less) and left.endswith(f"% {held}))"):
			# `(n - x % n) % n`, padding to `n`: at least one before the
			# last remainder, which the solver cannot see.
			left = f"max({held} - {_unwrapped(left)[len(less) - 1:]}, 0)"
		return f"({left} {op} {held})"

	def _binary(self, level: int) -> str:
		"""Each operation in parentheses of its own: Kaitai's precedence is
		Python's, comparisons looser than `&`, `|` and `^`, and situ's is
		C's, the other way round -- `a & m == 1` read as `a & (m == 1)`.
		Written out, the grouping is the one Kaitai meant whichever way
		the reader binds."""
		if level == len(_LEVELS):
			return self._unary()
		if level == _NOT_LEVEL and self._peek() == "not":
			# Python's `not`: looser than a comparison, tighter than `and`.
			self._take()
			held = self._binary(level)
			if self.arithmetic:
				out = f"{self._truth(held)} == 0"
				self.truths.add(out)
				return f"({out})"
			return f"!({_unwrapped(held)})"
		if level == _NOT_LEVEL and (same := self._same_bytes()) is not None:
			return same
		left = self._binary(level + 1)
		while self._peek() in _LEVELS[level]:
			op = _LEVELS[level][self._take()[1]]
			right = self._binary(level + 1)
			# Kaitai's `%` is Python's, never negative for a positive
			# divisor, and `-x % n` is how a spec pads `x` to `n` (ELF's
			# note names); situ refuses a negative dividend, C and Python
			# disagreeing over one. For an unsigned `x` it is
			# `(n - x % n) % n` exactly.
			padded = re.fullmatch(r"-(\(?[a-z_][a-z0-9_.]*\)?)", left)
			if op == "%" and padded and re.fullmatch(
					r"[1-9][0-9]*|[a-z_][a-z0-9_.]*", right) \
					and padded.group(1).strip("()") not in self.scope.signed():
				held = padded.group(1)
				if not right.isdigit():
					left = self._divided(
						f"({right} - ({held} % max({right}, 1)))", op, right)
					continue
				left = f"(({right} - ({held} % {right})) % {right})"
				continue
			if op in ("<<", ">>") and not re.fullmatch(r"[0-9]+", right):
				# situ asks a shift to be below 64, which one that means
				# anything is.
				if not re.search(r"& ([0-9]|[1-5][0-9]|6[0-3])\)$", right):
					self.scope.importer.state.notes.append(
						f"shifts by `{_unwrapped(right)}`, taken under 64")
				right = f"({right} & 63)"
			if op in "/%" and not self.scope.in_let \
					and self._below_zero(left, right):
				self.scope.importer.state.notes.append(
					f"divides `{_unwrapped(left)}`, held at zero, where Kaitai "
					"goes below it")
				left = f"max({_unwrapped(left)}, 0)"
			if op in "/%" and not re.fullmatch(r"[1-9][0-9]*", right):
				left = self._divided(left, op, right)
				continue
			left = self._joined(left, op, right)
		if level == 0 and self._peek() == "?":
			# `c ? a : b` as arithmetic, situ having no conditional: a
			# comparison is 0 or 1 in a size and in a `let`, so the taken
			# branch is the one multiplied by one (26.1366). Both are
			# computed, which situ's total arithmetic makes safe -- a
			# division by zero is 0 -- and right-associative, as Kaitai's.
			self._take()
			yes = self._binary(0)
			if self._take()[1] != ":":
				raise _Loss("a conditional expression without its `:`")
			no = self._binary(0)
			held = _unwrapped(left)
			if held in self.truths:
				# Already 0 or 1: compared again, Rust read the two
				# comparisons as one chain and C asked for parentheses.
				return (f"(({held}) * ({_unwrapped(yes)})"
				        f" + (1 - ({held})) * ({_unwrapped(no)}))")
			return (f"((({held}) != 0) * ({_unwrapped(yes)})"
			        f" + (({held}) == 0) * ({_unwrapped(no)}))")
		return left

	def _same_bytes(self) -> str | None:
		"""`magic == [0x54, 0x52]` and `kind == 'MM'`, bytes against as many
		written out, as each byte compared (26.1968); None of anything
		else, which is read or refused as ever."""
		at = self.at
		path: list[str] = []
		while at < len(self.tokens) and self.tokens[at][0] == "name":
			path.append(self.tokens[at][1])
			at += 1
			if at < len(self.tokens) and self.tokens[at][1] == ".":
				at += 1
			else:
				break
		op = self.tokens[at][1] if at < len(self.tokens) else ""
		if op not in ("==", "!=") or not self.scope.elements or self.until:
			return None
		found, at = _literal_bytes(self.tokens, at + 1)
		if found is None:
			return None
		held = self.scope.bytes_of(path)
		if held is None:
			return None
		text, size, encoding = held
		if isinstance(found, str):
			if re.fullmatch(r"UTF-?(16|32)|UCS-?[24]", encoding or "",
			                re.IGNORECASE):
				return None		# which way round is not said
			try:
				found = found.encode(encoding or "ascii")
			except (LookupError, UnicodeError):
				return None
		elif encoding is not None:
			return None
		self.at = at
		if isinstance(size, int) and len(found) != size:
			self.scope.importer.state.notes.append(
				f"`{'.'.join(path)}` is {size} byte(s), never the "
				f"{len(found)} it is compared with, in Kaitai as here")
			return "0" if op == "==" else "1"
		each = [f"({text}[{index}] == {value})"
		        for index, value in enumerate(found)]
		if isinstance(size, str):
			each.insert(0, f"({size} == {len(found)})")
		# One is a truth as it stands; the product of several is a number.
		out = _unwrapped(each[0]) if len(each) == 1 else " * ".join(each)
		if op == "!=":
			out = f"({out}) == 0"
		elif len(each) > 1:
			out = f"({out}) != 0"
		self.truths.add(out)
		return f"({out})"

	def _number_wanted(self) -> bool:
		"""Take a `.to_i`, or a cast to 64 bits: of a number, a flag or a
		label, it is what situ reads already (26.1906)."""
		ahead = [one[1] for one in self.tokens[self.at:self.at + 5]]
		if ahead[:2] == [".", "to_i"]:
			self.at += 2
			return True
		if ahead in ([".", "as", "<", "u8", ">"], [".", "as", "<", "s8", ">"]):
			self.at += 5
			return True
		return False

	def _unary(self) -> str:
		if self._peek() in ("-", "~"):
			op = self._take()[1]
			return f"{op}{self._unary()}"
		return self._postfix()

	def _postfix(self) -> str:
		kind, token = self._take()
		if kind == "number":
			if "." in token:
				raise _Loss("a floating-point number")
			return str(_plain(token.replace("0o", "0").replace("0O", "0")))
		if kind == "string":
			raise _Loss("a string in an expression")
		if token == "(":
			inner = self._binary(0)
			if self._take()[1] != ")":
				raise _Loss("unbalanced parentheses")
			self._number_wanted()
			return f"({_unwrapped(inner)})"
		if kind != "name":
			raise _Loss(f"`{token}` in an expression")
		if token in ("true", "false"):
			return "1" if token == "true" else "0"
		if self._peek() == "::":
			path = [token]
			while self._peek() == "::":
				self._take()
				path.append(self._take()[1])
			if self._number_wanted() or self.until:
				# A run's condition names the element's own fields and
				# nothing qualified, so the label is its number there.
				return str(self.scope.importer.enum_number(
					path, self.scope.kind))
			return self.scope.enum_value(path)
		if token in ("_root", "_parent"):
			up: list[str] = []
			while self._peek() == "." and self.at + 1 < len(self.tokens):
				following = self.tokens[self.at + 1][1]
				further = (following == "_parent" and token == "_parent"
				           and set(up) <= {"_parent"})
				if following.startswith("_") and not further:
					break
				if following in _METHODS and set(up) - {"_parent"} \
						and not self.scope.importer.is_member(up[-1],
						                                      following):
					# The first name is always a member: nothing up the
					# tree is a number or a string to have a method.
					break
				if self.at + 2 < len(self.tokens) \
						and self.tokens[self.at + 2][1] == "(":
					break
				self._take()
				up.append(self._take()[1])
			if not set(up) - {"_parent"}:
				raise _Loss(f"`{token}` reaching further than a member")
			self._number_wanted()		# a parameter is a number
			if self._peek() in (".", "["):
				raise _Loss(f"`{token}.{'.'.join(up)}` read further")
			return self.scope.param((token[1:], tuple(up)))
		if token == "_sizeof" and self._peek() not in (".", "["):
			return f"size({self.scope.kind.name})"
		if token == "_index":
			return self.scope.index()
		if token.startswith("_") and token != "_":
			raise _Loss(f"`{token}`")
		parts: list[str] = []
		width = 0
		if token == "_":
			if self.element is None:
				raise _Loss("`_` outside a run of structs")
			struct: _Type | None = self.element
		else:
			parts.append(self.scope.head(token))
			struct = self.scope.type_of(token)
			width = self.scope.width_of(token)
		numeric = self.scope.is_number(token)
		#: The struct of an element of a run of `struct`'s, just named.
		run: tuple[_Type | None] | None = None
		while self._peek() in (".", "["):
			if numeric and self._number_wanted():
				continue
			if self._take()[1] == "[":
				if self.until or run is None and (
						len(parts) != 1 or token not in self.scope.runs()):
					raise _Loss("an index into a run")
				parts = [".".join(parts)]
				# One element of a run of this struct (26.1895), which
				# situ refuses by name where it cannot multiply to it.
				which = _unwrapped(self._binary(0))
				if self._take()[1] != "]":
					raise _Loss("an index without its `]`")
				said = (f"reads element `{which}` of `{parts[0]}`, 0 where "
				        "there is none, where Kaitai fails")
				if said not in self.scope.importer.state.notes:
					self.scope.importer.state.notes.append(said)
				struct = run[0] if run else self.scope.runs()[token]
				run    = None
				if struct is None and parts[0] in self.scope.signed():
					self.scope.signed().add(f"{parts[0]}[{which}]")
				parts, width = [f"{parts[0]}[{which}]"], 0
				continue
			attribute = self._take()[1]
			if attribute == "_sizeof":
				if self._peek() in (".", "[") or not parts:
					raise _Loss("`_sizeof` of a member")
				if struct is not None:
					return f"size({struct.name})"
				if width:
					return str(width)
				raise _Loss("`_sizeof` of a member that is not fixed")
			if self._peek() == "(" or attribute.startswith("_") \
					or attribute in _METHODS and (
						struct is None or attribute not in _held(struct)):
				raise _Loss(f"the method `.{attribute}`")
			if struct is None:
				raise _Loss(f"`.{attribute}` of something not a struct")
			if self.scope.elements:
				# What an arm of that struct holds, or a run of it, as one
				# of this struct's own is read (26.1944).
				arm = self.scope.importer.arm_of(struct, attribute, parts)
				if arm is not None:
					parts, struct = [arm[0]], arm[1]
					numeric, width = struct is None, 0
					continue
				named = self.scope.importer.run_of(struct, attribute, parts)
				if named is not None and self._peek() == "[":
					parts, run = [named[0]], (named[1],)
					numeric = False
					continue
			inline = self.scope.importer.inline_value(
				struct, attribute, parts, elements=self.scope.elements)
			if inline is not None:
				self._number_wanted()
				if self._peek() in (".", "["):
					raise _Loss(f"a member of `{attribute}`, a value")
				if self.until:
					raise _Loss("a run's condition reading a value")
				return inline
			parts.append(self.scope.importer.spell(struct, attribute))
			if "[" in parts[0] and self.scope.reads_signed(struct, attribute):
				self.scope.signed().add(".".join(parts))
			numeric = self.scope.importer.numbered(struct, attribute)
			struct, width = self.scope.field_of(struct, attribute)
		if "[" in (parts[0] if parts else "") and struct is not None:
			raise _Loss("an element of a run that is a struct")
		if not parts:
			raise _Loss("`_` alone")
		if self.until and token != "_":
			raise _Loss("a run's condition reading outside the element")
		return ".".join(parts)


# ---------------------------------------------------------------------------
# The translation
# ---------------------------------------------------------------------------

_INTEGER = re.compile(r"([us])([1248])(le|be)?$")
_FLOAT_TYPE = re.compile(r"f([48])(le|be)?$")
_BITS = re.compile(r"b([1-9][0-9]*)(le|be)?$")

#: What a run's arguments call the number of the element handed them, and
#: an expression that reads Kaitai's `_index`, which is the same.
INDEX = "index"
_INDEXED = re.compile(r"(?<![\w.])_index\b")

#: Keys that say nothing about the bytes, or nothing situ keeps.
_IGNORED = frozenset({
	"id", "doc", "doc-ref", "-orig-id", "-webide-representation",
	"-webide-parse-mode", "-affected-by", "encoding", "pad-right",
	"consume", "include", "-situ-outlined", "-situ-tried", ksy_text.MARK,
	ksy_width.TRAILED,
})

#: Words situ reads where a member starts, beyond those `import-svd` keeps
#: out of names.
_MEMBER_WORDS = frozenset({
	"tag", "checksum", "tlv", "variant", "preamble", "opaque", "positional",
	"authenticated", "sealed", "coded", "indexed", "pad_to", "pad_random",
	"parameter", "peek", "skip", "switch", "reserved", "remaining",
	"absent", "either", "any", "repeat", "refuse", "warn", "note", "std",
	"here", "before", "after", "message", "holds", "extern",
})

#: How deep a recursive struct may nest: Kaitai states no bound, situ
#: requires one (section 9), and JSON's example takes the same.
DEPTH = 64


def _name(text: str) -> str:
	from situc.svd import _name as svd_name
	name = svd_name(text)
	return name + "_" if name in _MEMBER_WORDS else name


def _pascal_key(name: str) -> str:
	"""How Rust spells a type name, which two names may share."""
	return "".join(part[:1].upper() + part[1:] for part in name.split("_"))


def _stem(name: str) -> str:
	"""A name a derived one is built on: without the `_` that escapes a
	word situ keeps, or `header_` and `_frame` make `header__frame`, which
	Rust's lint refuses in every accessor built on it."""
	return name.rstrip("_") or name


def _byte(value: Any) -> str:
	return f"{value:#04x}" if isinstance(value, int) else repr(value)


def _held(kind: "_Type") -> dict[str, dict[str, Any]]:
	"""The members of a type, its `params` and values among them, by name."""
	spec = kind.spec
	return {str(one.get("id")): one
	        for one in [*(spec.get("params") or []), *(spec.get("seq") or []),
	                    *(dict(one, id=name) for name, one
	                      in (spec.get("instances") or {}).items()
	                      if isinstance(one, dict))]
	        if isinstance(one, dict)}


def _plain_kind(kind: Any) -> bool:
	return isinstance(kind, str) and bool(
		_INTEGER.match(kind) or _FLOAT_TYPE.match(kind) or _BITS.match(kind))


@dataclass
class _Type:
	"""One Kaitai type, where it was declared, and its situ name."""
	key: tuple[str, ...]
	where: str
	spec: dict[str, Any]
	name: str
	endian: Any
	bits: str
	#: The spec it was written in: what `_root` is to it. An imported type's
	#: is the import's own top, as Kaitai's is, not the importing file's.
	root: tuple[str, ...] = ()
	#: `meta.encoding`, which says how wide a string's terminator is.
	encoding: str = ""


@dataclass
class _Marker:
	"""A root field whose value chooses the byte order of the types that
	switch on it: situ's `endian_marker` (8.3), its values as read big."""
	name: str
	width: int
	little: list[int]
	big: list[int]


@dataclass
class _Enum:
	key: tuple[str, ...]
	spec: dict[Any, Any]
	name: str
	widths: dict[str, str] = field(default_factory=dict)
	_labels: dict[str, str] = field(default_factory=dict)

	def label(self, raw: str) -> str:
		"""A label's spelling, unique in the enum in every backend's:
		WAV's `gsm610` and `gsm_610` are both Rust's `Gsm610`, so the
		second is `gsm_610_2` (26.1340). Fixed in the spec's order, so an
		expression naming one finds the same spelling the enum has."""
		if not self._labels:
			keys: set[str] = set()
			for label in self.spec.values():
				text = str(label.get("id") if isinstance(label, dict)
				           else label)
				spelled, number = _name(text), 1
				while _pascal_key(spelled) in keys:
					number += 1
					spelled = f"{_name(text)}_{number}"
				keys.add(_pascal_key(spelled))
				self._labels.setdefault(text, spelled)
		return self._labels.get(raw, _name(raw))


class _Scope:
	"""What an expression inside one struct may name."""

	#: Whether this is a `let`'s value, which has no logic to be spelled in.
	in_let = False

	def __init__(self, importer: "_Importer", kind: _Type,
	             numbers: bool = False, in_let: bool = False,
	             elements: bool = False) -> None:
		self.importer = importer
		#: Whether an element of a run may be read: in a size, a count, a
		#: place and an argument (26.1895).
		self.elements = elements
		self.kind = kind
		#: An enum's label as its number, for a parameter compared with
		#: one: situ's parameters are scalars, not enums.
		self.numbers = numbers
		self.in_let = in_let

	def head(self, raw: str) -> str:
		"""The first name of a path: a member of this struct read before
		here. A value instance is written where it is first needed, since
		Kaitai's are evaluated when asked."""
		state = self.importer.state
		if raw in state.dropped:
			raise _Loss(f"needs `{raw}`, which is left out")
		if raw in state.arms and self.elements:
			# A size, a place and an argument read an arm's (26.1896).
			note = (f"reads `{raw}`, 0 where the message has none, where "
			        "Kaitai fails")
			if note not in state.notes:
				state.notes.append(note)
			return state.arms[raw]
		if raw in state.armed:
			# In an arm, a member is the variant's, and nothing else after
			# the variant names it.
			raise _Loss(f"needs `{raw}`, which is read only under a "
			            "condition")
		if raw in state.pending:
			self.importer.write_let(raw, self.kind)
		if raw in state.inlined:
			if "[" in state.inlined[raw] and not self.elements:
				raise _Loss(f"needs `{raw}`, an element of a run")
			if not self.elements and state.reads_an_arm(state.inlined[raw]):
				raise _Loss(f"needs `{raw}`, of what is read only under a "
				            "condition")
			return state.inlined[raw]
		if raw in state.alias:
			return state.alias[raw]
		name = self.importer.spell(self.kind, raw)
		if name not in state.fields:
			raise _Loss(f"`{raw}` is not read before here")
		return name

	def type_of(self, raw: str) -> "_Type | None":
		state = self.importer.state
		return state.types.get(raw) or state.arm_paths.get(
			state.arms.get(raw, ""))

	def runs(self) -> "Mapping[str, _Type | None]":
		"""The runs an element may be read of here, and the struct each is
		of, None of numbers."""
		return self.importer.state.runs if self.elements else {}

	def bytes_of(self, path: list[str]
	             ) -> tuple[str, int | str, str | None] | None:
		"""A member of bytes, by its situ path, how many, as situ text where
		a field says, and the encoding of text; None of anything else."""
		if not path or any(one.startswith("_") for one in path):
			return None
		kind: _Type | None = self.kind
		parts: list[str] = []
		for index, raw in enumerate(path):
			if kind is None:
				return None
			attr = next((one for one in (kind.spec.get("seq") or [])
			             if isinstance(one, dict) and one.get("id") == raw),
			            (kind.spec.get("instances") or {}).get(raw)
			            if len(path) == 1 else None)
			same = re.fullmatch(
				r"\s*([a-z_][a-z0-9_]*)\s*\.\s*to_s\s*"
				r"\(\s*[\"']([^\"']+)[\"']\s*\)\s*",
				str(attr.get("value", ""))) if isinstance(attr, dict) else None
			if same is not None and same[1] != raw:
				held = self.bytes_of([same[1]])
				return held and (held[0], held[1], same[2])
			if not isinstance(attr, dict) or "io" in attr or {
					"if", "repeat", "process", "-situ-outlined"} & set(attr):
				return None
			try:
				parts.append(self.head(raw) if index == 0
				             else self.importer.spell(kind, raw))
				if index + 1 < len(path):
					kind = (self.type_of(raw) if index == 0
					        else self.field_of(kind, raw)[0])
					continue
			except _Loss:
				return None
			size = attr.get("size")
			if isinstance(size, str) and "pos" not in attr:
				size = (self.importer.state.counts.get(raw)
				        if len(path) == 1 else
				        self._told_size(size.strip(), kind, parts[:-1]))
			if size is None or type(size) is int and size < 1 \
					or attr.get("type") not in (None, "str") \
					or attr.get("type") == "str" and {
						"terminator", "pad-right"} & set(attr):
				return None
			return ".".join(parts), size, (
				str(attr.get("encoding") or kind.encoding or "ascii")
				if attr.get("type") == "str" else None)
		return None

	def _told_size(self, size: str, kind: _Type, prefix: list[str]
	               ) -> str | None:
		"""The length of a member of `kind`, a struct held at `prefix`, where
		it is a number of that struct's own."""
		if not re.fullmatch(r"[a-z_][a-z0-9_]*", size) \
				or not self.importer.numbered(kind, size):
			return None
		try:
			self.field_of(kind, size)
		except _Loss:
			return None
		return f"({'.'.join([*prefix, self.importer.spell(kind, size)])})"

	def named_index(self) -> bool:
		"""Whether this struct has a member called `index`, which the name
		then means."""
		named = [*(self.kind.spec.get("seq") or []),
		         *(self.kind.spec.get("params") or [])]
		names = {str(one.get("id")) for one in named if isinstance(one, dict)} \
			| {str(raw) for raw in (self.kind.spec.get("instances") or {})}
		return INDEX in {_name(raw) for raw in names} \
			| set(self.importer.state.params.values())

	def index(self) -> str:
		"""Kaitai's `_index`, the number of the element being read, which
		situ says in what a run hands its elements and there alone
		(26.1897)."""
		if not (self.elements and self.importer.state.repeated):
			raise _Loss("`_index` outside what a run hands its elements")
		if self.named_index():
			raise _Loss("`_index` beside a member called `index`")
		return INDEX

	@staticmethod
	def reads_signed(kind: _Type, raw: str) -> bool:
		"""Whether `raw` of `kind` is a signed integer."""
		return any(isinstance(one, dict) and str(one.get("id")) == raw
		           and re.match(r"s[1248]", str(one.get("type")))
		           for one in kind.spec.get("seq") or [])

	def signed(self) -> set[str]:
		"""The names read here that may be negative, as written in situ."""
		return self.importer.state.signed

	def param(self, want: "_Want") -> str:
		"""The parameter a reference up the tree reads (0068)."""
		local = self.importer.answer_locally(self.kind, want)
		if local is not None:
			return local
		name = self.importer.state.params.get(want)
		if name is None:
			raise _Loss(f"`_{want[0]}.{'.'.join(want[1])}`, which no "
			            "parameter carries")
		return name

	def width_of(self, raw: str) -> int:
		return self.importer.state.widths.get(raw, 0)

	def is_number(self, raw: str) -> bool:
		"""Whether `raw` reads as an integer here."""
		state = self.importer.state
		return raw in state.inlined \
			or self.importer.spell(self.kind, raw) in state.lets \
			or (state.alias.get(raw) in state.scalars if raw in state.alias
			    else self.importer.spell(self.kind, raw) in state.scalars)

	def field_of(self, kind: _Type, raw: str) -> tuple["_Type | None", int]:
		"""`raw` as a member of `kind`, which must be read there whatever
		the message holds: a value instance of another struct, or a member
		in one arm, is nothing situ reaches by a path."""
		seq = {str(one.get("id")): one for one in (kind.spec.get("seq") or [])
		       if isinstance(one, dict)}
		attr = seq.get(raw) or (kind.spec.get("instances") or {}).get(raw)
		if not isinstance(attr, dict):
			raise _Loss(f"`{raw}` is no member of `{kind.name}`")
		if "value" in attr:
			raise _Loss(f"`{raw}`, a value instance of `{kind.name}`")
		if "if" in attr or isinstance(attr.get("type"), dict) \
				or "repeat" in attr or "pos" in attr \
				or "-situ-outlined" in attr:
			raise _Loss(f"`{raw}`, which `{kind.name}` does not always "
			            "read in one place")
		if ksy_varint.MARK in attr:
			return None, 0
		kind_text = attr.get("type")
		match = _INTEGER.match(str(kind_text))
		if match:
			return None, int(match.group(2))
		if isinstance(kind_text, str) and not _plain_kind(kind_text) \
				and kind_text not in ("str", "strz") and "size" not in attr:
			return self.importer.resolve_type(kind_text, kind), 0
		return None, 0

	def enum_value(self, path: list[str]) -> str:
		if self.numbers:
			return str(self.importer.enum_number(path, self.kind))
		enum = self.importer.resolve_enum(path[:-1], self.kind)
		if not enum.widths:
			# No member is of this enum, so it is not declared: its label
			# is its number -- android_super hands `table_kind::extents`
			# to a parameter Kaitai types by an enum (26.1353).
			return str(self.importer.enum_number(path, self.kind))
		return f"{enum.name}.{enum.label(path[-1])}"


#: A member, by the type it is in and its name there.
_Member = tuple[tuple[str, ...], str]

#: A parameter a struct takes: `("parent", path)` for Kaitai's
#: `_parent.path`, `("root", path)` for `_root.path`, and `("param",
#: (name,))` for one of its own `params`.
_Want = tuple[str, tuple[str, ...]]


class _Within(_Scope):
	"""What a value instance of another struct may name, reached from
	here by `prefix`: that struct's own fields, spelled through it."""

	def __init__(self, importer: "_Importer", kind: _Type,
	             prefix: list[str], depth: int, elements: bool) -> None:
		super().__init__(importer, kind, elements=elements)
		self.prefix = prefix
		self.depth = depth

	def param(self, want: _Want) -> str:
		raise _Loss("a value of another struct reading up the tree")

	def head(self, raw: str) -> str:
		if self.elements:
			held = self.importer.arm_of(self.kind, raw, self.prefix) \
				or self.importer.run_of(self.kind, raw, self.prefix)
			if held is not None:
				return held[0]
		inline = self.importer.inline_value(self.kind, raw, self.prefix,
		                                    self.depth + 1, self.elements)
		if inline is not None:
			return inline
		self.field_of(self.kind, raw)
		return ".".join([*self.prefix, self.importer.spell(self.kind, raw)])

	def runs(self) -> "Mapping[str, _Type | None]":
		told = self.importer.placing.told.get(self.kind.name)
		if told is None or not self.elements:
			return {}
		return {raw: self.importer.types.get(key) if key is not None else None
		        for raw, (_, key) in told.runs.items()}

	def type_of(self, raw: str) -> "_Type | None":
		held = self.importer.arm_of(self.kind, raw, self.prefix) \
			if self.elements else None
		if held is not None:
			return held[1]
		try:
			return self.field_of(self.kind, raw)[0]
		except _Loss:
			return None

	def is_number(self, raw: str) -> bool:
		return self.importer.numbered(self.kind, raw)

	def width_of(self, raw: str) -> int:
		try:
			return self.field_of(self.kind, raw)[1]
		except _Loss:
			return 0


@dataclass(frozen=True)
class _Told:
	"""What a struct that holds one may read of it beside its members: each
	member in an arm, by the situ text that reads it, the arms that names and
	the type, None of a number; each counted run; and which are signed."""
	arms: dict[str, tuple[str, tuple[str, ...], "tuple[str, ...] | None"]]
	runs: dict[str, tuple[str, "tuple[str, ...] | None"]]
	signed: frozenset[str]


@dataclass
class _Placing:
	"""Where each struct's stream starts, as Kaitai has it (26.1781), and
	what each tells its holder: from the pass before."""
	framed: frozenset[str]
	plain: dict[str, set[str]]
	told: dict[str, _Told] = field(default_factory=dict)
	_within: set[str] | None = None

	def of(self, name: str, root: str) -> str:
		"""`message` where the stream is the message, `itself` where it is
		the frame a size gives this struct, and `` where it starts at some
		struct further up or differs from one use to another."""
		if self._within is None:
			self._within = set()
			stack = list(self.framed)
			while stack:
				for held in self.plain.get(stack.pop(), ()):
					if held not in self._within:
						self._within.add(held)
						stack.append(held)
		if name in self._within:
			return ""
		if name not in self.framed:
			return "message"
		if name == root or any(name in held for held in self.plain.values()):
			return ""
		return "itself"

	def starting(self, name: str, message: str) -> set[str]:
		"""The structs whose start may be that of the stream `name` is read
		in: itself or one it is held by, and the one called `message`,
		which is the whole file (26.1965); an empty name for a start that
		is no struct's."""
		found: set[str] = set()
		seen  = {name}
		stack = [name]
		while stack:
			one     = stack.pop()
			holders = {up for up, held in self.plain.items() if one in held}
			if one in self.framed or one == message or not holders:
				found.add(one if one in self.framed and one != message
				          else message)
				if one in self.framed and (one == message or holders):
					# In another's stream as well: it does not always
					# start where its own does.
					found.add("")
			stack.extend(holders - seen)
			seen |= holders
		return found


@dataclass
class _State:
	"""One struct's, while it is written."""
	fields: set[str] = field(default_factory=set)
	scalars: list[str] = field(default_factory=list)
	types: dict[str, _Type] = field(default_factory=dict)
	widths: dict[str, int] = field(default_factory=dict)
	#: How many bytes each member of them takes where a field says.
	counts: dict[str, str] = field(default_factory=dict)
	#: Counted runs, and the struct each is of, None of numbers.
	runs: dict[str, _Type | None] = field(default_factory=dict)
	dropped: set[str] = field(default_factory=set)
	pending: dict[str, dict[str, Any]] = field(default_factory=dict)
	ahead: list[str] = field(default_factory=list)
	names: set[str] = field(default_factory=set)
	notes: list[str] = field(default_factory=list)
	straddle: bool = False
	#: Structs a member needs written beside this one.
	extra: list[str] = field(default_factory=list)
	#: The byte's bits' order, where the struct's is not the file's.
	bit_order: str = ""
	#: The `let`s, which are numbers.
	lets: set[str] = field(default_factory=set)
	#: Members placed by `at`, outside the frame a `let` reads.
	located: set[str] = field(default_factory=set)
	#: Whether a marker chooses this struct's byte order.
	marked: bool = False
	#: Members whose type is an enum, whose arms may name its labels.
	enum_fields: set[str] = field(default_factory=set)
	#: Members read under a condition, in a variant's arm.
	armed: set[str] = field(default_factory=set)
	#: What a size, a place and an argument read one of those by, and each
	#: arm that names: the struct it is, None of a number (26.1896).
	arms: dict[str, str] = field(default_factory=dict)
	arm_paths: dict[str, "_Type | None"] = field(default_factory=dict)
	#: The bytes the members after this one take, where all are fixed.
	tail: int | None = None
	#: Value instances read as their expression, a `let` unable to.
	inlined: dict[str, str] = field(default_factory=dict)
	#: Members whose `valid` no attribute says, for a `when` (26.1905).
	checks: list[tuple[str, dict[str, Any]]] = field(default_factory=list)
	#: The parameters this struct declares, by what each carries.
	params: dict[_Want, str] = field(default_factory=dict)
	#: Names whose value may be negative, situ-spelled.
	signed: set[str] = field(default_factory=set)
	#: Whether what is being written is handed to each element of a run,
	#: where `_index` is a number.
	repeated: bool = False
	#: A bit field read through the struct its run was gathered into.
	alias: dict[str, str] = field(default_factory=dict)

	def reads_an_arm(self, text: str) -> bool:
		"""Whether situ text reads what only an arm holds, or one element
		of a run: what a `let`, a `switch` and a condition cannot."""
		return "[" in text or any(
			re.search(rf"\b{re.escape(path)}\b", text)
			for path in self.arm_paths)


class _Importer:

	def __init__(self, spec: Any, source: str,
	             incomplete: set[str] | None = None,
	             placing: "_Placing | None" = None,
	             refused: "dict[_Member, list[str]] | None" = None) -> None:
		if not isinstance(spec, dict) or not isinstance(spec.get("meta"),
		                                                dict):
			raise KsyError("no `meta` section: not a Kaitai spec")
		self.source = source
		self.meta = spec["meta"]
		self.lossy: list[str] = []
		endian = self.meta.get("endian")
		if isinstance(endian, dict):
			self.lossy.append("meta: the byte order is chosen at run time "
			                  "(`endian: switch-on`); read as big")
			endian = "be"
		self.little = endian == "le"
		self.bit_order = ("lsb_first" if self.meta.get("bit-endian") == "le"
		                  else "msb_first")
		self.lossy.extend(spec.get("-situ-unimported") or [])
		self.types: dict[tuple[str, ...], _Type] = {}
		self.enums: dict[tuple[str, ...], _Enum] = {}
		self.taken: set[str] = set()
		self.pascal: set[str] = set()
		self.markers = self._find_markers(spec)
		self._collect((), spec, str(self.meta.get("id") or "root"), endian,
		              self.meta.get("bit-endian") or "be", (),
		              str(self.meta.get("encoding") or ""))
		self.global_names = set(self.taken)
		self.root = self.types[()]
		self.by_name = {kind.name: kind for kind in self.types.values()}
		ksy_width.trail(self.root, self._fixed_width, self._type_or_none)
		ksy_width.unframe(self.types.values(), self._fixed_width,
		                  self._type_or_none)
		self.wants = self._wants()
		#: Structs a size frames, and those each struct holds without one:
		#: what decides where Kaitai's `pos` counts from. Known only once
		#: every struct is written, so read from the pass before.
		self.framed: set[str] = set()
		self.plain: dict[str, set[str]] = {}
		self.placing = placing or _Placing(frozenset(), {})
		self.told: dict[str, _Told] = {}
		#: What situ refused of a member, asked of the schema before this
		#: one (`_refusal`), and each member's lines in this one.
		self.refused = refused or {}
		self.origins: dict[int, _Member] = {}
		self.member_at: _Member = ((), "")
		self.tagged: list[_Member] = []
		#: Whether the struct being used is placed where its holder starts.
		self.based = False
		#: The structs whose stream a member's `io` puts what it holds in,
		#: where that is not its own struct's.
		self.stream_of: set[str] = set()
		#: Members to be put in a struct of their own (`_outline`).
		self.outlines: list[tuple[_Member, str]] = []
		#: Structs cut short, whose extent is then not known: a member of
		#: one is placed only where a size frames it. Known only once the
		#: struct is written, so `translate` runs to a fixed point.
		self.incomplete: set[str] = set(incomplete or ())
		self.refs: dict[str, set[str]] = {}
		self.attrs: dict[str, list[str]] = {}
		self.absent = False
		#: The structs a value no `let` can hold is handed to, by whether
		#: it may be negative.
		self.computed: dict[bool, str] = {}
		self.state = _State()
		#: Which structs start at a multiple of a number, by the number.
		self.starts: dict[int, ksy_padding.Starts] = {}
		#: The names of the rules written.
		self.rules: set[str] = set()
		#: The `varint_type` declared for each encoding met.
		self.varints: dict[str, str] = {}

	# -- names and scopes ---------------------------------------------------

	def _unique(self, path: tuple[str, ...]) -> str:
		"""A declaration's name, its own where that is free, else its path's,
		else that numbered. Free means in every backend's spelling: Rust's
		PascalCase drops underscores, and a trailing `_` once made two
		enums both `TvSystem` (26.1331)."""
		name = _name(path[-1])
		if self._taken(name):
			name = _name("_".join(path))
		base, number = name, 1
		while self._taken(name) or number == 1 and name != _name(path[-1]) \
				and self._is_a_path(path):
			number += 1
			name = f"{_stem(base)}_{number}"
		self.taken.add(name)
		self.pascal.add(_pascal_key(name))
		return name

	def _is_a_path(self, path: tuple[str, ...]) -> bool:
		"""Whether the members along `path` are named as the types are, so
		that the accessors of the last are named as a struct of the path
		would be: LVM2's `label_header` holds a `label_header_` (26.1910)."""
		return len(path) > 1 and all(
			path[:at] in self.types and path[at] in _held(self.types[path[:at]])
			for at in range(1, len(path)))

	def _taken(self, name: str) -> bool:
		return name in self.taken or _pascal_key(name) in self.pascal

	def _collect(self, key: tuple[str, ...], spec: dict[str, Any],
	             label: str, endian: Any, bits: str,
	             root: tuple[str, ...], encoding: str) -> None:
		own = (spec.get("meta") or {}) if key else {}
		if key and spec.get("-situ-imported"):
			root = key
		encoding = str(own.get("encoding") or encoding)
		where = ".".join(key) if key else label
		if key and "endian" in own:
			endian = own["endian"]
			if isinstance(endian, dict):
				chosen = re.fullmatch(r"\s*_root\.([a-z_][a-z0-9_]*)\s*",
				                      str(endian.get("switch-on", "")))
				if chosen and chosen.group(1) in self.markers:
					# The marker's: `[endian = from(...)]` (26.1343).
					endian = f"marker:{chosen.group(1)}"
				else:
					self.lossy.append(f"{where}: the byte order is chosen at "
					                  "run time; read as the file's")
					endian = "le" if self.little else "be"
		bits = own.get("bit-endian", bits)
		self.types[key] = _Type(key, where, spec,
		                        self._unique(key or (label,)), endian, bits,
		                        root, encoding)
		for enum_name, values in (spec.get("enums") or {}).items():
			enum_key = key + (str(enum_name),)
			self.enums[enum_key] = _Enum(
				enum_key, values if isinstance(values, dict) else {},
				self._unique(key + (str(enum_name),)))
		for type_name, child in (spec.get("types") or {}).items():
			if isinstance(child, dict):
				self._collect(key + (str(type_name),), child, str(type_name),
				              endian, bits, root, encoding)

	def _find_markers(self, spec: dict[str, Any]) -> dict[str, _Marker]:
		"""Each root field a type's `endian: switch-on: _root.x` reads, as a
		marker, where every case says `le` or `be` of a value this can read
		(26.1343). One that cannot be is left to the loss it was."""
		seq = {str(one.get("id")): one for one in (spec.get("seq") or [])
		       if isinstance(one, dict)}
		enums = spec.get("enums") or {}
		found: dict[str, _Marker] = {}

		def visit(node: dict[str, Any]) -> None:
			endian = (node.get("meta") or {}).get("endian")
			if isinstance(endian, dict) and node is not spec:
				chosen = re.fullmatch(r"\s*_root\.([a-z_][a-z0-9_]*)\s*",
				                      str(endian.get("switch-on", "")))
				if chosen and chosen.group(1) in seq \
						and chosen.group(1) not in found:
					marker = self._marker(chosen.group(1),
					                      seq[chosen.group(1)],
					                      endian.get("cases") or {}, enums)
					if marker is not None:
						found[chosen.group(1)] = marker
			for child in (node.get("types") or {}).values():
				if isinstance(child, dict):
					visit(child)

		visit(spec)
		return found

	def _marker(self, raw: str, attr: dict[str, Any], cases: dict[Any, Any],
	            enums: dict[str, Any]) -> _Marker | None:
		kind = attr.get("type")
		number = _INTEGER.match(str(kind)) if isinstance(kind, str) else None
		if number:
			width = int(number.group(2))
			little = (number.group(3) or ("le" if self.little else "be")) == "le"
		elif kind is None and isinstance(attr.get("size"), int) \
				and 1 <= attr["size"] <= 8:
			width, little = attr["size"], False	# bytes, read in order
		else:
			return None
		orders: dict[str, list[int]] = {"le": [], "be": []}
		for key, order in cases.items():
			if order not in orders:
				return None
			if isinstance(key, bool):
				return None
			if isinstance(key, str) and key.strip().startswith("["):
				# A byte list Kaitai takes as a key, written as a string:
				# gettext's `'[0xde, 0x12, 0x04, 0x95]'`.
				key = _Flow(key).value()
			if isinstance(key, int):
				value = key
			elif isinstance(key, list) and len(key) == width \
					and all(isinstance(one, int) for one in key):
				value = int.from_bytes(bytes(key), "big")
			elif isinstance(key, str) and "::" in key:
				enum_name, label = key.split("::", 1)
				labels = enums.get(enum_name) or {}
				found_value: int | None = next(
					(number for number, said in labels.items()
					 if isinstance(number, int)
					 and (said.get("id") if isinstance(said, dict)
					      else said) == label), None)
				if found_value is None:
					return None
				value = found_value
			else:
				return None
			if little and width > 1 and not isinstance(key, list):
				# As the marker reads it: big, the bytes in their order.
				value = int.from_bytes(value.to_bytes(width, "little"), "big")
			orders[order].append(value)
		if not orders["le"] or not orders["be"]:
			return None
		return _Marker(self._unique((f"{raw}_order",)), width,
		               orders["le"], orders["be"])

	def spell(self, kind: _Type, raw: str) -> str:
		"""A member's name. One whose C accessor would be spelled like a
		struct or enum (`exif.body` and `exif_body` are both
		`situ_exif_body`) takes a trailing `_`."""
		name = _name(raw)
		if f"{kind.name}_{name}" in self.global_names:
			name += "_"
		elif self._names_an_accessor(kind, name):
			name += "_"
		return name

	def _names_an_accessor(self, kind: _Type, name: str) -> bool:
		"""Whether `name` is what a backend calls an accessor of a sibling:
		Kaitai's `attributes_count` beside `attributes`, which Python
		refuses (0062) and C++ and Rust spell `attributes_count_()`
		(26.1448). java_class has several; the member takes a trailing `_`
		in the schema itself (26.1357), so all four spell it alike."""
		from situc.codegen.cpp.names import PREFIXES, SUFFIXES
		siblings = {_name(str(one.get("id")))
		            for one in (kind.spec.get("seq") or [])
		            if isinstance(one, dict) and one.get("id") is not None}
		siblings |= {_name(str(key))
		             for key in (kind.spec.get("instances") or {})}
		siblings.discard(name)
		for one in kind.spec.get("seq") or []:
			# RIFF's value `chunk_id` is `chunk.id`, and C spells both so.
			held = one.get("type") if isinstance(one, dict) else None
			if isinstance(held, str) and name.startswith(
					f"{_name(str(one.get('id')))}_"):
				try:
					inner = self.resolve_type(held, kind).spec
				except _Loss:
					continue
				rest = name[len(_name(str(one.get("id")))) + 1:]
				if any(_name(str(part.get("id"))) == rest
				       for part in (inner.get("seq") or [])
				       if isinstance(part, dict)):
					return True
		return any(name == f"{one}_{suffix}" for one in siblings
		           for suffix in SUFFIXES) \
			or any(name == f"{prefix}_{one}" for one in siblings
			       for prefix in PREFIXES)

	def _scopes(self, kind: _Type) -> list[tuple[str, ...]]:
		return [kind.key[:depth] for depth in range(len(kind.key), -1, -1)]

	def resolve_type(self, text: str, scope: _Type) -> _Type:
		"""A type by name, as Kaitai scopes it; arguments after the name
		are `use`'s to read."""
		parts = tuple(text.split("(")[0].strip().split("::"))
		for base in self._scopes(scope):
			found = self.types.get(base + parts)
			if found is not None:
				return found
		if parts == (str(self.meta.get("id")),):
			return self.root		# itself, as a tree of values names it
		raise _Loss(f"the type `{text}` is not declared here")

	def _type_or_none(self, text: str, scope: _Type) -> _Type | None:
		with contextlib.suppress(_Loss):
			return self.resolve_type(text, scope)
		return None

	def resolve_enum(self, parts: list[str], scope: _Type) -> _Enum:
		for base in self._scopes(scope):
			if base + tuple(parts) in self.enums:
				return self.enums[base + tuple(parts)]
		raise _Loss(f"the enum `{'::'.join(parts)}` is not declared here")

	def is_member(self, name: str, inner: str) -> bool:
		"""Whether `inner`, a word Kaitai has a method by, is a member of
		what `name` names up the tree: SOME/IP's `_parent.header.length`
		(26.1910). It is where every member called `name` is a struct, a
		struct having no methods, and one of them holds it."""
		found = [self._member_type(kind, name) for kind in self.types.values()
		         if name in _held(kind)]
		return all(one is not None for one in found) and any(
			one is not None and inner in _held(one) for one in found)

	def _member_type(self, kind: _Type, name: str) -> _Type | None:
		"""The struct one member of `kind` is, or None."""
		attr = _held(kind)[name]
		if "repeat" in attr or not isinstance(attr.get("type"), str):
			return None
		try:
			return self.resolve_type(attr["type"], kind)
		except _Loss:
			return None

	@staticmethod
	def numbered(kind: _Type, raw: str) -> bool:
		"""Whether `raw` of `kind` reads as an integer."""
		held = [*(kind.spec.get("seq") or []),
		        *(dict(one, id=name) for name, one
		          in (kind.spec.get("instances") or {}).items()
		          if isinstance(one, dict))]
		return any(isinstance(one, dict) and str(one.get("id")) == raw
		           and "repeat" not in one
		           and ("value" in one or ksy_text.MARK in one
		                or bool(_INTEGER.match(str(one.get("type"))))
		                or bool(_BITS.match(str(one.get("type")))))
		           for one in held)

	def _told_by(self, kind: _Type, prefix: list[str]) -> _Told | None:
		"""What `kind` tells of itself where `prefix` reaches it: by members
		that are structs, and not through an arm or an element."""
		told = self.placing.told.get(kind.name)
		path = ".".join(prefix)
		if told is None or not re.fullmatch(r"\w+(\.\w+)*", path) or any(
				path == arm or path.startswith(f"{arm}.")
				for arm in self.state.arm_paths):
			return None
		return told

	def arm_of(self, kind: _Type, raw: str, prefix: list[str]
	           ) -> "tuple[str, _Type | None] | None":
		"""A member in an arm of a struct held, as situ text over `prefix`
		and the struct it is, None of a number (26.1944)."""
		told = self._told_by(kind, prefix)
		if told is None or raw not in told.arms:
			return None
		text, arms, key = told.arms[raw]
		path  = ".".join(prefix)
		held  = self.types.get(key) if key is not None else None
		if key is not None and held is None:
			return None
		text = re.sub("|".join(rf"\b{re.escape(arm)}\b" for arm in sorted(
			arms, key=len, reverse=True)), lambda one: f"{path}.{one[0]}", text)
		for arm in arms:
			self.state.arm_paths[f"{path}.{arm}"] = held
			if arm in told.signed:
				self.state.signed.add(f"{path}.{arm}")
		note = (f"reads `{raw}` of `{path}`, 0 where the message has none, "
		        "where Kaitai fails")
		if note not in self.state.notes:
			self.state.notes.append(note)
		return text, held

	def run_of(self, kind: _Type, raw: str, prefix: list[str]
	           ) -> "tuple[str, _Type | None] | None":
		"""A counted run of a struct held, by its path, and the struct it is
		of, None of numbers (26.1944)."""
		told = self._told_by(kind, prefix)
		if told is None or raw not in told.runs:
			return None
		name, key = told.runs[raw]
		path = f"{'.'.join(prefix)}.{name}"
		if name in told.signed:
			self.state.signed.add(path)
		return path, self.types.get(key) if key is not None else None

	def _tell(self, kind: _Type) -> None:
		"""Keep, for the pass after this, what `kind` tells its holders."""
		state = self.state
		arms = {}
		for raw, text in state.arms.items():
			named = tuple(arm for arm in state.arm_paths if re.search(
				rf"\b{re.escape(arm)}\b", text))
			held = state.arm_paths.get(text)
			arms[raw] = (text, named, held.key if held is not None else None)
		if arms or state.runs:
			self.told[kind.name] = _Told(
				arms, {raw: (self.spell(kind, raw),
				             held.key if held is not None else None)
				       for raw, held in state.runs.items()},
				frozenset(state.signed))

	def inline_value(self, kind: _Type, raw: str, prefix: list[str],
	                 depth: int = 0, elements: bool = False) -> str | None:
		"""A value instance of another struct, which situ has no path to,
		as its expression over that struct's fields reached through
		`prefix`: Kaitai's `hdr.body_size` where `body_size` is
		`len_total - 12` is `(hdr.len_total - 12)`. None where `raw` is no
		value instance."""
		attr = (kind.spec.get("instances") or {}).get(raw)
		if not isinstance(attr, dict) or "value" not in attr:
			return None
		if depth > 8:
			raise _Loss(f"`{raw}`, a value defined in terms of itself")
		text = _Expr(attr["value"], _Within(self, kind, list(prefix), depth,
		                                    elements)).text()
		return f"({text})"

	# -- parameters: `_parent`, `_root` and `params` (0068) ----------------

	@staticmethod
	def _reads(spec: dict[str, Any]) -> tuple[list[str], list[str]]:
		"""A type's expressions, and the type names its members use."""
		texts: list[str] = []
		uses: list[str] = []
		members = [one for one in (spec.get("seq") or []) if isinstance(one,
		                                                                 dict)]
		members += [one for one in (spec.get("instances") or {}).values()
		            if isinstance(one, dict)]
		for attr in members:
			for key in ("size", "repeat-expr", "repeat-until", "if", "pos",
			            "value"):
				if key in attr:
					texts.append(str(attr[key]))
			valid = attr.get("valid")
			texts.extend(str(one) for one in (
				valid.values() if isinstance(valid, dict) else [valid or ""]))
			kind = attr.get("type")
			if isinstance(kind, dict):
				texts.append(str(kind.get("switch-on", "")))
				arms = [str(arm) for arm in (kind.get("cases") or {}).values()]
			elif isinstance(kind, str):
				arms = [kind]
			else:
				arms = []
			for arm in arms:
				uses.append(arm)
				if "(" in arm:
					texts.append(arm[arm.index("("):])
		return texts, uses

	def _wants(self) -> dict[str, list[_Want]]:
		"""Each struct's parameters: its own `params`, each `_parent.path`
		it reads, and each `_root.path` it or anything below it reads --
		which every struct between it and the root then carries down."""
		wants: dict[str, list[_Want]] = {}
		users: dict[str, set[str]] = {}
		pattern = re.compile(r"\b_(parent|root)((?:\._parent)*"
		                     r"(?:\.[a-z][a-z0-9_]*)+)")
		for kind in self.types.values():
			own: list[_Want] = [
				("param", (str(one.get("id")),))
				for one in (kind.spec.get("params") or [])
				if isinstance(one, dict)]
			texts, uses = self._reads(kind.spec)
			for text in texts:
				for match in pattern.finditer(text):
					path: list[str] = []
					for part in match.group(2).split(".")[1:]:
						if part in _METHODS and set(path) - {"_parent"} \
								and not self.is_member(path[-1], part):
							break
						path.append(part)
					want = (match.group(1), tuple(path))
					if path and want not in own:
						own.append(want)
			if str(kind.endian).startswith("marker:"):
				marked: _Want = ("root", (str(kind.endian)[7:],))
				if marked not in own:
					own.append(marked)
			wants[kind.name] = own
			for use in uses:
				try:
					target = self.resolve_type(use, kind)
				except _Loss:
					continue
				users.setdefault(target.name, set()).add(kind.name)
		# A `_root.m.x` where `m` is one of the root's own members is `x` of
		# the struct `m` is, read there: ELF's types under its `header`
		# read `_root.header.bits`, which the root cannot hand to the
		# member it has not read yet. That struct answers it itself and
		# hands it on; the want goes no further up than it. The root
		# answers its own, unless something under it holds it again.
		holders: dict[tuple[str, str], str] = {}
		for top in {kind.root for kind in self.types.values()}:
			for attr in self.types[top].spec.get("seq") or []:
				if isinstance(attr, dict) and isinstance(attr.get("type"),
				                                         str):
					try:
						holders[self.types[top].name, str(attr.get("id"))] \
							= self.resolve_type(attr["type"],
							                    self.types[top]).name
					except _Loss:
						pass
		self.local: dict[tuple[str, _Want], tuple[str, ...]] = {}

		def answers(name: str, want: _Want) -> bool:
			if want[0] != "root":
				return False
			top = self.types[self.by_name[name].root]
			if name == top.name and not any(
					self.by_name[user].root == top.key
					for user in users.get(name, ())):
				self.local[name, want] = want[1]
				return True
			if len(want[1]) > 1 \
					and holders.get((top.name, want[1][0])) == name:
				self.local[name, want] = want[1][1:]
				return True
			return False

		for name, own in wants.items():
			own[:] = [want for want in own if not answers(name, want)]
		# `_root` is carried down through every struct between, and stops
		# where the spec does: an importing file has another root.
		changed = True
		while changed:
			changed = False
			for name, own in wants.items():
				for want in [one for one in own if one[0] == "root"]:
					for user in users.get(name, ()):
						if self.by_name[user].key == self.by_name[name].root \
								or self.by_name[user].root \
								!= self.by_name[name].root \
								or answers(user, want):
							continue
						if want not in wants[user]:
							wants[user].append(want)
							changed = True
				for want in [one for one in own if one[0] == "parent"]:
					for user in users.get(name, ()):
						up = self._handed_down(self.by_name[user], want)
						if up is not None and up not in wants[user]:
							wants[user].append(up)
							changed = True
		self.users = users
		return wants

	@staticmethod
	def _handed_down(holder: _Type, want: _Want) -> _Want | None:
		"""What `holder` must be handed itself to hand down `want`: its own
		parent's where the path goes further up, and the whole of it where
		`holder` is a struct `_outline` or `_group` made, which Kaitai has
		no level for. None where `holder` reads it."""
		path = want[1]
		if holder.spec.get("-situ-through"):
			own = {str(one.get("id")) for one in (holder.spec.get("seq") or [])}
			own |= {str(raw) for raw in (holder.spec.get("instances") or {})}
			own |= {str(one.get("id")) for one in (holder.spec.get("params")
			                                       or [])}
			return None if path[0] in own else want
		return ("parent", path[1:]) if path[0] == "_parent" else None

	def answer_locally(self, kind: _Type, want: _Want) -> str | None:
		"""`_root.m.x` as `kind`'s own `x`, where `kind` is what `m` is, or
		the root itself."""
		path = self.local.get((kind.name, want))
		if path is None:
			return None
		return _Expr(".".join(path), _Scope(self, kind)).text()

	@staticmethod
	def param_name(want: _Want) -> str:
		if want[0] == "param":
			return _name(want[1][0])
		return _name("_".join([want[0], *(part.strip("_")
		                                 for part in want[1])]))

	def _param_type(self, kind: _Type, want: _Want) -> str | None:
		"""The situ type a parameter takes: a declared `params` entry's,
		or the type of what `_parent` or `_root` names, read in a struct
		that holds this one or in the root."""
		if want[0] == "param":
			declared = next((one for one in (kind.spec.get("params") or [])
			                 if isinstance(one, dict)
			                 and str(one.get("id")) == want[1][0]), {})
			return self._number_type(declared, kind, enum=False)
		if want[0] == "root" and len(want[1]) == 1 \
				and want[1][0] in self.markers:
			return self.markers[want[1][0]].name
		if want[0] == "root":
			return self._path_type(self.types[kind.root], list(want[1]))
		found = self._handed_types(kind, want, set())
		if len(found) > 1:
			# Holders whose members differ: what holds each.
			return ("i64" if any(one.startswith("i") for one in found)
			        else "u64")
		return found.pop() if found else None

	def _handed_types(self, kind: _Type, want: _Want,
	                  seen: set[tuple[str, _Want]]) -> set[str]:
		"""The types what `_parent` names has, over each struct holding
		`kind` and, where one only hands it on, over its own holders."""
		found: set[str] = set()
		if (kind.name, want) in seen:
			return found
		seen.add((kind.name, want))
		for name in self.users.get(kind.name, ()):
			holder = self.by_name[name]
			up = self._handed_down(holder, want)
			if up is not None:
				found |= self._handed_types(holder, up, seen)
				continue
			one = self._path_type(holder, list(want[1]))
			if one is not None:
				found.add(one)
		return found

	def _path_type(self, kind: _Type, path: list[str]) -> str | None:
		seq = {str(one.get("id")): one for one in (kind.spec.get("seq") or [])
		       if isinstance(one, dict)}
		attr = seq.get(path[0]) or (kind.spec.get("instances") or {}).get(
			path[0]) or next(
			(one for one in (kind.spec.get("params") or [])
			 if isinstance(one, dict) and str(one.get("id")) == path[0]),
			None)
		if not isinstance(attr, dict):
			return None
		if len(path) > 1:
			try:
				target = self.resolve_type(str(attr.get("type")), kind)
			except _Loss:
				return None
			return self._path_type(target, path[1:])
		if "value" in attr:
			return "i64"
		return self._number_type(attr, kind, enum=False)

	def _number_type(self, attr: dict[str, Any], kind: _Type,
	                 enum: bool = True) -> str | None:
		"""A number's situ type, its enum's where it names one and `enum`
		asks; None for anything else. A parameter takes the number alone:
		situ's must be a scalar, an enum being a type of its own."""
		if ksy_text.MARK in attr:
			return str(attr[ksy_text.MARK])
		text = str(attr.get("type", ""))
		match = _INTEGER.match(text)
		bits = _BITS.match(text)
		if match:
			base = f"{'u' if match.group(1) == 'u' else 'i'}{int(match.group(2)) * 8}"
		elif bits or text == "bool":
			width = int(bits.group(1)) if bits else 1
			base = f"u{next(n for n in (8, 16, 32, 64) if n >= width)}"
		else:
			return None
		if "enum" in attr and enum:
			try:
				found = self.resolve_enum(str(attr["enum"]).split("::"), kind)
			except _Loss:
				return base
			return self._enum_type(found, base)
		return base

	def use(self, text: str, scope: _Type, framed: bool = False
	        ) -> tuple[_Type, str]:
		"""A type where a member uses it: its name, and the arguments
		each parameter it takes is handed (`foo(n = count)`). `framed` is
		whether a size gives it a stream of its own, where Kaitai's `pos`
		counts from (26.1781)."""
		target = self.resolve_type(text, scope)
		explicit: list[str] = []
		if "(" in text:
			inside = text[text.index("(") + 1:text.rindex(")")]
			depth, start = 0, 0
			for index, char in enumerate(inside + ","):
				if char in "([":
					depth += 1
				elif char in ")]":
					depth -= 1
				elif char == "," and depth == 0:
					explicit.append(inside[start:index].strip())
					start = index + 1
		params = [want for want in self.wants.get(target.name, [])
		          if want[0] == "param"]
		args = []
		for want in self.wants.get(target.name, []):
			if self._param_type(target, want) is None:
				continue
			if want[0] == "param":
				position = params.index(want)
				if position >= len(explicit):
					raise _Loss(f"`{target.name}` handed too few arguments")
				value = self._argument(explicit[position], scope,
				                       target.spec["params"][position])
			elif want[0] == "parent" and (
					up := self._handed_down(scope, want)) is not None:
				value = _Scope(self, scope).param(up)
			elif want[0] == "root" and scope.root != target.root:
				raise _Loss(f"`{target.name}` reads `_root."
				            f"{'.'.join(want[1])}` of the spec it is "
				            "imported from, held here outside it")
			elif want[0] == "parent" or scope.key == target.root:
				value = _Expr(".".join(want[1]), _Scope(self, scope)).text()
			else:
				value = (self.answer_locally(scope, want)
				         or _Scope(self, scope).param(want))
			args.append(f"{self.param_name(want)} = {value}")
		self._refer(scope, target)
		if framed or self.based:
			self.framed.add(target.name)
		else:
			for holder in self.stream_of or {scope.name}:
				self.plain.setdefault(holder, set()).add(target.name)
		return target, (f"{target.name}({', '.join(args)})" if args
		                else target.name)

	def _argument(self, text: str, scope: _Type,
	              param: dict[str, Any]) -> str:
		"""What a parameter is handed: a number. One `_outline` made is a
		size, which is no less than zero, or a condition, which is 0 or 1."""
		if param.get("-situ-held") == "frame":
			value = self._size(text, scope)
		else:
			expr = _Expr(text, _Scope(self, scope, numbers=True,
			                          elements=True))
			value = expr.text()
			if param.get("-situ-held") == "condition" \
					and value not in expr.truths:
				value = f"({value}) != 0"
		self._numbers(value, scope)
		return value

	def enum_number(self, path: list[str], scope: _Type) -> int:
		"""The number an enum's label stands for."""
		enum = self.resolve_enum(path[:-1], scope)
		for value, label in enum.spec.items():
			if isinstance(label, dict):
				label = label.get("id")
			if str(label) == path[-1] and isinstance(value, int):
				return value
		raise _Loss(f"`{'::'.join(path)}` is no label of its enum")

	def _refer(self, holder: _Type, target: _Type) -> None:
		self.refs.setdefault(holder.name, set()).add(target.name)

	# -- pieces of a member -------------------------------------------------

	def _scalar(self, kind: str, scope: _Type) -> tuple[str, int, Any]:
		"""A Kaitai number's situ type, its width in bytes (0 for bits)
		and the byte order it is read in."""
		match = _INTEGER.match(kind)
		if match:
			width = int(match.group(2))
			return (f"{'u' if match.group(1) == 'u' else 'i'}{width * 8}",
			        width, match.group(3) or scope.endian)
		match = _FLOAT_TYPE.match(kind)
		if match:
			width = int(match.group(1))
			return f"f{width * 8}", width, match.group(2) or scope.endian
		match = _BITS.match(kind)
		if match:
			order = match.group(2) or scope.bits
			if ("lsb_first" if order == "le" else "msb_first") \
					!= (self.state.bit_order or self.bit_order):
				raise _Loss(f"`{kind}`, bits in the other order from the "
				            "file's")
			return f"u{match.group(1)}", 0, None
		raise _Loss(f"the type `{kind}`")

	def _endian(self, width: int, endian: Any) -> list[str]:
		if width <= 1 or endian is None:
			return []
		if isinstance(endian, dict):
			raise _Loss("a byte order chosen at run time")
		if str(endian).startswith("marker:"):
			return []		# the struct's own, from its marker
		if (endian == "le") == self.little and not self.state.marked:
			return []
		# In a struct whose order a marker chooses, a field's stated order
		# is said whatever the file's is: the struct's is not the file's.
		return [f"endian = {'little' if endian == 'le' else 'big'}"]

	def _enum_type(self, enum: _Enum, base: str) -> str:
		if base not in enum.widths:
			enum.widths[base] = (enum.name if not enum.widths
			                     else self._unique(enum.key + (base,)))
			self.global_names.add(enum.widths[base])
		return enum.widths[base]

	def _size(self, text: Any, scope: _Type) -> str:
		"""A size. Kaitai refuses a negative one when it reads it; situ
		must know it cannot be, so a difference is held at zero -- which
		accepts a message Kaitai refuses, and is said."""
		size = _Expr(text, _Scope(self, scope, elements=True)).text()
		if self._may_be_negative(size, scope):
			self.state.notes.append(f"the size `{text}` may be negative; "
			                        "held at zero, where Kaitai refuses it")
			return f"max({size}, 0)"
		return size

	def _may_be_negative(self, text: str, scope: _Type | None = None) -> bool:
		"""Whether situ text may be negative: a difference, a minus, or a
		name read signed -- a signed field, or a `let` that is, here or
		through a member struct: quake's `header.num_skins` is an `s4`,
		and as a count situ refused it (26.1359)."""
		text, read = _without_elements(text)
		if "-" in _without_complements(text):
			return True
		if any(one in self.state.signed for one in read):
			return True
		names = set(re.findall(r"[a-z_][a-z0-9_.]*", text))
		if names & self.state.signed:
			return True
		for name in names:
			if "." not in name or scope is None:
				continue
			attr = self._path_field(name, scope)
			number = _INTEGER.match(str(attr.get("type", ""))) if attr else None
			if number and number.group(1) == "s":
				return True
		return False

	def _valid(self, attr: dict[str, Any], scope: _Type) -> list[str]:
		valid = attr.get("valid")
		if valid is None:
			return []
		if not isinstance(valid, dict):
			valid = {"eq": valid}
		out = []
		for key, value in valid.items():
			text = _Expr(value, _Scope(self, scope)).text()
			if _SPELLED_CONDITIONAL.search(text):
				# A bound is arithmetic over values, and a comparison is
				# not one: the spelled conditional is a size's and a
				# `let`'s, not a bound's (dfu's version, 26.1366).
				raise _Loss("a conditional expression (`?:`) in a bound")
			if "size(" in text:
				raise _Loss("a size in a bound")
			if not re.fullmatch(r"-?[0-9]+", text) \
					and re.match(r"u8", str(attr.get("type"))):
				# situ compares in a signed 64-bit type, which does not
				# hold a `u64` beside another field (26.1783).
				raise _Loss("a 64-bit number held to another field")
			if key == "eq":
				out.append(f"must_eq = {text}")
			elif key in ("min", "max"):
				out.append(f"{key} = {text}")
			else:
				raise _Loss(f"`valid: {key}`")
		return out

	def _count(self, attr: dict[str, Any], scope: _Type,
	           element: _Type | None) -> str:
		"""The brackets after a member's name, from its `repeat`."""
		repeat = attr.get("repeat")
		if repeat is None:
			return ""
		if repeat == "eos":
			return "[remaining]"
		if repeat == "expr":
			return f"[{self._size(attr.get('repeat-expr'), scope)}]"
		if repeat == "until":
			# `... or _io.eof` is situ's `| end`: the run also stops where
			# its frame does.
			text = str(attr.get("repeat-until"))
			parts = [one.strip() for one in re.split(r"\bor\b", text)]
			at_end = "_io.eof" in parts
			rest = " or ".join(one for one in parts if one != "_io.eof")
			if at_end and not rest:
				return "[remaining]"
			try:
				until = _Expr(rest, _Scope(self, scope), element=element,
				              until=True).text()
			except _Loss as why:
				if not at_end:
					raise
				self.state.notes.append(
					f"read to the end of its frame, where Kaitai also stops "
					f"at `{rest}` ({why})")
				return "[remaining]"
			return (f"[] while (!({until}))"
			        + (" | end" if at_end else ""))
		raise _Loss(f"`repeat: {repeat}`")

	def _trimmed(self, attr: dict[str, Any], scope: _Type) -> None:
		"""Say where Kaitai's value is shorter than the bytes: `strz` in a
		`size` ends at its terminator and `pad-right` drops the padding,
		and situ's run is every byte of the size. `[nul_terminated]` is
		not it, refusing a field that is full."""
		zero = 0 if attr.get("type") == "strz" else None
		terminator = attr.get("terminator", zero)
		if terminator is not None:
			kept = ", itself included" if attr.get("include") else ""
			self.state.notes.append(
				f"every byte of its size is read, where Kaitai's value ends "
				f"at the first {_byte(terminator)}{kept}")
		if attr.get("pad-right") is not None:
			self.state.notes.append(
				f"every byte of its size is read, where Kaitai drops each "
				f"trailing {_byte(attr['pad-right'])}")

	def _bytes(self, attr: dict[str, Any], scope: _Type, name: str,
	           attrs: list[str]) -> str:
		"""Bytes or a string: sized, to the end, or up to a terminator."""
		tail = f" [{', '.join(attrs)}]" if attrs else ""
		rest = re.fullmatch(r"\s*_io\.size\s*-\s*_io\.pos\s*(?:-\s*(\d+))?\s*",
		                    str(attr.get("size", "")))
		if rest:
			# To the end but for what follows: situ's `[remaining]` before
			# fixed members, which the layout leaves room for, so it holds
			# where Kaitai's count is exactly theirs.
			if self.state.tail != int(rest.group(1) or 0):
				raise _Loss(f"`size: {attr['size']}`, not the bytes the "
				            "members after it take")
			self._trimmed(attr, scope)
			if ksy_width.TRAILED in attr:
				self.state.notes.append(
					f"what is ahead of `{attr[ksy_width.TRAILED]}`, which "
					"Kaitai reads from the file's end, over what stands "
					"before it where the file is short")
			return f"u8 {name}[remaining]{tail};"
		if "size" in attr:
			size = self._size(attr["size"], scope)
			self._trimmed(attr, scope)
			return f"u8 {name}[{size}]{tail};"
		if attr.get("size-eos"):
			self._trimmed(attr, scope)
			return f"u8 {name}[remaining]{tail};"
		terminator = attr.get("terminator",
		                      0 if attr.get("type") == "strz" else None)
		if terminator is not None:
			if not isinstance(terminator, int) or not 0 <= terminator < 256:
				raise _Loss(f"the terminator {terminator!r}")
			encoding = str(attr.get("encoding") or scope.encoding)
			if attr.get("type") in ("str", "strz") and re.search(
					r"UTF-?(16|32)|UCS-?[24]", encoding, re.IGNORECASE):
				# A terminator as wide as a character, at a character's
				# start: `41 00` of UTF-16 holds no end.
				raise _Loss(f"a terminator in {encoding}, wider than a byte")
			if attr.get("include"):
				self.state.notes.append("its terminator is no part of the "
				                        "value, where Kaitai includes it")
			scan = "until" if attr.get("consume", True) else "before"
			# `eos-error: false` takes a string the stream's end cut.
			end = " | end" if attr.get("eos-error") is False else ""
			return f'u8 {name}[] {scan} "\\x{terminator:02x}"{end}{tail};'
		raise _Loss("bytes with no size, terminator or `size-eos`")

	# -- members ------------------------------------------------------------

	def member(self, attr: dict[str, Any], scope: _Type, name: str
	           ) -> tuple[list[str], int]:
		"""The member's lines, and its width in bits if it is a bit
		field."""
		pads = self._pads(attr, scope)
		if pads is not None:
			return [f"pad_to({pads}) [preserve];"], 0
		if ksy_varint.MARK in attr:
			return [f"{self._varint(attr)} {name};"], 0
		for key in ("process", "io", "parent"):
			if key in attr:
				raise _Loss(f"`{key}: {attr[key]}`")
		if attr.get("eos-error") is False and (
				"size" in attr or attr.get("size-eos")
				or attr.get("type") not in (None, "str", "strz")):
			raise _Loss("`eos-error: false`, a read allowed to fall short")
		known = _IGNORED | {"type", "size", "size-eos", "terminator",
		                    "contents", "repeat", "repeat-expr", "repeat-until",
		                    "if", "enum", "valid", "pos", "value", "eos-error"}
		for key in attr:
			if key not in known:
				raise _Loss(f"`{key}`")
		if "contents" in attr:
			if "repeat" in attr:
				# ICC pads a colour's name with a run of zero bytes, which
				# one preamble read as the first of them (26.1780).
				return [self._strings(attr, scope, name, [])], 0
			return [self._magic(attr)], 0
		kind = attr.get("type")
		try:
			attrs = self._valid(attr, scope)
		except _Loss:
			self.state.checks.append((self.member_at[1], attr))
			attrs = []
		if "size" in attr and "repeat" in attr \
				and kind not in (None, "str", "strz") \
				and _INDEXED.search(str(attr["size"])):
			# Its size is one of the numbers a table holds: the element
			# is a struct handed that number (26.1897).
			raise _Loss("a run of members sized by `_index`", "frame")
		if isinstance(kind, dict):
			if "repeat" in attr:
				raise _Loss("a run of a `switch-on`", "element")
			if attrs:
				self._unheld("a `switch-on`")
			return self._switch(attr, kind, scope, name), 0
		if ksy_text.MARK in attr:
			return [self._decimal(attr, name)], 0
		if kind is None or kind in ("str", "strz"):
			if "repeat" in attr:
				return [self._strings(attr, scope, name, attrs)], 0
			return [self._bytes(attr, scope, name, attrs)], 0
		kind = str(kind)
		if _plain_kind(kind):
			situ, width, endian = self._scalar(kind, scope)
			bits = int(situ[1:]) if width == 0 else 0
			order = self._endian(width, endian)
			enum: _Enum | None = None
			if "enum" in attr:
				try:
					enum = self.resolve_enum(str(attr["enum"]).split("::"),
					                         scope)
				except _Loss as why:
					self.state.notes.append(f"read as a number: {why}")
			if enum is not None:
				if order:
					self.state.notes.append(
						f"read as `{situ}`: the enum `{attr['enum']}` is "
						"left off, its byte order not the file's")
				else:
					situ = self._enum_type(enum, situ)
					self.state.enum_fields.add(name)
			if "size" in attr:
				raise _Loss("a size on a number")
			count = self._count(attr, scope, None)
			if bits and count:
				raise _Loss("a run of bit fields")
			if bits and attrs:
				self.state.checks.append((self.member_at[1], attr))
				attrs = []
			if count and attrs:
				# situ bounds a number, not a run of them: the constraint
				# moves no byte, so the run stays and accepts more.
				self.state.notes.append("its `valid` is not kept on a run; it "
				                        "accepts what Kaitai refuses")
				attrs = []
			attrs = order + attrs
			tail = f" [{', '.join(attrs)}]" if attrs else ""
			return [f"{situ} {name}{count}{tail};"], bits
		if attrs:
			self.state.checks.append((self.member_at[1], attr))
		self.state.repeated = "repeat" in attr
		try:
			target, used = self.use(
				kind, scope, "size" in attr or bool(attr.get("size-eos")))
		finally:
			self.state.repeated = False
		if target.name in self.incomplete and "size" not in attr:
			raise _Loss(f"`{target.name}` is cut short, so where it ends is "
			            "not known")
		if "size" in attr or attr.get("size-eos"):
			if "repeat" in attr:
				raise _Loss("a run of sized members", "element")
			if attr.get("size-eos"):
				return [f"{used} {name};"], 0
			size = self._size(attr["size"], scope)
			return [f"variant {_stem(name)}_frame[{size}] switch "
			        f"({self._discriminant(size)}) {{",
			        f"\tdefault: {used} {name};", "}"], 0
		return [f"{used} {name}{self._count(attr, scope, target)};"], 0

	def _rule(self, raw: str, attr: dict[str, Any], kind: _Type
	          ) -> list[str]:
		"""A member's `valid` as a `when` over the struct, where it is no
		one bound (26.1905): it refuses what Kaitai refuses, and what it
		cannot say is a loss of the check alone, no byte moving."""
		state, member = self.state, (kind.key, f"{raw}?valid")
		state.notes = []
		try:
			if refused := self.refused.get(member):
				raise _Loss(f"situ refuses it: {refused[-1]}")
			if "repeat" in attr:
				raise _Loss("on a run")
			if "if" in attr and attr.get("size") != 0:
				raise _Loss("of a member read only under a condition")
			held = _unwrapped(_Expr(self._asked(raw, attr, kind),
			                        _Scope(self, kind, numbers=True)).text())
			heads = state.fields | {one.split(".")[0]
			                        for one in state.alias.values()}
			held = re.sub(r"(?<![\w.])[a-z_]\w*(?!\w*\()",
			              lambda hit: f"{kind.name}.{hit[0]}"
			              if hit[0] in heads else hit[0], held)
		except _Loss as why:
			self.lossy.append(f"{kind.where}.{raw}: its `valid` is not kept "
			                  f"({why}); it accepts what Kaitai refuses")
			return []
		self.lossy.extend(f"{kind.where}.{raw}: {note}"
		                  for note in dict.fromkeys(state.notes))
		name = base = f"{self.spell(kind, raw)}_valid"
		if name in self.rules:
			name = base = f"{kind.name}_{base}"
		number = 1
		while name in self.rules:
			number += 1
			name = f"{base}_{number}"
		self.rules.add(name)
		what = f"`{raw}`" if attr.get("id", raw) and not re.fullmatch(
			r"_unnamed\d+", raw) else kind.name
		return self._tag([f"when !({held})",
		                  f"\trefuse {name} \"{what} is not valid\";"],
		                 member[1]) + [""]

	def _asked(self, raw: str, attr: dict[str, Any], kind: _Type) -> str:
		"""What a `valid` asks, as one Kaitai expression."""
		valid = attr["valid"]
		said: list[str] = []

		def one_of(text: Any) -> str:
			return (str(text) if re.fullmatch(r"[\w.:]+", str(text))
			        else f"({text})")

		for key, value in (valid if isinstance(valid, dict)
		                   else {"eq": valid}).items():
			if isinstance(value, bool):
				value = str(value).lower()
			if key in ("eq", "min", "max"):
				sign = {"eq": "==", "min": ">=", "max": "<="}[key]
				said.append(f"{raw} {sign} {one_of(value)}")
			elif key == "any-of" and isinstance(value, list):
				said.append(" or ".join(f"{raw} == {one_of(one)}"
				                        for one in value))
			elif key == "in-enum" and "enum" in attr:
				if value == "true":
					said.append(self._labelled(raw, self.resolve_enum(
						str(attr["enum"]).split("::"), kind)))
			elif key == "expr":
				said.append(re.sub(r"(?<![\w.])_(?!\w)", raw, str(value)))
			else:
				raise _Loss(f"`valid: {key}`")
		if attr.get("size") == 0 and "if" in attr:
			said = [f"not ({attr['if']}) or ({' and '.join(said) or 'true'})"]
		return " and ".join(f"({one})" for one in said) or "true"

	@staticmethod
	def _labelled(raw: str, enum: _Enum) -> str:
		"""Whether `raw` is one of an enum's labels, in stretches."""
		stretches: list[list[int]] = []
		for one in sorted(int(value) for value in enum.spec):
			if stretches and stretches[-1][1] == one - 1:
				stretches[-1][1] = one
			else:
				stretches.append([one, one])
		return " or ".join(
			f"{raw} == {low}" if low == high
			else f"({raw} >= {low} and {raw} <= {high})"
			for low, high in stretches) or "false"

	def _decimal(self, attr: dict[str, Any], name: str) -> str:
		"""Text whose number alone is asked for, as the number (26.1906)."""
		situ = attr[ksy_text.MARK]
		self.state.notes.append(
			"read as a decimal number alone: its digits, and nothing before "
			"them, where Kaitai's `to_i` is the target language's")
		if "size" in attr:
			return f"decimal {situ} {name}[{attr['size']}] [padded];"
		end = attr.get("terminator", 0)
		return f'decimal {situ} {name} until "\\x{end:02x}" max 20;'

	def _varint(self, attr: dict[str, Any]) -> str:
		"""The `varint_type` a number of varying length is of (26.1904)."""
		encoding = attr[ksy_varint.MARK]
		if encoding not in self.varints:
			self.varints[encoding] = self._unique((encoding,))
		if encoding == "be128":
			self.state.notes.append("refused past 64 bits, where Kaitai's "
			                        "value is of the last eight groups")
		if attr["-situ-left"]:
			self.state.notes.append("one number, without `"
			                        + "`, `".join(attr["-situ-left"]) + "`")
		return self.varints[encoding]

	def _pads(self, attr: dict[str, Any], scope: _Type) -> int | None:
		"""What a member pads to, itself or as a type that holds nothing
		else, where situ counts from the same place (26.1903)."""
		pads = ksy_padding.padded_to(attr)
		if pads is None and isinstance(attr.get("type"), str):
			inner = self._declared(attr["type"], scope)
			pads  = None if inner is None or inner is self.root \
				else ksy_padding.only_padding(inner.spec)
			if pads is not None and {"if", "repeat", "size"} & set(attr):
				raise _Loss("a type of padding alone, which is written "
				            "where it stands")
		if pads is None:
			return None
		if pads not in self.starts:
			self.starts[pads] = ksy_padding.Starts(self.types, self._declared,
			                                       pads)
		if scope.key not in self.starts[pads].aligned:
			raise _Loss(f"pads the stream to a multiple of {pads}, where "
			            f"`{scope.name}` may start at none and situ counts "
			            "from there")
		return pads

	def _declared(self, text: str, scope: _Type) -> _Type | None:
		try:
			return self.resolve_type(text, scope)
		except _Loss:
			return None

	@staticmethod
	def _magic(attr: dict[str, Any]) -> str:
		contents = attr["contents"]
		items = contents if isinstance(contents, list) else [contents]
		data = b"".join(item.encode("utf-8") if isinstance(item, str)
		                else bytes([item]) for item in items)
		literal = "".join(f"\\x{byte:02x}" for byte in data)
		return f'preamble u8[{len(data)}] = "{literal}";'

	def _unheld(self, where: str) -> None:
		self.state.notes.append(f"its `valid` is not kept on {where}; it "
		                        "accepts what Kaitai refuses")

	def _strings(self, attr: dict[str, Any], scope: _Type, name: str,
	             attrs: list[str]) -> str:
		"""A run of byte strings, or of one magic, which situ says as a run
		of structs each holding one: `u8 value[...]`, the length a parameter
		the run hands every element where it is not a constant (0068)."""
		if attrs or attr.get("size-eos"):
			raise _Loss("a run of byte strings to the end, or with `valid`")
		item = self._unique((f"{scope.name}_{_stem(name)}_item",))
		self.global_names.add(item)
		one = {key: value for key, value in attr.items()
		       if key not in ("repeat", "repeat-expr", "repeat-until")}
		handed = ""
		if "contents" in one:
			body = [f"\t{self._magic(one)}"]
		elif "size" in one and not isinstance(one["size"], int):
			self.state.repeated = True
			try:
				size = self._size(one["size"], scope)
			finally:
				self.state.repeated = False
			self._trimmed(one, scope)
			handed = f"(n_bytes = {size})"
			body = ["\tparameter u64 n_bytes [stream];",
			        "\tu8 value[n_bytes];"]
		else:
			body = [f"\t{self._bytes(one, scope, 'value', [])}"]
		self.state.extra.extend(self._tag([f"struct {item} {{", *body, "}"])
		                        + [""])
		count = self._count(attr, scope, None)
		return f"{item}{handed} {name}{count};"

	def _discriminant(self, size: str) -> str:
		"""A sized variant's: any number read before it serves, since its
		one arm is a default; the first the size names, else the last."""
		tokens: list[str] = re.findall(
			r"[a-z_][a-z0-9_]*(?:\.[a-z_][a-z0-9_]*)*", size)
		for token in tokens:
			if token in self.state.scalars or token in self.state.lets:
				return token
			head, _, rest = token.partition(".")
			if rest and "." not in rest and head in {
					self.spell_of(raw) for raw in self.state.types}:
				return token
		if self.state.scalars:
			return self.state.scalars[-1]
		raise _Loss("a sized member before any number (a sized variant "
		            "switches on one)", "frame")

	def spell_of(self, raw: str) -> str:
		return _name(raw)

	def _fresh(self, name: str) -> str:
		candidate, number = name, 1
		while candidate in self.state.names:
			number += 1
			candidate = f"{name}_{number}"
		self.state.names.add(candidate)
		return candidate

	def _switch(self, attr: dict[str, Any], kind: dict[str, Any],
	            scope: _Type, name: str) -> list[str]:
		on_text = kind.get("switch-on", "")
		on = _Expr(on_text, _Scope(self, scope, elements=True)).text()
		if self.state.reads_an_arm(on):
			raise _Loss(f"a switch on `{on_text}`, which is not in every "
			            "message", "switch")
		if on not in self.state.scalars and not re.fullmatch(
				r"[a-z_][a-z0-9_]*(\.[a-z_][a-z0-9_]*)+", on):
			self._numbers(on, scope)
			raise _Loss(f"a switch on `{on_text}`, not a number read before "
			            "it", "switch")
		if "enum" in attr:
			self.state.notes.append(f"its numbers are read without the enum "
			                        f"`{attr['enum']}`")
		size = None
		if "size" in attr:
			size = self._size(attr["size"], scope)
		elif attr.get("size-eos"):
			size = "remaining"
		arms, default = [], None
		for label, arm in (kind.get("cases") or {}).items():
			arm_text = str(arm)
			if isinstance(arm, dict):
				raise _Loss(f"the arm {arm!r}")
			if label == "_":
				default = arm_text
				continue
			if isinstance(label, bool):
				label = int(label)
			if isinstance(label, str):
				if '"' in label or "'" in label:
					raise _Loss("a switch over strings")
				case = _Expr(label, _Scope(self, scope)).text()
				if on not in self.state.enum_fields and "::" in label:
					# A discriminant read as a number -- a parameter, or
					# an enum left off for its byte order -- takes the
					# labels' numbers: a label is a constant of its enum.
					case = str(self.enum_number(label.split("::"), scope))
			elif isinstance(label, int):
				case = str(label)
			else:
				raise _Loss(f"the case {label!r}")
			arms.append((case, arm_text))
		lines = [f"variant {name}"
		         + (f"[{size}]" if size and size != "remaining" else "")
		         + f" switch ({on}) {{"]
		for case, arm_text in arms:
			label = str((kind.get(ksy_switch.LABELS) or {}).get(
				int(case) if case.isdigit() else None, ""))
			tail = _name(label.strip("\"'") if label[:1] in ("'", '"')
			             else case.split(".")[-1]).strip("_") or case
			arm_name = self._fresh(f"{_stem(name)}_{tail}")
			lines.append(f"\tcase {case}: "
			             f"{self._arm(arm_text, scope, arm_name, size)}"
			             + (f"\t// {label}" if label.isascii() and label
			                else ""))
		if default is not None:
			lines.append(f"\tdefault: "
			             f"{self._arm(default, scope, self._fresh(_stem(name) + '_other'), size)}")
		elif size:
			lines.append("\tdefault: opaque;")
		else:
			self.absent = True
			lines.append(f"\tdefault: absent {self._fresh(_stem(name) + '_none')};")
		lines.append("}")
		return lines

	def _arm(self, kind: str, scope: _Type, name: str, size: str | None
	         ) -> str:
		if kind in ("str", "strz", "bytes"):
			if size is None:
				raise _Loss("bytes in an arm with no size")
			self._trimmed({"type": kind}, scope)
			return f"u8 {name}[remaining];"
		if _plain_kind(kind):
			situ, width, endian = self._scalar(kind, scope)
			if width == 0:
				raise _Loss("bits in an arm")
			attrs = self._endian(width, endian)
			return f"{situ} {name}" + (f" [{', '.join(attrs)}]" if attrs
			                           else "") + ";"
		target, used = self.use(kind, scope, bool(size))
		if not size and target.name in self.incomplete:
			raise _Loss(f"`{target.name}` is cut short, so where it ends is "
			            "not known")
		return f"{used} {name};"

	def _conditional(self, attr: dict[str, Any], lines: list[str],
	                 scope: _Type, name: str) -> list[str]:
		"""`if:` as a variant with an empty arm, which needs the condition
		to be a number compared with a constant, or a flag."""
		if re.fullmatch(r"\s*not\s+_io\s*\.\s*eof\s*", str(attr["if"])):
			return self._at_the_end(lines, scope, name)
		condition = _Expr(attr["if"], _Scope(self, scope, elements=True)).text()
		if self.state.reads_an_arm(condition):
			raise _Loss(f"`if: {attr['if']}`, of what is not in every "
			            "message", "condition")
		if condition.split(" ")[0] not in self.state.enum_fields:
			condition = _Expr(attr["if"], _Scope(self, scope,
			                                     numbers=True)).text()
		value = r"-?[0-9]+|[a-z_][a-z0-9_]*\.[a-z_][a-z0-9_]*"
		path = r"[a-z_][a-z0-9_]*(?:\.[a-z_][a-z0-9_]*)*"
		several = self._several_cases(condition, path, value)
		match = re.fullmatch(rf"({path}) (==|!=|>|>=|<) ({value})", condition)
		negated = re.fullmatch(rf"!\(({path})\)", condition)
		listed: list[str] = []
		if several is not None:
			on, op, listed = several
			case = listed[0]
		elif match:
			on, op, case = match.groups()
			# Against zero, an unsigned number's `> 0`, `>= 1` and `< 1`
			# are `!= 0`, `!= 0` and `== 0`: still one arm against the rest.
			if (op, case) in ((">", "0"), (">=", "1")) \
					and on not in self.state.signed:
				op, case = "!=", "0"
			elif (op, case) == ("<", "1") and on not in self.state.signed:
				op, case = "==", "0"
			elif op not in ("==", "!="):
				on = ""
		elif negated:
			on, op, case = negated.group(1), "==", "0"
		elif re.fullmatch(path, condition):
			on, op, case = condition, "!=", "0"
		else:
			on = ""
		if len(lines) != 1 or lines[0].startswith(("variant", "preamble")):
			raise _Loss("a condition on a variant or a preamble", "holder")
		if not on or not self._number_path(on, scope):
			direct = self._switched(condition, scope, name)
			if direct is not None and "[remaining]" not in lines[0]:
				self.absent = True
				return [f"variant {self._fresh(_stem(name) + '_if')} "
				        f"switch ({direct}) {{",
				        "\tcase 0: absent "
				        f"{self._fresh(_stem(name) + '_absent')};",
				        f"\tdefault: {self._wrap_run(lines, scope, name)[0]}",
				        "}"]
			raise _Loss(f"`if: {attr['if']}`, not a number read before it "
			            "against a constant", "condition")
		if "[remaining]" in lines[0] and self.state.tail != 0:
			# A run to the frame's end must be its last member, and an
			# arm cannot say that the members after it are absent too.
			# As the last, nothing follows to be absent: JPEG's entropy-
			# coded data after SOS (26.1359).
			raise _Loss("a run to the end under a condition")
		lines = self._wrap_run(lines, scope, name)
		self.absent = True
		none = f"absent {self._fresh(_stem(name) + '_absent')};"
		if len(listed) > 1:
			# Several constants: `marker != soi and marker != eoi`, JPEG's
			# segment body, is two cases holding nothing; `kind == a or
			# kind == b` is two cases holding the member, under names of
			# their own since an arm names its member (26.1359).
			if op == "!=":
				arms = [f"\tcase {one}: absent "
				        f"{self._fresh(_stem(name) + '_absent')};"
				        for one in listed]
				return [f"variant {self._fresh(_stem(name) + '_if')} switch ({on}) {{",
				        *arms, f"\tdefault: {lines[0]}", "}"]
			raise _Loss("a condition true for several constants",
			            "condition")
		if op == "==":
			return [f"variant {self._fresh(_stem(name) + '_if')} switch ({on}) {{",
			        f"\tcase {case}: {lines[0]}", f"\tdefault: {none}", "}"]
		return [f"variant {self._fresh(_stem(name) + '_if')} switch ({on}) {{",
		        f"\tcase {case}: {none}", f"\tdefault: {lines[0]}", "}"]

	def _in_an_arm(self, attr: dict[str, Any], body: list[str], kind: _Type,
	               raw: str, name: str) -> None:
		"""What a size behind a member under a condition may read of it: an
		integer, or the fields of a struct (26.1896), by its variant."""
		text  = attr.get("type")
		found = re.match(r"variant (\w+) switch \((?!remaining\))", body[0])
		if found is None or "repeat" in attr or "size" in attr \
				or not isinstance(text, str) or text in ("str", "strz") \
				or "-situ-outlined" in attr:
			return
		number = _INTEGER.match(text)
		held   = None
		if number is None:
			if _plain_kind(text):
				return
			with contextlib.suppress(_Loss):
				held = self.resolve_type(text, kind)
			if held is None:
				return
		path = f"{found.group(1)}.{name}"
		self.state.arms[raw]       = path
		self.state.arm_paths[path] = held
		if number is not None and number.group(1) == "s":
			self.state.signed.add(path)

	def _in_the_arms(self, body: list[str], raw: str, name: str) -> None:
		"""A number switched on -- ELF's offsets, of 32 bits or 64 -- as its
		arms added up, all but one of them 0 (26.1896)."""
		found = []
		for line in body[1:-1]:
			if re.fullmatch(r"\t(case [^:]+|default): absent \w+;", line):
				continue
			arm = re.fullmatch(r"\t(?:case [^:]+|default): u\d+ (\w+)"
			                   r"(?: \[[^]]*\])?;", line)
			if arm is None:
				return
			found.append(f"{name}.{arm.group(1)}")
		if found:
			self.state.arm_paths.update(dict.fromkeys(found))
			self.state.arms[raw] = (found[0] if len(found) == 1
			                        else f"({' + '.join(found)})")

	def _in_a_frame(self, attr: dict[str, Any], body: list[str],
	                kind: _Type, raw: str) -> None:
		"""A struct of a stated size, which is the one arm of a variant of
		that size: BMP's header, by its fields (26.1896)."""
		held  = re.fullmatch(r"\tdefault: \w+(?:\(.*\))? (\w+);",
		                     body[1]) if len(body) == 3 else None
		frame = re.match(r"variant (\w+)\[.+\] switch \((?!remaining\))",
		                 body[0])
		if held is None or frame is None \
				or not isinstance(attr.get("type"), str) \
				or _plain_kind(attr["type"]):
			return
		with contextlib.suppress(_Loss):
			path = f"{frame.group(1)}.{held.group(1)}"
			self.state.arm_paths[path] = self.resolve_type(attr["type"], kind)
			self.state.arms[raw]       = path

	def _switched(self, condition: str, scope: _Type, name: str) -> str | None:
		"""`condition` where situ switches on it as it is (26.1882) and a
		later member, or a holder, asks for this one, which a struct handed the condition
		would put out of its reach. Elsewhere that struct is written, as it
		was before situ could."""
		spec  = scope.spec
		later = [one for one in spec.get("seq") or [] if isinstance(one, dict)]
		at    = next((index for index, one in enumerate(later)
		              if self.spell(scope, str(one.get("id"))) == name),
		             len(later))
		if at == len(later):
			return None
		raw = re.escape(str(later[at].get("id")))
		if not re.search(rf"\b{raw}\b",
		                 repr([later[at + 1:], spec.get("instances")])) \
				and not any(re.search(rf"\.{raw}\b", text)
				            for kind in self.types.values()
				            for text in self._reads(kind.spec)[0]):
			return None
		number = r"(?:0|[1-9][0-9]{0,8})"
		path   = r"[a-z_][a-z0-9_]*(?:\.[a-z_][a-z0-9_]*)*"
		read   = rf"(?:{path}|\({path} & {number}\)|{path} & {number})"
		one    = rf"{read}(?: (?:==|!=|<=|>=|<|>) {number})"
		if not re.fullmatch(rf"{one}|\({one}\)(?: (?:&&|\|\|) \({one}\))*",
		                    condition):
			return None
		if any(held in self.state.signed or not self._number_path(held, scope)
		       for held in re.findall(path, condition)):
			return None
		return condition

	def _at_the_end(self, lines: list[str], scope: _Type, name: str
	                ) -> list[str]:
		"""`if: not _io.eof`: a member there where the stream has more, as
		the arm the frame's length selects (26.1125) -- which the frame
		must end with, so the last member of a struct whose own stream it
		is."""
		if self.state.tail != 0 or (
				scope is not self.root and self.placing.of(
					scope.name, self.types[scope.root].name) != "itself"):
			raise _Loss("`if: not _io.eof` of a member that is not the last "
			            "of its stream")
		if len(lines) != 1 or lines[0].startswith(("variant", "preamble")):
			raise _Loss("a condition on a variant or a preamble", "holder")
		lines = self._wrap_run(lines, scope, name)
		self.absent = True
		return [f"variant {self._fresh(_stem(name) + '_if')} "
		        "switch (remaining) {",
		        f"\tcase 0: absent {self._fresh(_stem(name) + '_absent')};",
		        f"\tdefault: {lines[0]}", "}"]

	@staticmethod
	def _several_cases(condition: str, path: str, value: str
	                   ) -> tuple[str, str, list[str]] | None:
		"""`(x != a) && (x != b)`: one field against several constants, as
		the field, the operator and the constants -- or None."""
		for joiner, op in ((" && ", "!="), (" || ", "==")):
			terms = condition.split(joiner)
			if len(terms) < 2:
				continue
			found = [re.fullmatch(rf"\(({path}) {op} ({value})\)", term)
			         for term in terms]
			if not all(found):
				return None
			fields = {one.group(1) for one in found if one}
			if len(fields) != 1:
				return None
			return fields.pop(), op, [one.group(2) for one in found if one]
		return None

	def _known_width(self, attr: dict[str, Any], kind: _Type) -> int | None:
		"""A member's bytes where they are fixed, a struct's among them."""
		taken = self._fixed_width(attr)
		if taken is None and isinstance(attr.get("type"), str) \
				and not {"if", "repeat", "size", "size-eos",
				         "process"} & set(attr):
			target = self._type_or_none(attr["type"], kind)
			if target is not None and target.name not in self.incomplete:
				taken = ksy_width.width(target, self._fixed_width,
				                        self._type_or_none)
		return taken

	@staticmethod
	def _fixed_width(attr: dict[str, Any]) -> int | None:
		"""A member's bytes where they are fixed: a number, a magic, or
		bytes of a literal size, with no condition or run."""
		if "if" in attr or "repeat" in attr or ksy_varint.MARK in attr:
			return None
		if "contents" in attr:
			contents = attr["contents"]
			items = contents if isinstance(contents, list) else [contents]
			return sum(len(item.encode("utf-8")) if isinstance(item, str)
			           else 1 for item in items)
		number = _INTEGER.match(str(attr.get("type")))
		if number:
			return int(number.group(2))
		real = _FLOAT_TYPE.match(str(attr.get("type")))
		if real:
			return int(real.group(1))
		if attr.get("type") in (None, "str") and isinstance(attr.get("size"),
		                                                    int):
			return int(attr["size"])
		return None

	def _number_path(self, path: str, scope: _Type) -> bool:
		"""Whether situ text names a number read before here, which a
		variant may switch on: one of this struct's, or a field of a member
		struct read whatever the message holds (`flags.has_extra`)."""
		if path in self.state.scalars or path in self.state.lets \
				or self.state.arm_paths.get(path, scope) is None:
			return True
		attr = self._path_field(path, scope)
		if attr is None:
			return False
		text = str(attr.get("type", ""))
		return bool(_INTEGER.match(text) or _BITS.match(text))

	def _path_field(self, path: str, scope: _Type) -> dict[str, Any] | None:
		"""The Kaitai field a dotted situ path through member structs ends
		at (`header.num_skins`), or None."""
		head, *rest = path.split(".")
		held: dict[str, _Type | None] = {
			self.spell(scope, raw): one
			for raw, one in self.state.types.items()}
		for arm, one in self.state.arm_paths.items():
			if path.startswith(f"{arm}."):
				head, rest = arm, path[len(arm) + 1:].split(".")
				held[arm] = one
		if not rest or held.get(head) is None:
			return None
		kind = held[head]
		within = _Scope(self, scope)
		for index, part in enumerate(rest):
			assert kind is not None
			attr = next((one for one in (kind.spec.get("seq") or [])
			             if isinstance(one, dict)
			             and self.spell(kind, str(one.get("id"))) == part),
			            None)
			if attr is None:
				return None
			try:
				kind, _ = within.field_of(kind, str(attr.get("id")))
			except _Loss:
				return None		# a field that was lost names nothing
			if index == len(rest) - 1:
				return attr
			if kind is None:
				return None
		return None

	def _wrap_run(self, lines: list[str], scope: _Type, name: str
	              ) -> list[str]:
		"""A run of structs bound for an arm, in a struct of its own: situ
		refuses one whose elements recurse (26.1326), and in a struct all four
		walk it. Whether these do is not known here, and until 26.2064 no
		backend handed out the records of the others either. A count read here is handed in; a run whose elements take arguments
		stays as it is, those reading what the wrapper cannot see."""
		match = re.fullmatch(r"([a-z_][a-z0-9_]*) ([a-z_][a-z0-9_]*)"
		                     r"(\[[^]]*\](?: while \(.*\)(?: \| end)?)?);",
		                     lines[0])
		if match is None or match.group(1) not in {
				kind.name for kind in self.types.values()}:
			return lines
		element, member, count = match.groups()
		holder = self._unique((f"{scope.name}_{_stem(name)}_run",))
		self.global_names.add(holder)
		inner = re.fullmatch(r"\[([^]]*)\](.*)", count)
		assert inner is not None
		size, rest = inner.groups()
		handed = ""
		body = [f"\t{element} items{count};"]
		if size and not re.fullmatch(r"[0-9]+|remaining", size):
			handed = f"(n_items = {size})"
			body = ["\tparameter u64 n_items [stream];",
			        f"\t{element} items[n_items]{rest};"]
		self.state.extra.extend(self._tag([f"struct {holder} {{", *body, "}"])
		                        + [""])
		self.refs.setdefault(scope.name, set()).add(holder)
		self.refs.setdefault(holder, set()).add(element)
		return [f"{holder}{handed} {member};"]

	def _bits(self, body: list[str], width: int, at: int, raw: str,
	          where: str, name: str) -> list[str]:
		"""A bit field `at` bits into its byte. situ reads a field whose
		width is whole bytes only from a byte's start, so one that begins
		inside a byte is split there; one of whole bytes at a byte's start
		is a number, read in the bit order's byte order."""
		state = self.state
		order = ("big" if (state.bit_order or self.bit_order) == "msb_first"
		         else "little")
		if at and width % 8 == 0:
			high, low = 8 - at, width - 8 + at
			self.lossy.append(f"{where}.{raw}: split at the byte into "
			                  f"`{name}_hi` (u{high}) and `{name}_lo` "
			                  f"(u{low}), situ reading no whole byte from "
			                  "inside one")
			state.dropped.add(raw)
			state.straddle = True
			return [f"u{high} {name}_hi;", f"u{low} {name}_lo;"]
		if at == 0 and width % 8 == 0:
			if width > 8 and (order == "little") != self.little:
				line = body[0]
				if not line.startswith("u"):
					line = f"u{width} {name};"
					self.lossy.append(f"{where}.{raw}: read as `u{width}`: "
					                  "the enum is left off, its byte order "
					                  "not the file's")
				return [line.replace(";", f" [endian = {order}];")]
			return body
		if at + width > 8:
			state.straddle = True
		return body

	# -- structs ------------------------------------------------------------

	def _tag(self, lines: list[str], raw: str | None = None) -> list[str]:
		"""`lines`, each marked with the member it is written for, so that
		what situ says of a line can be said of it. `schema` takes the
		marks off."""
		member = (self.member_at if raw is None
		          else (self.member_at[0], raw))
		self.tagged.append(member)
		return [f"{line}\0{len(self.tagged) - 1}" for line in lines]

	def _own_bit_order(self, kind: _Type) -> str:
		"""The order this struct's bit fields share where it is not the
		file's: situ's `[bit_order]` on the struct (26.1783)."""
		found = [_BITS.match(str(one.get("type")))
		         for one in (kind.spec.get("seq") or [])
		         if isinstance(one, dict)]
		orders = {one.group(2) or kind.bits for one in found if one}
		if len(orders) != 1:
			return ""
		order = "lsb_first" if orders.pop() == "le" else "msb_first"
		return "" if order == self.bit_order else order

	def write_let(self, raw: str, kind: _Type) -> None:
		"""A value instance, and what its expression has to say, under its
		own name: it is written ahead of whichever member needed it, or
		after them all, where nobody took the notes."""
		held, self.state.notes = self.state.notes, []
		try:
			self._write_let(raw, kind)
			self.lossy.extend(f"{kind.where}.{raw}: {note}"
			                  for note in dict.fromkeys(self.state.notes))
		finally:
			self.state.notes = held

	def _write_let(self, raw: str, kind: _Type) -> None:
		"""A value instance as a `let`, written ahead of what needs it, or,
		where a `let` cannot read what it does, as a struct handed the value
		and written as its expression where it is read (26.1784)."""
		attr = self.state.pending.pop(raw)
		for key, what in (
				("if", "Kaitai reads it only `if {}`; here it always has a "
				 "value"),
				("enum", "read as a number: a value takes no enum, `{}`")):
			if key in attr:
				self.lossy.append(f"{kind.where}.{raw}: "
				                  + what.format(attr[key]))
		name = self.spell(kind, raw)
		refused = self.refused.get((kind.key, raw), [])
		try:
			if len(refused) > 1:
				raise _Loss(f"situ refuses it: {refused[-1]}")
			try:
				if refused:
					raise _Loss("a value no `let` holds")
				value = _Expr(attr["value"],
				              _Scope(self, kind, numbers=True, in_let=True,
				                     elements=True)).text()
				self._let_reads(value, kind)
			except _Loss:
				self.state.notes.clear()
				value = _Expr(attr["value"], _Scope(self, kind, numbers=True,
				                                    elements=True)).text()
				self._numbers(value, kind)
				self._valued(raw, name, value, kind)
				return
		except _Loss as why:
			self.state.dropped.add(raw)
			self.lossy.append(f"{kind.where}.{raw}: {why}; left out")
			raise _Loss(f"needs `{raw}`, which is left out") from why
		signed = self._may_be_negative(value)
		if signed:
			self.state.signed.add(name)
		self.state.ahead.extend(self._tag(
			[f"let {'i64' if signed else 'u64'} {name} = {value};"], raw))
		self.state.fields.add(name)
		self.state.lets.add(name)

	def _let_reads(self, value: str, scope: _Type) -> None:
		"""Whether a `let` can hold `value`: numbers read before it, its own
		struct's, a member's, an arm's or an element's (26.1948), through
		arithmetic and comparisons -- not an enum, a call, or what is
		placed by `at`."""
		state = self.state
		bare  = set(re.findall(r"(?<![\w.])[a-z_]\w*", value))
		if re.search(r"\w\(", value) or bare & (state.enum_fields
		                                        | state.located):
			raise _Loss("a value no `let` holds")
		self._numbers(value, scope)

	def _numbers(self, value: str, scope: _Type) -> None:
		"""Refuse `value` where it reads something that is not an integer:
		a float, bytes, a struct."""
		state = self.state
		called = {"size", "max", "min"} | ({INDEX} if state.repeated else set())
		value, read = _without_elements(value)
		text = re.sub(r"size\([a-z_][a-z0-9_]*\)", "0", value)
		for name in re.findall(r"[a-z_][a-z0-9_]*(?:\.[a-z_][a-z0-9_]*)*",
		                       text):
			if name in called or name in state.lets \
					or self._number_path(name, scope):
				continue
			raise _Loss(f"`{name}`, which is not an integer")

	def _valued(self, raw: str, name: str, value: str, kind: _Type) -> None:
		"""A value no `let` can hold: its expression where it is read, and
		for a reader a struct of no bytes handed it, whose `value` is it."""
		signed = self._may_be_negative(value, kind)
		if set(re.findall(r"[a-z_][a-z0-9_]*", value)) & self.state.located:
			raise _Loss("a value reading a member placed by `at`, which is "
			            "not in the frame a `let` reads")
		self.state.inlined[raw] = f"({value})"
		if signed:
			self.state.signed.add(f"({value})")
		if signed not in self.computed:
			self.computed[signed] = self._unique(
				("computed_signed" if signed else "computed",))
		self.state.ahead.extend(self._tag(
			[f"{self.computed[signed]}(is = {value}) {name} at 0;"], raw))
		self.state.fields.add(name)

	def _remember(self, attr: dict[str, Any], body: list[str], kind: _Type,
	              raw: str, name: str) -> None:
		"""What a later expression may ask of this member."""
		state = self.state
		state.fields.add(name)
		if "-situ-outlined" in attr:
			state.armed.add(raw)
		if body and body[0].startswith("variant"):
			# A switch is a variant, whose value is in one arm or another:
			# nothing after it names it, as situ would refuse -- ELF's
			# `tag_enum = tag` over a `tag` switched on the word size.
			state.armed.add(raw)
			if "if" not in attr and "repeat" not in attr:
				self._in_the_arms(body, raw, name)
				self._in_a_frame(attr, body, kind, raw)
		if len(body) != 1 or body[0].startswith(("variant", "preamble")) \
				or "if" in attr or "pos" in attr:
			return
		kind_text = attr.get("type")
		match = _INTEGER.match(str(kind_text))
		if attr.get("repeat") == "expr":
			if match:
				state.runs[raw] = None
				if match.group(1) == "s":
					state.signed.add(name)
			elif isinstance(kind_text, str) and not _plain_kind(kind_text) \
					and kind_text not in ("str", "strz") \
					and "size" not in attr:
				with contextlib.suppress(_Loss):
					state.runs[raw] = self.resolve_type(kind_text, kind)
		if "repeat" in attr:
			return
		counted = re.fullmatch(rf"u8 {re.escape(name)}\[([^\[\]]+)\]( \[.*\])?;",
		                       body[0])
		if counted and "remaining" not in counted[1]:
			state.counts[raw] = f"({counted[1]})"
		if match or _BITS.match(str(kind_text)) or ksy_text.MARK in attr:
			state.scalars.append(name)
			if attr.get(ksy_text.MARK) == "i64":
				state.signed.add(name)
			if match:
				state.widths[raw] = int(match.group(2))
				if match.group(1) == "s":
					state.signed.add(name)
		elif isinstance(kind_text, str) and not _plain_kind(kind_text) \
				and kind_text not in ("str", "strz") and "size" not in attr:
			try:
				state.types[raw] = self.resolve_type(kind_text, kind)
			except _Loss:
				pass

	def struct(self, kind: _Type) -> list[str]:
		spec = kind.spec
		where = kind.where
		state = self.state = _State()
		state.marked = str(kind.endian).startswith("marker:")
		if state.marked:
			marker_param = self.param_name(("root", (str(kind.endian)[7:],)))
			self.attrs.setdefault(kind.name, []).append(
				f"endian = from({marker_param})")
		state.bit_order = self._own_bit_order(kind)
		if state.bit_order:
			self.attrs.setdefault(kind.name, []).append(
				f"bit_order = {state.bit_order}")
		members = [("seq", one) for one in (spec.get("seq") or [])
		           if isinstance(one, dict)]
		for raw, instance in (spec.get("instances") or {}).items():
			if not isinstance(instance, dict):
				continue
			if "value" in instance:
				state.pending[str(raw)] = instance
			else:
				members.append(("instance", dict(instance, id=raw)))
		members += [("let", {"id": raw}) for raw in list(state.pending)]
		for origin, attr in members:
			state.names.add(self.spell(kind, str(attr.get("id"))))
		lines = _doc(spec.get("doc"), "") + [f"struct {kind.name} {{"]
		for want in self.wants.get(kind.name, []):
			# A parameter it takes, which whoever holds it hands it: what
			# Kaitai reads up the tree, or its own `params` (0068).
			param_type = self._param_type(kind, want)
			if param_type is None:
				continue
			param = self.param_name(want)
			state.params[want] = param
			state.fields.add(param)
			state.names.add(param)
			state.scalars.append(param)
			if param_type.startswith("i"):
				state.signed.add(param)
			if want[0] == "param":
				state.alias[want[1][0]] = param
			lines.append(f"\tparameter {param_type} {param} [stream];")
		bits = 0
		#: Whether a member of no fixed size has been read: a bit field
		#: after one has no position situ can resolve, so its run is
		#: gathered into a struct of its own, which is whole bytes.
		dynamic = False
		group: list[str] | None = None
		group_name = ""
		extra: list[str] = []

		def close() -> None:
			nonlocal group, bits
			if group is None:
				return
			if bits % 8:
				group.append(f"\treserved u{8 - bits % 8};")
			bits = 0
			# Not `<struct>_<member>`, which C spells as the member's
			# accessor too.
			holder = self._unique(
				(f"{kind.name}_bit_group_{group_name.rsplit('_', 1)[-1]}",))
			said = ([f"bit_order = {state.bit_order}"] if state.bit_order
			        else []) + (["allow_straddle"] if state.straddle else [])
			attrs = f" [{', '.join(said)}]" if said else ""
			state.straddle = straddle_outside
			extra.extend([f"struct {holder}{attrs} {{", *group, "}", ""])
			lines.append(f"\t{holder} {group_name};")
			group = None

		straddle_outside = False
		groups = 0
		cut_at: str | None = None
		unread = 0
		widths = [self._known_width(attr, kind) for origin, attr in members
		          if origin == "seq"]
		for index, (origin, attr) in enumerate(members):
			raw = str(attr.get("id") or f"_unnamed{index}")
			name = self.spell(kind, raw)
			state.ahead, state.notes = [], []
			self.member_at = (kind.key, raw)
			refused = self.refused.get(self.member_at, [])
			after = widths[index + 1:] if origin == "seq" else [None]
			state.tail = (None if any(one is None for one in after)
			              else sum(one or 0 for one in after))
			if cut_at is not None and origin == "seq":
				state.dropped.add(raw)
				unread += 1
				continue
			if origin == "seq" and attr.get("size") == 0 \
					and "type" not in attr and "repeat" not in attr:
				# Zero bytes, which situ refuses as a run: Kaitai's idiom for
				# a check with nowhere to stand -- java_class's version
				# guard, `size: 0` and a `valid` (26.1353). It moves no
				# byte, so it goes, and its check with it.
				state.dropped.add(raw)
				if "valid" in attr:
					state.checks.append((raw, attr))
				continue
			try:
				if refused and origin != "let":
					raise _Loss(f"situ refuses it: {refused[-1]}")
				if origin == "let":
					if raw in state.pending:
						self.write_let(raw, kind)
					body: list[str] = []
					width = 0
				elif origin == "instance":
					body, width = self._placed(attr, kind, name)
					state.located.add(name)
					if "if" in attr:
						state.armed.add(raw)
				elif kind is self.root and raw in self.markers \
						and "if" not in attr and "repeat" not in attr:
					marker = self.markers[raw]
					body, width = [f"endian_marker {marker.name};"], 0
					state.alias[raw] = marker.name
					state.fields.add(marker.name)
				else:
					body, width = self.member(attr, kind, name)
					if "if" in attr:
						if width:
							raise _Loss("a condition on a bit field")
						body = self._conditional(attr, body, kind, name)
						state.armed.add(raw)
						self._in_an_arm(attr, body, kind, raw, name)
			except _Loss as why:
				if why.remedy and "id" in attr \
						and why.remedy not in attr.get("-situ-tried", ()):
					self.outlines.append(((kind.key, raw), why.remedy))
				state.dropped.add(raw)
				kept = (self._as_bytes(attr, kind, name)
				        if origin == "seq" and len(refused) < 2 else None)
				if kept is not None:
					# Its bytes are kept, so what follows stays where it
					# is; what they meant is lost, and a name reading it
					# as a number is lost with it.
					self.lossy.append(f"{where}.{raw}: {why}; read as bytes")
					body, width = [kept], 0
				elif origin == "seq":
					# How far it reaches is not known, so nothing after it
					# can be placed: the struct ends here, and says so.
					cut_at = raw
					self.incomplete.add(kind.name)
					self.lossy.append(f"{where}.{raw}: {why}; the struct is "
					                  "cut short here")
					if state.ahead and bits % 8 == 0:
						lines.extend(f"\t{line}" for line in state.ahead)
					continue
				else:
					if origin != "let":
						self.lossy.append(f"{where}.{raw}: {why}; left out")
					if state.ahead and bits % 8 == 0:
						lines.extend(f"\t{line}" for line in state.ahead)
					continue
			self.lossy.extend(f"{where}.{raw}: {note}" for note in state.notes)
			if state.ahead or (not width and bits % 8) or (not width
			                                               and group):
				if group is not None:
					close()
				elif bits % 8:
					lines.append(f"\treserved u{8 - bits % 8};")
					bits = 0
				lines.extend(f"\t{line}" for line in state.ahead)
			if width and bits == 0 and dynamic and group is None:
				group = []
				groups += 1
				group_name = self._fresh(f"bits_{groups}")
				straddle_outside, state.straddle = state.straddle, False
			if width:
				body = self._bits(body, width, bits % 8, raw, where, name)
				bits += width
			if not body:
				continue
			target = group if width and group is not None else None
			if target is not None:
				target.extend(_doc(attr.get("doc"), "\t"))
				target.extend(self._tag([f"\t{line}" for line in body]))
				if raw not in state.dropped:
					state.alias[raw] = f"{group_name}.{name}"
					state.scalars.append(f"{group_name}.{name}")
				continue
			lines.extend(_doc(attr.get("doc"), "\t"))
			lines.extend(self._tag([f"\t{line}" for line in body]))
			self._remember(attr, body, kind, raw, name)
			if not width and not re.fullmatch(
					r"(preamble u8\[\d+\] = .*|[uif]\d+ \w+(\[\d+\])?"
					r"( \[[^]]*\])?);", body[0]) or len(body) > 1:
				dynamic = True
		if group is not None:
			close()
		elif bits % 8:
			lines.append(f"\treserved u{8 - bits % 8};")
		if unread:
			self.lossy.append(f"{where}: {unread} member(s) after `{cut_at}` "
			                  "not read")
		lines.append("}")
		for raw, attr in state.checks:
			state.extra.extend(self._rule(raw, attr, kind))
		if state.straddle:
			self.attrs.setdefault(kind.name, []).append("allow_straddle")
		extra += state.extra
		self._tell(kind)
		return lines + ([""] + extra[:-1] if extra else [])

	def _as_bytes(self, attr: dict[str, Any], kind: _Type, name: str
	              ) -> str | None:
		"""A member that could not be said, as the bytes its size gives,
		where it has one and is always there: None otherwise."""
		if "if" in attr or "repeat" in attr:
			return None
		if attr.get("size-eos"):
			return f"u8 {name}[remaining];"
		if "size" not in attr:
			return None
		try:
			return f"u8 {name}[{self._size(attr['size'], kind)}];"
		except _Loss:
			return None

	def _origin(self, attr: dict[str, Any], kind: _Type) -> str:
		"""What `at` counts from for a `pos` read here: nothing for the
		message, ` from <kind>` for the struct's own start. Kaitai counts
		from the start of a stream, which is the message's unless a `size`
		frames the struct, and then its own (26.1781)."""
		read_in = self._read_in(attr, kind)
		message = self.root.name
		starts  = {start for one in read_in
		           for start in self.placing.starting(one, message)}
		if len(starts) != 1 or "" in starts:
			# What it holds is in this stream though it is left out: were
			# that forgotten, the next pass would take it, and find the
			# stream to be two again.
			held = attr.get("type")
			for text in (list((held.get("cases") or {}).values())
			             if isinstance(held, dict) else [held]):
				target = self._type_or_none(str(text), kind)
				if target is None or "size" in attr:
					continue
				for holder in read_in:
					self.plain.setdefault(holder, set()).add(target.name)
			raise _Loss("`pos` counted from a stream that starts at one of "
			            "several structs")
		where = starts.pop()
		if where == message:
			return ""
		if not self._always_in(kind.name, where):
			raise _Loss(f"`pos` counted from `{where}`, which does not "
			            "always hold this")
		if self._open(attr, kind, set()):
			raise _Loss("`pos` in a sized struct, of what runs to that "
			            "struct's end")
		return f" from {where}"

	def _read_in(self, attr: dict[str, Any], kind: _Type) -> set[str]:
		"""The structs whose stream a member's `io` names."""
		io = str(attr.get("io", "_io")).replace(" ", "")
		if io == "_io":
			return {kind.name}
		if io == "_root._io":
			return {self.types[kind.root].name}
		if io == "_parent._io":
			return self._holders(kind, set())
		raise _Loss(f"`io: {attr['io']}`")

	def _always_in(self, name: str, holder: str) -> bool:
		"""Whether every struct that comes to hold `name` is in `holder`,
		which `at ... from` one further up asks (26.1601)."""
		seen, stack = {name}, [name]
		while stack:
			one = stack.pop()
			if one == holder:
				continue
			users = set(self.users.get(one, ()))
			if not users or one == self.root.name:
				return False
			stack.extend(users - seen)
			seen |= users
		return True

	def _holders(self, kind: _Type, seen: set[str]) -> set[str]:
		"""The structs Kaitai calls `kind`'s parents: past those
		`_outline` and `_group` made."""
		out: set[str] = set()
		for name in self.users.get(kind.name, ()):
			if name in seen:
				continue
			seen.add(name)
			holder = self.by_name[name]
			out |= (self._holders(holder, seen)
			        if holder.spec.get("-situ-through") else {name})
		return out

	def _open(self, attr: dict[str, Any], kind: _Type, seen: set[str]) -> bool:
		"""Whether a member is read to its stream's end."""
		if attr.get("size-eos") or attr.get("repeat") == "eos" \
				or any("_io" in str(attr.get(key, ""))
				       for key in ("size", "repeat-until", "if", "repeat-expr")):
			return True
		if "size" in attr:
			return False
		held = attr.get("type")
		for one in (list((held.get("cases") or {}).values())
		            if isinstance(held, dict) else [held]):
			try:
				inner = self.resolve_type(str(one), kind)
			except _Loss:
				continue
			if inner.name in seen:
				continue
			seen.add(inner.name)
			if any(self._open(part, inner, seen)
			       for part in (inner.spec.get("seq") or [])
			       if isinstance(part, dict)):
				return True
		return False

	def _placed(self, attr: dict[str, Any], kind: _Type, name: str
	            ) -> tuple[list[str], int]:
		"""An instance at `pos`: a member placed by `at`."""
		if "pos" not in attr:
			raise _Loss("an instance with neither `pos` nor `value`")
		if attr.get("-situ-outlined") == "condition":
			# The struct holding what is placed under a condition: of no
			# bytes, where this one starts, so that its start is this
			# one's.
			framed = self.placing.of(
				kind.name, self.types[kind.root].name) == "itself"
			self.based = framed
			try:
				body, _ = self.member({key: value for key, value in attr.items()
				                       if key != "pos"}, kind, name)
			finally:
				self.based = False
			tail = f" from {kind.name}" if framed else ""
			return [f"{body[0].rstrip(';')} at 0{tail};"], 0
		if "if" in attr and "condition" not in attr.get("-situ-tried", ()):
			raise _Loss("`pos` under a condition", "condition")
		origin = self._origin(attr, kind)
		self.stream_of = self._read_in(attr, kind)
		try:
			return self._placed_at(attr, kind, name, origin)
		finally:
			self.stream_of = set()

	def _placed_at(self, attr: dict[str, Any], kind: _Type, name: str,
	               origin: str) -> tuple[list[str], int]:
		"""The member itself, where the stream it counts from is known."""
		attr = {key: value for key, value in attr.items() if key != "io"}
		at = _Expr(attr["pos"], _Scope(self, kind, elements=True)).text()
		self._numbers(at, kind)
		if re.search(r"\b(max|size)\(", at):
			raise _Loss(f"`pos: {attr['pos']}`, more than an `at` computes")
		if "repeat" in attr:
			body, width = self._placed_run(attr, kind, name, at + origin)
		else:
			body, width = self.member(attr, kind, name)
			if width:
				raise _Loss("`pos` on a bit field")
			if len(body) != 1 or body[0].startswith(("variant", "preamble")):
				raise _Loss("`pos` on a variant or a preamble", "holder")
			if re.search(r"\[\] (until|before) ", body[0]):
				# No backend measures one placed by `at`: each names a
				# length it never writes, and C, C++ and Rust do not
				# compile.
				raise _Loss("`pos` on bytes up to a terminator", "holder")
			line, attrs = body[0].rstrip(";"), ""
			if line.endswith("]") and " [" in line and not line.endswith(
					f"{name}]"):
				line, attrs = line.rsplit(" [", 1)
				attrs = f" [{attrs}"
			body = [f"{line} at {at}{origin}{attrs};"]
		if "if" in attr:
			if body[0].split("(")[0].split(" ")[0] not in self.by_name \
					and "repeat" not in attr:
				raise _Loss("`pos` on a number or bytes under a condition",
				            "holder")
			body = self._conditional(attr, body, kind, name)
		return body, 0

	def _placed_run(self, attr: dict[str, Any], kind: _Type, name: str,
	                at: str) -> tuple[list[str], int]:
		"""A run placed by `at`, which no backend builds -- "every backend
		reads one element here" -- written as `example/elf` writes ELF's
		tables: the run in a struct of its own, the struct placed (26.1344).
		A count read here is handed in, and the arguments the elements take
		are the wrapper's, handed on to each."""
		body, width = self.member(attr, kind, name)
		shape = re.fullmatch(
			r"([a-z_][a-z0-9_]*)(?:\((.*)\))? ([a-z_][a-z0-9_]*)"
			r"(\[[^]]*\](?: while \(.*\)(?: \| end)?)?)((?: \[[^]]*\])?);",
			body[0]) if len(body) == 1 and not width else None
		if shape is None:
			raise _Loss("`pos` on a run of variants or bit fields")
		element, args, _, count, attrs = shape.groups()
		holder = self._unique((f"{kind.name}_{_stem(name)}_run",))
		self.global_names.add(holder)
		params: list[str] = []
		handed: list[str] = []
		forwarded: list[str] = []
		if args:
			target = next((one for one in self.types.values()
			               if one.name == element), None)
			for one in re.split(r",\s*(?![^()]*\))", args):
				param, value = (part.strip() for part in one.split("=", 1))
				read = set(re.findall(r"[a-z_]\w*", value))
				if INDEX in read and not _Scope(self, kind).named_index():
					# The number of an element is known where the run is,
					# in the wrapper, and what it picks is not.
					if read != {INDEX}:
						raise _Loss("`pos` on a run whose elements are handed "
						            "what `_index` picks")
					forwarded.append(f"{param} = {value}")
					continue
				want = next((held for held in self.wants.get(
				                 target.name if target else "", [])
				             if self.param_name(held) == param), None)
				param_type = (self._param_type(target, want)
				              if target is not None and want is not None
				              else None)
				if param_type is None:
					raise _Loss(f"`pos` on a run whose `{param}` has no type")
				params.append(f"\tparameter {param_type} {param} [stream];")
				handed.append(f"{param} = {value}")
				forwarded.append(f"{param} = {param}")
		size = count[1:count.index("]")]
		rest = count[count.index("]") + 1:]
		if size and not re.fullmatch(r"[0-9]+|remaining", size):
			params.append("\tparameter u64 n_items [stream];")
			handed.append(f"n_items = {size}")
			count = f"[n_items]{rest}"
		inner = f"{element}({', '.join(forwarded)})" if forwarded else element
		self.state.extra.extend(self._tag(
			[f"struct {holder} {{", *params,
			 f"\t{inner} items{count}{attrs};", "}"]) + [""])
		self.refs.setdefault(kind.name, set()).add(holder)
		self.refs.setdefault(holder, set()).add(element)
		used = f"{holder}({', '.join(handed)})" if handed else holder
		return [f"{used} {name} at {at};"], 0

	def enum(self, enum: _Enum) -> list[str]:
		lines: list[str] = []
		for base, name in enum.widths.items():
			width = int(base[1:])
			low = -(1 << (width - 1)) if base[0] == "i" else 0
			high = ((1 << (width - 1)) - 1 if base[0] == "i"
			        else (1 << width) - 1)
			lines.append(f"enum {name} : {base} {{")
			seen = set()
			for value, label in enum.spec.items():
				if isinstance(label, dict):
					label = label.get("id")
				if not isinstance(value, int) or label is None:
					self.lossy.append(f"{'.'.join(enum.key)}: the value "
					                  f"{value!r} is not a number; left out")
					continue
				spelled = enum.label(str(label))
				if not low <= value <= high or spelled in seen:
					continue
				seen.add(spelled)
				lines.append(f"\t{spelled} = {value:#x},"
				             if value >= 0 else f"\t{spelled} = {value},")
			lines.extend(["\tdefault = pass,", "}", ""])
		return lines

	def _recursive(self) -> set[str]:
		"""The structs that reach themselves."""
		out = set()
		for start in self.refs:
			seen, stack = set(), list(self.refs.get(start, ()))
			while stack:
				name = stack.pop()
				if name == start:
					out.add(start)
					break
				if name not in seen:
					seen.add(name)
					stack.extend(self.refs.get(name, ()))
		return out

	def schema(self) -> str:
		body: list[str] = []
		for kind in self.types.values():
			if kind is not self.root and ksy_padding.only_padding(kind.spec):
				continue		# written where it is used (`_pads`)
			text = self.struct(kind)
			if text:
				body.extend(text + [""])
		marks: dict[int, _Member] = {}
		for index, line in enumerate(body):
			body[index], mark, number = line.partition("\0")
			if mark:
				marks[index] = self.tagged[int(number)]
		for name in sorted(self._recursive()):
			self.attrs.setdefault(name, []).append(f"depth = {DEPTH}")
			self.lossy.append(f"{name}: recursive, and situ bounds its "
			                  f"nesting at {DEPTH} where Kaitai has no bound")
		for index, line in enumerate(body):
			match = re.fullmatch(r"struct (\w+) \{", line)
			if match and match.group(1) in self.attrs:
				body[index] = (f"struct {match.group(1)} "
				               f"[{', '.join(self.attrs[match.group(1)])}] {{")
		title = self.meta.get("title")
		head = [f"// Imported from {self.source} by `situc import-ksy` "
		        "(Kaitai Struct),",
		        f"// format {self.meta.get('id')}"
		        + (f": {title}" if title else "") + ".", "",
		        "target buffer;",
		        f"endian {'little' if self.little else 'big'};",
		        f"bit_order {self.bit_order};", ""]
		if self.absent:
			head += ["// An arm with nothing in it: a member that is not "
			         "there.", "struct absent { }", ""]
		for encoding, name in self.varints.items():
			head += [f"varint_type {name} {{ encoding = {encoding}; "
			         "max_bits = 64; }", ""]
		for signed, name in self.computed.items():
			number = "i64" if signed else "u64"
			head += ["// A value computed from what its holder reads: no bytes.",
			         f"struct {name} {{", f"\tparameter {number} is [stream];",
			         f"\tlet {number} value = is;", "}", ""]
		for marker in self.markers.values():
			head.append(f"endian_marker {marker.name} : u{marker.width * 8} {{")
			head.extend(f"\tlittle = {value:#x}," for value in marker.little)
			head.extend(f"\tbig    = {value:#x}," for value in marker.big)
			head.extend(["}", ""])
		for enum in self.enums.values():
			head.extend(self.enum(enum))
		self.origins = {len(head) + index + 1: member
		                for index, member in marks.items()}
		return "\n".join(head + body).rstrip("\n") + "\n"


def _doc(text: Any, indent: str) -> list[str]:
	if not text:
		return []
	from situc.svd import _comment
	return _comment(" ".join(str(text).split()), indent)


#: Where an import is read from: its name as `meta.imports` writes it and
#: the directory of the file importing it, to its text and directory, or
#: None where it is nowhere to be found.
Resolver = Callable[[str, Any], "tuple[str, Any] | None"]


def _imported(spec: dict[str, Any], resolve: Resolver | None, base: Any,
              seen: set[str]) -> None:
	"""Each spec `meta.imports` names, read in as a type of the root by its
	own `meta.id`, as Kaitai names it -- and its own imports in turn, from
	where it was found. What cannot be read is said."""
	missing: list[str] = spec.setdefault("-situ-unimported", [])
	for name in (spec.get("meta") or {}).get("imports") or []:
		name = str(name)
		found = resolve(name, base) if resolve is not None else None
		if found is None:
			missing.append(f"meta: the import `{name}` is not found; its "
			               "types are not read")
			continue
		text, where = found
		try:
			imported = load_yaml(text)
		except (KsyError, ValueError, IndexError) as why:
			missing.append(f"meta: the import `{name}` is not YAML this "
			               f"reader takes ({why})")
			continue
		if not isinstance(imported, dict):
			continue
		meta = imported.setdefault("meta", {})
		key = str(meta.get("id") or name.split("/")[-1])
		# What a spec leaves unsaid is Kaitai's default, not the importing
		# file's; and its types' `_root` is itself.
		meta.setdefault("bit-endian", "be")
		imported["-situ-imported"] = True
		if key in seen:
			continue
		seen.add(key)
		_imported(imported, resolve, where, seen)
		missing.extend(imported.pop("-situ-unimported", []))
		# Its types and enums are its own: Kaitai reaches them through the
		# imported name, which this flattens to the root's types.
		types = spec.setdefault("types", {})
		types.setdefault(key, imported)


#: A conditional `_Expr` spelled as arithmetic (26.1366): a size and a bound
#: are rendered from their text, where a comparison is no number in Rust.
_SPELLED_CONDITIONAL = re.compile(r"[!=]= 0\) \* \(|\) \* \(.*\+ \(1 - \(")

#: How often a spec is translated before it is given up: each pass cuts a
#: struct, learns where one's stream starts, or puts a member in a struct
#: of its own, each member at most once for each reason, and the library's
#: deepest settles well inside it.
PASSES = 256

#: The keys of a Kaitai member whose value is an expression.
_EXPRESSION_KEYS = ("size", "if", "repeat-expr", "repeat-until", "pos",
                    "value", "switch-on")


def _texts(member: dict[str, Any]) -> list[str]:
	"""The expressions a member holds, its type's arguments among them."""
	found = [str(member[key]) for key in _EXPRESSION_KEYS if key in member]
	kind_of = member.get("type")
	if isinstance(kind_of, str):
		found.append(kind_of)
	elif isinstance(kind_of, dict):
		found.append(str(kind_of.get("switch-on", "")))
		found.extend(str(one) for one in (kind_of.get("cases") or {}).values())
	valid = member.get("valid")
	if isinstance(valid, dict):
		found.extend(str(one) for one in valid.values())
	return found


def _rewrite(text: str, names: set[str], prefix: str,
             deeper: bool = True) -> str:
	"""`text` with each of `names` read through `prefix`. Into a struct put
	between it and where it was, whose own names go by `_parent.`,
	`_parent` is one level further up -- unless it was in such a struct
	already, `deeper` False: those are no level of their own, however many
	there are (26.1908)."""
	if prefix == "_parent." and deeper:
		text = re.sub(r"(?<![\w.])_parent\b", "_parent._parent", text)
	return re.sub(r"(?<![\w.:])([a-z_][a-z0-9_]*)(?![\w(]|::)",
	              lambda hit: (f"{prefix}{hit.group(1)}"
	                           if hit.group(1) in names else hit.group(1)),
	              text)


def _rewritten(member: dict[str, Any], names: set[str], prefix: str,
               deeper: bool = True) -> dict[str, Any]:
	"""A member with its expressions rewritten, and of its type only the
	arguments: a type is often named as a member is, `header: header`."""
	def used(kind: Any) -> Any:
		if not isinstance(kind, str) or "(" not in kind:
			return kind
		name, _, arguments = kind.partition("(")
		return f"{name}({_rewrite(arguments, names, prefix, deeper)}"

	copy = dict(member)
	for key in _EXPRESSION_KEYS:
		if key in copy:
			copy[key] = _rewrite(str(copy[key]), names, prefix, deeper)
	if isinstance(copy.get("type"), dict):
		switch = dict(copy["type"])
		if "switch-on" in switch:
			switch["switch-on"] = _rewrite(str(switch["switch-on"]), names,
			                               prefix, deeper)
		switch["cases"] = {label: used(arm) for label, arm
		                   in (switch.get("cases") or {}).items()}
		copy["type"] = switch
	else:
		copy["type"] = used(copy.get("type"))
		if copy["type"] is None:
			del copy["type"]
	return copy


#: What each remedy calls the struct it makes, the parameter it takes, and
#: the keys of the member that stay with whoever holds it.
_OUTLINES: dict[str, tuple[str, str, tuple[str, ...]]] = {
	"condition": ("opt", "present", ()),
	"switch": ("choice", "selector", ("if", "pos", "io")),
	"frame": ("frame", "n_bytes", ("if", "pos", "io", "repeat", "repeat-expr",
	                               "repeat-until")),
	"element": ("item", "", ("if", "pos", "io", "repeat", "repeat-expr",
	                         "repeat-until")),
	"holder": ("held", "", ("if", "pos", "io")),
}


def _outline(spec: dict[str, Any], key: tuple[str, ...], raw: str,
             remedy: str) -> None:
	"""Put one member in a type of its own, in place, where situ says there
	what it cannot say of the member where it stands (26.1782): under a
	condition that is an expression, switched on one, framed by a size
	before any number was read, an element of a run that has a size or
	arms. The expression becomes the type's parameter, and what the member
	reads of its siblings `_parent.x`, which is one too. A member this
	cannot rewrite with certainty keeps the loss it had."""
	kind = spec
	for part in key:
		kind = kind["types"][part]
	seq = [one for one in (kind.get("seq") or []) if isinstance(one, dict)]
	instances = kind.get("instances") or {}
	attr = next((one for one in seq if str(one.get("id")) == raw),
	            instances.get(raw))
	if not isinstance(attr, dict):
		return
	tried = [*attr.get("-situ-tried", ()), remedy]
	attr["-situ-tried"] = tried
	suffix, param, outside = _OUTLINES[remedy]
	siblings = {str(one["id"]) for one in seq if one.get("id")} \
		| {str(one) for one in instances} \
		| {str(one.get("id")) for one in (kind.get("params") or [])
		   if isinstance(one, dict)}
	while param in siblings:
		param += "_"
	inner = {name: value for name, value in attr.items() if name not in outside}
	inner["id"] = raw		# an instance's is its key
	argument = ""
	if remedy == "condition":
		argument, inner["if"] = str(attr["if"]), param
	elif remedy == "switch":
		argument = str(attr["type"]["switch-on"])
		inner["type"] = dict(attr["type"], **{"switch-on": param})
	elif remedy == "frame":
		argument, inner["size"] = str(attr["size"]), param
	repeated = "repeat" in attr and "repeat" in outside
	if any(re.search(r"[\"']|\b_io\b", text) for text in _texts(inner)) \
			or not repeated and _INDEXED.search(argument) \
			or raw == param:
		return
	if remedy in ("element", "frame") and re.search(
			r"(?<!\w)_(?!\w)", str(attr.get("repeat-until", ""))):
		return		# it asks the element, which is now one level down
	handed = [(param, argument, "s8" if remedy == "switch" else "u8")] \
		if param else []
	if repeated and any(_INDEXED.search(text) for text in _texts(inner)):
		# The element's number is the run's to know (26.1897).
		inner = _rewritten(inner, {"_index"}, "nth")
		if "nth_index" in siblings:
			return
		handed.append(("nth_index", "_index", "u8"))
	held = _rewritten(inner, siblings - {param, raw}, "_parent.",
	                  deeper=not kind.get("-situ-through"))
	types = kind.setdefault("types", {})
	name = f"{raw}_{suffix}"
	while name in types or name in siblings:
		name += "_"
	where = "instances" if remedy == "condition" and "pos" in attr else "seq"
	types[name] = {
		"seq": [held] if where == "seq" else [],
		"instances": {raw: held} if where == "instances" else {},
		"params": [{"id": id_, "type": type_, "-situ-held":
		            remedy if id_ == param else "index"}
		           for id_, _, type_ in handed],
		"-situ-through": True}
	outer = {name_: value for name_, value in attr.items()
	         if name_ in outside or name_ in ("id", "doc", "-situ-tried")}
	outer["type"] = (f"{name}({', '.join(value for _, value, _ in handed)})"
	                 if handed else name)
	outer["-situ-outlined"] = remedy
	if where == "instances":
		outer["pos"] = 0
	attr.clear()
	attr.update(outer)


def _group_conditions(spec: dict[str, Any]) -> None:
	"""Consecutive members under one `if`, as one member of a type holding
	them (26.1359).

	JPEG's segment reads `length` and then `data[length - 2]`, both under
	`marker != soi and marker != eoi`. Each alone is a variant arm, and an
	arm's field is not one integer in the frame, so `data` could not be
	sized and the segment was cut short at it -- and with it every segment
	of every JPEG. Grouped, the arm is one struct and `length` a field of
	it. What the members read of their siblings becomes `_parent.x`, and
	what the rest reads of them `group.x`; a run whose expressions this
	cannot rewrite with certainty -- a string, `_io`, a `_parent` already --
	is left as it was."""
	def visit(kind: dict[str, Any]) -> None:
		for child in list((kind.get("types") or {}).values()):
			if isinstance(child, dict):
				visit(child)
		seq = kind.get("seq")
		if not isinstance(seq, list):
			return
		at = 0
		while at < len(seq):
			first = seq[at]
			condition = first.get("if") if isinstance(first, dict) else None
			end = at + 1
			while condition is not None and end < len(seq) \
					and isinstance(seq[end], dict) \
					and seq[end].get("if") == condition:
				end += 1
			if condition is not None and end - at >= 2 \
					and _group(kind, seq, at, end, str(condition)):
				seq[at:end] = [seq[at]]
			at += 1

	visit(spec)


def _group(kind: dict[str, Any], seq: list[Any], at: int, end: int,
           condition: str) -> bool:
	"""Fold `seq[at:end]` into one member of a new type, in place."""
	members = seq[at:end]
	inner = {str(one.get("id")) for one in members if one.get("id")}
	if len(inner) != len(members):
		return False		# an anonymous member: nothing to name it by
	outer = {str(one.get("id")) for one in seq
	         if isinstance(one, dict) and one.get("id")} - inner
	outer |= {str(key) for key in (kind.get("instances") or {})}
	outer |= {str(one.get("id")) for one in (kind.get("params") or [])
	          if isinstance(one, dict)}
	types = kind.setdefault("types", {})
	name = f"{members[0]['id']}_group"
	while name in types or name in outer or name in inner:
		name += "_"

	for member in members:
		for text in _texts(member):
			if re.search(r"[\"']|\b_io\b", text):
				return False
	for member in seq[end:]:
		if isinstance(member, dict) and any(
				re.search(r"[\"']|\b_io\b", text) for text in _texts(member)):
			return False

	held = []
	for member in members:
		one = _rewritten(member, outer, "_parent.")
		one.pop("if", None)
		held.append(one)
	types[name] = {"seq": held, "-situ-through": True}
	seq[at] = {"id": name, "type": name, "if": condition}
	for index in range(end, len(seq)):
		if isinstance(seq[index], dict):
			seq[index] = _rewritten(seq[index], inner, f"{name}.")
	instances = kind.get("instances") or {}
	for key, member in list(instances.items()):
		if isinstance(member, dict):
			instances[key] = _rewritten(member, inner, f"{name}.")
	return True


def _refusal(schema: str) -> tuple[int, str] | None:
	"""The line of `schema` situ refuses and why, or None where it compiles.
	Most of what situ asks of a schema the importer knows; what it proves
	over ranges -- a dividend below zero, a parameter too narrow -- only
	the solver does, so it is asked, and the member it names is a loss
	like another rather than a schema that does not compile (26.1782)."""
	from situc import wellformed
	from situc.diagnostics import SituError
	from situc.layout import solve
	from situc.parser import parse_text
	from situc.resolve import resolve
	try:
		parsed = parse_text(schema)
		wellformed.check(parsed)
		resolve(parsed, solve(parsed))
	except SituError as why:
		said = why.diagnostic
		return (said.primary.span.line if said.primary else 0), said.message
	return None


def translate(text: str, source: str, resolve: Resolver | None = None,
              base: Any = None) -> tuple[str, list[str]]:
	"""The schema a `.ksy` describes, and what it could not say. `resolve`
	reads what its `meta.imports` names (`situc import-ksy` looks beside the
	file and on `--import-path`); without one, an import is a loss."""
	try:
		spec = load_yaml(text)
	except (KsyError, ValueError, IndexError) as why:
		raise KsyError(f"not YAML this reader takes: {why}") from why
	if isinstance(spec, dict):
		_imported(spec, resolve, base,
		          {str((spec.get("meta") or {}).get("id"))})
		ksy_varint.replace(spec)
		ksy_text.mark(spec, _texts)
		ksy_switch.number(spec)
		_group_conditions(spec)
	incomplete: set[str] = set()
	placing = _Placing(frozenset(), {})
	refused: dict[_Member, list[str]] = {}
	#: What any struct has told, so that each thing starts one pass afresh.
	heard: set[tuple[str, str]] = set()
	for _ in range(PASSES):
		importer = _Importer(spec, source, incomplete, placing, refused)
		schema = importer.schema()
		if importer.outlines:
			for (key, raw), remedy in importer.outlines:
				_outline(spec, key, raw, remedy)
			incomplete, placing = set(), _Placing(frozenset(), {})
			continue
		if importer.incomplete == incomplete \
				and importer.framed == placing.framed \
				and importer.plain == placing.plain \
				and importer.told == placing.told:
			refusal = _refusal(schema)
			member = importer.origins.get(refusal[0]) if refusal else None
			if refusal is None or member is None \
					or len(refused.get(member, ())) > 2:
				break
			refused.setdefault(member, []).append(refusal[1])
			continue
		# A struct that could not read what it now is told of was cut short,
		# and so was all that holds one: asked again from nothing (26.1944).
		new = {(name, raw) for name, told in importer.told.items()
		       for raw in (*told.arms, *told.runs)} - heard
		heard |= new
		incomplete = set() if new else importer.incomplete
		placing = _Placing(frozenset(importer.framed), importer.plain,
		                   importer.told)
	return schema, importer.lossy
