"""Tokenisation of situ source text (project.md section 6).

Keywords are not distinguished here. Situ has many contextual keywords --
`default`, `error`, `pass`, `remaining`, `covers` -- and reserving them in the
lexer would forbid them as field names for no benefit. The parser matches on
identifier text instead.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum

from situc.diagnostics import Source, Span, error


class TokenKind(Enum):
	IDENT	= "identifier"
	INT	= "integer"
	STRING	= "string"
	CHAR	= "character"
	SYMBOL	= "symbol"
	EOF	= "end of file"


@dataclass(frozen=True)
class Token:
	kind: TokenKind
	text: str
	span: Span
	value: int = 0		# INT only

	def is_ident(self, *names: str) -> bool:
		return self.kind is TokenKind.IDENT and self.text in names

	def is_symbol(self, *symbols: str) -> bool:
		return self.kind is TokenKind.SYMBOL and self.text in symbols

	def describe(self) -> str:
		if self.kind is TokenKind.EOF:
			return "end of file"
		return f"`{self.text}`"


# Longest first: the scanner takes the first match, so `<<` must precede `<`.
SYMBOLS = (
	"<<", ">>", "==", "!=", "<=", ">=", "&&", "||", "|>", "::", "->", "..",
	";", ",", ":", ".", "@", "=", "+", "-", "*", "/", "%",
	"&", "|", "^", "~", "<", ">", "!", "(", ")", "[", "]", "{", "}",
)

IDENT_START	= frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_")
IDENT_BODY	= IDENT_START | frozenset("0123456789")
DIGITS		= frozenset("0123456789")
HEX_DIGITS	= frozenset("0123456789abcdefABCDEF")

RADIX_DIGITS = {
	"x": frozenset("0123456789abcdefABCDEF"),
	"b": frozenset("01"),
}


class Lexer:
	"""Scans one source file into a token list."""

	def __init__(self, source: Source) -> None:
		self.source = source
		self.text   = source.text
		self.pos    = 0

	def span(self, start: int, end: int | None = None) -> Span:
		return Span(self.source, start, self.pos if end is None else end)

	def tokenize(self) -> list[Token]:
		tokens: list[Token] = []
		while True:
			self.skip_trivia()
			if self.pos >= len(self.text):
				break
			tokens.append(self.scan_token())

		tokens.append(Token(TokenKind.EOF, "", self.span(len(self.text), len(self.text))))
		return tokens

	def skip_trivia(self) -> None:
		while self.pos < len(self.text):
			char = self.text[self.pos]
			if char in " \t\r\n":
				self.pos += 1
			elif self.text.startswith("//", self.pos):
				end = self.text.find("\n", self.pos)
				self.pos = len(self.text) if end < 0 else end
			elif self.text.startswith("/*", self.pos):
				self.skip_block_comment()
			else:
				return

	def skip_block_comment(self) -> None:
		"""Block comments nest (project.md section 6)."""
		start = self.pos
		depth = 0
		while self.pos < len(self.text):
			if self.text.startswith("/*", self.pos):
				depth   += 1
				self.pos += 2
			elif self.text.startswith("*/", self.pos):
				depth   -= 1
				self.pos += 2
				if depth == 0:
					return
			else:
				self.pos += 1

		raise error(
			"unterminated block comment",
			self.span(start, start + 2),
			label = "opened here",
			notes = ["block comments nest, so every `/*` needs its own `*/`"],
		)

	def scan_token(self) -> Token:
		start = self.pos
		char  = self.text[start]

		if char in IDENT_START:
			return self.scan_ident()
		if char in DIGITS:
			return self.scan_int()
		if char == '"':
			return self.scan_string()
		if char == "'":
			return self.scan_char()

		for symbol in SYMBOLS:
			if self.text.startswith(symbol, start):
				self.pos += len(symbol)
				return Token(TokenKind.SYMBOL, symbol, self.span(start))

		self.pos += 1
		if not char.isascii():
			raise error(
				f"non-ASCII byte 0x{ord(char):02x} outside a string literal",
				self.span(start),
				label = "not permitted here",
				notes = ["situ source is ASCII; only string and character "
				         "literals may hold other bytes",
				         "a character that is not ASCII is written `'e'` with "
				         "the character itself, and what it is worth is what "
				         "the schema's `encoding` says"],
			)

		raise error(f"unexpected character `{char}`", self.span(start),
		            notes = ["there is no preprocessor: a number with a name is "
		                     "`const limit = 3;`, another file `import "
		                     "\"other.situ\";`"] if char == "#" else None)

	def scan_ident(self) -> Token:
		start = self.pos
		while self.pos < len(self.text) and self.text[self.pos] in IDENT_BODY:
			self.pos += 1
		return Token(TokenKind.IDENT, self.text[start : self.pos], self.span(start))

	def scan_int(self) -> Token:
		start = self.pos
		radix = 10
		digits = DIGITS

		if self.text.startswith("0", self.pos) and self.pos + 1 < len(self.text):
			marker = self.text[self.pos + 1]
			if marker in RADIX_DIGITS:
				radix    = 16 if marker == "x" else 2
				digits   = RADIX_DIGITS[marker]
				self.pos += 2
				if self.pos >= len(self.text) or self.text[self.pos] not in digits:
					raise error(
						f"`0{marker}` with no digits",
						self.span(start),
						label = "expected at least one digit here",
					)

		body_start = self.pos
		while self.pos < len(self.text) and (self.text[self.pos] in digits
		                                     or self.text[self.pos] == "_"):
			self.pos += 1

		body = self.text[body_start : self.pos].replace("_", "")
		if not body:
			raise error("malformed integer literal", self.span(start))

		# `0x1g` would otherwise scan as `0x1` followed by the identifier `g`,
		# which is never what the author meant.
		if self.pos < len(self.text) and self.text[self.pos] in IDENT_BODY:
			raise error(
				"invalid digit in integer literal",
				self.span(self.pos, self.pos + 1),
				label = f"not a base-{radix} digit",
			)

		return Token(TokenKind.INT, self.text[start : self.pos], self.span(start),
		             value = int(body, radix))

	def scan_string(self) -> Token:
		start = self.pos
		self.pos += 1
		chunks: list[str] = []

		while self.pos < len(self.text):
			char = self.text[self.pos]
			if char == '"':
				self.pos += 1
				return Token(TokenKind.STRING, "".join(chunks), self.span(start))
			if char == "\n":
				break
			if char == "\\":
				chunks.append(self.scan_escape())
				continue
			chunks.append(char)
			self.pos += 1

		raise error("unterminated string literal", self.span(start, start + 1),
		            label = "opened here")

	def scan_char(self) -> Token:
		"""`'{'`: one character, not one byte.

		The distinction is the whole reason this exists. A byte is written
		`0x7B` and means that number; a character is written `'{'` and means
		whatever an encoding says it is -- which for the structural bytes of
		a text format is the same number in ASCII, UTF-8 and every
		ISO-8859 part, and is deliberately NOT the same in UTF-16. Writing
		the number hides that agreement; writing the character lets the
		compiler check it, which is what `encoding` is for.

		The escapes are the string literal's, plus `\'`. A character
		literal holds exactly one character, so `''` and `'ab' are refused
		here rather than becoming a string with a different quote.
		"""
		start = self.pos
		self.pos += 1
		chunks: list[str] = []

		while self.pos < len(self.text):
			char = self.text[self.pos]
			if char == "'":
				self.pos += 1
				body = "".join(chunks)
				if len(body) != 1:
					raise error(
						"a character literal holds exactly one character",
						self.span(start),
						label = ("found nothing" if not body
						         else f"found {len(body)} characters"),
						notes = ["`'a'` is one character; a run of them is a "
						         "string, written with double quotes",
						         "an escape counts as the character it names: "
						         "`'\\n'` is one"],
					)
				return Token(TokenKind.CHAR, body, self.span(start))
			if char == "\n":
				break
			if char == "\\":
				chunks.append(self.scan_escape(quote="'"))
				continue
			chunks.append(char)
			self.pos += 1

		raise error("unterminated character literal",
		            self.span(start, start + 1), label = "opened here")

	def scan_escape(self, quote: str = '"') -> str:
		start = self.pos
		self.pos += 1
		if self.pos >= len(self.text):
			raise error("unterminated escape sequence", self.span(start))

		char = self.text[self.pos]
		self.pos += 1
		simple = {"n": "\n", "t": "\t", "r": "\r", "0": "\0", "\\": "\\",
		          quote: quote}
		if char in simple:
			return simple[char]
		if char == "x":
			return self.scan_hex_escape(start)

		raise error(f"unknown escape sequence `\\{char}`", self.span(start, self.pos),
		            notes = ["the escapes are `\\n`, `\\t`, `\\r`, `\\0`, "
		                     f"`\\\\`, `\\{quote}` and `\\xNN`"])

	def scan_hex_escape(self, start: int) -> str:
		"""`\\xNN`: one byte, written with the ASCII characters that name it.

		A frame delimiter is a byte and is frequently not a character anybody
		can type -- SLIP ends a frame with 0xC0 and nothing in ASCII spells
		it. Without this a binary delimiter could not be written at all, while
		one that happened to be printable could: PPP's 0x7E is `~` and worked
		by luck rather than by the language supporting it.

		Exactly two digits, so that the end of the escape never depends on
		what follows it. `"\\xC0" "0"` and `"\\xC00"` differ by where a string
		ends and not by how far a number ran.
		"""
		digits = self.text[self.pos : self.pos + 2]
		if len(digits) < 2 or any(char not in HEX_DIGITS for char in digits):
			raise error(
				"`\\x` takes exactly two hexadecimal digits",
				self.span(start, min(self.pos + 2, len(self.text))),
				label = f"found `{digits}`" if digits else "found nothing",
				notes = ["a byte is always two digits here, so that the escape "
				         "ends in a fixed place and the character after it is "
				         "never part of the number",
				         "write `\\x0A` rather than `\\xA`"],
			)

		self.pos += 2
		return chr(int(digits, 16))


def tokenize(source: Source) -> list[Token]:
	return Lexer(source).tokenize()
