"""The Python a `lz77` kernel generates (26.1532): C's decoder, in Python.

`codegen/c/lz77.py` has the reasons. The shape is the one a stated region's
decode takes from a caller, `decoder(data, room)` -- at most `room` bytes
back, and a raise to refuse -- so the generated one is that argument's
default and a caller with zlib at hand passes it instead.
"""
from __future__ import annotations

from situc import ast
from situc.codegen.c.lz77 import (DISTANCE_BASE, DISTANCE_EXTRA, LENGTH_BASE,
                                  LENGTH_EXTRA, LENGTH_ORDER, code_of, rows)
from situc.codegen.c.names import c_name


def generate(decl: ast.CodecDecl) -> list[str]:
	code = code_of(decl)
	name = c_name(decl.name).lower()
	text = (_LZ4 if code == "lz4_block"
	        else _INFLATE + (_ZLIB if code == "zlib" else _RAW))
	for mark, values in (("LBASE", LENGTH_BASE), ("LEXTRA", LENGTH_EXTRA),
	                     ("DBASE", DISTANCE_BASE), ("DEXTRA", DISTANCE_EXTRA),
	                     ("ORDER", LENGTH_ORDER)):
		text = text.replace(f"\t@{mark}", "\n".join(rows(values)))
	text = text.replace("NAME", name).replace("UPPER", name.upper())
	return ["", "", *text.strip("\n").split("\n")]


_INFLATE = r'''
_UPPER_ORDER = (
	@ORDER
)
_UPPER_LENGTH_BASE = (
	@LBASE
)
_UPPER_LENGTH_EXTRA = (
	@LEXTRA
)
_UPPER_DISTANCE_BASE = (
	@DBASE
)
_UPPER_DISTANCE_EXTRA = (
	@DEXTRA
)


def _NAME_code(lengths: list[int], partial: bool) -> tuple[dict[int, int], int]:
	"""A canonical Huffman code as `bits, turned round, with a one above`
	to symbol, and its longest length. Over-subscribed is refused, and so is
	an incomplete one unless it is one code of one bit, or none, where
	`partial` admits that."""
	longest = max(lengths)
	count = [lengths.count(size) for size in range(longest + 1)]
	left, first, following = 1, 0, [0] * (longest + 1)
	for size in range(1, longest + 1):
		left = left * 2 - count[size]
		if left < 0:
			raise ConstraintError("NAME: an over-subscribed code")
		first = (first + (count[size - 1] if size > 1 else 0)) << 1
		following[size] = first
	if left > 0 and (not partial or longest > 1):
		raise ConstraintError("NAME: an incomplete code")
	code: dict[int, int] = {}
	for symbol, size in enumerate(lengths):
		if size:
			turned = int(f"{following[size]:0{size}b}"[::-1], 2)
			code[1 << size | turned] = symbol
			following[size] += 1
	return code, longest


class _NAME_bits:
	"""The stream's bits, the first the lowest of its byte."""

	def __init__(self, data: bytes, at: int) -> None:
		self.data, self.at, self.hold, self.have = data, at, 0, 0

	def need(self, count: int) -> bool:
		while self.have < count:
			if self.at == len(self.data):
				return False
			self.hold |= self.data[self.at] << self.have
			self.at += 1
			self.have += 8
		return True

	def take(self, count: int) -> int:
		if not self.need(count):
			raise ConstraintError("NAME: the stream ends inside a block")
		value = self.hold & ((1 << count) - 1)
		self.hold >>= count
		self.have -= count
		return value

	def symbol(self, code: tuple[dict[int, int], int]) -> int:
		table, longest = code
		self.need(longest)
		for size in range(1, min(longest, self.have) + 1):
			found = table.get(1 << size | self.hold & ((1 << size) - 1))
			if found is not None:
				self.hold >>= size
				self.have -= size
				return found
		raise ConstraintError("NAME: bits that are no code")


def _NAME_dynamic(bits: _NAME_bits
		) -> tuple[tuple[dict[int, int], int], tuple[dict[int, int], int]]:
	literals, distances = bits.take(5) + 257, bits.take(5) + 1
	stated = bits.take(4) + 4
	if literals > 286 or distances > 30:
		raise ConstraintError("NAME: more codes than there are symbols")
	own = [0] * 19
	for at in _UPPER_ORDER[:stated]:
		own[at] = bits.take(3)
	code = _NAME_code(own, False)
	lengths: list[int] = []
	while len(lengths) < literals + distances:
		symbol = bits.symbol(code)
		if symbol < 16:
			lengths.append(symbol)
		elif symbol == 16:
			if not lengths:
				raise ConstraintError("NAME: nothing to repeat")
			lengths += [lengths[-1]] * (bits.take(2) + 3)
		else:
			lengths += [0] * (bits.take(3) + 3 if symbol == 17
			                  else bits.take(7) + 11)
	if len(lengths) > literals + distances or not lengths[256]:
		raise ConstraintError("NAME: a block that could not end")
	return (_NAME_code(lengths[:literals], True),
	        _NAME_code(lengths[literals:], True))


def _NAME_blocks(bits: _NAME_bits, room: int) -> bytearray:
	"""Every block, with `bits.at` left after the last. The window is the
	output, so nothing is kept beside it."""
	out = bytearray()
	fixed = None
	while True:
		last, kind = bits.take(1), bits.take(2)
		if kind == 0:
			bits.at -= bits.have // 8
			bits.hold = bits.have = 0
			head = bits.data[bits.at:bits.at + 4]
			size = int.from_bytes(head[:2], "little")
			if len(head) != 4 \
					or size ^ int.from_bytes(head[2:], "little") != 0xFFFF \
					or size > len(bits.data) - bits.at - 4:
				raise ConstraintError("NAME: a stored block misstates its size")
			if size > room - len(out):
				raise BoundsError("NAME: more output than there is room for")
			out += bits.data[bits.at + 4:bits.at + 4 + size]
			bits.at += 4 + size
		elif kind == 3:
			raise ConstraintError("NAME: a block of no known kind")
		else:
			if kind == 2:
				length, distance = _NAME_dynamic(bits)
			else:
				if fixed is None:
					fixed = (_NAME_code([8] * 144 + [9] * 112 + [7] * 24
					                    + [8] * 8, False),
					         _NAME_code([5] * 32, False))
				length, distance = fixed
			while (symbol := bits.symbol(length)) != 256:
				if symbol < 256:
					if len(out) == room:
						raise BoundsError(
							"NAME: more output than there is room for")
					out.append(symbol)
					continue
				symbol -= 257
				if symbol > 28:
					raise ConstraintError("NAME: a length that is none")
				size = (_UPPER_LENGTH_BASE[symbol]
				        + bits.take(_UPPER_LENGTH_EXTRA[symbol]))
				symbol = bits.symbol(distance)
				if symbol > 29:
					raise ConstraintError("NAME: a distance that is none")
				back = (_UPPER_DISTANCE_BASE[symbol]
				        + bits.take(_UPPER_DISTANCE_EXTRA[symbol]))
				if back > len(out):
					raise ConstraintError(
						"NAME: a copy from before the first byte")
				if size > room - len(out):
					raise BoundsError(
						"NAME: more output than there is room for")
				held = out[-back:][:size]
				out += (held * (size // len(held) + 1))[:size]
		if last:
			bits.at -= bits.have // 8
			return out
'''

_RAW = r'''

def NAME_decode(data: bytes, room: int) -> bytes:
	"""RFC 1951's deflate: what `data` decodes to, in at most `room` bytes.

	BoundsError past that, ConstraintError where the stream is malformed or
	does not fill `data`."""
	bits = _NAME_bits(data, 0)
	out = _NAME_blocks(bits, room)
	if bits.at != len(data):
		raise ConstraintError("NAME: bytes after the stream")
	return bytes(out)
'''

_ZLIB = r'''

def NAME_decode(data: bytes, room: int) -> bytes:
	"""RFC 1950's zlib: what `data` decodes to, in at most `room` bytes.

	BoundsError past that, ConstraintError where the stream is malformed,
	does not fill `data`, names a preset dictionary, or is not what its
	Adler-32 says."""
	if len(data) < 2 or data[0] & 15 != 8 or data[0] >> 4 > 7 \
			or data[1] & 0x20 or int.from_bytes(data[:2], "big") % 31:
		raise ConstraintError("NAME: not a zlib header")
	bits = _NAME_bits(data, 2)
	out = _NAME_blocks(bits, room)
	low, high = 1, 0
	for byte in out:
		low += byte
		high += low
	# A byte past the trailer is said as raw deflate says it, not as a
	# checksum that does not match (a reader's report, 2026-12-18).
	if len(data) - bits.at > 4:
		raise ConstraintError("NAME: bytes after the stream")
	if data[bits.at:] != ((high % 65521) << 16
	                      | low % 65521).to_bytes(4, "big"):
		raise ConstraintError("NAME: not what its Adler-32 says")
	return bytes(out)
'''

_LZ4 = r'''
def NAME_decode(data: bytes, room: int) -> bytes:
	"""LZ4's block format: what `data` decodes to, in at most `room` bytes.

	BoundsError past that, ConstraintError where the block is malformed: the
	last sequence is literals alone, and a copy reaches back 1 to 65535
	bytes of what is already there."""
	out = bytearray()
	at = least = 0		# `least`: what the copies so far let it end at

	def count(size: int) -> int:
		nonlocal at
		more = 255 if size == 15 else 0
		while more == 255:
			if at == len(data):
				raise ConstraintError("NAME: a count without an end")
			more = data[at]
			at += 1
			size += more
		return size

	while at < len(data):
		token = data[at]
		at += 1
		size = count(token >> 4)
		if size > len(data) - at:
			raise ConstraintError("NAME: literals past the block")
		if size > room - len(out):
			raise BoundsError("NAME: more output than there is room for")
		out += data[at:at + size]
		at += size
		if at == len(data):
			if len(out) < least:
				raise ConstraintError("NAME: a copy too near the end")
			return bytes(out)
		back = int.from_bytes(data[at:at + 2], "little")
		at += 2
		if at > len(data) or not 0 < back <= len(out):
			raise ConstraintError("NAME: a copy from where nothing is")
		size = count(token & 15) + 4
		if size > room - len(out):
			raise BoundsError("NAME: more output than there is room for")
		# The format's two end rules: no copy starts in the last twelve
		# bytes, and the last five are literals.
		least = len(out) + max(size, 7) + 5
		held = out[-back:][:size]
		out += (held * (size // len(held) + 1))[:size]
	raise ConstraintError("NAME: it does not end in literals")
'''
