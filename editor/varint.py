"""A varint written where it stands (26.1526, 26.1529).

The length in front of an MQTT packet, a WebSocket frame and most of what
newer protocols carry is a varint, and a run it sizes could not change length
while nothing here could write one. `store` keeps the width there is, which
moves nothing; `fitted` says how a value is written at whatever width it
needs, for a caller that moves what is behind it.
"""
from __future__ import annotations

from walker.walk import (BITS_PER_BYTE, MARKED, Refused, View, decode_varint,
                         offset_bits, varint_admissible, write_scalar)


def _groups(value: int, size: int) -> list[int]:
	"""Seven bits a byte, the low group first."""
	return [(value >> (7 * at)) & 0x7F for at in range(size)]


def _encoded(raw: int, size: int, first: int, most: int, terminal: int,
		big: bool) -> bytes | None:
	"""`raw` in `size` bytes as the image's rules say it, or None for an
	encoding not written here. Right only where `store` reads it back."""
	if not big:
		groups = _groups(raw, size)
		return bytes([group | 0x80 for group in groups[:-1]] + groups[-1:])
	if terminal == 0:			# quic: the top two bits say the size
		if size not in (1, 2, 4, 8) or raw >> (size * BITS_PER_BYTE - 2):
			return None
		return ((size.bit_length() - 1 << (size * BITS_PER_BYTE - 2)) | raw) \
			.to_bytes(size, "big")
	if terminal in MARKED:			# a byte that is the value or its width
		direct, marker, widths, order, mask = MARKED[terminal]
		if size == 1:
			return bytes([first & ~mask & 0xFF | raw]) if raw < direct else None
		if size - 1 not in widths or raw >> ((size - 1) * BITS_PER_BYTE):
			return None
		return bytes([first & ~mask & 0xFF | marker + widths.index(size - 1)]) \
			+ raw.to_bytes(size - 1, "big" if order else "little")
	if terminal == BITS_PER_BYTE and size == most:
		# be128 at its longest, whose last byte is read whole.
		return bytes(group | 0x80 for group in
		             _groups(raw >> BITS_PER_BYTE, size - 1)[::-1]) \
			+ bytes([raw & 0xFF])
	if terminal <= BITS_PER_BYTE:		# be128: the high group first
		groups = _groups(raw, size)[::-1]
		return bytes([group | 0x80 for group in groups[:-1]] + groups[-1:])
	return None


def fitted(view: View, index: int, value: int) -> bytes | None:
	"""`value` as this varint would be written, in as few bytes as hold it --
	or, where what is there now was written longer than it had to be, at
	that width while it holds it. None where the encoding is not written
	here. Right by the walker's own reader, as `store` is."""
	image = view.image
	rules = image.varint_rules.get(index)
	if rules is None:
		return None
	start = view.at + offset_bits(view, index) // BITS_PER_BYTE
	size, now = decode_varint(view, start, *rules)
	raw = value
	if index in image.varint_zigzag:
		raw = value << 1 if value >= 0 else (-value << 1) - 1

	def written(number: int, widths: list[int]) -> bytes | None:
		for width in widths:
			put = _encoded(number, width, view.buffer[start], *rules)
			if put is None or len(put) != width:
				continue
			# Alone in a message of its own, at the place its offset says.
			alone = bytearray(view.buffer[view.at:start]) + put
			held  = View(image, alone, view.struct, 0, len(alone), view.args)
			try:
				if decode_varint(held, start - view.at, *rules) \
						== (width, number):
					varint_admissible(held, index)
					return put
			except Refused:
				continue
		return None

	if raw < 0:
		return None
	widths = list(range(1, 11))
	least  = written(now, widths)
	if least is not None and len(least) < size:
		widths.insert(0, size)
	return written(raw, widths)


def store(view: View, index: int, value: int) -> None:
	"""`write_scalar`, and a varint too where the value fits the bytes it has.

	What is stored is what the walker's own reader gives back for it, at the
	same width, or nothing is: an encoding got wrong here is a refusal."""
	image = view.image
	rules = image.varint_rules.get(index)
	if index not in image.varints or rules is None:
		write_scalar(view, index, value)
		return
	start = view.at + offset_bits(view, index) // BITS_PER_BYTE
	size, _ = decode_varint(view, start, *rules)
	raw = value
	if index in image.varint_zigzag:
		raw = value << 1 if value >= 0 else (-value << 1) - 1
	held = bytes(view.buffer[start:start + size])
	put  = None if raw < 0 else _encoded(raw, size, held[0], *rules)
	if put is not None and len(put) == size:
		view.buffer[start:start + size] = put		# type: ignore[index]
		try:
			if decode_varint(view, start, *rules) == (size, raw):
				varint_admissible(view, index)	# `minimal` admits one width
				return
		except Refused:
			pass
		view.buffer[start:start + size] = held		# type: ignore[index]
	raise Refused(f"{value} does not fit the {size} byte(s) this length is "
	              f"written in, and one of another width moves what follows it")
