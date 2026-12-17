"""The bytes of a document, as every frontend shows them (26.1527).

A table of fields says what a message means and hides what it is. These are
the lines under it: an offset in the file, sixteen bytes in hex, and what is
printable. The window marks the bytes of the field chosen, from the columns
named here, and nothing about a line is decided anywhere else.

**A `[secret]` field's bytes are not in them.** 26.586 settled that no
frontend prints one and that there is no option to, and bytes shown beside a
row that says `<withheld>` would be that option. Nor are those of one inside a
nested struct, nor any byte of a struct that can hold a secret and which no
public field accounts for.
"""
from __future__ import annotations

from editor.document import Document
from walker.image import NONE, Image
from walker.walk import Refused, Unsupplied

#: Bytes to a line, and the columns their hex and their characters begin at:
#: `0000001a  00 01 ...  ..`.
WIDTH = 16
HEX   = 10
TEXT  = HEX + 3 * WIDTH + 1

#: How many bytes of a window are shown. A dump is for looking at, and a
#: window on a whole video would be a hundred million lines.
MOST = 1 << 16


def _keeps_secrets(image: Image) -> set[int]:
	"""The structs with a `[secret]` member, or one reached through them."""
	inner: dict[int, set[int]] = {}
	found: set[int] = set()
	for struct, held in enumerate(image.structs):
		inner[struct] = set()
		rows = list(image.members(held))
		for index in list(rows):
			if index in image.arms:
				rows += [arm for _case, arm, _flags in image.arms[index][1]
				         if arm != NONE]
		for index in rows:
			if image.capability_of(index, "secrecy") == "Secret":
				found.add(struct)
			inner[struct] |= {one for one in (
				image.placements[index].type_struct,
				image.holds.get(index, NONE)) if one != NONE}
	grown = True
	while grown:
		more  = {struct for struct, held in inner.items() if held & found}
		grown = not more <= found
		found |= more
	return found


def hidden(document: Document, keeps: set[int] | None = None,
		depth: int = 0) -> set[int]:
	"""The offsets in this window whose bytes are not shown.

	In a struct that can hold a secret a byte is shown where a field says
	what it is and that it is public, and not otherwise. Hiding the secret
	fields instead showed one in a message cut short: a run whose elements
	the frame does not hold has none to hide."""
	image = document.image
	if keeps is None:
		keeps = _keeps_secrets(image)
	if document.struct not in keeps:
		return set()
	names  = [image.struct_name(one) for one in range(len(image.structs))]
	window = set(range(document.at, document.at + document.extent))
	shown: set[int]  = set()
	secret: set[int] = set()
	for index, field in enumerate(document.fields()):
		if field.offset is None:
			continue
		first = document.at + field.offset
		last  = first + (field.size or 0)
		if field.bits is not None:
			first = document.at + field.bits[0] // 8
			last  = document.at + (sum(field.bits) + 7) // 8
		where = set(range(first, last))
		if field.withheld and field.nested is None:
			secret |= where
			continue
		if field.nested is None or names.index(field.nested[0]) not in keeps:
			shown |= where
			continue
		if depth > 8:
			continue
		try:
			inside = ([document.open_nested(index)] if field.elements is None
			          else [document.open_element(index, one)
			                for one in range(len(field.elements))])
			for one in inside:
				its = set(range(one.at, one.at + one.extent))
				shown |= (its & where) - hidden(one, keeps, depth + 1)
		except (Refused, Unsupplied):
			continue
	return window - (shown - secret)


def lines(document: Document) -> list[str]:
	"""The window's bytes, the first `MOST` of them."""
	start  = document.at
	stop   = start + min(document.extent, MOST)
	kept   = hidden(document)
	shown: list[str] = []
	for at in range(start, stop, WIDTH):
		row = range(at, min(at + WIDTH, stop))
		digits = " ".join("--" if one in kept else f"{document.buffer[one]:02x}"
		                  for one in row)
		text = "".join("-" if one in kept else
		               chr(document.buffer[one])
		               if 0x20 <= document.buffer[one] < 0x7F else "."
		               for one in row)
		shown.append(f"{at:08x}  {digits:<{3 * WIDTH}} {text}")
	if document.extent > MOST:
		shown.append(f"... {document.extent - MOST} more byte(s)")
	return shown
