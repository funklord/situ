"""PicoLisp hands out a tlv region's items and its `known` values (26.1961).

It checked such a region and handed out nothing of it, so a protobuf message
could be refused and not read. The witness is the generated Python: over
made messages, whole, cut and broken, the items it walks before it raises are
the ones PicoLisp lists, and each `known` name's values are what its typed
read gives, a value that is not of its type being NIL.
"""

from __future__ import annotations

import random
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest

from situc import proto, tlv_read
from situc.codegen.picolisp import generate
from situc.layout import Placement, solve
from situc.parser import parse_text
from situc.resolve import ResolvedSchema, resolve
import test_a_known_value_is_written_as_its_type as written
from test_a_known_value_is_read_as_its_type import ENCODED, MADE, PROTO
from test_the_picolisp_reader_agrees_with_python import _python

ROOT = Path(__file__).resolve().parents[2]
PIL  = shutil.which("pil")

pytestmark = pytest.mark.skipif(PIL is None, reason="no PicoLisp")

COAP = (ROOT / "example/coap/coap.situ").read_text(encoding="utf-8")

#: Tags and lengths of two bytes, and every encoding and form a value has.
WIDE = """target buffer;
endian big;
varint_type zz { encoding = leb128; max_bits = 32; transform = zigzag; }
varint_type sl { encoding = sleb128; max_bits = 64; }
varint_type q { encoding = quic; max_bits = 62; }
varint_type rune { encoding = utf8; max_bits = 21; }
enum col : u8 { red = 1, blue = 2, default = error, }
struct wide {
	u8 n;
	tlv f (
		tag_type = u16, length_type = u16,
		known = {
			1 : { name = a, type = u16, form = run },
			2 : { name = b, type = f64, form = run },
			3 : { name = c, type = zz },
			4 : { name = d, type = q },
			5 : { name = e, type = rune },
			6 : { name = g, type = sl },
			7 : { name = value, type = col, form = number },
			8 : { name = out, type = col, form = run },
			9 : { name = class, type = u64, form = number },
		},
		duplicate_tags = allowed, unknown = skip
	);
}
"""

#: A schema, its struct and its region.
SCHEMAS = {"protobuf": (proto.translate(proto.read(PROTO), "unit.proto"),
                        "m", "fields"),
           "made": (MADE, "m", "fields"), "wide": (WIDE, "wide", "f"),
           "coap": (COAP, "coap", "options")}


#: The enums of the messages `written` holds, by name.
NUMBERS = {"BLUE": 2, "MINUS": -1, "dark": 1, "light": 700}


def _region(resolved: ResolvedSchema, struct: str) -> Placement:
	return next(entry.placement for entry in resolved.structs[struct].entries
	            if entry.placement.kind == "tlv")


def _option(rng: random.Random, body: bytes) -> bytes:
	"""A CoAP option: a delta and a length in a nibble each, or behind it."""
	def nibble(value: int) -> tuple[int, bytes]:
		if value < 13:
			return value, b""
		return ((13, bytes([value - 13])) if value < 269
		        else (14, (value - 269).to_bytes(2, "big")))

	body = body * rng.choice((1, 1, 1, 30))
	delta, after = nibble(rng.choice((0, 1, 3, 3, 4, 5, 6, 7, 11, 13, 300)))
	length, more = nibble(len(body))
	if rng.randrange(20) == 0:
		delta = 15
	return bytes([delta << 4 | length]) + after + more + body


def _messages(which: str, tags: int) -> list[bytes]:
	rng   = random.Random(1961)
	whole = [bytes.fromhex(ENCODED)] if which == "protobuf" else []
	for _ in range(60):
		one = bytearray()
		if which == "coap":
			size = rng.randrange(4)
			one += bytes([0x40 | size, 1, 0, 7]) + bytes(size)
		if which == "wide":
			one.append(9)
		for _ in range(rng.randrange(1, 6)):
			tag  = rng.randrange(1, tags + 2)
			body = bytes(rng.choice((0, 1, 2, 5, 0x7f, 0x80, 0xff))
			             for _ in range(rng.choice((0, 1, 2, 3, 4, 6, 8, 12))))
			if which == "coap":
				one += _option(rng, body)
				continue
			if which == "wide":
				one += bytes([0, tag, 0, len(body)]) + body
				continue
			if which == "made":
				one += bytes([tag, len(body)]) + body
				continue
			wire = rng.choice((0, 0, 1, 2, 2, 5))
			number = tag << 3 | wire
			one += bytes([number & 0x7f | 0x80, number >> 7] if number > 127
			             else [number])
			one += {0: bytes([0xff] * rng.randrange(11)) + bytes([1]),
			        1: (body + bytes(8))[:8], 5: (body + bytes(4))[:4],
			        2: bytes([len(body)]) + body}[wire]
		if which == "coap" and rng.randrange(2):
			one += b"\xff" + bytes(rng.randrange(4))
		whole.append(bytes(one))
	cut = [one[:rng.randrange(len(one))] for one in whole if one]
	# Shorter than its fixed header, a view is refused before its region.
	least = {"coap": 4, "wide": 1}.get(which, 0)
	return whole + [one for one in cut if len(one) >= least]


def _said(value: Any) -> str:
	if value is None:
		return "NIL"
	if isinstance(value, (bytes, bytearray)):
		return "(" + " ".join(map(str, value)) + ")" if value else "NIL"
	if isinstance(value, (list, tuple)):
		return "(" + " ".join(map(_said, value)) + ")" if value else "NIL"
	return str(int(value))


@pytest.mark.parametrize("which", sorted(SCHEMAS))
def test_the_items_and_the_values_are_pythons(which: str,
		tmp_path: Path) -> None:
	text, struct, name = SCHEMAS[which]
	source = tmp_path / "unit.situ"
	source.write_text(text, encoding="utf-8")
	module: Any = _python(source, tmp_path)
	from situ_runtime import (BoundsError, ConstraintError,	# type: ignore
	                          Cursor, Message, SituError)

	schema   = parse_text(text, path="unit.situ")
	resolved = resolve(schema, solve(schema))
	region   = _region(resolved, struct)
	grammar  = region.tlv_grammar
	assert grammar is not None
	varint = next((one for one in schema.varints()
	               if one.name == region.tlv_tag_varint), None)
	reads = {one.known.name: one for one in tlv_read.typed_reads(
		region, schema, resolved.structs, varint)}
	parts = [one.name for one in (*grammar.tag_decode, *grammar.tag_running)]

	def value(view: Any, item: Any, name: str) -> list[Any]:
		held = reads.get(name)
		raw  = bytes(view.bytes[item.value_at:item.value_at + item.value_len])
		if held is None:
			return [raw]
		real = held.scalar is not None and "f" in held.scalar.name
		digits = held.scalar is not None and held.scalar.is_bcd
		if real or digits:
			# No number of PicoLisp's, and handed out as its bytes.
			wrong = held.wires is not None \
				and getattr(item, grammar.selector or "") not in held.wires
			return [None if wrong else raw]
		called = getattr(view, f"{region.name}_{'next' if held.run else 'value'}"
		                       f"_{name}")
		if not held.run:
			try:
				one = called(item)
			except ConstraintError:
				return [None]
			return [bytes(one.bytes) if held.element == "struct" else one]
		found: list[Any] = []
		cursor = Cursor()
		while True:
			try:
				one = called(item, cursor)
			except BoundsError:
				return found
			except ConstraintError:
				return [*found, None]
			found.append(bytes(one.bytes) if held.element == "struct" else one)

	names  = [one.name for one in grammar.known]
	wanted = []
	lines  = [f'(load "{tmp_path}/unit.l")']
	for message in _messages(which, len(names)):
		view  = getattr(module, struct).at(Message(bytearray(message)), 0, len(message))
		items = []
		try:
			for item in getattr(view, name)():
				items.append(item)
		except SituError:
			pass
		wanted.append(_said([
			[getattr(item, grammar.identity) if grammar.identity else item.tag,
			 item.value_at, item.value_len, item.tag,
			 *(getattr(item, part) for part in parts)] for item in items]))
		literal = f"'({' '.join(map(str, message))})"
		lines.append(f"(println (situ_{struct}_{name} {literal}))")
		for known in grammar.known:
			wanted.append(_said([
				one for item in items
				if (getattr(item, grammar.identity) if grammar.identity
				    else item.tag) == known.tag
				for one in value(view, item, known.name)]))
			lines.append(f"(println (situ_{struct}_{name}:{known.name} {literal}))")
	(tmp_path / "unit.l").write_text(generate(schema, resolved, "unit").text,
	                                 encoding="ascii")
	(tmp_path / "ask.l").write_text("\n".join(lines) + "\n(bye)\n",
	                                encoding="ascii")
	done = subprocess.run([str(PIL), str(tmp_path / "ask.l")],
	                      capture_output=True, text=True, timeout=120,
	                      check=False)
	got = done.stdout.splitlines()
	assert len(got) == len(wanted), done.stdout[-400:] + done.stderr
	for line, one, two in zip(lines[1:], got, wanted):
		assert one == two, line
	assert sum(one != "NIL" for one in wanted) > 150


def _lisp(schema: str, where: Path, lines: list[str]) -> list[str]:
	parsed = parse_text(schema, path="unit.situ")
	(where / "unit.l").write_text(
		generate(parsed, resolve(parsed, solve(parsed)), "unit").text,
		encoding="ascii")
	(where / "ask.l").write_text("\n".join(
		[f'(load "{where}/unit.l")', *(f"(println {one})" for one in lines),
		 "(bye)"]) + "\n", encoding="ascii")
	done = subprocess.run([str(PIL), str(where / "ask.l")], check=False,
	                      capture_output=True, text=True, timeout=120)
	said = done.stdout.splitlines()
	assert len(said) == len(lines), done.stdout[-400:] + done.stderr
	return said


@pytest.mark.parametrize("which", ["protobuf", "made"])
def test_a_value_is_written_as_the_others_write_it(which: str,
		tmp_path: Path) -> None:
	"""The items the four languages are held to, which are `protoc`'s. What
	PicoLisp has no number for, a float, it writes from bytes."""
	text, writes = ((written.MADE, written.MADE_WRITES) if which == "made" else
	                (proto.translate(proto.read(written.PROTO), "unit.proto"),
	                 written.MESSAGE))
	asked = [one for one in writes
	         if one.ctype not in ("float", "double")
	         and one.item != "bounds"]
	assert len(asked) >= 8
	lines = []
	for one in asked:
		held = " ".join(str(NUMBERS[value]
		                    if isinstance(value, str) else value)
		                for value in one.values)
		lines.append(f"(situ_m_fields:put_{one.name} "
		             + (f"'({held}))" if one.many else f"{held})"))
	for one, said in zip(asked, _lisp(text, tmp_path, lines), strict=True):
		assert said == ("NIL" if one.item == "constraint" else
		                _said(bytes.fromhex(one.item))), one


@pytest.mark.parametrize("which", sorted(SCHEMAS))
def test_an_item_is_written_from_its_parts_as_python_does(which: str,
		tmp_path: Path) -> None:
	text, struct, name = SCHEMAS[which]
	source = tmp_path / "unit.situ"
	source.write_text(text, encoding="utf-8")
	module: Any = _python(source, tmp_path)
	from situ_runtime import ConstraintError

	rng    = random.Random(26)
	write  = getattr(getattr(module, struct), f"{name}_write")
	lines, wanted = [], []
	for _ in range(300):
		value = bytes(rng.choice((0, 1, 5, 0x7f, 0x80))
		              for _ in range(rng.choice((0, 1, 1, 4, 8, 13, 270))))
		parts = {"made": [rng.choice((1, 200, 255, 256))],
		         "wide": [rng.choice((1, 200, 65535, 65536))],
		         "protobuf": [rng.choice((1, 16, 1 << 29, 0xffffffff)),
		                      rng.choice((0, 1, 2, 2, 5, 7, 8))],
		         "coap": [rng.choice((0, 12, 13, 14, 15, 16, 268, 269, 65804,
		                              65805)),
		                  rng.choice((len(value), len(value), 15))]}[which]
		try:
			wanted.append(_said(bytes(write(*parts, value))))
		except ConstraintError:
			wanted.append("NIL")
		lines.append(f"(situ_{struct}_{name}:write {' '.join(map(str, parts))}"
		             f" '({' '.join(map(str, value))}))")
	for line, said, one in zip(lines, _lisp(text, tmp_path, lines), wanted,
	                           strict=True):
		assert said == one, line
	assert min(sum(one == "NIL" for one in wanted),
	           sum(one != "NIL" for one in wanted)) > 20


def test_a_message_of_items_is_built_and_read_back(tmp_path: Path) -> None:
	"""A CoAP GET of /a/b with a payload, as RFC 7252 lays it out."""
	path  = ("(append (situ_coap_options:write 11 1 '(97))"
	         " (situ_coap_options:write 0 1 '(98)))")
	built = f"(situ_coap_build 1 0 1 7 '(9) (append {path} '(255)) '(104 105))"
	said  = _lisp(COAP, tmp_path, [
		built, f"(situ_coap_options:uri_path {built})",
		f"(situ_coap_payload {built})",
		# A payload with no marker before it is read as options.
		f"(situ_coap_build 1 0 1 7 '(9) {path} '(104 105))"])
	assert said == ["(65 1 0 7 9 177 97 1 98 255 104 105)", "((97) (98))",
	                "(104 105)", "NIL"]
