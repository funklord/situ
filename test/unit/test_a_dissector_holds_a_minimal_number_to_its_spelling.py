"""A `minimal` number spelled longer than it needs is malformed to the
dissector too (26.1700).

Six readers refuse a padded encoding of a `minimal` varint (26.1572) and
the dissector said nothing: MQTT 5's remaining length `ff 00` is 127 in two
bytes, CONSTRAINT to every reader, and tshark showed it as well formed. It
says MALFORMED now, for a member that is one number. Each form is drawn
over bytes that spell long numbers often and padded ones as often, and the
dissector's expert is held to the walker's own question, `varint_spelled`,
wherever the walker reads a number at all.
"""

from __future__ import annotations

import random
from pathlib import Path

import pytest

from situc import pack as packer
from situc.cli import analyse
from situc.dissector import generate
from situc.parser import parse
from test_dissector import LUA, read_back_experts
from walker.image import load
from walker.walk import Refused, acquire, varint, varint_spelled

ROOT = Path(__file__).resolve().parents[2]

#: Every form whose one spelling grows by steps of the value. `ebml_id`
#: and `bijective128` have none to check -- every spelling is its own
#: number -- and decline.
FORMS = {
	"leb128":      "max_bits = 64;",
	"be128":       "max_bits = 64; max_bytes = 9;",
	"quic":        "max_bits = 62;",
	"der":         "max_bits = 32;",
	"compactsize": "max_bits = 64;",
	"lenenc":      "max_bits = 64;",
	"cbor":        "max_bits = 64;",
	"hpack":       "prefix = 5; max_bits = 32;",
	"bertag":      "max_bits = 28;",
	"ebml":        "max_bits = 56;",
	"utf8":        "max_bits = 36;",
	"lebprefix":   "prefix = 4; max_bits = 64;",
	"websocket":   "max_bits = 63;",
}


#: The bits a form shares its first byte with, which the schema states.
SHARED = {"cbor": "u3 major; ", "hpack": "u3 flags; ",
          "bertag": "u2 class; u1 constructed; ",
          "lebprefix": "u1 more; u3 kind; ", "websocket": "u1 masked; "}


def _schema() -> str:
	lines = ["target buffer;", "endian big;", "bit_order msb_first;"]
	for form, limits in FORMS.items():
		lines.append(f"varint_type v_{form} {{ encoding = {form}; {limits}"
		             " minimal; }")
		lines.append(f"struct a_{form} {{ u8 first; {SHARED.get(form, '')}"
		             f"v_{form} n; u8 last; }}")
	return "\n".join(lines) + "\n"


#: Lead bytes that open a long form in one encoding or another: a
#: continuation bit, CompactSize's and lenenc's markers, CBOR's, DER's long
#: lengths, QUIC's and EBML's widths, UTF-8's, WebSocket's, a prefix full.
LEADS = (0x80, 0x81, 0x82, 0xFC, 0xFD, 0xFE, 0xFF, 0x40, 0x7E, 0x7F, 0xC0,
         0xC1, 0xE0, 0x18, 0x19, 0x1A, 0x1B, 0x1F, 0x0F, 0x20, 0x10)


def _draw(rng: random.Random) -> bytes:
	"""A lead byte, then zeros as often as anything: a padded spelling is
	mostly a long form whose high bytes are 0."""
	return bytes([rng.choice((*LEADS, rng.randrange(256)))]) + bytes(
		rng.choice((0, 0, 0x80, 0xFF, rng.randrange(256)))
		for _ in range(rng.randrange(1, 11)))


@pytest.mark.skipif(LUA is None, reason="no Lua interpreter")
def test_the_expert_is_the_walkers_verdict(tmp_path: Path) -> None:
	schema = tmp_path / "forms.situ"
	schema.write_text(_schema(), encoding="ascii")
	source, resolved, _ = analyse(schema)
	parsed = parse(source)
	text   = generate(parsed, resolved, "forms")
	lua    = tmp_path / "forms.lua"
	lua.write_text(text, encoding="ascii")
	image  = load(packer.pack(parsed, resolved, metadata=True)[0])

	rng = random.Random(20261225)
	padded: dict[str, int] = {}
	wrong: list[str] = []
	for form in FORMS:
		name = f"a_{form}"
		assert f'"situ.{name}.n_spelling"' in text, form
		index = next(at for at in range(len(image.structs))
		             if image.struct_name(at) == name)
		member = next(at for at in image.members(image.structs[index])
		              if image.name_of(at) == f"{name}.n")
		padded[form] = 0
		for _ in range(200):
			data = bytes([7]) + _draw(rng)
			try:
				view = acquire(image, data, index)
				varint(view, member)
			except Refused:
				continue	# no number: the dissector shows nothing
			wanted = not varint_spelled(view, member)
			padded[form] += wanted
			said = any(abbrev == f"{name}.n_spelling" for abbrev, _, _ in
			           read_back_experts(lua, name, data))
			if said != wanted:
				wrong.append(f"{form} {data.hex()}: the dissector says"
				             f" {'padded' if said else 'minimal'}")
	assert not wrong, "\n".join(wrong[:20])
	# Each form met both answers, or the comparison asked nothing.
	assert all(count > 0 for count in padded.values()), padded


@pytest.mark.skipif(LUA is None, reason="no Lua interpreter")
def test_mqtt5s_padded_length_is_malformed(tmp_path: Path) -> None:
	path = ROOT / "example" / "mqtt5" / "mqtt5.situ"
	source, resolved, _ = analyse(path)
	lua = tmp_path / "mqtt5.lua"
	lua.write_text(generate(parse(source), resolved, "mqtt5"),
	               encoding="ascii")
	padded = bytes.fromhex("82ff0001030bac020007746f7069632f2306")
	said = [abbrev for abbrev, _, _ in read_back_experts(lua, "packet", padded)]
	assert "packet.length_spelling" in said
	plain = bytes.fromhex("827f") + padded[3:]
	assert "packet.length_spelling" not in [
		abbrev for abbrev, _, _ in read_back_experts(lua, "packet", plain)]
