"""Any byte field a window shows can be given another length (26.1526).

A nested struct is opened with what its parent hands it, a length in front is
written whether it is a number or a varint, and a member a delimiter ends
keeps its delimiter. Each write is either refused with nothing changed, or
leaves a message that conforms and reads back as what was written: asked of
every byte field in every window of the formats people edit, since a list of
the cases somebody thought of is how the arguments were missed.
"""
from __future__ import annotations

import json
import subprocess
import sys
from collections.abc import Iterator
from pathlib import Path

import pytest

from editor import varint, view
from editor.document import Document, open_document
from every_schema import ROOT, load_schema
from situc.codegen.c.vectors import parse_vectors
from situc.diagnostics import Source
from situc.layout import solve
from situc.pack import pack
from situc.parser import parse_text
from situc.resolve import resolve
from walker.walk import Refused, Unsupplied, read_scalar

Path_ = tuple[tuple[int, int | None], ...]


def _image(text_or_name: str) -> bytes:
	schema = (parse_text(text_or_name) if "\n" in text_or_name else load_schema(
		ROOT / "example" / text_or_name / f"{text_or_name}.situ"))
	return pack(schema, resolve(schema, solve(schema)), metadata=True)[0]


def _down(document: Document, path: Path_) -> Document:
	for index, which in path:
		document = (document.open_nested(index) if which is None
		            else document.open_element(index, which))
	return document


def _windows(document: Document, path: Path_ = ()) -> Iterator[Path_]:
	yield path
	for index, field in enumerate(document.fields()):
		if field.nested is None or len(path) > 3:
			continue
		for which in ([None] if field.elements is None
		              else range(min(len(field.elements), 2))):
			try:
				inner = _down(document, ((index, which),))
				found = list(_windows(inner, (*path, (index, which))))
			except (Refused, Unsupplied):
				continue		# the frame does not hold it
			yield from found


@pytest.mark.parametrize("name, least", [
	("mqtt", 12), ("dnsname", 12), ("http", 24), ("websocket", 12),
	# TLS's 18 since an extension's bytes became a variant's arm
	# (26.1562): the editor shows an arm that is a run of bytes and does
	# not yet write one at another length, which moves the variant's frame
	# (26.1564).
	("tls", 18)])
def test_a_field_written_at_another_length_reads_back(name: str,
		least: int) -> None:
	image   = _image(name)
	vectors = ROOT / "example" / name / f"{name}.vectors"
	written = 0
	for case in parse_vectors(Source(str(vectors),
	                                 vectors.read_text(encoding="utf-8")))[:14]:
		before = bytes(case.data)
		try:
			root = open_document(image, bytearray(before), case.struct)
		except (Refused, Unsupplied):
			continue
		if len(before) > 1500 or root.verdict is None or root.verdict[0] != "ok":
			continue
		for path in _windows(root):
			for field in _down(root, path).fields():
				if not isinstance(field.value, bytes) or not field.writable \
						or field.nested is not None:
					continue
				old = field.value
				for new in (old + (old[-1:] or b"A"), old[:-1]):
					if new == old:
						continue
					outer = open_document(image, bytearray(before), case.struct)
					where = (case.name, path, field.name, new[:16])
					try:
						_down(outer, path).set(field.name, new)
					except Refused:
						assert bytes(outer.buffer) == before, where
						continue
					again = open_document(image, bytearray(outer.buffer),
					                      case.struct)
					assert again.verdict is not None \
						and again.verdict[0] == "ok", (where, again.verdict)
					shown = {one.name: one.value
					         for one in _down(again, path).fields()}
					assert shown[field.name] == new, where
					written += 1
	assert written >= least, written


@pytest.mark.parametrize("name", [
	"coap", "protobuf", "quic", "x509", "pcap", "tiff", "slip", "dtls",
	"keystore", "png", "mqtt"])
def test_a_row_offers_an_editor_only_where_a_write_is_taken(name: str) -> None:
	"""CoAP's options, a byte-order marker and a sealed region's bytes each
	had an editor that refused whatever was typed as no member at all. The
	options are written now, and the other two offer nothing."""
	image   = _image(name)
	vectors = ROOT / "example" / name / f"{name}.vectors"
	seen    = 0
	for case in parse_vectors(Source(str(vectors),
	                                 vectors.read_text(encoding="utf-8")))[:14]:
		try:
			root = open_document(image, bytearray(case.data), case.struct)
		except (Refused, Unsupplied):
			continue
		for path in _windows(root):
			window   = _down(root, path)
			settable = window.settable()
			for row in view.rows(window):
				seen += 1
				assert row.edit is None or row.name in settable, \
					(case.name, path, row.name)
	assert seen


def test_coap_options_are_written_as_the_bytes_they_are() -> None:
	held = bytes.fromhex("42017d341234b474656d70")
	message = open_document(_image("coap"), bytearray(held), "coap")
	message.set("options", bytes.fromhex("b474656d7101ff"))
	assert bytes(message.buffer) == held[:6] + bytes.fromhex("b474656d7101ff")
	with pytest.raises(Refused, match="not conforming"):
		message.set("options", bytes.fromhex("bf74"))


PUBLISH = bytes([0x30, 9]) + b"\0\3abc" + b"data"


def test_a_window_is_handed_its_arguments_by_the_one_around_it() -> None:
	"""MQTT's publish takes the `qos` its packet's flags hold, so it could
	not be opened from a packet at all. The topic grown there moves its own
	length and the packet's, a varint."""
	packet = open_document(_image("mqtt"), bytearray(PUBLISH), "packet")
	body   = packet.open_nested(3)
	assert body.name == "publish_body" and body.args == (0,)
	body.set("topic", b"abcdef")
	assert bytes(packet.buffer) == bytes([0x30, 12]) + b"\0\6abcdefdata"
	# Past 127 the length takes a second byte, and the window starts a byte
	# on; back again it takes one (26.1529).
	body.set("payload", bytes(200))
	assert bytes(packet.buffer) == b"\x30\xd0\x01\0\6abcdef" + bytes(200)
	assert (body.at, body.limit) == (3, 211)
	body.set("topic", b"t")
	body.set("payload", b"data")
	assert bytes(packet.buffer) == b"\x30\x07\0\1tdata"
	assert (body.at, body.limit, packet.verdict) == (2, 9, packet.verdict)


def test_a_length_grows_where_it_is_the_message_s_own() -> None:
	"""WebSocket's says its width in the byte that holds the mask's bit: 125
	bytes is the last it holds alone, and 65536 the first that takes nine."""
	frame = open_document(_image("websocket"), bytearray(b"\x81\x02hi"), "frame")
	for size, head in ((125, b"\x81\x7d"), (126, b"\x81\x7e\x00\x7e"),
	                   (65536, b"\x81\x7f" + (65536).to_bytes(8, "big")),
	                   (3, b"\x81\x03")):
		frame.set("payload", b"x" * size)
		assert bytes(frame.buffer) == head + b"x" * size, size
		assert frame.verdict is not None and frame.verdict[0] == "ok"
	masked = open_document(_image("websocket"),
	                       bytearray(b"\x81\x82KEYShi"), "frame")
	masked.set("payload", b"y" * 200)
	assert bytes(masked.buffer) == b"\x81\xfe\x00\xc8KEYS" + b"y" * 200


def test_an_argument_follows_the_write_that_changes_it() -> None:
	"""A DNS record's data is as long as the `rdlength` handed to it, so
	growing it changes the argument its own window was opened with."""
	query  = bytes.fromhex("000081800001000100000000") + b"\1a\0" \
		+ bytes.fromhex("00100001") + b"\1a\0" + bytes.fromhex("0010000100000e10")
	answer = open_document(_image("dnsname"),
	                       bytearray(query + b"\0\3\2hi"), "message")
	names  = [one.name for one in answer.fields()]
	record = answer.open_element(names.index("answers"), 0)
	data   = record.open_nested([one.name for one in record.fields()]
	                            .index("rdata"))
	data.set("data", b"\5hello")
	assert bytes(answer.buffer) == query + b"\0\6\5hello"
	assert data.args == (6,)
	data.set("data", b"\1x")		# and the window goes on being one
	assert bytes(answer.buffer) == query + b"\0\2\1x"


def test_the_command_line_needs_no_argument_a_parent_hands(
		tmp_path: Path) -> None:
	"""What the Qt window runs for a nested one: the chain, and no `--arg`,
	which is the outermost's to be given."""
	(tmp_path / "m.bin").write_bytes(PUBLISH)

	def run(*args: str) -> subprocess.CompletedProcess[str]:
		return subprocess.run(
			[sys.executable, str(ROOT / "bin" / "situ-edit"), "--struct",
			 "publish_body", "--offset", "2", "--length", "9", *args,
			 str(ROOT / "example" / "mqtt" / "mqtt.situ"),
			 str(tmp_path / "m.bin")], capture_output=True, text=True, timeout=120)

	shown = run("--within", "packet:0:", "--format", "json")
	assert shown.returncode == 0, shown.stderr
	assert json.loads(shown.stdout)["struct"] == "publish_body"
	refused = run("--within", "packet:0:", "--arg", "1")
	assert refused.returncode == 1 and "`packet`" in refused.stderr
	alone = run()
	assert alone.returncode == 1 and "--arg" in alone.stderr


ENCODINGS = """target buffer;
varint_type leb      { encoding = leb128; max_bits = 32; max_bytes = 5; }
varint_type leb_min  { encoding = leb128; max_bits = 32; max_bytes = 5; minimal; }
varint_type zig      { encoding = leb128; max_bits = 32; max_bytes = 5; transform = zigzag; }
varint_type be       { encoding = be128; max_bits = 32; max_bytes = 5; }
varint_type whole    { encoding = be128; max_bits = 64; max_bytes = 9; }
varint_type two      { encoding = quic; max_bits = 62; }
struct a { leb v; u8 tail; }
struct b { leb_min v; u8 tail; }
struct c { zig v; u8 tail; }
struct d { be v; u8 tail; }
struct e { whole v; u8 tail; }
struct f { two v; u8 tail; }
"""


@pytest.mark.parametrize("struct, held, fits, not_", [
	("a", "8001", (128, 300, 16383, 5), (16384, -1)),
	("b", "8001", (128, 300, 16383), (16384, 5)),
	("c", "8001", (64, -65, 300, -300, 8191), (8192, -8193)),
	("d", "8100", (128, 300, 16383, 5), (16384,)),
	("e", "ff" * 9, (2 ** 64 - 1, 2 ** 63, 5), ()),
	("f", "4005", (0, 16383), (16384,)),
	("a", "05",   (0, 127), (128,))])
def test_a_varint_is_written_at_the_width_it_has(struct: str, held: str,
		fits: tuple[int, ...], not_: tuple[int, ...]) -> None:
	"""A value the same bytes hold is stored and read back; one that needs
	another width, or that `minimal` would have shorter, is refused and the
	bytes stay."""
	image = _image(ENCODINGS)
	start = bytes.fromhex(held) + b"\xee"
	for value in fits:
		document = open_document(image, bytearray(start), struct)
		held_ = document.view()
		index = document._members()["v"]
		varint.store(held_, index, value)
		assert read_scalar(held_, index) == value, value
		assert len(held_.buffer) == len(start) and held_.buffer[-1] == 0xee
	for value in not_:
		document = open_document(image, bytearray(start), struct)
		with pytest.raises(Refused, match="does not fit"):
			varint.store(document.view(), document._members()["v"], value)
		assert bytes(document.buffer) == start, value
