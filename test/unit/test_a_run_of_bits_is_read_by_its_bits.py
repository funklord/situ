"""A run whose elements are no whole number of bytes (26.1837).

`u4 d[8]` had a stride of nought bytes: every index read the first nibble in
C, and a run the message counts was nought bytes long in all four languages,
so whatever stood behind it was read from the run's own start and `validate`
said yes. No schema of the corpus had such a run, so nothing asked.

What each element is, is worked out by hand here: four readers and two walkers
that divide by the same wrong width agree.
"""
from __future__ import annotations

import shutil
import subprocess
from collections.abc import Iterator
from pathlib import Path
from struct import pack as pack_bytes

import pytest

import fourway
from situc import doc, wire
from situc.cli import analyse
from situc.advise import suggest
from situc.codegen.c import build
from situc.diagnostics import SituError
from situc.dissector import generate
from situc.pack import pack
from situc.parser import parse, parse_text
from situc.layout import solve
from situc.resolve import ResolvedSchema, resolve
from walker import report
from walker.image import load

ROOT   = Path(__file__).resolve().parents[2]
SCHEMA = ROOT / "test" / "schema" / "bit_runs.situ"

#: struct, message, and lines every reader says of it.
READ = [
	# Three digits are two bytes, the last nibble filler, and `end` is next.
	("dialled", "03 12 34 56",
	 ["digit count=3 of=1,2,3", "end 86", "validate 0"]),
	# None at all is no byte.
	("dialled", "00 56", ["digit count=0 of=", "end 86", "validate 0"]),
	# A nibble over nine is no digit; the filler is not looked at.
	("dialled", "03 12 a4 56", ["digit count=3 of=1,2,10", "validate 2"]),
	("dialled", "03 12 3f 56", ["digit count=3 of=1,2,3", "validate 0"]),
	# More counted than there are bytes: what is there, and refused.
	("dialled", "05 12 34", ["digit count=4 of=1,2,3,4", "validate 1"]),
	# Cut short is the news, and not the nibble over nine before the cut.
	("dialled", "05 a2 34", ["digit count=4 of=10,2,3,4", "validate 1"]),
	# 0001 | 1111 1110 0010 | 0001 0010 0110 | 0000 | 1001 1001
	("packed_table", "1f e2 12 60 99",
	 ["kind 1", "delta count=3 of=-1,-2,2", "plans count=3 of=1,2,6",
	  "left 0", "after 153", "validate 0"]),
	# 5 is no `plan`, and it is the second of them.
	("packed_table", "1f e2 15 60 99",
	 ["plans count=3 of=1,5,6", "validate 2"]),
	# 1000 0001 0100 0000
	("bitmap", "02 81 40 07",
	 ["present count=16 of=1,0,0,0,0,0,0,1,0,1,0,0,0,0,0,0", "end 7",
	  "validate 0"]),
	# 00 01 10 11 and 11 10 01 00
	("states", "09 1b e4", ["state count=8 of=0,1,2,3,3,2,1,0", "validate 0"]),
	("states", "09", ["state count=0 of=", "validate 0"]),
	# From the low end of each byte: 0x21 is 1 then 2, 0xf3 is 3 then -1, and
	# 0xe4 is 0 1 2 3 in twos, of which the last two are negative.
	("from_the_low_bit", "03 21 f3 e4 12 34",
	 ["low 1", "fixed count=3 of=2,3,-1", "step count=4 of=0,1,-2,-1",
	  "sum 4660", "validate 0"]),
	# Four and one more: a byte of its own.
	("from_the_low_bit", "04 21 f3 e4 01 12 34",
	 ["step count=5 of=0,1,-2,-1,1", "sum 4660", "validate 0"]),
	# 0x123, 0x456 and 0x789, in five bytes and a half.
	("samples", "03 12 34 56 78 9f 07",
	 ["sample count=3 of=291,1110,1929", "end 7", "validate 0"]),
	# As an arm, and behind a member the message sizes.
	("held", "01 01 5f 41 02 98 07",
	 ["body_pair ok=1 count=2 of=5,15", "body_many ok=0 count=0 of=",
	  "validate 0"]),
	("held", "02 03 5f 80 41 42 43 01 90 07",
	 ["body_pair ok=0 count=0 of=", "body_many ok=1 count=3 of=5,-1,-8",
	  "validate 0"]),
	("held", "02 03 5f 80 41 42 43 01 a0 07", ["validate 2"]),
]


def _section(text: str, struct: str) -> list[str]:
	"""What a listing says of one struct."""
	lines = text.splitlines()
	start = lines.index(f"-- {struct}") + 1
	end   = next((at for at in range(start, len(lines))
	              if lines[at].startswith("-- ")), len(lines))
	return lines[start:end]


@pytest.fixture(scope="module")
def built(tmp_path_factory: pytest.TempPathFactory
		) -> Iterator[tuple[Path, dict[str, list[str]]]]:
	if not fourway.COMPLETE:
		pytest.skip("needs gcc, g++ and rustc")
	where = tmp_path_factory.mktemp("bit_runs")
	yield where, fourway.build(where, SCHEMA)


@pytest.mark.parametrize("struct, message, said", READ,
                         ids=[f"{one[0]}-{one[1].replace(' ', '')}"
                              for one in READ])
def test_every_language_reads_each_element(struct: str, message: str,
		said: list[str], built: tuple[Path, dict[str, list[str]]]) -> None:
	where, commands = built
	for language, argv in commands.items():
		answer = _section(fourway.answers(argv, bytes.fromhex(message), where),
		                  struct)
		# An enum's run the differential does not ask for, of any width:
		# what `validate` says of one is what each language read.
		missing = [line for line in said if line not in answer
		           and not line.startswith("plans ")]
		assert not missing, (language, answer)


@pytest.mark.parametrize("struct, message, said", READ,
                         ids=[f"{one[0]}-{one[1].replace(' ', '')}"
                              for one in READ])
def test_the_walker_reads_each_element(struct: str, message: str,
		said: list[str]) -> None:
	source, resolved, _ = analyse(SCHEMA)
	image  = load(pack(parse(source), resolved, metadata=True)[0])
	answer = _section(report.listing(image, bytes.fromhex(message)),
	                  struct)
	assert [line for line in said if line not in answer] == [], answer


def test_the_c_walker_counts_and_checks_them_the_same(tmp_path: Path) -> None:
	from test_walker_c import (COMPILER, ELEMENTS, VERDICT, WIDTHS,
	                           _build_driver, _drive, c_verdict, image_for,
	                           python_elements, python_verdict, python_widths,
	                           shape_named)
	if COMPILER is None:
		pytest.skip("needs a C compiler")
	image = image_for(SCHEMA)
	(tmp_path / "img").write_bytes(image)
	drives = {}
	for name, ask in (("elements", ELEMENTS), ("widths", WIDTHS),
	                  ("verdict", VERDICT)):
		(tmp_path / name).mkdir()
		(tmp_path / name / "img").write_bytes(image)
		drives[name] = _build_driver(tmp_path / name, image, ask)
	for struct, message, said in READ:
		data  = bytes.fromhex(message)
		shape = shape_named(SCHEMA, struct)
		wants = next(line for line in said if line.startswith("validate"))
		ended = c_verdict(tmp_path / "verdict", image, data, shape,
		                  drives["verdict"])
		assert f"validate {ended}" == wants, (struct, message)
		assert python_verdict(image, data, shape) == ended
		if ended == "1":
			continue		# what is not all there, each says in its own way
		assert _drive(tmp_path / "elements", image, data, ELEMENTS, shape,
		              drive=drives["elements"]) \
			== python_elements(image, data, shape), (struct, message)
		assert _drive(tmp_path / "widths", image, data, WIDTHS, shape,
		              drive=drives["widths"]) \
			== python_widths(image, data, shape), (struct, message)


BITS = "target buffer;\nendian big;\nbit_order msb_first;\n"

#: A member no reader could be right about, and what the refusal says to do.
REFUSED = [
	("u4 a; u4 d[n]; u8 z;", "that the message counts has to start on a byte",
	 "close the byte with a `reserved`"),
	("u3 d[8];", "has elements that straddle a byte boundary",
	 "[allow_straddle]"),
	("u4 d[] until \"\\0\";", "cannot end where a value or a condition says",
	 "count the run by a field before it"),
	("reserved u4[2];", "cannot be reserved", "reserved u8[N]"),
	("bcd3 d[2];", "has digits that are no whole number of bytes", "`bcd1`"),
	("u4 d[2] [nul_terminated];", "cannot be `[nul_terminated]`",
	 "make the elements whole bytes"),
	("u8 k[n]; u4 d[2]; u8 z;", "cannot follow a dynamically sized member",
	 "in a struct of its own"),
	("variant v switch (n) { case 1: kind d[2]; default: u8 k; }",
	 "a run of `kind` cannot be an arm", "a struct of its own"),
	("variant v switch (n) { case 1: bcd1 d[n]; default: u8 k; }",
	 "a run of `bcd1` cannot be an arm", "a struct of its own"),
	("variant v switch (n) { case 1: u4 d[3]; default: u8 k; }",
	 "must be a whole number of bytes", "`reserved` field"),
]


@pytest.mark.parametrize("body, why, instead", REFUSED,
                         ids=[one[0] for one in REFUSED])
def test_what_no_reader_could_read_is_refused(body: str, why: str,
		instead: str) -> None:
	text = (BITS + "enum kind : u4 { one = 1, default = error }\n"
	        f"struct s {{ u8 n; {body} }}\n")
	with pytest.raises(SituError) as held:
		solve(parse_text(text))
	assert why in held.value.diagnostic.render()
	assert instead in held.value.diagnostic.render()


def test_a_run_of_an_enum_cut_short_is_out_of_bounds(tmp_path: Path) -> None:
	"""7 is no `kind`, and the frame ends before the third: the C walker
	judged each as it came to it, and called the frame's fault the value's."""
	from test_walker_c import COMPILER, VERDICT, _build_driver, c_verdict, \
		image_for, python_verdict
	if COMPILER is None:
		pytest.skip("needs a C compiler")
	schema = tmp_path / "short.situ"
	schema.write_text(BITS + "enum kind : u4 { a = 0, b = 1 }\n"
	                  "struct s { u8 n; kind d[n]; u8 z; }\n")
	image = image_for(schema)
	(tmp_path / "img").write_bytes(image)
	drive = _build_driver(tmp_path, image, VERDICT)
	for message, ended in (("03 07", "1"), ("03 70", "1"),
	                       ("03 70 10", "2"), ("03 01 1f 00", "0")):
		data = bytes.fromhex(message)
		assert c_verdict(tmp_path, image, data, 0, drive) == ended, message
		assert python_verdict(image, data, 0) == ended, message


def test_a_run_of_thirds_cannot_take_the_rest(tmp_path: Path) -> None:
	"""Eight bits are two elements of three and a filler that is not one."""
	text = BITS + "struct s [allow_straddle] { u8 n; u3 d[remaining]; }\n"
	with pytest.raises(SituError) as held:
		solve(parse_text(text))
	assert "cannot take the rest of the frame" in held.value.diagnostic.render()
	assert "count the run by a field before it" in held.value.diagnostic.render()


def test_an_element_of_nine_bytes_is_refused() -> None:
	"""61 bits from bit 5 end in a ninth byte, which a 64-bit gather drops
	the first of: C, C++ and Rust read another number than Python. 57 bits
	are eight bytes wherever they start."""
	text = BITS + "struct s [allow_straddle] {{ u8 n; u{} d[n]; }}\n"
	with pytest.raises(SituError) as held:
		solve(parse_text(text.format(61)))
	assert "elements that touch nine bytes" in held.value.diagnostic.render()
	assert "no wider than 57 bits" in held.value.diagnostic.render()
	solve(parse_text(text.format(57)))
	solve(parse_text(text.format(60)))		# from bit 0 or 4, and no other


def test_a_field_of_nine_bytes_is_refused() -> None:
	"""One field as an element of a run: a write put noughts over the bits
	before it as well (26.1848)."""
	text = BITS + "struct s [allow_straddle] {{ u4 q; {} a; u{} b; }}\n"
	for kind, rest in (("u61", 7), ("i62", 6), ("reserved u61", 7)):
		with pytest.raises(SituError) as held:
			solve(parse_text(text.format(kind, rest).replace(
				"reserved u61 a", "reserved u61")))
		assert "touches nine bytes" in held.value.diagnostic.render()
	solve(parse_text(text.format("u60", 8)))


def test_the_contract_and_the_table_say_what_an_element_is() -> None:
	source, resolved, _ = analyse(SCHEMA)
	schema = parse(source)
	lines  = [line.split() for line in wire.render(schema, resolved, "bit_runs").splitlines()]
	digit  = next(line for line in lines if "digit" in line)
	assert "msb_first" in digit
	step   = next(line for line in lines if "step" in line)
	assert "lsb_first" in step
	table  = doc.render(schema, resolved, "bit_runs")
	assert "[count] x 4 bits" in table
	assert "[count + 1] x 2 bits" in table
	assert "[groups * 8] x 1 bit " in table
	assert "x 0 byte" not in table


def test_a_builder_declines_it_by_name() -> None:
	"""It took `delta` as one number of twelve bits."""
	source, resolved, _ = analyse(SCHEMA)
	for name in ("packed_table", "dialled", "states"):
		_, why = build.plan(resolved.structs[name])
		assert why is not None and "-bit elements, not of bytes" in why, why


@pytest.mark.parametrize("value, left", [
	("123478", "0612347856"), ("12", "021256")])
def test_the_editor_moves_the_count_by_elements(value: str, left: str) -> None:
	from editor.document import Document
	source, resolved, _ = analyse(SCHEMA)
	image = load(pack(parse(source), resolved, metadata=True)[0])
	held  = Document(image, bytearray.fromhex("04123456"),
	                 image.struct_names.index("dialled"), 0, None)
	held.set("digit", bytes.fromhex(value))
	assert held.buffer.hex() == left


@pytest.mark.skipif(shutil.which("tshark") is None, reason="no tshark")
@pytest.mark.parametrize("struct, packet, fields", [
	("dialled", "03 12 34 56", {"digit": "1234", "end": "86"}),
	("packed_table", "1f e2 12 60 99",
	 {"delta": "1fe2", "plans": "1260", "left": "0", "after": "153"}),
	("held", "02 03 5f 80 41 42 43 01 90 07",
	 {"body.many": "5f80", "name": "414243"}),
	("states", "09 1b e4", {"state": "1be4"}),
])
def test_the_dissector_steps_over_its_bytes(struct: str, packet: str,
		fields: dict[str, str], tmp_path: Path) -> None:
	source, resolved, _ = analyse(SCHEMA)
	script = tmp_path / "held.lua"
	script.write_text(generate(parse(source), resolved, "held")
	                  + 'DissectorTable.get("wtap_encap")'
	                  f":add(wtap.USER0, {struct})\n", encoding="ascii")
	data = bytes.fromhex(packet)
	(tmp_path / "held.pcap").write_bytes(
		pack_bytes("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 147)
		+ pack_bytes("<IIII", 0, 0, len(data), len(data)) + data)
	asked = [word for name in fields for word in ("-e", f"situ.{struct}.{name}")]
	shown = subprocess.run(
		["tshark", "-r", str(tmp_path / "held.pcap"),
		 "-X", f"lua_script:{script}", "-T", "fields", *asked,
		 "-e", "_ws.expert.message", "-e", "_ws.lua.text"],
		capture_output=True, text=True, timeout=120)
	got = shown.stdout.rstrip("\n").split("\t")
	assert got[:len(fields)] == list(fields.values()), shown.stderr[-600:]
	assert not any(got[len(fields):]), got


def _resolved(text: str) -> ResolvedSchema:
	schema = parse_text(BITS + text)
	return resolve(schema, solve(schema))


def test_advice_about_one_can_be_taken() -> None:
	"""A run of bits cannot stand behind a member of no fixed size, so it is
	not advised to move there; and it is no one field to give a byte to."""
	resolved = _resolved("struct s { u8 n; u4 d[n]; u8 m[n]; u8 z; }\n"
	                     "struct t { u8 n; u4 d[n]; u8 z; }\n"
	                     "struct p { u4 a; u4 d[3]; }\n")
	said = {(item.rule, item.subject): item for item in suggest(resolved)}
	assert ("move-dynamic-to-tail", "s.d") not in said
	assert ("move-dynamic-to-tail", "t.d") in said
	assert "1 field shares 2 bytes -- `a` --" \
		in said["widen-bit-field", "p.a"].detail
