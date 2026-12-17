"""The read-only editor of decision 0034.

Three frontends over one core, and the tests are mostly of the core because
that is where 0034 puts every rule. What is tested of the frontends is that
they cannot disagree: the TUI renders the same lines as the CLI because it
asks the same document, and the GUI -- when it exists -- must do the same.
"""

from __future__ import annotations

import ast as pyast
import dataclasses
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from editor.document import Field, open_document
from editor.text import as_json, render
from every_schema import ROOT
from situc.layout import solve
from situc.pack import pack
from situc.parser import parse_text
from situc.resolve import resolve
from walker.walk import Refused

SCHEMA = """target buffer;
endian big;

struct label {
	u16 id;
	u8  n;
	u8  name[n];
	u8  tail;
}
"""

MESSAGE = b"\x12\x34\x05hello\x7f"


def image(metadata: bool = True) -> bytes:
	schema   = parse_text(SCHEMA)
	resolved = resolve(schema, solve(schema))
	return pack(schema, resolved, metadata=metadata)[0]


# -- the core ---------------------------------------------------------------


#: A schema whose members carry checks, so a document can be refused over a
#: named one. `SCHEMA` above states none -- every field is readable and
#: nothing refuses -- which is right for what it tests and useless here.
CHECKED = """target buffer;
endian big;

struct reading {
	u8  kind [must_eq = 7];
	u8  level [max = 3];
	reserved u8;
}
"""


def checked_image() -> bytes:
	schema   = parse_text(CHECKED)
	resolved = resolve(schema, solve(schema))
	return pack(schema, resolved, metadata=True)[0]


def test_a_document_names_the_field_the_schema_refuses_over() -> None:
	"""0051's identity, reaching the channel the editor already had.

	`report.failed_check` has answered `(member, check)` since 26.231 and
	26.232 recorded it as "usable and nothing uses it yet". The editor's
	`note` is where a reader sees it: a message that will not validate should
	say which field is why, without a frontend that knows the format.

	The CHECK's name and not a sentence. A sentence the schema wrote is
	`when`'s and is not built; `max` is the rendering of an identity, which is
	the split 0051 takes so that a consumer keys on the id and a person reads
	the word.
	"""
	blob = checked_image()

	# `level` is 9, over `[max = 3]`. `kind` is right, so the first failure
	# is the second field -- which is the part a caller asks first.
	rows = {f.name: f for f in
	        open_document(blob, b"\x07\x09\x00").fields()}
	assert "refused: max" in rows["level"].note
	assert "refused" not in rows["kind"].note


def test_a_document_that_validates_blames_no_field() -> None:
	"""The control, and it is not a formality: a note appended unconditionally
	would read as a refusal on every message the editor ever opened."""
	rows = {f.name: f for f in
	        open_document(checked_image(), b"\x07\x03\x00").fields()}
	assert not any("refused" in f.note for f in rows.values())


def test_a_document_keeps_the_note_it_already_had() -> None:
	"""A field can be unreadable AND be the one the schema refuses over, and a
	note that dropped either half answers a question nobody asked."""
	rows = {f.name: f for f in
	        open_document(checked_image(), b"\x07\x09\x00").fields()}
	note = rows["level"].note
	assert "refused: max" in note


#: A schema that says something about a message beyond its layout (0051).
#: Two `when`s over one struct, because the property worth holding is that a
#: document reports every message that holds rather than the first.
SAYS = """target buffer;
endian big;

struct frame {
	u8  ver;
	u16 length;
}

when frame.ver == 1
	note legacy_framing
	"v1 counts the header in `length`";

when frame.length > 4096
	warn oversized
	"longer than any early reader was written to hold";
"""


def says_image() -> bytes:
	schema   = parse_text(SAYS)
	resolved = resolve(schema, solve(schema))
	return pack(schema, resolved, metadata=True)[0]


def test_a_document_reports_the_messages_the_schema_carries() -> None:
	"""The editor consumer of 0051, and the one place it departs from what
	that record wrote down.

	0051 says the editor "puts the text in the `note` it already has". A
	`when` is a predicate over a STRUCT, so no member's row is where it
	belongs -- `failed_check` is the per-member half and keeps `note`, and
	this is the struct-scoped one. Recorded here rather than only in the
	record, because a reader comparing the two should find the difference
	stated rather than infer it.
	"""
	document = open_document(says_image(), b"\x01\x00\x0a")
	assert document.messages() == [
		("note", "legacy_framing",
		 "v1 counts the header in `length`")]


def test_a_document_reports_every_message_that_holds() -> None:
	"""Both, and in declaration order. A frontend showing one of two would
	be the short circuit 0051 puts the sibling beside `validate` to avoid."""
	document = open_document(says_image(), b"\x01\x23\x28")
	assert [name for _, name, _ in document.messages()] == [
		"legacy_framing", "oversized"]


def test_a_document_whose_predicates_hold_says_nothing() -> None:
	"""The control. A list built unconditionally would show both messages on
	every frame the editor ever opened, and the text would be believed."""
	assert open_document(says_image(), b"\x02\x00\x0a").messages() == []


def test_the_rendering_shows_a_message_after_the_fields() -> None:
	"""Severity, name and text, in that order: the name is the contract a
	consumer keys on and the text is the default a person reads, so a
	rendering that dropped either leaves one of the two with nothing."""
	lines = render(open_document(says_image(), b"\x01\x00\x0a"))
	assert lines[-1] == ("  note: legacy_framing -- "
	                     "v1 counts the header in `length`")


def test_the_json_carries_the_messages_beside_the_fields() -> None:
	"""A sibling of `fields` rather than a key inside one, because the thing
	it describes is the message and not a member of it."""
	said = json.loads(as_json(open_document(says_image(), b"\x01\x23\x28")))
	assert said["messages"] == [
		{"severity": "note", "name": "legacy_framing",
		 "text": "v1 counts the header in `length`"},
		{"severity": "warn", "name": "oversized",
		 "text": "longer than any early reader was written to hold"}]


def test_a_document_places_and_reads_every_member() -> None:
	document = open_document(image(), MESSAGE)

	rows = {f.name: f for f in document.fields()}

	assert rows["id"].offset == 0 and rows["id"].value == 0x1234
	assert rows["name"].offset == 3 and rows["name"].value == b"hello"
	assert rows["tail"].offset == 8 and rows["tail"].value == 0x7f


def test_the_document_outlives_the_buffer_it_was_read_from() -> None:
	"""What rung 2 buys, and the reason an editor can hold a document after
	closing the file it came from."""
	raw      = bytearray(MESSAGE)
	document = open_document(image(), raw)
	fields   = document.fields()

	raw[:] = b"\xAA" * len(raw)

	assert {f.name: f.value for f in fields}["name"] == b"hello"


def test_placement_and_value_are_asked_separately() -> None:
	"""A field the walk can locate but not read is a different thing from
	one it cannot locate, and an editor wants to show the first at its
	offset rather than drop it. Every member keeps a row either way.
	"""
	document = open_document(image(), MESSAGE)

	assert len(document.fields()) == 4
	assert all(f.readable or f.note for f in document.fields())


def test_an_unknown_struct_is_refused_by_name() -> None:
	with pytest.raises(Refused, match="no struct `nope`"):
		open_document(image(), MESSAGE, struct="nope")


def test_without_the_metadata_tail_the_fields_are_numbered() -> None:
	"""26.33 split names into the tail for a reader rather than a device.
	An editor is a reader, so its frontends ask for it -- but the core must
	still open an image that lacks one."""
	rows = open_document(image(metadata=False), MESSAGE).fields()

	assert all(f.name.startswith("placement[") for f in rows)


# -- the boundary 0034 rests on ---------------------------------------------


def test_the_editor_does_not_import_the_compiler() -> None:
	"""0026 keeps the compiler and the interpreter apart, and 0034 keeps
	that while still letting a user open a `.situ`: the editor reads images,
	and opening a schema runs `situc pack` in a *process*.

	Asserted from the source rather than from a successful import, because
	an import that happens not to have run yet proves nothing.
	"""
	for path in sorted((ROOT / "editor").glob("*.py")):
		tree = pyast.parse(path.read_text(encoding="ascii"))
		for node in pyast.walk(tree):
			if isinstance(node, pyast.Import):
				names = [alias.name for alias in node.names]
			elif isinstance(node, pyast.ImportFrom):
				names = [node.module or ""]
			else:
				continue
			for name in names:
				assert not name.startswith("situc"), \
					f"{path.name} imports {name}; 0026 keeps them apart"


# -- the frontends ----------------------------------------------------------


def run(binary: str, *args: str) -> subprocess.CompletedProcess[str]:
	return subprocess.run([sys.executable, str(ROOT / "bin" / binary), *args],
	                      capture_output=True, text=True, cwd=ROOT)


def test_the_cli_reads_a_schema_by_running_the_packer(tmp_path: Path) -> None:
	"""The process boundary, exercised: a `.situ` in, fields out, and no
	compiler linked into the editor to do it."""
	(tmp_path / "s.situ").write_text(SCHEMA, encoding="ascii")
	(tmp_path / "m.bin").write_bytes(MESSAGE)

	done = run("situ-edit", str(tmp_path / "s.situ"), str(tmp_path / "m.bin"))

	assert done.returncode == 0, done.stderr
	assert "label" in done.stdout
	assert "name" in done.stdout and "68656c6c6f" in done.stdout


def test_the_cli_reads_a_packed_image_with_no_compiler(tmp_path: Path) -> None:
	(tmp_path / "s.img").write_bytes(image())
	(tmp_path / "m.bin").write_bytes(MESSAGE)

	done = run("situ-edit", str(tmp_path / "s.img"), str(tmp_path / "m.bin"))

	assert done.returncode == 0, done.stderr
	assert "id" in done.stdout


def test_the_tui_shows_exactly_what_the_cli_shows(tmp_path: Path) -> None:
	"""0034's rule is that nothing the TUI can do is absent from the CLI.
	The strongest form of that is the same lines, which is what `--no-ui`
	exists to make checkable without a terminal.
	"""
	(tmp_path / "s.img").write_bytes(image())
	(tmp_path / "m.bin").write_bytes(MESSAGE)

	cli = run("situ-edit", str(tmp_path / "s.img"), str(tmp_path / "m.bin"))
	tui = run("situ-edit-tui", "--no-ui",
	          str(tmp_path / "s.img"), str(tmp_path / "m.bin"))

	assert cli.returncode == 0 and tui.returncode == 0, tui.stderr
	assert cli.stdout == tui.stdout


def test_the_tui_writes_exactly_what_the_cli_writes(tmp_path: Path) -> None:
	"""The TUI edits now, and 0034's rule reaches the write as it reached
	the listing: the same `--set` and `--set-bytes` give the same bytes, and
	the same lines, because both are `apply_edits` over one document."""
	(tmp_path / "s.img").write_bytes(image())
	(tmp_path / "m.bin").write_bytes(MESSAGE)
	edits = ("--set", "id=0x4242", "--set-bytes", "name=776f726c64")

	cli = run("situ-edit", *edits, "--out", str(tmp_path / "cli.bin"),
	          str(tmp_path / "s.img"), str(tmp_path / "m.bin"))
	tui = run("situ-edit-tui", "--no-ui", *edits,
	          "--out", str(tmp_path / "tui.bin"),
	          str(tmp_path / "s.img"), str(tmp_path / "m.bin"))

	assert cli.returncode == 0 and tui.returncode == 0, tui.stderr
	assert cli.stdout == tui.stdout
	written = (tmp_path / "tui.bin").read_bytes()
	assert written == (tmp_path / "cli.bin").read_bytes()
	assert written == b"\x42\x42\x05world\x7f"
	assert (tmp_path / "m.bin").read_bytes() == MESSAGE


def test_the_tui_refuses_what_the_cli_refuses(tmp_path: Path) -> None:
	(tmp_path / "s.img").write_bytes(image())
	(tmp_path / "m.bin").write_bytes(MESSAGE)

	cli = run("situ-edit", "--set", "n=999",
	          str(tmp_path / "s.img"), str(tmp_path / "m.bin"))
	tui = run("situ-edit-tui", "--no-ui", "--set", "n=999",
	          str(tmp_path / "s.img"), str(tmp_path / "m.bin"))

	assert cli.returncode == 1 and tui.returncode == 1
	assert cli.stderr.split(": ", 1)[1] == tui.stderr.split(": ", 1)[1]


def _drive_tui(args: list[str], keys: list[bytes]) -> tuple[int, str]:
	"""Run the TUI under a pseudo-terminal, press `keys`, and wait for it
	to exit: its exit code and what it drew.

	Bounded: a fixed list of keys, and twenty seconds for the exit, so a
	screen that never quits fails rather than hangs the suite.
	"""
	import os
	import pty
	import select
	import time

	pid, fd = pty.fork()
	if pid == 0:					# pragma: no cover - the child
		os.environ.update(TERM="xterm", LINES="24", COLUMNS="80")
		os.execv(sys.executable,
		         [sys.executable, str(ROOT / "bin" / "situ-edit-tui"),
		          *args])

	seen = b""

	def pump(seconds: float) -> None:
		nonlocal seen
		until = time.monotonic() + seconds
		while time.monotonic() < until:
			ready, _, _ = select.select([fd], [], [], 0.05)
			if ready:
				try:
					seen += os.read(fd, 65536)
				except OSError:
					return

	for key in keys:
		pump(0.4)
		os.write(fd, key)
	until = time.monotonic() + 20
	while time.monotonic() < until:
		done, status = os.waitpid(pid, os.WNOHANG)
		if done:
			break
		pump(0.1)
	else:
		os.kill(pid, 9)
		os.waitpid(pid, 0)
		pytest.fail("the TUI did not quit on `q`")
	os.close(fd)
	return os.waitstatus_to_exitcode(status), seen.decode("latin1")


@pytest.mark.skipif(sys.platform == "win32", reason="needs a pty")
def test_the_tui_edits_a_field_at_the_prompt(tmp_path: Path) -> None:
	"""The screen itself, driven through a pseudo-terminal. `--no-ui`
	cannot see the cursor's mapping from rows to fields or the prompt,
	which is where an interactive frontend breaks without any other test
	noticing."""
	(tmp_path / "s.img").write_bytes(image())
	(tmp_path / "m.bin").write_bytes(MESSAGE)
	out = tmp_path / "out.bin"

	# Two down from `id` is `name`, a middle field, so a cursor that moved
	# wrongly cannot be rescued by clamping at the last row (the first
	# version of this test went to `tail` and passed with every step
	# doubled). `name` is a byte run, so the prompt takes hex -- which a
	# wrong row, every other being a number, would refuse.
	code, seen = _drive_tui(
		["--out", str(out), str(tmp_path / "s.img"), str(tmp_path / "m.bin")],
		[b"j", b"j", b"\r", b"776f726c64\r", b"w", b"q"])

	assert code == 0, seen
	assert out.read_bytes() == b"\x12\x34\x05world\x7f"


@pytest.mark.skipif(sys.platform == "win32", reason="needs a pty")
def test_the_tui_opens_a_nested_struct_over_the_same_bytes(
		tmp_path: Path) -> None:
	"""Enter on a nested struct's row opens it, an edit there lands in the
	one buffer, `q` comes back out, and `w` writes the whole message."""
	(tmp_path / "s.situ").write_text(
		"target buffer;\nendian big;\n"
		"struct inner { u8 a; u16 b; }\n"
		"struct outer { u8 tag; inner in; u8 tail; }\n", encoding="ascii")
	(tmp_path / "m.bin").write_bytes(b"\x01\x02\x00\x03\x04")
	out = tmp_path / "out.bin"

	# Down to `in`, Enter opens it; down to `b`, Enter edits; back out
	# with `q`, write, and `q` again to quit.
	code, seen = _drive_tui(
		["--struct", "outer", "--out", str(out),
		 str(tmp_path / "s.situ"), str(tmp_path / "m.bin")],
		[b"j", b"\r", b"j", b"\r", b"0x1234\r", b"q", b"w", b"q"])

	assert code == 0, seen
	assert out.read_bytes() == b"\x01\x02\x12\x34\x04"


def test_the_json_carries_the_verdict(tmp_path: Path) -> None:
	"""The text header has carried the verdict since 26.595 and the JSON
	did not, so the Qt window -- which reads only the JSON -- could not say
	a message was refused over a check that blames no member."""
	(tmp_path / "s.img").write_bytes(image())
	(tmp_path / "m.bin").write_bytes(MESSAGE)
	(tmp_path / "short.bin").write_bytes(MESSAGE[:4])

	whole = json.loads(run("situ-edit", "--format", "json",
	                       str(tmp_path / "s.img"),
	                       str(tmp_path / "m.bin")).stdout)
	short = json.loads(run("situ-edit", "--format", "json",
	                       str(tmp_path / "s.img"),
	                       str(tmp_path / "short.bin")).stdout)

	assert whole["verdict"]["word"] == "ok"
	assert short["verdict"]["word"] != "ok" and short["verdict"]["why"]


def test_the_cli_takes_hex(tmp_path: Path) -> None:
	(tmp_path / "s.img").write_bytes(image())
	(tmp_path / "m.hex").write_text("1234 05 68 65 6c 6c 6f 7f", encoding="ascii")

	done = run("situ-edit", "--hex",
	           str(tmp_path / "s.img"), str(tmp_path / "m.hex"))

	assert done.returncode == 0, done.stderr
	assert "68656c6c6f" in done.stdout


def test_render_keeps_a_row_for_a_field_it_could_not_read() -> None:
	"""Dropping it would show a message missing something it has.

	One row per field and a header, PLUS a continuation line for each note
	on a readable field (26.583). The count was written as `1 + fields` and
	stayed true only because nothing in this fixture carries both a value
	and a note -- which is a narrower claim than the name makes, so the
	arithmetic says which lines it expects rather than happening to add up.
	"""
	document = open_document(image(), MESSAGE)
	lines    = render(document)
	noted    = sum(1 for field in document.fields()
	               if field.note and field.value is not None)

	assert len(lines) == 1 + len(document.fields()) + noted


def test_every_axis_value_but_the_ordinary_one_is_marked() -> None:
	"""The POPULATION, not the value, because a sixth would be silent.

	Named for the axes rather than for `mutate`: it covered one when it was
	written and covers three since 26.586, and a name that claims less than
	the test checks is the half of this file's own lesson about quantifiers
	pointed the other way.

	`_write_marker` named three of the mutate axis's five, and
	`InPlaceSlack` fell through to the empty marker -- which is
	`InPlaceFixed`'s answer and reads as an ordinary store. Measured over
	the corpus when this was found: 9 placements are `InPlaceSlack`,
	`mqtt.packet.length` among them, against 857 that really are free.

	So this asserts the partition rather than the cell. `InPlaceFixed` is
	the one documented exception -- marking 857 of 1129 placements would be
	noise that makes the other four mean less -- and anything else arriving
	on the axis fails here, addressed to whoever added it.
	"""
	from editor.view import write_marker as _write_marker
	from walker.image import DOMAINS

	# Every axis the marker reads, and the one value of each that means
	# "ordinary" and is deliberately silent. `effect` joined on 26.586,
	# having reached no frontend in any form before that.
	ordinary = {"mutate": "InPlaceFixed", "auth": "Uncovered",
	            "effect": "Pure"}

	for axis, free in ordinary.items():
		assert free in DOMAINS[axis], (
			f"`{free}` is no longer on the {axis} axis")
		for value in DOMAINS[axis]:
			# A BASELINE MUTATE, because the marker returns nothing at all
			# when `mutate is None` -- which means the image carries no
			# capabilities, and saying nothing is right there. Without one
			# the auth and effect branches are unreachable and this loop
			# would report them unmarked for the wrong reason.
			held: dict[str, Any] = {"mutate": ordinary["mutate"]} \
				| {axis: value}
			marker = _write_marker(Field("x", 0, 1, 0, "", **held))
			if value == free:
				assert marker == "", (
					f"{axis}=`{free}` is the ordinary case and carries no "
					f"marker")
			else:
				assert marker, (
					f"{axis}=`{value}` shows nothing, so it is "
					f"indistinguishable from `{free}` -- a reader would "
					f"take a costly access for a free one")

	# The axes are read from the lattice rather than listed here, so a value
	# added there arrives as a failure above. The counts are asserted so
	# that a new one is a judgement somebody makes about wording rather
	# than a silent pass.
	assert [len(DOMAINS[axis]) for axis in ordinary] == [5, 2, 4], (
		{axis: DOMAINS[axis] for axis in ordinary})


#: mqtt, because its remaining length is the corpus's clearest
#: `InPlaceSlack`: a varint whose encoded width follows the value.
def mqtt_image() -> bytes:
	from every_schema import load_schema
	schema   = load_schema(ROOT / "example" / "mqtt" / "mqtt.situ")
	resolved = resolve(schema, solve(schema))
	return pack(schema, resolved, metadata=True)[0]


def test_a_secret_field_s_value_is_withheld_by_both_frontends() -> None:
	"""`[secret]` said the bytes are a key and the tool printed them.

	Measured: a `u8 key[8] [secret]` holding "SECRETKY" came out as
	`5345435245544b59` in the table and as the same hex in `--format json`.
	The corpus's three secrets all sit inside sealed regions, so they are
	never reached by `fields()` -- which is why nothing noticed, and why
	this test builds the schema the corpus does not have.

	The ROW stays and the VALUE goes, which is the reasoning `fields()`
	already applies to a member it cannot read: dropping it would hide that
	the message has the field.
	"""
	import json as _json

	from situc.diagnostics import Source
	from situc.parser import parse

	text = ("endian big;\n\nstruct token {\n\tu8   kind;\n"
	        "\tu8   key[8]  [secret];\n}\n")
	parsed   = parse(Source("t.situ", text))
	resolved = resolve(parsed, solve(parsed))
	blob, _  = pack(parsed, resolved, metadata=True)

	raw      = bytes([1]) + b"SECRETKY"
	document = open_document(blob, raw)
	rows     = {field.name: field for field in document.fields()}

	assert rows["key"].secrecy == "Secret", rows["key"].secrecy
	assert rows["key"].withheld
	assert not rows["kind"].withheld, "an ordinary field is not withheld"

	# The row is kept and names its length, so a reader still learns the
	# field is there.
	line = next(line for line in render(document) if " key " in line)
	assert "withheld" in line and "8" in line, line

	# And the bytes appear in NEITHER frontend, in neither spelling.
	shown = "\n".join(render(document)) + as_json(document)
	for leak in ("5345435245544b59", "SECRETKY"):
		assert leak not in shown, f"`{leak}` reached a frontend"

	# `readable` stays a fact about the walk rather than about the display:
	# the walk read it, and what changed is who is shown it.
	assert rows["key"].readable, (
		"withholding turned a readable field into an unreadable one, which "
		"is a different claim about the message")
	assert _json.loads(as_json(document))["fields"][1]["value"] is None


def test_a_varint_length_is_not_shown_as_a_free_store() -> None:
	"""The concrete case, through the tool a person runs.

	mqtt's remaining length is a varint: a value that re-encodes to the
	same number of bytes moves nothing and a longer one moves everything
	after it, so the cost depends on the value rather than on the member.
	It showed what `kind` and `flags` beside it showed, which is nothing.
	"""
	document = open_document(mqtt_image(), bytes.fromhex("3005") + b"hello",
	                         "packet")
	rows     = {field.name: field for field in document.fields()}

	assert rows["length"].mutate == "InPlaceSlack", rows["length"].mutate
	line = next(line for line in render(document) if " length " in line)
	assert "needs slack" in line, line

	# The free stores beside it stay unmarked, which is what makes the
	# marker mean anything.
	for name in ("kind", "flags"):
		plain = next(line for line in render(document)
		             if f" {name} " in line)
		assert "[" not in plain, plain


def test_a_note_on_a_readable_field_reaches_the_text_frontend() -> None:
	"""The refusal channel had one consumer of two (26.583).

	`report.failed_check` names the member a schema refuses the message
	over, and for `u8 seconds [max = 59]` holding 70 that member is
	READABLE -- so the renderer, which showed a note only in place of a
	missing value, printed `70` and dropped it. `--format json` carried
	`refused: max` for the same document, which is how a frontend reading
	the model saw what the default tool did not.
	"""
	from situc import pack as packer
	from situc.diagnostics import Source
	from situc.layout import solve
	from situc.parser import parse
	from situc.resolve import resolve

	text = "endian big;\n\nstruct reading {\n\tu8  seconds  [max = 59];\n}\n"
	parsed   = parse(Source("t.situ", text))
	resolved = resolve(parsed, solve(parsed))
	blob, _  = packer.pack(parsed, resolved, metadata=True)

	document = open_document(blob, bytes([70]))
	held     = document.fields()[0]

	assert held.value == 70, "the field is readable, which is the point"
	assert "refused" in held.note, held.note
	assert any("refused" in line for line in render(document)), (
		"the text frontend shows a value the schema refuses with no sign "
		"that it does")


def test_the_readme_editor_sample_is_what_situ_edit_prints(tmp_path: Path) -> None:
	"""The README shows `situ-edit` reading a UDP capture. It is program
	output pasted into prose, and a stale copy cannot be told from a current
	one by reading it -- the same ground as the `advise`, `map`, `doc` and
	`explain` samples (26.166, 26.168). This block elides nothing, so it is
	held whole.

	The capture is eight bytes and the README names the values it holds, so
	it is rebuilt here rather than committed: a fixture that has to agree
	with a document is one more copy to drift.
	"""
	from test_cli import flat, readme_block

	capture = tmp_path / "capture.bin"
	capture.write_bytes(bytes.fromhex("12340035" "0008abcd"))

	done = run("situ-edit", str(ROOT / "example/udp/udp.situ"), str(capture))
	assert done.returncode == 0, done.stderr

	printed = [flat(line) for line in done.stdout.splitlines() if line.strip()]
	block   = readme_block("$ situ-edit example/udp/udp.situ capture.bin")
	shown   = [flat(line) for line in block
	           if line.strip() and not line.startswith("$ ")]

	assert printed[:len(shown)] == shown


# -- what a write would cost (26.177) ---------------------------------------


def test_a_field_says_whether_the_schema_lets_anyone_write_it() -> None:
	"""`readable` had no mirror.

	The image has carried the capability vectors since 26.33 split the tail
	off for this reader, and `situ-edit` asks for them with `--metadata` --
	and nothing read them, so an editor could show a field and not say
	whether writing it was legal. That is the one question a *file* editor
	has to answer before touching a byte.

	`example/udp` is the case that exercises every answer: three covered
	fields a write may touch in place, a checksum nobody may write, and a
	payload whose write moves what follows it.
	"""
	schema  = (ROOT / "example/udp/udp.situ").read_text(encoding="ascii")
	parsed  = parse_text(schema, path="udp.situ")
	image, _ = pack(parsed, resolve(parsed, solve(parsed)), metadata=True)

	document = open_document(image, bytearray(bytes.fromhex("123400350008abcd")))
	fields   = {field.name: field for field in document.fields()}

	assert fields["source_port"].writable
	assert fields["source_port"].mutate == "InPlaceFixed"
	assert fields["source_port"].auth == "Covered"
	assert "a tag has to be recomputed" in fields["source_port"].write_cost

	assert not fields["checksum"].writable
	assert "the schema does not let anyone write this" in \
		fields["checksum"].write_cost

	assert fields["payload"].writable
	assert "the bytes after it move" in fields["payload"].write_cost


def test_an_image_without_the_tail_says_it_was_not_told() -> None:
	"""Silence is not permission.

	An image packed without `--metadata` carries no vectors, and an editor
	that read the absence as "yes" would offer a write the schema forbids.
	`mutate` is `None` there, and `writable` is false.
	"""
	schema  = (ROOT / "example/udp/udp.situ").read_text(encoding="ascii")
	parsed  = parse_text(schema, path="udp.situ")
	image, _ = pack(parsed, resolve(parsed, solve(parsed)), metadata=False)

	document = open_document(image, bytearray(bytes.fromhex("123400350008abcd")))
	for field in document.fields():
		assert field.mutate is None
		assert not field.writable
		assert field.write_cost == "the image does not say"


# -- the write path (26.179) ------------------------------------------------


def udp_document() -> tuple[bytes, bytearray]:
	schema  = (ROOT / "example/udp/udp.situ").read_text(encoding="ascii")
	parsed  = parse_text(schema, path="udp.situ")
	image, _ = pack(parsed, resolve(parsed, solve(parsed)), metadata=True)
	return image, bytearray(bytes.fromhex("123400350008abcd"))


def test_a_permitted_write_lands_and_says_what_it_cost() -> None:
	image, message = udp_document()
	document = open_document(image, message)

	notes = document.set("destination_port", 4242)

	assert document.buffer.hex() == "123410920008abcd"
	assert notes and "stale" in notes[0], notes
	# situ does not compute a checksum (14.1), so it reports rather than
	# recomputes -- and the tag's bytes are untouched.
	assert document.buffer[6:8] == bytes.fromhex("abcd")


def test_the_document_edits_a_copy_and_not_the_caller_s_bytes() -> None:
	"""An edit that is never saved changes nothing anywhere."""
	image, message = udp_document()
	before = bytes(message)

	open_document(image, message).set("destination_port", 4242)

	assert bytes(message) == before


def test_the_three_refusals_are_three_different_things() -> None:
	"""Permission, existence and range are separate questions, and running
	them together would either refuse a legal write or allow an illegal
	one."""
	image, message = udp_document()
	document = open_document(image, message)

	with pytest.raises(Refused) as forbidden:
		document.set("checksum", 1)
	assert "does not let anyone write this" in str(forbidden.value)

	with pytest.raises(Refused) as absent:
		document.set("nope", 1)
	assert "no member named" in str(absent.value)

	with pytest.raises(Refused) as too_big:
		document.set("length", 70000)
	assert "does not fit a 16-bit unsigned member" in str(too_big.value)

	# And none of them moved a byte.
	assert document.buffer.hex() == "123400350008abcd"


def test_an_image_without_the_tail_says_which_half_is_missing() -> None:
	"""Without the tail there are no names either, so the lookup fails before
	the capability check does -- and "no member named `destination_port`"
	would be a lie about a member that is right there."""
	schema  = (ROOT / "example/udp/udp.situ").read_text(encoding="ascii")
	parsed  = parse_text(schema, path="udp.situ")
	image, _ = pack(parsed, resolve(parsed, solve(parsed)), metadata=False)

	document = open_document(image, bytearray(bytes.fromhex("123400350008abcd")))
	with pytest.raises(Refused) as why:
		document.set("destination_port", 1)
	assert "without its metadata tail" in str(why.value)


def test_nothing_reaches_the_file_without_out(tmp_path: Path) -> None:
	"""The safe default for a tool that edits files in place."""
	(tmp_path / "m.bin").write_bytes(bytes.fromhex("123400350008abcd"))

	done = run("situ-edit", str(ROOT / "example/udp/udp.situ"),
	           str(tmp_path / "m.bin"), "--set", "destination_port=4242")
	assert done.returncode == 0, done.stderr
	assert "4242" in done.stdout
	assert "not written" in done.stderr
	assert (tmp_path / "m.bin").read_bytes() == bytes.fromhex("123400350008abcd")

	done = run("situ-edit", str(ROOT / "example/udp/udp.situ"),
	           str(tmp_path / "m.bin"), "--set", "destination_port=4242",
	           "--out", str(tmp_path / "out.bin"))
	assert done.returncode == 0, done.stderr
	assert (tmp_path / "out.bin").read_bytes() == bytes.fromhex("123410920008abcd")
	assert (tmp_path / "m.bin").read_bytes() == bytes.fromhex("123400350008abcd")


def test_a_refused_write_exits_nonzero_and_writes_nothing(tmp_path: Path) -> None:
	(tmp_path / "m.bin").write_bytes(bytes.fromhex("123400350008abcd"))

	done = run("situ-edit", str(ROOT / "example/udp/udp.situ"),
	           str(tmp_path / "m.bin"), "--set", "checksum=1",
	           "--out", str(tmp_path / "out.bin"))

	assert done.returncode == 1
	assert "does not let anyone write this" in done.stderr
	assert not (tmp_path / "out.bin").exists()


def test_a_write_that_shifts_the_layout_is_refused() -> None:
	"""`InPlaceFixed` is about the member, not about its consequences.

	udp's `length` is a fixed scalar written in place, and it decides how
	long the payload is: storing 40 in an eight-byte message leaves it
	claiming a 32-byte payload, and nothing after the write can be read.
	0034's table has that as its second row -- "anything that shifts layout"
	-- and puts it behind 26.99. It arrived through the first row's door.

	Measured rather than analysed: the write goes into a copy, the copy is
	walked again, and every member's offset and size are compared. That
	catches the case whatever caused it, and it is the walk answering rather
	than a second model of what drives what.
	"""
	image, message = udp_document()
	document = open_document(image, message)

	with pytest.raises(Refused) as why:
		document.set("length", 40)
	assert "writing this moves udp_header.payload" in str(why.value)
	assert "0034" in str(why.value)

	# Refused means refused: not a byte of it landed.
	assert document.buffer.hex() == "123400350008abcd"

	# And the member beside it, which shifts nothing, still writes.
	document.set("destination_port", 4242)
	assert document.buffer.hex() == "123410920008abcd"


def test_a_write_needs_a_mutable_buffer_and_says_so() -> None:
	"""A view may be over `bytes`, which the read path is happy with.

	mypy names it -- "unsupported target for indexed assignment" -- and
	without the check the caller gets a `TypeError` out of the walker's
	insides instead of a refusal saying what it needs. Which is what
	happened while this was being written.
	"""
	from walker.image import load
	from walker.walk import acquire, write_scalar

	image, message = udp_document()
	loaded = load(image)
	view   = acquire(loaded, bytes(message), 0)	# immutable on purpose

	with pytest.raises(Refused) as why:
		write_scalar(view, 1, 4242)
	assert "immutable bytes" in str(why.value)


# -- byte runs (26.180) -----------------------------------------------------


def udp_with_payload() -> tuple[bytes, bytearray]:
	schema  = (ROOT / "example/udp/udp.situ").read_text(encoding="ascii")
	parsed  = parse_text(schema, path="udp.situ")
	image, _ = pack(parsed, resolve(parsed, solve(parsed)), metadata=True)
	return image, bytearray(bytes.fromhex("12340035000cabcddeadbeef"))


def test_a_run_written_at_its_own_length_moves_nothing() -> None:
	"""A payload, a name, a magic: a run is what a file editor most often
	edits, and one written at the length it already has is the same class of
	safety as a fixed scalar in place."""
	image, message = udp_with_payload()
	document = open_document(image, message)

	notes = document.set("payload", bytes.fromhex("cafebabe"))

	assert document.buffer.hex() == "12340035000cabcdcafebabe"
	assert notes and "stale" in notes[0]


def test_a_payload_at_another_length_moves_the_length_field() -> None:
	"""Until 26.1115 this was refused by count: "changing a run's length
	moves what follows it". The shifting write's first slice builds it --
	udp's `length` follows the payload by the same number of bytes -- and
	the checksum is said to be stale rather than recomputed, because it
	also sums a pseudo-header this message does not carry (14.2a)."""
	for value, header in ((bytes.fromhex("cafe"), "12340035000a"),
	                      (bytes.fromhex("cafebabecafe"), "12340035000e")):
		image, message = udp_with_payload()
		document = open_document(image, message)
		notes = document.set("payload", value)
		assert document.buffer.hex() == header + "abcd" + value.hex()
		assert any("stale" in note for note in notes), notes


def test_the_marker_is_the_field_and_the_refusal_is_the_write() -> None:
	"""`payload` shows `[moves]` and a same-length write to it succeeds.

	`mutate = Shifting` says a write to this member *may* move what follows,
	which is the field's character. Whether a particular write does is a
	question about that write, and the extent comparison answers it. The two
	are different questions and the editor asks both.
	"""
	image, message = udp_with_payload()
	document = open_document(image, message)
	payload  = next(f for f in document.fields() if f.name == "payload")

	assert payload.mutate == "Shifting"
	assert "the bytes after it move" in payload.write_cost
	document.set("payload", bytes.fromhex("cafebabe"))


def test_set_bytes_reaches_the_cli(tmp_path: Path) -> None:
	(tmp_path / "m.bin").write_bytes(bytes.fromhex("12340035000cabcddeadbeef"))

	done = run("situ-edit", str(ROOT / "example/udp/udp.situ"),
	           str(tmp_path / "m.bin"), "--set-bytes", "payload=cafebabe",
	           "--out", str(tmp_path / "out.bin"))

	assert done.returncode == 0, done.stderr
	assert (tmp_path / "out.bin").read_bytes().hex() == \
		"12340035000cabcdcafebabe"

	bad = run("situ-edit", str(ROOT / "example/udp/udp.situ"),
	          str(tmp_path / "m.bin"), "--set-bytes", "payload=zz")
	assert bad.returncode == 1
	assert "is not hex" in bad.stderr


# -- the JSON document (26.181) ---------------------------------------------


def test_the_json_document_carries_everything_the_model_has() -> None:
	"""0034 makes this the process boundary: the C++ window drives
	`situ-edit` rather than reimplementing the document model, "because a
	second implementation is precisely what 0034 forbids".

	So the JSON *is* the contract, and nothing was checking it -- not the
	capability fields added in 26.178, and not the ones that were there
	first. A key renamed or dropped breaks a frontend and nothing here
	notices.

	Read off the model rather than listed here, so a field added to `Field`
	and forgotten in `as_json` fails this instead of going unnoticed. `kind`
	is the one key with no attribute behind it: it says how to read `value`,
	which JSON cannot say for itself.
	"""
	image, message = udp_with_payload()
	document = open_document(image, message)

	rows = json.loads(as_json(document))["fields"]
	assert rows, "the document has no fields"

	# `withheld` is a property rather than a dataclass field, as these
	# three are -- it answers "may a frontend show this value" from the
	# secrecy axis (26.586).
	derived = {"readable", "writable", "write_cost", "withheld"}
	wanted  = {held.name for held in dataclasses.fields(Field)} | derived
	for row in rows:
		assert wanted <= set(row), (
			f"the JSON drops {sorted(wanted - set(row))}, which the model has")
	assert set(rows[0]) - wanted == {"kind"}, \
		f"the JSON invents {sorted(set(rows[0]) - wanted - {'kind'})}"


def test_the_json_says_what_a_write_would_cost() -> None:
	"""The values, not only the keys."""
	image, message = udp_with_payload()
	rows = {row["name"]: row
	        for row in json.loads(as_json(open_document(image, message)))["fields"]}

	assert rows["checksum"]["writable"] is False
	assert rows["checksum"]["mutate"] == "Immutable"
	assert "does not let anyone write" in rows["checksum"]["write_cost"]

	assert rows["source_port"]["writable"] is True
	assert rows["source_port"]["auth"] == "Covered"
	assert rows["payload"]["mutate"] == "Shifting"


def test_a_bit_field_shows_where_it_is_in_bits() -> None:
	"""NTP's first byte is `leap:2 version:3 mode:3`, and in bytes all
	three read offset 0, size 0 -- three fields at one place with no width
	(26.1113). The view says byte.bit and a width in bits; the JSON carries
	the bits as data. Positions worked from RFC 5905's figure 8."""
	from editor import view

	schema = parse_text("""target buffer;
endian big;

bit_order msb_first;

struct first { u2 leap; u3 version; u3 mode; u8 stratum; }
""")
	packed = pack(schema, resolve(schema, solve(schema)), metadata=True)[0]
	document = open_document(packed, bytes([0b00_100_100, 2]), "first")
	shown = {row.name: (row.offset, row.size, row.value)
	         for row in view.rows(document)}
	assert shown == {"leap": ("0.0", "2b", "0"),
	                 "version": ("0.2", "3b", "4"),
	                 "mode": ("0.5", "3b", "4"),
	                 "stratum": ("1", "1", "2")}
	fields = {one["name"]: one for one in
	          json.loads(as_json(document))["fields"]}
	assert fields["version"]["bits"] == {"offset": 2, "size": 3}
	assert fields["stratum"]["bits"] is None


ENUMS = """target buffer;
endian big;

enum mode : u8 { client = 3, server = 4, broadcast = 5 }
enum flavour : u8 { plain = 0, salted = 1, default = pass }
struct pick { mode m; flavour f; u8 other; }
"""


def test_an_enum_is_shown_and_put_by_name() -> None:
	"""26.1114: the image's tail names an enum's members, so the row reads
	`server (4)`, a member is put by name or as the row shows it, and an
	open enum says it admits a number it does not name."""
	from editor import view

	schema = parse_text(ENUMS)
	packed = pack(schema, resolve(schema, solve(schema)), metadata=True)[0]
	document = open_document(packed, bytes([4, 7, 1]), "pick")
	shown = {row.name: row for row in view.rows(document)}
	assert shown["m"].value == "server (4)"
	assert shown["m"].choices == ["client (3)", "server (4)", "broadcast (5)"]
	assert (shown["m"].admits_other, shown["f"].admits_other) == (False, True)
	assert shown["f"].value == "7"			# no member names it
	assert (shown["other"].low, shown["other"].high) == ("0", "255")
	assert view.prompt(shown["m"]) == "m (client, server, broadcast) = "
	assert view.prompt(shown["other"]) == "other (0 to 255) = "

	view.put(document, "m", "broadcast")
	view.put(document, "f", "salted (1)")
	assert bytes(document.buffer[:2]) == bytes([5, 1])

	# Without the tail there are no names to offer, and nothing breaks.
	bare = open_document(pack(schema, resolve(schema, solve(schema)),
	                          metadata=False)[0], bytes([4, 7, 1]), None)
	assert view.rows(bare)[0].choices == []


def test_a_run_changes_length_and_its_sizer_follows() -> None:
	"""26.1115, the first slice of 0034's shifting write: a run written at
	a new length moves the field that sizes it by as much, and what follows
	moves with it -- accepted only because the walk afterwards says so."""
	document = open_document(image(), bytearray(MESSAGE), "label")
	notes = document.set("name", b"world!!")
	assert bytes(document.buffer) == b"\x12\x34\x07world!!\x7f"
	assert "`n` moved by +2" in " ".join(notes)
	document.set("name", b"hi")
	assert bytes(document.buffer) == b"\x12\x34\x02hi\x7f"
	assert document.verdict is not None and document.verdict[0] == "ok"


def test_a_run_the_frame_sizes_moves_nothing_else() -> None:
	"""`[remaining]` over the whole buffer: the splice is the whole edit,
	and no field is changed to go with it."""
	schema = parse_text("target buffer;\nendian big;\n"
	                    "struct r { u8 a; u8 rest[remaining]; }\n")
	packed = pack(schema, resolve(schema, solve(schema)), metadata=True)[0]
	document = open_document(packed, bytearray(b"\x05\xaa\xbb"), "r")
	document.set("rest", b"\x01\x02\x03")
	assert bytes(document.buffer) == b"\x05\x01\x02\x03"


def test_a_grown_png_chunk_keeps_its_length_and_crc() -> None:
	"""A tEXt chunk's data grown by nine bytes: `length` follows and the
	CRC is recomputed -- checked against zlib, not against situ's own
	codec, since two of situ's answers agreeing is one witness."""
	import struct
	import zlib

	data = b"Comment\x00hi"
	body = b"tEXt" + data
	chunk = struct.pack(">I", len(data)) + body \
		+ struct.pack(">I", zlib.crc32(body))
	schema = parse_text((ROOT / "example" / "png" / "png.situ")
	                    .read_text(encoding="utf-8"))
	packed = pack(schema, resolve(schema, solve(schema)), metadata=True)[0]
	document = open_document(packed, bytearray(chunk), "chunk")
	# A tEXt chunk's body is its typed arm since 26.1468: the text grows
	# through the arm's window, which moves the chunk's length (26.1141).
	arm = document.open_nested([one.name for one in document.fields()]
	                           .index("body"))
	arm.set("text", b"hello world")

	written = bytes(document.buffer)
	length = struct.unpack(">I", written[:4])[0]
	assert length == 19 and len(written) == 12 + length
	assert struct.unpack(">I", written[8 + length:])[0] == \
		zlib.crc32(written[4:8 + length])


def test_the_live_arm_s_field_is_written_by_its_name() -> None:
	"""PNG's chunk body is a variant since 26.1468, and an unnamed chunk's
	bytes are its default arm, `data` -- written by that name here, the
	CRC recomputed, as `data` was before (26.1477), at its length or at
	another. Not an arm the chunk is not in."""
	import struct
	import zlib

	body = b"prVt" + b"hello"
	chunk = struct.pack(">I", 5) + body + struct.pack(">I", zlib.crc32(body))
	schema = parse_text((ROOT / "example" / "png" / "png.situ")
	                    .read_text(encoding="utf-8"))
	packed = pack(schema, resolve(schema, solve(schema)), metadata=True)[0]
	document = open_document(packed, bytearray(chunk), "chunk")
	notes = document.set("data", b"world")
	assert any("crc` recomputed" in note for note in notes), notes
	written = bytes(document.buffer)
	assert written[8:13] == b"world"
	assert struct.unpack(">I", written[13:])[0] == zlib.crc32(written[4:13])

	for data in (b"a longer world", b"", b"x"):
		notes = document.set("data", data)
		assert any("`length` moved by" in note for note in notes), notes
		assert bytes(document.buffer) == struct.pack(">I", len(data)) \
			+ b"prVt" + data + struct.pack(">I", zlib.crc32(b"prVt" + data))
	with pytest.raises(Refused, match="no member named `width`"):
		document.set("width", 1)


def test_a_window_inside_a_larger_message_does_not_resize() -> None:
	"""A parent's lengths would go stale, and 12.3's invalidation model,
	which would find them, is not built -- so the write is refused and the
	buffer is untouched."""
	held = bytearray(b"\x00" + MESSAGE + b"\xee")
	document = open_document(image(), held, "label", 1, len(MESSAGE))
	with pytest.raises(Refused, match="whole buffer"):
		document.set("name", b"hi")
	assert bytes(document.buffer) == bytes(held)


def test_a_run_of_wider_elements_reads_and_grows_by_elements() -> None:
	"""26.1116: one `u16 w[n]` made every field of its struct read "cannot
	be read", because the owned decode refuses the whole message over a run
	it does not answer for; the editor now reads member by member and shows
	the run as its bytes. And growing it from two bytes to four moves `n`
	by one ELEMENT, not by the two bytes."""
	schema = parse_text("target buffer;\nendian big;\n"
	                    "struct w { u8 n; u16 w[n]; u8 t; }\n")
	packed = pack(schema, resolve(schema, solve(schema)), metadata=True)[0]
	document = open_document(packed, bytearray(b"\x01\xaa\xbb\x07"), "w")
	shown = {field.name: field.value for field in document.fields()}
	assert shown == {"n": 1, "w": b"\xaa\xbb", "t": 7}
	notes = document.set("w", bytes.fromhex("aabbccdd"))
	assert bytes(document.buffer) == b"\x02\xaa\xbb\xcc\xdd\x07"
	assert "`n` moved by +1" in notes[0]
