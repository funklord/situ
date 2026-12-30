"""The Qt window of decision 0034, held to the CLI.

0034's rule is that nothing the GUI can do is absent from the CLI, and the
window keeps it by construction -- it drives `situ-edit` and holds no editing
rule. What can still go wrong is the window's own half: a cell bound to the
wrong row, a byte run sent as a number, a refusal not shown. So these type
into the window's cells (`--no-ui` routes `--set` through the same handler a
person's edit runs) under Qt's offscreen platform, and compare the bytes it
writes with the CLI's.

Built once per session by `make gui`, into a temporary directory. Skipped
only where the toolchain is absent -- no qmake for Qt 6 Widgets -- and named
as such; a build that fails with it present is a test failure, not a skip.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import zlib
from pathlib import Path

import pytest

from every_schema import ROOT

sys.path.insert(0, str(ROOT / "tool"))

import screenshot					# noqa: E402
# PNG's chunk as it was before its bodies were typed (26.1468): these tests
# grow a chunk's text inside windows, and a typed arm is not yet one the
# window chain resizes (26.1477).
from test_a_run_grows_inside_a_window import FLAT_PNG	# noqa: E402

SCHEMA = """target buffer;
endian big;

struct label {
	u16 id;
	u8  n;
	u8  name[n];
	u8  tail [max = 0x7f];
}
"""

MESSAGE = b"\x12\x34\x05hello\x7f"


def _qmake() -> str | None:
	"""qmake for Qt 6 with its Widgets headers, or None: what `make gui`
	needs. Asked of qmake itself rather than guessed from paths."""
	for name in ("qmake6", "qmake"):
		found = shutil.which(name)
		if found is None:
			continue
		asked = subprocess.run([found, "-query", "QT_VERSION"],
		                       capture_output=True, text=True, timeout=60)
		headers = subprocess.run([found, "-query", "QT_INSTALL_HEADERS"],
		                         capture_output=True, text=True, timeout=60)
		if asked.stdout.startswith("6.") and \
				(Path(headers.stdout.strip()) / "QtWidgets").is_dir():
			return found
	return None


#: Whether the qtty half can be built: its submodule checked out. A tree
#: without it builds the window alone, and the terminal tests skip saying so.
QTTY = (ROOT / "qtty" / "qtty.pri").is_file()


@pytest.fixture(scope="session")
def window_binary(tmp_path_factory: pytest.TempPathFactory) -> Path:
	"""`make gui` into a build directory of the test's own, so the binary
	is the one these sources build and not whatever the tree last made."""
	qmake = _qmake()
	if qmake is None:
		pytest.skip("no qmake for Qt 6 Widgets: the window is not built here")
	build = tmp_path_factory.mktemp("gui")
	built = subprocess.run(
		["make", "-C", str(ROOT), "gui", "-j4", f"BUILD_DIR={build}",
		 f"QMAKE={qmake}"],
		capture_output=True, text=True, timeout=1200)
	assert built.returncode == 0, built.stdout + built.stderr
	return build / "situ-edit-gui"


def _window(binary: Path, *args: str) -> subprocess.CompletedProcess[str]:
	environment = dict(os.environ, QT_QPA_PLATFORM="offscreen",
	                   SITU_BIN=str(ROOT / "bin"))
	return subprocess.run([str(binary), "--no-ui", *args],
	                      capture_output=True, text=True, timeout=120,
	                      env=environment, cwd=ROOT)


def _cli(*args: str) -> subprocess.CompletedProcess[str]:
	return subprocess.run([sys.executable, str(ROOT / "bin" / "situ-edit"),
	                       *args], capture_output=True, text=True,
	                      timeout=120, cwd=ROOT)


def test_the_window_writes_exactly_what_the_cli_writes(
		window_binary: Path, tmp_path: Path) -> None:
	"""A number and a byte run, typed into their cells: `name` is a middle
	row and takes hex, so a cell bound to the wrong row or a run sent as a
	number cannot produce these bytes."""
	(tmp_path / "s.situ").write_text(SCHEMA, encoding="ascii")
	(tmp_path / "m.bin").write_bytes(MESSAGE)
	edits = ("--set", "id=0x4242", "--set-bytes", "name=776f726c64")

	window = _window(window_binary, *edits, "--out", str(tmp_path / "q.bin"),
	                 str(tmp_path / "s.situ"), str(tmp_path / "m.bin"))
	cli = _cli(*edits, "--out", str(tmp_path / "c.bin"),
	           str(tmp_path / "s.situ"), str(tmp_path / "m.bin"))

	assert window.returncode == 0, window.stderr
	assert cli.returncode == 0, cli.stderr
	written = (tmp_path / "q.bin").read_bytes()
	assert written == (tmp_path / "c.bin").read_bytes()
	assert written == b"\x42\x42\x05world\x7f"
	assert (tmp_path / "m.bin").read_bytes() == MESSAGE
	# The table shows what the bytes now hold, row by row.
	rows = {line.split("\t")[2]: line.split("\t")[3]
	        for line in window.stdout.splitlines() if line.count("\t") >= 3}
	assert rows["id"] == str(0x4242) and rows["name"] == "776f726c64"


def test_the_window_refuses_what_the_cli_refuses(
		window_binary: Path, tmp_path: Path) -> None:
	(tmp_path / "s.situ").write_text(SCHEMA, encoding="ascii")
	(tmp_path / "m.bin").write_bytes(MESSAGE)

	window = _window(window_binary, "--set", "n=999",
	                 str(tmp_path / "s.situ"), str(tmp_path / "m.bin"))
	cli = _cli("--set", "n=999",
	           str(tmp_path / "s.situ"), str(tmp_path / "m.bin"))

	assert window.returncode == 1 and cli.returncode == 1
	assert cli.stderr.strip().split(": ", 1)[1] in window.stderr


def test_the_window_shows_the_verdict(
		window_binary: Path, tmp_path: Path) -> None:
	"""`tail [max = 0x7f]` holding 0x80: the header carries the verdict the
	CLI's first line does, from the JSON's `verdict` -- which the JSON did
	not have until the window needed it."""
	(tmp_path / "s.situ").write_text(SCHEMA, encoding="ascii")
	(tmp_path / "m.bin").write_bytes(MESSAGE[:-1] + b"\x80")

	window = _window(window_binary,
	                 str(tmp_path / "s.situ"), str(tmp_path / "m.bin"))
	cli = _cli(str(tmp_path / "s.situ"), str(tmp_path / "m.bin"))

	assert window.returncode == 0, window.stderr
	word = cli.stdout.splitlines()[0].rsplit("[", 1)[1].rstrip("]")
	assert word != "ok"
	assert f"[{word}]" in window.stdout.splitlines()[0]


NESTED = """target buffer;
endian big;

struct inner { u8 a; u16 b; }
struct outer { u8 tag; inner in; u8 tail; }
"""


def test_a_nested_struct_opens_in_its_own_window_over_the_same_bytes(
		window_binary: Path, tmp_path: Path) -> None:
	"""`--open in` is the double click on the nested row: a second window
	over the SAME working bytes, so its edit lands in the whole buffer --
	what the CLI does with `--struct inner --offset 1`, taken from the
	JSON's `nested` rather than retyped from the note."""
	(tmp_path / "s.situ").write_text(NESTED, encoding="ascii")
	(tmp_path / "m.bin").write_bytes(b"\x01\x02\x00\x03\x04")

	window = _window(window_binary, "--struct", "outer",
	                 "--open", "in", "--set", "b=0x1234",
	                 "--out", str(tmp_path / "q.bin"),
	                 str(tmp_path / "s.situ"), str(tmp_path / "m.bin"))
	cli = _cli("--struct", "inner", "--offset", "1", "--length", "3",
	           "--set", "b=0x1234", "--out", str(tmp_path / "c.bin"),
	           str(tmp_path / "s.situ"), str(tmp_path / "m.bin"))

	assert window.returncode == 0, window.stderr
	assert cli.returncode == 0, cli.stderr
	assert window.stdout.splitlines()[0].startswith("inner")
	assert (tmp_path / "q.bin").read_bytes() == b"\x01\x02\x12\x34\x04"
	assert (tmp_path / "q.bin").read_bytes() \
		== (tmp_path / "c.bin").read_bytes()


def test_the_json_names_a_nested_struct_as_data(tmp_path: Path) -> None:
	(tmp_path / "s.situ").write_text(NESTED, encoding="ascii")
	(tmp_path / "m.bin").write_bytes(b"\x01\x02\x00\x03\x04")
	done = _cli("--format", "json", "--struct", "outer",
	            str(tmp_path / "s.situ"),
	            str(tmp_path / "m.bin"))
	assert done.returncode == 0, done.stderr
	fields = {one["name"]: one for one in json.loads(done.stdout)["fields"]}
	assert fields["in"]["nested"] == {"struct": "inner", "offset": 1,
	                                  "length": 3}
	# One struct, not a run of them (26.1144).
	assert fields["in"]["elements"] is None
	assert fields["tag"]["nested"] is None


NTP = ROOT / "example" / "ntp"


def _ntp_reply(tmp_path: Path) -> Path:
	"""NTP's server reply from the golden vectors, as `make gui-example`
	takes it."""
	for line in (NTP / "ntp.vectors").read_text(encoding="ascii").splitlines():
		words = line.split()
		if words[:2] == ["ntp_packet", "server_reply"]:
			(tmp_path / "reply.hex").write_text(" ".join(words[2:]),
			                                    encoding="ascii")
			return tmp_path / "reply.hex"
	raise AssertionError("ntp.vectors has no server_reply")


@pytest.mark.skipif(not QTTY, reason="qtty is not checked out")
def test_the_window_on_a_terminal_shows_the_cli_rows(
		window_binary: Path, tmp_path: Path) -> None:
	"""The same window drawn by qtty (`--tui`), every row of it the CLI's:
	each field's name and value, from the JSON's `view`, on one line of the
	terminal. A cell bound to the wrong row puts a value beside another
	field's name, which this sees."""
	reply = _ntp_reply(tmp_path)
	shown = subprocess.run(
		[str(window_binary), "--tui", "--snapshot", "140x30", "--hex",
		 "--struct", "ntp_packet", str(NTP / "ntp.situ"), str(reply)],
		capture_output=True, text=True, timeout=120, cwd=ROOT,
		env=dict(os.environ, SITU_BIN=str(ROOT / "bin")),
		stdin=subprocess.DEVNULL)
	assert shown.returncode == 0, shown.stderr
	screen = shown.stdout.split("--- attrs ---")[0]
	view = json.loads(_cli("--format", "json", "--hex", "--struct",
	                       "ntp_packet", str(NTP / "ntp.situ"),
	                       str(reply)).stdout)["view"]
	assert view["heading"][0] in screen
	cells = {}
	for line in screen.splitlines():
		parts = [part.strip() for part in re.split("[\u2502|]", line)]
		if len(parts) > 4:
			cells[parts[3]] = parts[4]
	assert len(view["rows"]) == 13
	for row in view["rows"]:
		assert cells.get(row["name"]) == row["value"], (row, screen)


def test_a_typed_value_is_put_as_the_field_shows_it(tmp_path: Path) -> None:
	"""`--put`, what both interactive frontends send for a typed cell: hex
	for a byte run, a number otherwise, chosen by the core -- and a name no
	field has refused in the core's words, not as "not a number"."""
	(tmp_path / "s.situ").write_text(SCHEMA, encoding="ascii")
	(tmp_path / "m.bin").write_bytes(MESSAGE)
	done = _cli("--put", "id=0x4242", "--put", "name=776f726c64",
	            "--out", str(tmp_path / "o.bin"),
	            str(tmp_path / "s.situ"), str(tmp_path / "m.bin"))
	assert done.returncode == 0, done.stderr
	assert (tmp_path / "o.bin").read_bytes() == b"\x42\x42\x05world\x7f"
	refused = _cli("--put", "nosuch=zz",
	               str(tmp_path / "s.situ"), str(tmp_path / "m.bin"))
	assert refused.returncode == 1
	assert "no member named `nosuch`" in refused.stderr


def test_a_missing_message_is_a_sentence(tmp_path: Path) -> None:
	"""Not a traceback: the window shows the CLI's stderr in its status."""
	(tmp_path / "s.situ").write_text(SCHEMA, encoding="ascii")
	done = _cli(str(tmp_path / "s.situ"), str(tmp_path / "absent.bin"))
	assert done.returncode == 1
	assert done.stderr.strip() == (f"cannot read {tmp_path / 'absent.bin'}: "
	                               "No such file or directory")


def test_the_window_holds_no_path_of_where_it_was_built(
		window_binary: Path, tmp_path: Path) -> None:
	"""Two builds of one source are compared to find a fault, so they are the
	same bytes wherever they were built (26.1412). It finds the checkout it is
	under by looking, as here from a build directory within one."""
	assert bytes(ROOT) + b"/" not in window_binary.read_bytes()

	tree = tmp_path / "tree"
	for name in ("gui", "bin", "build/arch"):
		(tree / name).mkdir(parents=True)
	(tree / "gui/gui.pro").write_text("")
	shutil.copy(window_binary, tree / "build/arch/situ-edit-gui")
	for tool in ("situ-edit", "situc"):
		(tree / "bin" / tool).write_text(
			f"#!/bin/sh\n: > '{tmp_path}/asked'\nexit 3\n")
		(tree / "bin" / tool).chmod(0o755)
	environment = dict(os.environ, QT_QPA_PLATFORM="offscreen", PATH="/nowhere")
	environment.pop("SITU_BIN", None)
	subprocess.run([str(tree / "build/arch/situ-edit-gui"), "--no-ui",
	                "--struct", "png_file", str(ROOT / "example/png/png.situ"),
	                str(ROOT / "VERSION")], capture_output=True, timeout=120,
	               env=environment, cwd=tmp_path)
	assert (tmp_path / "asked").exists()


def test_the_window_says_who_wrote_it(window_binary: Path) -> None:
	"""`--version`: the version on the first line, which a script parses,
	and the copyright line situc prints on a line of its own."""
	from situc.cli import COPYRIGHT

	done = subprocess.run([str(window_binary), "--version"],
	                      capture_output=True, text=True, timeout=60)
	assert done.returncode == 0, done.stderr
	version = (ROOT / "VERSION").read_text(encoding="ascii").strip()
	assert done.stdout.splitlines() == [f"situ-edit-gui {version}", COPYRIGHT]


@pytest.mark.parametrize("desktop,path,text,want", [
	("TDE", ".trinity/share/config/kdeglobals",
	 "[General]\nwindowBackground=36,36,36\nwindowForeground=220,220,220\n",
	 "dark"),
	("TDE", ".trinity/share/config/kdeglobals",
	 "[General]\nwindowBackground=239,239,239\nwindowForeground=0,0,0\n",
	 "light"),
	("LXQt", ".config/lxqt/lxqt.conf",
	 "[Palette]\nwindow_color=#232323\nwindow_text_color=#e0e0e0\n", "dark"),
])
def test_the_window_follows_a_dark_desktop(window_binary: Path,
		tmp_path: Path, desktop: str, path: str, text: str,
		want: str) -> None:
	"""harmonization.md's GUI list: a dark palette on a dark desktop. On TDE
	Qt alone hands a program a light palette, so the desktop's own file is
	asked before the palette is (qtkit/qtkit_theme.h); `--scheme` says what
	the window follows. The files are this machine's measured dialects."""
	(tmp_path / path).parent.mkdir(parents=True)
	(tmp_path / path).write_text(text, encoding="ascii")
	environment = {"PATH": os.environ.get("PATH", ""), "HOME": str(tmp_path),
	               "TDEHOME": str(tmp_path / ".trinity"),
	               "XDG_CONFIG_HOME": str(tmp_path / ".config"),
	               "XDG_CURRENT_DESKTOP": desktop,
	               "QT_QPA_PLATFORM": "offscreen", "LANG": "C.UTF-8"}
	done = subprocess.run([str(window_binary), "--scheme"],
	                      capture_output=True, text=True, timeout=60,
	                      env=environment)
	assert done.stdout.strip() == want, done.stderr
	environment["SITU_THEME"] = "light" if want == "dark" else "dark"
	overridden = subprocess.run([str(window_binary), "--scheme"],
	                            capture_output=True, text=True, timeout=60,
	                            env=environment)
	assert overridden.stdout.strip() == environment["SITU_THEME"]


GROWN = """target buffer;
endian big;
struct inner { u8 n; u8 name[n]; u8 flag; }
struct outer { u8 kind; inner body; u8 end; }
"""


def test_a_run_grows_in_a_nested_window(window_binary: Path,
		tmp_path: Path) -> None:
	"""A byte run written longer in a nested window: the window names the
	window it was opened inside (`--within`), so the CLI can move `n` and
	what follows, and the window follows its own frame afterwards -- the
	second write lands where the first left the bytes (26.1141)."""
	(tmp_path / "s.situ").write_text(GROWN, encoding="ascii")
	(tmp_path / "m.bin").write_bytes(bytes.fromhex("07026869" "01ee"))

	window = _window(window_binary, "--struct", "outer", "--open", "body",
	                 "--set-bytes", "name=68656c6c6f",
	                 "--set-bytes", "name=787978",
	                 "--out", str(tmp_path / "q.bin"),
	                 str(tmp_path / "s.situ"), str(tmp_path / "m.bin"))
	assert window.returncode == 0, window.stderr
	assert (tmp_path / "q.bin").read_bytes() \
		== bytes.fromhex("0703" "787978" "01ee")


def test_an_element_of_a_run_opens_and_grows(window_binary: Path,
		tmp_path: Path) -> None:
	"""`--open chunks:1` is the second chunk of a PNG, which double-clicking
	`chunks` offers by where each element is: opening the run whole read
	IHDR alone (26.1144). Its text grown there moves the chunk's length
	and CRC, as the CLI does with `--within` (26.1141)."""
	import struct
	import zlib

	def chunk(kind: bytes, data: bytes) -> bytes:
		return struct.pack(">I", len(data)) + kind + data \
			+ struct.pack(">I", zlib.crc32(kind + data))

	def png(text: bytes) -> bytes:
		return bytes.fromhex("89504e470d0a1a0a") + chunk(b"IHDR", bytes(13)) \
			+ chunk(b"tEXt", text) + chunk(b"IEND", b"")

	(tmp_path / "f.png").write_bytes(png(b"Comment\x00hi"))
	window = _window(window_binary, "--struct", "png_file",
	                 "--open", "chunks:1",
	                 "--set-bytes", "data=" + b"Comment\x00hello".hex(),
	                 "--out", str(tmp_path / "g.png"),
	                 str(_flat_png(tmp_path)),
	                 str(tmp_path / "f.png"))
	assert window.returncode == 0, window.stderr
	assert (tmp_path / "g.png").read_bytes() == png(b"Comment\x00hello")


def test_a_byte_chooses_its_field(window_binary: Path, tmp_path: Path) -> None:
	"""The bytes under the fields (26.1527) are followed both ways. `--at`
	puts the caret on a byte, as a click does, and the field chosen is the
	smallest one there: a bit field over nothing, a length over the run it
	stands in front of. A byte past the window chooses none."""
	schema, message = tmp_path / "at.situ", tmp_path / "at.bin"
	schema.write_text("target buffer;\nendian big;\nbit_order msb_first;\n"
	                  "struct at { u16 id; u3 kind; u5 flags; u8 n;"
	                  " u8 body[n]; u8 last; }\n")
	message.write_bytes(b"\x00\x07\x21\x14" + bytes(20) + b"\xff")
	wanted = {0: "id", 1: "id", 2: "kind", 3: "n", 4: "body", 23: "body",
	          24: "last"}
	for offset, field in wanted.items():
		said = _window(window_binary, "--at", str(offset), str(schema),
		               str(message))
		assert (said.returncode, said.stdout.strip()) == (0, field), offset
	past = _window(window_binary, "--at", "25", str(schema), str(message))
	assert past.returncode == 1 and "no byte" in past.stderr


def test_a_field_is_found_by_what_its_row_says(window_binary: Path,
		tmp_path: Path) -> None:
	"""Edit > Find, by name, value or note, capitals or not, and round the
	end: `--find` again goes on to the next."""
	schema, message = tmp_path / "find.situ", tmp_path / "find.bin"
	schema.write_text("target buffer;\nendian big;\n"
	                  "struct find { u16 Total; u16 first; u16 total_size; }\n")
	message.write_bytes(bytes.fromhex("0007 4242 0009"))
	for wanted, field in ((["total"], "Total"), (["total"] * 2, "total_size"),
	                      (["total"] * 3, "Total"), (["16962"], "first"),
	                      (["first", "total"], "total_size")):
		options = [word for one in wanted for word in ("--find", one)]
		said = _window(window_binary, *options, str(schema), str(message))
		assert (said.returncode, said.stdout.strip()) == (0, field), wanted
	none = _window(window_binary, "--find", "absent", str(schema),
	               str(message))
	assert none.returncode == 1 and "no field holds absent" in none.stderr


@pytest.mark.skipif(not QTTY, reason="qtty is not checked out")
def test_the_window_marks_the_bytes_the_command_line_prints(
		window_binary: Path, tmp_path: Path) -> None:
	"""The pane's lines are `situ-edit --bytes`'s own, and the field chosen is
	marked in the hex and in the characters and nowhere else."""
	message = tmp_path / "m.bin"
	schema  = tmp_path / "m.situ"
	schema.write_text(SCHEMA)
	message.write_bytes(MESSAGE)
	lines = [line for line in _cli("--bytes", str(schema), str(message))
	         .stdout.splitlines() if re.match(r"[0-9a-f]{8}  ", line)]
	assert len(lines) == 1
	shown = subprocess.run(
		[str(window_binary), "--tui", "--at", "4", "--snapshot", "100x30",
		 str(schema), str(message)], capture_output=True, text=True,
		timeout=120, cwd=ROOT, stdin=subprocess.DEVNULL,
		env=dict(os.environ, SITU_BIN=str(ROOT / "bin")))
	assert shown.returncode == 0, shown.stderr
	screen = shown.stdout.split("--- attrs ---")[0].splitlines()
	row, text = next((at, line) for at, line in enumerate(screen)
	                 if "00000000  " in line)
	assert lines[0] in text
	# In reverse, which the snapshot spells `g`.
	attributes = shown.stdout.split("--- attrs ---\n")[1].splitlines()
	start = text.index("00000000")
	marks = [{at - start for at, held in enumerate(line) if held == "g"}
	         for line in attributes[row - 1:row + 2]]
	# `name`, the five bytes at 3: its digits and what is between, its text.
	assert marks == [set(), set(range(10 + 9, 10 + 9 + 14))
	                 | set(range(62, 67)), set()], marks


def test_the_window_opens_the_arm_a_chunk_holds(window_binary: Path,
		tmp_path: Path) -> None:
	"""`example/png` as it is: a tEXt's body is an arm of a variant, and the
	window behind it refused to hold one, so no chunk opened past its bytes.
	And an MQTT publish, which its packet hands the `qos` of."""
	import struct
	import zlib

	def chunk(kind: bytes, data: bytes) -> bytes:
		return struct.pack(">I", len(data)) + kind + data \
			+ struct.pack(">I", zlib.crc32(kind + data))

	def png(text: bytes) -> bytes:
		ihdr = bytes.fromhex("00000001000000010800000000")
		return bytes.fromhex("89504e470d0a1a0a") + chunk(b"IHDR", ihdr) \
			+ chunk(b"tEXt", text) + chunk(b"IDAT", bytes(4)) + chunk(b"IEND", b"")

	(tmp_path / "f.png").write_bytes(png(b"Title\x00hi"))
	window = _window(window_binary, "--struct", "png_file",
	                 "--open", "chunks:1", "--open", "body",
	                 "--set-bytes", "keyword=" + b"Author".hex(),
	                 "--set-bytes", "text=" + b"hello world".hex(),
	                 "--out", str(tmp_path / "g.png"),
	                 str(ROOT / "example" / "png" / "png.situ"),
	                 str(tmp_path / "f.png"))
	assert window.returncode == 0, window.stderr
	assert (tmp_path / "g.png").read_bytes() == png(b"Author\x00hello world")

	(tmp_path / "m.bin").write_bytes(b"\x30\x09\x00\x03abcdata")
	window = _window(window_binary, "--struct", "packet", "--open", "body",
	                 "--set-bytes", "topic=" + b"abcdef".hex(),
	                 "--out", str(tmp_path / "n.bin"),
	                 str(ROOT / "example" / "mqtt" / "mqtt.situ"),
	                 str(tmp_path / "m.bin"))
	assert window.returncode == 0, window.stderr
	assert (tmp_path / "n.bin").read_bytes() == b"\x30\x0c\x00\x06abcdefdata"

	# Past 127 bytes the packet's length takes a second one and this window
	# starts a byte on, where the next write has to find it (26.1529).
	window = _window(window_binary, "--struct", "packet", "--open", "body",
	                 "--set-bytes", "payload=" + (b"x" * 200).hex(),
	                 "--set-bytes", "topic=" + b"t".hex(),
	                 "--out", str(tmp_path / "o.bin"),
	                 str(ROOT / "example" / "mqtt" / "mqtt.situ"),
	                 str(tmp_path / "m.bin"))
	assert window.returncode == 0, window.stderr
	assert (tmp_path / "o.bin").read_bytes() \
		== b"\x30\xcb\x01\x00\x01t" + b"x" * 200


def _flat_png(tmp_path: Path) -> Path:
	held = tmp_path / "png.situ"
	held.write_text(FLAT_PNG, encoding="ascii")
	return held


@pytest.mark.parametrize("first", [
	# The window over the chunk AFTER the one grown: it moves by as much.
	"chunks:2",
	# A second window over the very chunk grown: its frame grows with it.
	"chunks:1",
])
def test_a_window_follows_a_resize_made_in_another(window_binary: Path,
		tmp_path: Path, first: str) -> None:
	"""Two windows over a PNG's chunks, as a person leaves them open: text
	grown in one moves the bytes the other stands on. That window was
	refused until reopened (26.1145); it now moves its frame by the write
	and its own write lands in its own chunk (26.1146)."""
	import struct
	import zlib

	def chunk(kind: bytes, data: bytes) -> bytes:
		return struct.pack(">I", len(data)) + kind + data \
			+ struct.pack(">I", zlib.crc32(kind + data))

	def png(*texts: bytes) -> bytes:
		return bytes.fromhex("89504e470d0a1a0a") + chunk(b"IHDR", bytes(13)) \
			+ b"".join(chunk(b"tEXt", text) for text in texts) \
			+ chunk(b"IEND", b"")

	(tmp_path / "f.png").write_bytes(png(b"A\x00one", b"B\x00two"))
	window = _window(window_binary, "--struct", "png_file",
	                 "--open", first, "--open", "/chunks:1",
	                 "--set-bytes", "@2:data=" + b"A\x00eleven".hex(),
	                 "--set-bytes", "@1:data=" + b"Z\x00twelve".hex(),
	                 "--out", str(tmp_path / "g.png"),
	                 str(_flat_png(tmp_path)),
	                 str(tmp_path / "f.png"))
	assert window.returncode == 0, window.stderr
	want = (png(b"A\x00eleven", b"Z\x00twelve") if first == "chunks:2"
	        else png(b"Z\x00twelve", b"B\x00two"))
	assert (tmp_path / "g.png").read_bytes() == want


def _png_chunk(kind: bytes, data: bytes, crc: int | None = None) -> bytes:
	import struct
	import zlib
	return struct.pack(">I", len(data)) + kind + data + struct.pack(
		">I", zlib.crc32(kind + data) if crc is None else crc)


def _png_of(*middle: bytes) -> bytes:
	return bytes.fromhex("89504e470d0a1a0a") \
		+ _png_chunk(b"IHDR", bytes(13)) + b"".join(middle) \
		+ _png_chunk(b"IEND", b"")


def test_the_window_inserts_and_removes_an_element(window_binary: Path,
		tmp_path: Path) -> None:
	"""Edit > Insert Element writes what `--insert` writes, its CRC computed
	(26.1147); a window open on the chunk after the insert follows it, so
	its write lands in its own chunk, now one further on."""
	(tmp_path / "f.png").write_bytes(_png_of(_png_chunk(b"tEXt", b"A\x00a")))
	window = _window(window_binary, "--struct", "png_file",
	                 "--open", "chunks:1",
	                 "--insert", "@0:chunks:1="
	                 + _png_chunk(b"tEXt", b"N\x00new", crc=0).hex(),
	                 "--set-bytes", "@1:data=" + b"A\x00again".hex(),
	                 "--out", str(tmp_path / "g.png"),
	                 str(_flat_png(tmp_path)),
	                 str(tmp_path / "f.png"))
	assert window.returncode == 0, window.stderr
	assert (tmp_path / "g.png").read_bytes() == _png_of(
		_png_chunk(b"tEXt", b"N\x00new"), _png_chunk(b"tEXt", b"A\x00again"))

	window = _window(window_binary, "--struct", "png_file",
	                 "--open", "chunks:2", "--remove", "@0:chunks:1",
	                 "--set-bytes", "@1:data=" + b"B\x00b".hex(),
	                 "--out", str(tmp_path / "h.png"),
	                 str(_flat_png(tmp_path)),
	                 str(tmp_path / "g.png"))
	assert window.returncode == 0, window.stderr
	assert (tmp_path / "h.png").read_bytes() \
		== _png_of(_png_chunk(b"tEXt", b"B\x00b"))


def test_a_window_on_a_removed_element_refuses(window_binary: Path,
		tmp_path: Path) -> None:
	"""The chunk a window stood on is gone: nothing it could write to is
	its own, so it refuses until reopened rather than writing into the
	chunk that moved up into its place (26.1146, 26.1147)."""
	(tmp_path / "f.png").write_bytes(_png_of(_png_chunk(b"tEXt", b"A\x00a"),
	                                         _png_chunk(b"tEXt", b"B\x00b")))
	window = _window(window_binary, "--struct", "png_file",
	                 "--open", "chunks:1", "--remove", "@0:chunks:1",
	                 "--set-bytes", "@1:data=" + b"C\x00c".hex(),
	                 str(_flat_png(tmp_path)),
	                 str(tmp_path / "f.png"))
	assert window.returncode != 0
	assert "reopen it" in window.stderr


def test_the_window_has_an_icon_with_no_theme(window_binary: Path,
		tmp_path: Path) -> None:
	"""The window icon falls back to the SVG the package installs, compiled
	in (gui.qrc): under -platform offscreen, or run from the tree, the
	theme holds no `se.vibes.situ-edit-gui`, and the window had none
	(qt-desktop-integration skill, claude-guidelines inbox 20261124T2111Z)."""
	environment = {"PATH": os.environ.get("PATH", ""), "HOME": str(tmp_path),
	               "QT_QPA_PLATFORM": "offscreen", "LANG": "C.UTF-8"}
	done = subprocess.run([str(window_binary), "--window-icon"],
	                      capture_output=True, text=True, timeout=60,
	                      env=environment)
	assert done.stdout.strip() == "present", done.stderr


def test_the_window_grabs_itself(window_binary: Path, tmp_path: Path) -> None:
	"""`--grab FILE` is how `make screenshots` makes the README's picture:
	the window opened on a message, drawn headless and saved as a PNG of
	the size the README shows. A grab that wrote nothing, or an empty
	window, would put a broken image in the README."""
	schema  = tmp_path / "label.situ"
	message = tmp_path / "label.bin"
	picture = tmp_path / "window.png"
	schema.write_text(SCHEMA)
	message.write_bytes(MESSAGE)
	done = subprocess.run(
		[str(window_binary), "--grab", str(picture), str(schema),
		 str(message)],
		capture_output=True, text=True, timeout=120, cwd=ROOT,
		env=dict(os.environ, QT_QPA_PLATFORM=screenshot.offscreen(tmp_path),
		         SITU_BIN=str(ROOT / "bin")))
	assert done.returncode == 0, done.stderr
	png = picture.read_bytes()
	assert png[:8] == b"\x89PNG\r\n\x1a\n"
	width, height = int.from_bytes(png[16:20], "big"), int.from_bytes(png[20:24], "big")
	assert (width, height) == (960, 720)
	# A window with its table drawn is far from one flat colour.
	assert len(png) > 8000, len(png)


def _grey(png: bytes) -> list[list[int]]:
	"""An 8-bit RGB or RGBA picture as rows of brightness, 0 to 255."""
	width, height = int.from_bytes(png[16:20], "big"), int.from_bytes(png[20:24], "big")
	assert png[24] == 8 and png[25] in (2, 6) and png[28] == 0, png[24:29]
	step = {2: 3, 6: 4}[png[25]]
	at, packed = 8, b""
	while at < len(png):
		size = int.from_bytes(png[at:at + 4], "big")
		if png[at + 4:at + 8] == b"IDAT":
			packed += png[at + 8:at + 8 + size]
		at += size + 12
	raw, above, rows = zlib.decompress(packed), bytearray(width * step), []
	for y in range(height):
		start = y * (width * step + 1)
		kind, line = raw[start], bytearray(raw[start + 1:start + 1 + width * step])
		for x in range(len(line)):
			left, up = line[x - step] if x >= step else 0, above[x]
			corner   = above[x - step] if x >= step else 0
			guess    = left + up - corner
			near     = min((left, up, corner), key=lambda one: abs(guess - one))
			line[x]  = (line[x] + (0, left, up, (left + up) // 2, near)[kind]) & 255
		rows.append([sum(line[x:x + 3]) // 3 for x in range(0, len(line), step)])
		above = line
	return rows


def test_the_window_is_as_compact_as_the_desktops_own(window_binary: Path,
		tmp_path: Path) -> None:
	"""A row is its text and little more. Qt's is 30 pixels for a line of 15,
	so 14 fields filled a window that holds 25 (holder, 2026-12-17). Measured
	from the picture, between one offset's digits and the next's."""
	schema, message = tmp_path / "rows.situ", tmp_path / "rows.bin"
	picture = tmp_path / "rows.png"
	schema.write_text("target buffer;\nendian big;\nstruct rows {\n"
	                  + "".join(f"\tu8 f{n};\n" for n in range(10)) + "}\n")
	message.write_bytes(bytes(10))
	done = subprocess.run(
		[str(window_binary), "--grab", str(picture), str(schema), str(message)],
		capture_output=True, text=True, timeout=120, cwd=ROOT,
		env=dict(os.environ, QT_QPA_PLATFORM="offscreen", SITU_THEME="dark",
		         SITU_BIN=str(ROOT / "bin"), XDG_CONFIG_HOME=str(tmp_path)))
	assert done.returncode == 0, done.stderr
	# One digit to a row in the first column, light on dark. In TDE's
	# eight-point font, which the window takes from the desktop, a `1` or a
	# `7` has dark lines inside it, so a top within the least pitch the test
	# allows is the same row's.
	lit  = [max(row[4:24]) > 150 for row in _grey(picture.read_bytes())]
	tops: list[int] = []
	for y in range(1, len(lit)):
		if lit[y] and not lit[y - 1] and (not tops or y - tops[-1] >= 12):
			tops.append(y)
	gaps = [after - before for before, after in zip(tops, tops[1:])]
	pitch = max(set(gaps), key=gaps.count)
	assert gaps.count(pitch) >= 8, gaps
	assert 12 <= pitch <= 24, pitch


@pytest.mark.skipif(not QTTY, reason="the qtty submodule is not checked out")
def test_a_long_value_leaves_the_last_columns_in_sight(window_binary: Path,
		tmp_path: Path) -> None:
	"""What a write costs stands beside the value, and a payload's digits
	pushed it off the window."""
	schema, message = tmp_path / "long.situ", tmp_path / "long.bin"
	schema.write_text("target buffer;\nendian big;\n"
	                  "struct long { u16 size; u8 data[size]; }\n")
	message.write_bytes(b"\x00\xc8" + bytes(200))
	done = subprocess.run(
		[str(window_binary), "--tui", "--snapshot", "100x24", str(schema),
		 str(message)], capture_output=True, text=True, timeout=120, cwd=ROOT,
		env=dict(os.environ, SITU_BIN=str(ROOT / "bin")))
	assert done.returncode == 0, done.stderr
	heads = next(line for line in done.stdout.splitlines() if "Offset" in line)
	assert "Write" in heads and "Note" in heads, heads

