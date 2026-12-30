"""`[version = p]` over a `parameter`: a parent says which version its records
are of (section 19.4, 26.1793).

The oracle is the plain struct of the members a version has, as in
`test_a_message_older_than_a_run`, held in the same place of the same parent.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

import fourway						# noqa: E402
from situc.diagnostics import SituError			# noqa: E402
from situc.layout import solve				# noqa: E402
from situc.pack import pack				# noqa: E402
from situc.parser import parse_text			# noqa: E402
from situc.resolve import resolve			# noqa: E402
from test_a_message_older_than_a_run import (LAST, PREAMBLE, SHAPES,	# noqa: E402
                                             _framed_otherwise, _messages,
                                             _parts, _sections, _slug,
                                             _tagged, drive)
from test_walker_c import COMPILER, c_verdict, python_verdict	# noqa: E402
from walker.image import load				# noqa: E402

#: Those whose member has an end of its own, and one of scalars
#: alone and one behind a variant.
HANDED = {
	**{shape: text for shape, text in SHAPES.items()
	   if "remaining" not in text and "| end" not in text},
	"scalars": "u8 n; 2: u16 x [max = 700]; 3: i24 y; 3: col z",
	"arm":     "u8 n; variant v switch (n) { case 1: u16 a; "
	           "case 2: u8 b[2]; default: u8 c; }; 2: u8 z",
}
HANDED["by version"] = "u8 n; " + HANDED["by version"]
GROUPS = 7

#: The fixture that builds the C walker.
__all__ = ["drive"]


def _declared(shape: str) -> str:
	members = [(since, decl.replace("[ver]", "[rev]"))
	           for since, decl in _parts(HANDED[shape])] if shape != "arm" else \
		[(1, "u8 n"), (1, HANDED[shape].split("; ", 1)[1].rsplit("; ", 1)[0]),
		 (2, "u8 z")]
	slug = _slug(shape)
	# A length read from an argument asks more of it than a version does.
	rev  = "parameter u8 rev [stream];" if any(
		"[rev]" in decl for _, decl in members) else "parameter u8 rev;"
	text = (f"struct i_{slug} [version = rev] {{ {rev} "
	        + " ".join(_tagged(since, decl) if since > 1 or decl[-1] != "}"
	                   else decl for since, decl in members) + " }\n"
	        + _held(f"s_{slug}", f"i_{slug}(rev = ver)"))
	for version in range(1, LAST + 1):
		text += (f"struct i{version}_{slug} {{ {rev} "
		         + " ".join(decl if decl[-1] == "}" else f"{decl};"
		                    for since, decl in members
		                    if since <= version) + " }\n"
		         + _held(f"p{version}_{slug}", f"i{version}_{slug}(rev = ver)"))
	return text


def _held(name: str, inner: str) -> str:
	return (f"struct {name} {{ u8 ver; {inner} one; u8 after; }}\n"
	        f"struct {name}_of {{ u8 ver; {inner} some[2]; u8 after; }}\n")


def _groups() -> list[list[str]]:
	return [list(HANDED)[at::GROUPS] for at in range(GROUPS)]


@pytest.mark.skipif(not fourway.COMPLETE or COMPILER is None,
                    reason="needs a C, a C++ and a Rust compiler")
@pytest.mark.parametrize("group", range(GROUPS))
def test_a_record_is_the_plain_struct_of_the_version_it_is_handed(
		group: int, tmp_path: Path, drive: Path) -> None:
	text   = PREAMBLE + "".join(map(_declared, _groups()[group]))
	schema = tmp_path / "unit.situ"
	schema.write_text(text, encoding="ascii")
	command = fourway.build(tmp_path, schema)
	parsed  = parse_text(text)
	raw     = pack(parsed, resolve(parsed, solve(parsed)), metadata=True)[0]
	image   = load(raw)
	at      = {image.struct_name(index): index
	           for index in range(len(image.structs))}
	(tmp_path / "img").write_bytes(raw)

	wrong: list[str] = []
	accepted: set[tuple[str, bool]] = set()
	for message in _messages():
		said = {name: _sections(fourway.answers(argv, message, tmp_path))
		        for name, argv in command.items()}
		version = min(max(message[0] if message else 0, 1), LAST)
		for shape in _groups()[group]:
			for end in ("", "_of"):
				struct = f"s_{_slug(shape)}{end}"
				own    = said["python"][struct]
				plain  = dict(
					said["python"][f"p{version}_{_slug(shape)}{end}"])
				if "some[1]" not in own:
					# Asked of records of one size, which only the plain
					# struct's are (26.1853).
					plain.pop("some[1]", None)
				for name in ("c", "cpp", "rust"):
					if said[name][struct] != own:
						wrong.append(f"{struct} {message.hex()} {name}:"
						             f" {said[name][struct]}, python: {own}")
				fine = own.get("validate") == "validate 0"
				if fine != (plain.get("validate") == "validate 0") \
						or fine and {**own, "required()": ""} \
						!= {**plain, "required()": ""}:
					wrong.append(f"{struct} {message.hex()}: {own},"
					             f" plain {plain}")
				wrong += [f"{struct} {message.hex()}: {one}"
				          for one in _framed_otherwise(own, plain)]
				if fine:
					accepted.add((shape, version > 1))
				for walker, verdict in (
						("walker", python_verdict(raw, message, at[struct])),
						("C walker", c_verdict(tmp_path, raw, message,
						                       at[struct], drive=drive))):
					if (verdict == "0") != fine:
						wrong.append(f"{struct} {message.hex()} {walker}:"
						             f" {verdict}, python: {own}")
	assert not wrong, "\n".join(wrong[:20])
	assert accepted >= {(shape, new) for shape in _groups()[group]
	                    for new in (False, True)}


RECORD = """target buffer;
endian big;
struct disk { u8 number; u16 state; }
struct drive [version = rev] {
	parameter u8 rev;
	u8   n;
	u16  a [since = 2];
	disk d[n] [since = 2];
	u8   note[] until ";" [since = 3];
}
struct head { u8 ver; }
struct status { head h; drive(rev = h.ver) one; u8 after; }
"""

#: A message, and what each member of its record answers: VERSION, or a value.
READ = (
	("010109", "- - - 9"),
	("0201000704000509", "7 1:5 - 9"),
	("03010007040005413b09", "7 1:5 1 9"),
	("0300ffff3b09", "65535 0 0 9"),
)

C_DRIVER = """#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "unit.h"
int main(int argc, char **argv)
{
	uint32_t n = (uint32_t)strlen(argv[1]) / 2u, count = 0u, len = 0u;
	uint8_t *held = malloc(n);
	situ_msg_t msg;
	situ_view_t view;
	situ_drive_view_t one;
	uint16_t a = 0u;
	const uint8_t *note = NULL;
	(void)argc;
	for (uint32_t i = 0u; i < n; i++) {
		unsigned byte = 0u;
		if (sscanf(argv[1] + 2u * i, "%2x", &byte) != 1) {
			return 2;
		}
		held[i] = (uint8_t)byte;
	}
	situ_msg_init(&msg, held, n);
	if (situ_status_view(&msg, 0u, n, &view) != SITU_OK
	    || situ_status_validate(view) != SITU_OK
	    || situ_status_one_view(view, &one) != SITU_OK) {
		return 1;
	}
	if (situ_drive_a_get(one, &a) == SITU_ERR_VERSION) {
		printf("-");
	} else {
		printf("%u", a);
	}
	if (situ_drive_d_count(one, &count) == SITU_ERR_VERSION) {
		situ_view_t none;
		printf(situ_drive_d_at(one, 0u, &none) == SITU_ERR_VERSION
		       ? " -" : " ?");
	} else {
		printf(" %u", count);
		for (uint32_t i = 0u; i < count; i++) {
			situ_view_t disk;
			if (situ_drive_d_at(one, i, &disk) != SITU_OK) {
				return 1;
			}
			printf(":%u", situ_disk_state_get(disk));
		}
	}
	if (situ_drive_note_ptr(one, &note, &len) == SITU_ERR_VERSION) {
		printf(" -");
	} else {
		printf(" %u", len);
	}
	printf(" %u\\n", situ_status_after_get(view));
	free(held);
	return 0;
}
"""

PYTHON_DRIVER = """import sys, unit
held = bytearray.fromhex(sys.argv[1])
view = unit.status.at(unit.Message(held), 0, len(held))
view.validate()
def said(ask):
	try:
		return ask()
	except unit.VersionError:
		return "-"
one = view.one
print(said(lambda: one.a), said(lambda: ":".join([str(one.d_count),
      *(str(one.d(i).state) for i in range(one.d_count))])),
      said(lambda: len(one.note)), view.after)
"""


def _built(tmp_path: Path, target: str) -> None:
	(tmp_path / "unit.situ").write_text(RECORD, encoding="ascii")
	subprocess.run([sys.executable, str(ROOT / "bin" / "situc"), "build",
	                str(tmp_path / "unit.situ"), "--target", target,
	                "--out", str(tmp_path)], check=True, capture_output=True,
	               timeout=300)


def test_python_reads_each_member_or_says_it_is_not_there(
		tmp_path: Path) -> None:
	_built(tmp_path, "python")
	for message, wanted in READ:
		done = subprocess.run([sys.executable, "-c", PYTHON_DRIVER, message],
		                      cwd=tmp_path, capture_output=True, text=True,
		                      timeout=60, env={**os.environ, "PYTHONPATH":
		                      str(ROOT / "runtime" / "python")})
		assert done.stdout.strip() == wanted, (message, done.stderr)


@pytest.mark.skipif(COMPILER is None, reason="no C compiler")
def test_c_reads_each_member_or_says_it_is_not_there(tmp_path: Path) -> None:
	"""Over an allocation of each message's own size, under ASan."""
	_built(tmp_path, "c")
	(tmp_path / "drive.c").write_text(C_DRIVER, encoding="ascii")
	runtime = ROOT / "runtime" / "c"
	built = subprocess.run(
		[COMPILER or "cc", "-std=c11", "-Wall", "-Wextra", "-Werror",
		 "-fsanitize=address,undefined", f"-I{runtime}", f"-I{tmp_path}",
		 "drive.c", "unit.c", str(runtime / "situ.c"), "-o", "drive"],
		cwd=tmp_path, capture_output=True, text=True, timeout=300)
	assert built.returncode == 0, built.stderr
	for message, wanted in READ:
		done = subprocess.run([str(tmp_path / "drive"), message],
		                      capture_output=True, text=True, timeout=60)
		assert done.stdout.strip() == wanted, (message, done.stderr)


#: What a version by argument does not carry, and what the refusal says.
REFUSED = {
	"struct s [version = rev] { parameter i8 rev; u8 n; u8 d [since = 2]; }":
		"is signed",
	"struct s [version = rev] { parameter u8 rev; u8 n; "
	"reserved u8[n] [since = 2]; }":
		"a reserved run the message measures",
	"struct s [version = rev] { parameter u8 rev; u8 d [since = 2]; }":
		"has no member that every version has",
	"struct s [version = rev] { parameter u8 rev; u8 n; "
	"u8 d [since = 2]; u8 e; }":
		"`e` arrives in version 1, after a member that arrives in 2",
	"struct s [version = rev] { parameter u8 rev[2]; u8 d [since = 2]; }":
		"is not a single scalar",
}


@pytest.mark.parametrize("text", REFUSED)
def test_what_a_version_by_argument_does_not_carry_is_refused(
		text: str) -> None:
	with pytest.raises(SituError) as raised:
		parsed = parse_text(f"target buffer;\nendian big;\n{text}\n")
		resolve(parsed, solve(parsed))
	assert REFUSED[text] in raised.value.diagnostic.message


def test_the_dissector_and_picolisp_read_the_version_handed_down(
		tmp_path: Path) -> None:
	"""Neither goes through the lowered schema: both ask the version in
	their own words. Tshark, which says nothing of a message every reader
	takes, and PicoLisp against the generated Python."""
	from test_a_dissector_holds_a_value_to_its_check import shown_by_tshark
	from test_the_picolisp_reader_agrees_with_python import _reads_as_python

	messages = [bytes.fromhex(message) for message, _ in READ]
	schema   = tmp_path / "unit.situ"
	schema.write_text(RECORD, encoding="ascii")
	schema.with_suffix(".vectors").write_text("".join(
		f"status v{index} {' '.join(f'{byte:02X}' for byte in one)}\n"
		for index, one in enumerate(messages)), encoding="ascii")
	if shutil.which("pil"):
		text = _reads_as_python(schema, tmp_path)
		assert "(de situ_drive_d:at " in text \
			and "(de situ_status_validate " in text
	if shutil.which("tshark"):
		# Version 1 with version 2's bytes behind it, and version 2 cut.
		said, _ = shown_by_tshark(tmp_path, RECORD, [
			("status", one.hex(), None) for one in (
				*messages, bytes.fromhex("020100070400"))])
		assert [bool(one) for one in said] == [False] * len(READ) + [True]
