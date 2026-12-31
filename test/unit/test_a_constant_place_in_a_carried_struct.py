"""`at` a constant counts from the message, and in a struct carried away from
its start that reads another struct's byte: said, not left silent (26.1599).

IPv4's byte 1 read a second time as RFC 791's precedence, `tos at 1`, reads
the link header's byte once IPv4 is behind Ethernet: 1 where it is 5.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

HEAD = "target buffer;\nendian big;\nbit_order msb_first;\n"
TOS  = "struct tos { u3 precedence; u5 rest; }\n"
IP   = "struct ip { u8 vihl; u6 dscp; u2 ecn; tos old at 1; u16 total; }\n"


def said(tmp_path: Path, text: str) -> str:
	schema = tmp_path / "unit.situ"
	schema.write_text(HEAD + TOS + IP + text)
	done = subprocess.run([sys.executable, str(ROOT / "bin/situc"), "map",
	                       str(schema)], capture_output=True, text=True)
	assert done.returncode == 0, done.stderr
	return done.stderr


def test_carried_behind_a_header_it_is_said(tmp_path: Path) -> None:
	text = said(tmp_path, "struct link { u8 dst[6]; u8 src[6]; u16 kind;"
	                      " ip body; }\n")
	assert "`ip.old` is 1 byte(s) from the start of the message" in text
	assert "`link.body` holds its struct at 14" in text


def test_in_a_run_or_where_the_data_says_it_is_said(tmp_path: Path) -> None:
	text = said(tmp_path, "struct many { u8 n; ip all[n]; }\n"
	                      "struct after { u8 n; u8 pad[n]; ip one; }\n")
	assert "`many.all` holds its struct where the data says" in text
	assert "`after.one` holds its struct where the data says" in text


def test_where_the_message_begins_with_it_nothing_is(tmp_path: Path) -> None:
	assert "start of the message" not in said(
		tmp_path, "struct first { ip head; u8 rest[remaining]; }\n")
	assert "start of the message" not in said(tmp_path, "")


def test_of_a_struct_of_no_bytes_nothing_is(tmp_path: Path) -> None:
	"""Which is how `import-ksy` writes a value it computes (26.1944)."""
	assert "warning" not in said(tmp_path, """
struct sum { parameter u8 of [stream]; let u8 value = of + 1; }
struct inner { u8 n; sum(of = n) total at 0; }
struct outer { u8 lead; inner held; }
""")
