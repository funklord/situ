"""A check's fixture is zeros, and `00 01` is not in them (26.2117).

Whether a run to a delimiter ends in a zeroed buffer was asked of the
delimiter's first byte alone. H.264's start code, `00 00 01`, begins with
zeros and is in none of them, so the check asked a correct reader for a
unit that was not there, and `make test-c` failed on a right schema.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from test_every_schema_runs_its_checks import test_the_checks_build_and_pass \
	as build_and_pass

SCHEMA = r"""
target buffer;
endian big;
bit_order msb_first;
struct unit { u8 start[] until "\x00\x01" max 64; u8 kind;
              u8 body[] before "\x00\x01" | end; }
struct stream [fills_frame] { u8 n; unit units[remaining]; }
struct line { u8 n; u8 name[] until "\x00\x01"; u16 after; }
struct lines { u8 n; line one; u8 m; u8 x[n]; u16 z; }
struct pair { u8 n; line two[2]; u16 z; }
struct some { u8 n; line many[n]; u16 z; u8 rest[remaining]; }
struct wide { u8 n; u8 name[] until "\x00\x00"; u16 after; u8 rest[remaining]; }
struct ended { u8 name[] until "\x00\x00"; u16 after; }
struct wides { u8 n; ended one; u16 z; u8 rest[remaining]; }
"""


@pytest.mark.parametrize("target", ["cpp", "python"])
def test_a_start_code_of_zeros_and_a_one_is_not_in_zeros(target: str,
		tmp_path: Path) -> None:
	schema = tmp_path / "ends.situ"
	schema.write_text(SCHEMA, encoding="ascii")
	out = tmp_path / target
	out.mkdir()
	build_and_pass(schema, target, out)
