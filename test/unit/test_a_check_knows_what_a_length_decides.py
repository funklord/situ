"""Two fixtures that were no message, so a check failed on right code
(26.2131).

`switch (remaining)` with `default: error` takes some lengths and refuses the
others, and a fixture has room to spare: the first `left` of a run was asked
for over all of it. And a field that sizes a run ahead of it was set to two
where the same field sizes what its own struct holds, which the offsets added
up as if it still held zeros.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from test_checks import build as build_in_c
from test_every_schema_runs_its_checks import test_the_checks_build_and_pass \
	as build_and_pass

HEAD = "target buffer;\nendian big;\n"
SCHEMA = """
enum kind : u8 { one = 1, two = 2 }
struct none { }
struct left {
	u8 a;
	variant tail switch (remaining) {
		case 0: none no; case 2: u16 two; default: error;
	}
}
struct both { left one; left two; u8 b; }
struct run { both all[2]; u8 rest[remaining]; }
struct later [version = v] { u8 v; kind k; left late[2] [since = 2]; }

struct sized { u8 v; u8 n; u16 words[n * 2]; }
struct twice { sized one; u8 b; u8 more[one.n]; u16 after; }
"""


@pytest.mark.parametrize("target", ["cpp", "python"])
def test_the_checks_pass(target: str, tmp_path: Path) -> None:
	schema = tmp_path / "lengths.situ"
	schema.write_text(HEAD + SCHEMA, encoding="ascii")
	out = tmp_path / target
	out.mkdir()
	build_and_pass(schema, target, out)


def test_the_checks_pass_in_c(tmp_path: Path) -> None:
	ran = build_in_c(tmp_path, SCHEMA, HEAD)
	assert ran.returncode == 0, ran.stdout[-2000:]
