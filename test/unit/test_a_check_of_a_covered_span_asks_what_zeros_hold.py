"""The generated check of what a tag covers, where no message it could build
is one the schema admits (26.2003).

It asks zeros then, and a length the data decides may be less of them than
the least the map has: `facts[size * 4 - 1]` behind a `size [min = 1]` is
three bytes by the map and none of zeros, and XZ's suites failed in every
language over accessors that were right.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

import test_every_vector_target_builds_and_runs as suites	# noqa: E402
from situc.codegen import instance	# noqa: E402
from situc.layout import solve	# noqa: E402
from situc.parser import parse_text	# noqa: E402
from situc.resolve import resolve	# noqa: E402

SCHEMA = """target buffer;
endian little;
codec crc32 {
	kernel = polynomial(width = 32, poly = 0x04C11DB7, init = 0xFFFFFFFF,
	                    xorout = 0xFFFFFFFF, reflect);
}
impl crc32 derived;
struct facts { u8 kind [min = 3]; u8 rest[remaining]; }
struct header {
	authenticated whole {
		u8 size [min = 1];
		variant held[size * 4 - 1] switch (size) { default: facts said; }
	}
	checksum u8 crc[4] covers(whole) is crc32;
}
"""


def test_only_what_zeros_hold_is_claimed_of_zeros() -> None:
	schema   = parse_text(SCHEMA)
	resolved = resolve(schema, solve(schema))
	header   = resolved.structs["header"]
	assert instance.covered_span(resolved, header, "crc") == (0, 4)
	assert instance.covered_span(resolved, header, "crc",
	                             admitted=False) == (0, 1)


@pytest.mark.parametrize("run", [
	suites.test_the_rust_checks_suite_builds_and_runs,
	suites.test_the_cpp_checks_suite_builds_and_runs,
	suites.test_the_python_checks_suite_runs],
	ids=["rust", "cpp", "python"])
def test_the_suites_pass(run: object, tmp_path: Path) -> None:
	schema = tmp_path / "unit.situ"
	schema.write_text(SCHEMA, encoding="ascii")
	(tmp_path / "out").mkdir()
	assert callable(run)
	run(schema, tmp_path / "out")
	said = "".join(one.read_text() for one in (tmp_path / "out").rglob("*unit_checks*")
	               if one.suffix in (".py", ".rs", ".cpp"))
	assert "covers_what_it_claims" in said
