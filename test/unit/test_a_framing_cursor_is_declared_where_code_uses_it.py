"""`required` declares its cursor where its code uses it, not where a name or
a comment holds the letters.

C++ looked for `pos` anywhere in the lines it had written, found it in the
name of `post_offsets`, and declared one nothing used: a warning, and an
error in a consumer's `-Werror` build (26.1894).
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

import fourway						# noqa: E402
from situc.codegen import uses_local			# noqa: E402

SCHEMA = """target buffer;
endian big;
bit_order msb_first;
struct entry { u16 pos; }
struct post_offsets { u16 pos; u8 offset[pos]; }
struct composed { u8 pos; entry pose[pos]; }
struct walked { u8 n; post_offsets posts[n]; u8 rest; }
"""


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs all the compilers")
def test_no_compiler_warns_of_it(tmp_path: Path) -> None:
	schema = tmp_path / "unit.situ"
	schema.write_text(SCHEMA, encoding="ascii")
	fourway.build(tmp_path, schema)		# Rust refuses every warning itself
	root  = Path(__file__).resolve().parents[2]
	paths = [f"-I{root / 'runtime' / one}" for one in ("c", "cpp")]
	for language, standard, name in (("c++", "c++17", "unit.hpp"),
	                                 ("c", "c11", "unit.h")):
		done = subprocess.run(
			["g++" if language == "c++" else "gcc", f"-std={standard}",
			 "-Wall", "-Wextra", "-Werror", "-fsyntax-only", *paths,
			 "-x", language, "-"],
			input=f'#include "{tmp_path / name}"\nint main(void) {{ return 0; }}\n',
			capture_output=True, text=True)
		assert done.returncode == 0, done.stderr[:2000]


def test_a_word_in_code_and_nothing_else() -> None:
	assert uses_local(["\tif (have < pos) {"], "pos")
	assert uses_local(["\tpos = at;"], "pos")
	for line in ("\t/* pos: read later */", "\t * pos, it says", "\t// pos",
	             "\t# pos", "\tat = post_offsets_len;", "\tat = self.pos;",
	             "\tat = pos();"):
		assert not uses_local([line], "pos"), line
