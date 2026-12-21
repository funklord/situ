"""An arm handed out holds every byte its struct's fixed getters read
(26.1595).

`traverse.size_floor` is what each accessor holds a sub-view to, and it was
nothing for a struct with a `parameter` anywhere below it. So a variant that
states its size handed out an arm of fewer bytes than the arm's own fixed
members, and a C getter, which trusts them to be there, read past the message.
MQTT's PUBLISH of no length is one: two bytes, `30 00`. `validate` refused it
all along; an accessor asked first is to be safe too.
"""

from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "test" / "unit"))

import pytest						# noqa: E402

import fourway						# noqa: E402

SCHEMA = """target buffer;
endian big;
struct part  { parameter u8 k [stream]; u16 m; }
struct fixed { part(k = 1) a; part(k = 1) b; u8 last; }
struct open  { parameter u8 k [stream]; u16 head; u8 body[k]; u8 last; }
struct one   { u8 n; variant v[n] switch (n) {
	case 4: fixed whole; case 5: fixed all; default: opaque; } }
struct two   { u8 n; variant v[n] switch (n) {
	case 2: open(k = 0) short; case 3: open(k = 0) least; default: opaque; } }
"""

#: struct, message, a line all four print: `fixed` is five bytes and `open`
#: with `k = 0` three, whole ones both, and a byte less is neither. The driver
#: asks no arm that takes an argument, so those are held by their verdict.
CASES = [
	("one", b"\x04abcd",  "v_whole ok=0"),
	("one", b"\x05abcde", "v_all ok=1 extent=5"),
	("two", b"\x02ab",    "validate 1"),
	("two", b"\x03abc",   "validate 0"),
]


def test_four_languages_hold_an_arm_to_its_fixed_members(
		tmp_path: Path) -> None:
	if not all(map(shutil.which, ("cc", "c++", "rustc"))):
		pytest.skip("needs a C, a C++ and a Rust compiler")
	schema = tmp_path / "arms.situ"
	schema.write_text(SCHEMA)
	for language, command in fourway.build(tmp_path, schema).items():
		for struct, message, arm in CASES:
			part = fourway.answers(command, message, tmp_path) \
				.split(f"-- {struct}\n")[1].split("\n-- ")[0]
			assert any(line.startswith(arm) for line in part.splitlines()), \
				(language, struct, message.hex(), part[:300])


PUBLISH = """#include "%s.h"
#include <stdlib.h>
int main(void)
{
	uint8_t *sent = malloc(2);
	situ_msg_t msg;
	situ_view_t packet;
	situ_publish_body_view_t body;
	int left = 0;

	if (sent == NULL) return 9;
	sent[0] = 0x30; sent[1] = 0;
	situ_msg_init(&msg, sent, 2);
	if (situ_packet_view(&msg, 0, 2, &packet) != SITU_OK) left = 8;
	else if (situ_packet_body_publish_view(packet, &body) == SITU_OK)
		left = 1 + (situ_publish_body_topic_length_get(body) > 0);
	free(sent);
	return left;
}
"""


@pytest.mark.parametrize("example", ("mqtt", "mqtt5"))
def test_a_publish_of_no_length_has_no_body(example: str,
		tmp_path: Path) -> None:
	compiler = shutil.which("gcc") or shutil.which("clang")
	if compiler is None:
		pytest.skip("needs a compiler with AddressSanitizer")
	subprocess.run([sys.executable, str(ROOT / "bin/situc"), "build",
	                "--target", "c", "--out", str(tmp_path),
	                str(ROOT / f"example/{example}/{example}.situ")],
	               check=True, capture_output=True)
	(tmp_path / "ask.c").write_text(PUBLISH % example)
	subprocess.run([compiler, "-std=c11", "-g", "-fsanitize=address",
	                f"-I{ROOT / 'runtime/c'}", f"-I{tmp_path}",
	                str(tmp_path / "ask.c"), str(tmp_path / f"{example}.c"),
	                str(ROOT / "runtime/c/situ.c"), "-o",
	                str(tmp_path / "ask")], check=True)
	done = subprocess.run([str(tmp_path / "ask")], capture_output=True,
	                      text=True, timeout=60)
	assert done.returncode == 0, done.stderr[:600]


def test_a_member_past_the_frame_measures_nothing(tmp_path: Path) -> None:
	"""Behind sixteen fixed bytes a four-byte frame does not have, Python
	measured the member over minus twelve, and the element came out as long
	as the frame: one where the other three count none (26.1596)."""
	if not all(map(shutil.which, ("cc", "c++", "rustc"))):
		pytest.skip("needs a C, a C++ and a Rust compiler")
	schema = tmp_path / "short.situ"
	schema.write_text("target buffer;\nendian big;\n"
	                  "struct tail { u8 rest[remaining]; }\n"
	                  "struct item { u64 head[2]; tail body; }\n"
	                  "struct held { u8 n; item items[remaining]; }\n")
	for language, command in fourway.build(tmp_path, schema).items():
		for size, count in ((4, 0), (15, 0), (16, 1), (20, 1)):
			said = fourway.answers(command, b"\1" * (1 + size), tmp_path)
			part = said.split("-- held\n")[1].split("\n-- ")[0]
			assert f"items count={count}" in part, (language, size, part[:200])
