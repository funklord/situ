"""An extent guards every byte its lengths read, not only the whole fixed
ones (26.1220).

A walk hands an element's extent whatever is left of the frame, one byte
included, and the extent guards the fixed prefix before reading the
lengths out of it. WebSocket's `frame` has one whole fixed byte -- `fin`,
the reserved bits, `opcode` -- and its key's length reads `masked`, a bit
of the next byte, which the prefix did not count: `check` over a stream
whose last frame was one byte read a byte past the buffer. ASan found it
when the stream joined C's flat set and the one-pass agreement test asked
its slow check (26.1219).

Held here with an exactly sized buffer, so the byte past the end is ASan's
to catch rather than slack behind it.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from situc.cli import read_source			# noqa: E402
from situc.codegen.c import emit			# noqa: E402
from situc.layout import solve				# noqa: E402
from situc.parser import parse				# noqa: E402
from situc.resolve import resolve			# noqa: E402
from test_validation_walks_once import HOST_CC, SANITIZE	# noqa: E402

DRIVER = """#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "websocket.h"

int main(void)
{
	/* An unmasked empty text frame, then one byte of the next. */
	static const uint8_t bytes[] = {0x81, 0x00, 0x81};
	uint8_t *data = malloc(sizeof bytes);
	situ_msg_t msg;
	situ_view_t view;
	uint32_t which;

	if (data == NULL) {
		return 2;
	}
	memcpy(data, bytes, sizeof bytes);
	situ_msg_init(&msg, data, sizeof bytes);
	if (situ_view_at(&msg, 0, sizeof bytes, &view) != SITU_OK) {
		return 3;
	}
	printf("%d\\n", (int)situ_stream_check(view, &which));
	free(data);
	return 0;
}
"""


@pytest.mark.skipif(HOST_CC is None or not SANITIZE,
                    reason="no host C compiler with ASan")
def test_a_one_byte_frame_is_not_read_past(tmp_path: Path) -> None:
	parsed = parse(read_source(ROOT / "example" / "websocket"
	                           / "websocket.situ"))
	built = emit.generate(parsed, resolve(parsed, solve(parsed)), "websocket",
	                      one_pass=False)
	(tmp_path / "websocket.h").write_text(built.header)
	(tmp_path / "websocket.c").write_text(built.source)
	(tmp_path / "driver.c").write_text(DRIVER)
	assert HOST_CC is not None
	made = subprocess.run([HOST_CC, "-std=c11", "-O1", "-Wall", "-Wextra",
	                       "-Werror", "-Wno-unused-function", *SANITIZE,
	                       f"-I{ROOT / 'runtime' / 'c'}", "-I.",
	                       "driver.c", "websocket.c",
	                       str(ROOT / "runtime" / "c" / "situ.c"),
	                       "-o", "driver"],
	                      cwd=tmp_path, capture_output=True, text=True)
	assert made.returncode == 0, made.stderr[-3000:]
	ran = subprocess.run(["./driver"], cwd=tmp_path, capture_output=True,
	                     text=True, timeout=60)
	assert ran.returncode == 0, ran.stderr[-2000:]
	assert ran.stdout.strip() != "0", "a cut frame accepted"
