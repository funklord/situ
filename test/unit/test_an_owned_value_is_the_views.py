"""`--owned` hands back the value the view reads, whatever the type (26.1387).

The owned form has loads of its own, and they knew the integers of a machine
word and packed decimal standing alone. A float was CONVERTED, 1.5 coming
back as 1069547520, and converted again on the way out, so the round trip
its tests ask for was exact and both ends were wrong. An `i24` lost its
sign, packed decimal in an array was left as nibbles, a `u24` array did not
compile, and of a fixed run of structs the first was decoded and the rest
dropped. Held here to values worked out by hand, not to a round trip.
"""
from __future__ import annotations

import shutil
import struct as wire
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

import pytest							# noqa: E402

from situc.codegen.c import generate as generate_c		# noqa: E402
from situc.codegen.c import owned				# noqa: E402
from situc.layout import solve					# noqa: E402
from situc.parser import parse_text				# noqa: E402
from situc.resolve import resolve				# noqa: E402

SCHEMA = """target buffer;
endian little;
endian_marker order : u16 { little = 0x0101, big = 0x0202, }
struct inner { u8 x; i24 y; }
struct vals {
	f32   f;
	f64   d;
	f32   ff[2];
	i24   a;
	i24   aa[2];
	u24   b;
	i40   c;
	bcd4  e;
	bcd4  ee[2];
	inner n[3];
}
struct turned [endian = from(order)] {
	endian_marker order;
	i24 a;
	u24 b[2];
	u16 c[2];
}
struct placed { u8 n; u16 w at n; }
struct holder { u8 a; placed p; }
"""


def _le(value: int, width: int) -> bytes:
	return value.to_bytes(width, "little", signed=value < 0)


VALS = (wire.pack("<fdff", 1.5, -2.25, 0.5, -3.0)
        + _le(-2, 3) + _le(5, 3) + _le(-6, 3) + _le(0x123456, 3)
        + _le(-7, 5) + _le(0x1234, 2) + _le(0x0042, 2) + _le(0x9901, 2)
        + b"".join(bytes([at]) + _le(-at, 3) for at in (1, 2, 3)))

LITTLE = _le(0x0101, 2) + _le(-9, 3) + _le(1, 3) + _le(2, 3) + _le(3, 2) + _le(4, 2)
BIG    = b"".join(one[::-1] for one in (
	_le(0x0202, 2), _le(-9, 3), _le(1, 3), _le(2, 3), _le(3, 2), _le(4, 2)))

MAIN = """#include "unit_owned.h"
#include <stdio.h>
#include <string.h>

static const uint8_t vals[]   = { %s };
static const uint8_t little[] = { %s };
static const uint8_t big[]    = { %s };

static int turned(const uint8_t *sent)
{
	situ_turned_t held;
	uint8_t       back[SITU_TURNED_SIZE_FIXED];

	if (situ_turned_decode(sent, sizeof little, &held) != SITU_OK) {
		return 1;
	}
	printf("%%d %%u %%u %%u %%u\\n", (int)held.a, (unsigned)held.b[0],
	       (unsigned)held.b[1], (unsigned)held.c[0], (unsigned)held.c[1]);
	memset(back, 0xEE, sizeof back);
	return situ_turned_encode(&held, back, sizeof back) != SITU_OK
	       || memcmp(back, sent, sizeof back) != 0;
}

int main(void)
{
	situ_vals_t held;
	uint8_t     back[SITU_VALS_SIZE_FIXED];

	if (situ_vals_decode(vals, sizeof vals, &held) != SITU_OK) {
		return 1;
	}
	printf("%%g %%g %%g %%g\\n", (double)held.f, held.d, (double)held.ff[0],
	       (double)held.ff[1]);
	printf("%%d %%d %%d %%u %%lld\\n", (int)held.a, (int)held.aa[0],
	       (int)held.aa[1], (unsigned)held.b, (long long)held.c);
	printf("%%u %%u %%u\\n", (unsigned)held.e, (unsigned)held.ee[0],
	       (unsigned)held.ee[1]);
	for (int i = 0; i < 3; i++) {
		printf("%%u:%%d ", (unsigned)held.n[i].x, (int)held.n[i].y);
	}
	printf("\\n");
	memset(back, 0xEE, sizeof back);
	if (situ_vals_encode(&held, back, sizeof back) != SITU_OK
	                || memcmp(back, vals, sizeof back) != 0) {
		return 2;
	}
	return turned(little) || turned(big) ? 3 : 0;
}
"""


@pytest.mark.skipif(shutil.which("cc") is None, reason="no C compiler")
def test_by_hand(tmp_path: Path) -> None:
	parsed   = parse_text(SCHEMA)
	resolved = resolve(parsed, solve(parsed))
	for files in (generate_c(parsed, resolved, "unit").files(),
	              owned.generate(parsed, resolved, "unit")):
		for name, text in files.items():
			(tmp_path / name).write_text(text, encoding="ascii")
	(tmp_path / "main.c").write_text(MAIN % tuple(
		", ".join(f"0x{byte:02X}" for byte in one)
		for one in (VALS, LITTLE, BIG)), encoding="ascii")
	runtime = ROOT / "runtime" / "c"
	built = subprocess.run(
		["cc", "-std=c11", "-O1", "-Wall", "-Wextra", "-Werror",
		 "-Wconversion", "-Wsign-conversion", f"-I{runtime}",
		 f"-I{tmp_path}", str(tmp_path / "main.c"),
		 str(tmp_path / "unit.c"), str(tmp_path / "unit_owned.c"),
		 str(runtime / "situ.c"), "-o", str(tmp_path / "run")],
		capture_output=True, text=True)
	assert built.returncode == 0, built.stderr
	ran = subprocess.run([str(tmp_path / "run")], capture_output=True,
	                     text=True, timeout=60)
	assert ran.stdout.splitlines() == [
		"1.5 -2.25 0.5 -3",
		"-2 5 -6 1193046 -7",
		"1234 42 9901",
		"1:-1 2:-2 3:-3 ",
		"-9 1 2 3 4",
		"-9 1 2 3 4",
	]
	assert ran.returncode == 0, "the encode did not give the bytes back"


def test_a_placed_member_has_no_owned_form() -> None:
	"""Its bytes are elsewhere in the message, and a decode is handed the
	struct's own. The generator stopped on an assertion, and the struct
	holding one was offered a decode of a type that had none."""
	parsed   = parse_text(SCHEMA)
	resolved = resolve(parsed, solve(parsed))
	assert {name for name, _ in owned.refusals(resolved)} \
		== {"placed", "holder"}
	assert {struct.name for struct in owned.owned_structs(resolved)} \
		== {"inner", "vals", "turned"}
