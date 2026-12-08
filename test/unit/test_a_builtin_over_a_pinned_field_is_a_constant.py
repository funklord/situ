"""`max` over a pinned field is the constant its interval says (26.1354).

Section 7: an expression whose interval is a single point is a compile-time
constant even if it names a field. `_call_interval` saw every argument was a
point and then evaluated the call again with `evaluate`, which reads no
field -- so `max(c.n - size(c), 0)` with `u8 n [must_eq = 6]` was refused as
"field references are not compile-time constants", while `c.n - size(c)`
beside it folded. Kaitai's compressed_resource sizes its type-specific part
exactly so.
"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from situc.layout import solve					# noqa: E402
from situc.parser import parse_text				# noqa: E402

SCHEMA = """target buffer;
endian little;
struct c { u8 n [must_eq = 6]; u8 k; }
struct b { u8 d[remaining]; }
struct h {
	c c;
	variant v[%s] switch (c.k) {
		default: b x;
	}
}
"""


def test_max_over_a_pinned_field_folds() -> None:
	for size in ("max(c.n - size(c), 0)", "min(c.n, 9) - size(c)",
	             "align_up(c.n - size(c), 4)"):
		schema = parse_text(SCHEMA % size)
		layout = solve(schema)
		assert layout.structs["h"].size_bytes == 6, (size, layout.structs["h"])
