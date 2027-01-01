"""Each step of a dotted name in an `at` (26.2058).

The first step was looked up and no other, so a variant named without its
arm, or a member that a struct has not, ended every backend in a traceback,
and `k.nosuch` of a number `k` was read as `k`.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from situc.cli import analyse
from situc.diagnostics import SituError

HEAD = """target buffer;
endian big;
struct none { }
struct row { u8 off; u8 more; }
struct pair { row first; u8 n; }
codec summed { kernel = byte_sum(width = 8); }
impl summed derived;
codec masking { granularity = byte; length_preserving; seekable; invertible; deterministic; }
impl masking extern "a_mask";
struct signed {
	authenticated whole { u8 off; }
	checksum u8 sum[1] covers(whole) is summed;
}
"""

SCHEMA = HEAD + """struct a {
	u8 k;
	variant h switch (k) { case 1: row d; case 2: u8 e; default: none f; }
	pair p;
	signed w;
	authenticated all { u8 m; }
	checksum u8 sum[1] covers(all) is summed;
	coded hidden(masking) { u8 o; }
	u8 x at %s;
}
"""


def _told(tmp_path: Path, place: str) -> None:
	path = tmp_path / "a.situ"
	path.write_text(SCHEMA % place, encoding="utf-8")
	analyse(path)


@pytest.mark.parametrize("place", [
	"k", "p.n", "p.first.off", "p.first.off + k", "h.d.off", "h.e",
	"(h.d.off + h.e) & 0xfc", "m", "w.off", "w.off + m"])
def test_a_place_that_is_there(place: str, tmp_path: Path) -> None:
	_told(tmp_path, place)


@pytest.mark.parametrize(("place", "said"), [
	("h.off", "`h.off` names nothing: `h` is a variant, and has no arm `off`"),
	("h", "`h` names nothing: `h` is a variant"),
	("h.d.off + h.off", "`h.off` names nothing"),
	("p.nosuch", "`p.nosuch` names nothing: `pair` has no `nosuch`"),
	("p.first.nosuch", "`p.first.nosuch` names nothing: `row` has no `nosuch`"),
	("k.nosuch", "`k.nosuch` names nothing: `k` is one value and has no"),
	("p.n.nosuch", "`p.n.nosuch` names nothing: `n` is one value"),
	# A region's name is no step of a path, and a transformed one's members
	# are not the message's numbers (26.2069).
	("all.m", "`all.m` names nothing: `all` is a region of `a`, and what it"),
	("all", "`all` names nothing: `all` is a region of `a`"),
	("w.whole.off", "`w.whole.off` names nothing: `whole` is a region of"),
	("w.whole", "`w.whole` names nothing: `whole` is a region of `signed`"),
	("o", "`o` reads into `a`'s coded region `hidden`"),
	("hidden.o", "`hidden.o` names nothing: `hidden` is a region of `a`"),
])
def test_a_place_that_is_not(place: str, said: str, tmp_path: Path) -> None:
	with pytest.raises(SituError) as refused:
		_told(tmp_path, place)
	assert said in str(refused.value)


def test_the_arms_are_named(tmp_path: Path) -> None:
	with pytest.raises(SituError) as refused:
		_told(tmp_path, "h.off")
	assert "`h.d`, `h.e`, `h.f`" in refused.value.diagnostic.render()
