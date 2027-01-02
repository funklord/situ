"""Each varint encoding in PicoLisp, against the Python runtime's (26.1505).

The corpus test reads varints in random buffers, which seldom hold a long
one, a padded one or one cut short. Here each encoding's reader and its
shortest length are asked of bytes written to be those: every value at a
group's edge as the runtime writes it, the same cut by a byte, padded where
the encoding has padding, and random bytes behind every first byte.
"""
from __future__ import annotations

import random
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "runtime" / "python"))

from situc.codegen.picolisp import RUNTIME, varint		# noqa: E402
from situc.codegen.varint import varint_limits, varint_measure, varint_stem	# noqa: E402
from situc.parser import parse_text				# noqa: E402

PIL = shutil.which("pil")

TYPES = {
	"leb":     "encoding = leb128; max_bits = 64;",
	"short":   "encoding = leb128; max_bits = 21;",
	"sleb":    "encoding = sleb128; max_bits = 64;",
	"be":      "encoding = be128; max_bits = 32;",
	"sqlite":  "encoding = be128; max_bits = 64; max_bytes = 9;",
	"quic":    "encoding = quic; max_bits = 62;",
	"der":     "encoding = der; max_bits = 32;",
	"compact": "encoding = compactsize; max_bits = 64;",
	"lenenc":  "encoding = lenenc; max_bits = 64;",
	"cbor":    "encoding = cbor; max_bits = 64;",
	"socket":  "encoding = websocket; max_bits = 64;",
	"hpack":   "encoding = hpack; prefix = 5; max_bits = 32;",
	"bertag":  "encoding = bertag; max_bits = 28;",
	"ebml":    "encoding = ebml; max_bits = 56;",
	"ebml_id": "encoding = ebml_id; max_bits = 32;",
	"utf8":    "encoding = utf8; max_bits = 36;",
	"offset":  "encoding = bijective128; max_bits = 64;",
	"lacing":  "encoding = lacing; max_bits = 12;",
	"pack":    "encoding = lebprefix; prefix = 4; max_bits = 64;",
}


def _messages(name: str) -> list[bytes]:
	rng = random.Random(name)
	found = [bytes([first, *(rng.randrange(256) for _ in range(size))])
	         for first in range(256) for size in (0, 2, 10)]
	# Long runs of continuation, and every padding: zero groups behind.
	found += [bytes([0x80 | rng.randrange(128)] * size + [last])
	          for size in range(1, 12) for last in (0, 1, 2, 63, 64, 127)]
	found += [bytes([first] + [0] * size + [rng.randrange(4)])
	          for first in range(0x70, 0x100) for size in (1, 2, 3, 7)]
	# Bytes that add up, to past twelve bits.
	found += [b"\xff" * size + bytes([last]) for size in range(1, 20)
	          for last in (0, 14, 15, 16, 254)]
	return found + [b""]


@pytest.mark.skipif(PIL is None, reason="no PicoLisp")
@pytest.mark.parametrize("name", sorted(TYPES))
def test_an_encoding_is_read_alike(name: str, tmp_path: Path) -> None:
	import situ_runtime as runtime		# type: ignore[import-not-found]

	decl = parse_text(
		f"target buffer;\nendian big;\nvarint_type v {{ {TYPES[name]} }}\n"
		"struct s { u8 a; }\n").varints()[0]
	stem = varint_stem(decl)
	get, length = getattr(runtime, f"{stem}_get"), getattr(runtime, f"{stem}_len")
	limits  = [int(one) for one in varint_limits(decl).split(",")]
	measure = [int(one) for one in varint_measure(decl, "0").split(",")[1:]]
	signed  = stem == "varint_sleb"
	read, tail = varint.family(decl)
	lines = [RUNTIME.format(p="p"), *varint.runtime("p", {read}),
	         "(de ask (Msg)",
	         f"\t(let R (p_vi_{read} Msg 0 {tail})",
	         "\t\t(if R",
	         f'\t\t\t(prinl (car R) " " (cdr R) " " (p_vi_{read}:len (car R)'
	         f" {tail}))",
	         '\t\t\t(prinl "none") ) ) )']
	want = []
	for data in _messages(name):
		# As a `(quote ...)`d list; the empty message is NIL.
		lines.append(f"(ask '({' '.join(map(str, data))}))")
		held = get(data, 0, *limits)
		if held is None:
			want.append("none")
			continue
		raw, used = held
		shown = runtime.zigzag_decode(raw) if signed else raw
		want.append(f"{shown} {used} {length(raw, *measure)}")
	assert len(set(want)) > 20
	script = tmp_path / "ask.l"
	script.write_text("\n".join([*lines, "(bye)"]) + "\n", encoding="ascii")
	ran = subprocess.run([PIL or "pil", str(script)], capture_output=True,
	                     text=True, timeout=120)
	assert ran.returncode == 0, ran.stderr[-2000:]
	got = ran.stdout.splitlines()
	assert len(got) == len(want), (ran.stdout[-500:], ran.stderr[-500:])
	for data, one, two in zip(_messages(name), got, want, strict=True):
		assert one == two, data.hex()
