"""What a struct is handed is a number, and not a place (26.2020).

A size's reads are held to 2^31 - 1, past which every place is past every
message; an argument was rendered by the same road, so `k = transaction[0]`
handed 2147483647 for any word above it, in every language and no walker.
Each struct here is handed 0xFFEEDDCC by another way, and has two bytes more
where it is what its own `v` says. A size that compares or divides wants the
number too.
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

import fourway
import test_drawn_schemas_are_read_alike as drawn
from every_schema import ROOT

WORD = "ffeeddcc"
#: What a struct holds and hands, and the bytes that make it WORD.
HANDED = {
	"plain":    ("u32 a; e(k = a) one;", WORD),
	"element":  ("u32 a[2]; e(k = a[1]) one;", "00000001" + WORD),
	"each":     ("u32 a[1]; e(k = a[index]) one[1];", WORD),
	"xored":    ("u32 a; u32 b; e(k = a ^ b) one;", "ffffffff00112233"),
	"nested":   ("head h; e(k = h.a) one;", WORD),
	"most":     ("u32 a; u8 b; e(k = max(a, b)) one;", WORD + "03"),
	"joined":   ("u16 a; u16 b; e(k = a << 16 | b) one;", WORD),
	"masked":   ("u64 a; e(k = a & 0xFFFFFFFF) one;", "80000001" + WORD),
	"shifted":  ("u64 a; e(k = a >> 32) one;", WORD + "00000001"),
	"divided":  ("u64 a; e(k = a / 4294967296) one;", WORD + "00000001"),
	"rest":     ("u64 a; e(k = a % 4294967296) one;", "80000001" + WORD),
	"both":     ("u64 a; u32 b; e(k = (a >> 32) ^ b) one;",
	             "00eeddcc00000001ff000000"),
}


#: What takes one of them.
TAKEN = ("struct head { u32 a; }\n"
         "struct e { parameter u32 k [stream]; u32 v; u8 d[(v == k) * 2]; }\n"
         + "".join(f"struct {name} {{ {held} u8 last; }}\n"
                   for name, (held, _) in HANDED.items()))
MESSAGES = {name: bytes.fromhex(given + WORD) + b"\x01\x02\x03"
            for name, (_, given) in HANDED.items()}


def _schema(tmp_path: Path, text: str = TAKEN) -> Path:
	schema = tmp_path / "told.situ"
	schema.write_text(drawn.HEAD + text, encoding="ascii")
	return schema


def test_six_readers_hand_on_the_number(tmp_path: Path) -> None:
	four = fourway.build(tmp_path, _schema(tmp_path))
	for name, message in MESSAGES.items():
		for language, command in four.items():
			said = fourway.answers(command, message, tmp_path)
			mine = said.split(f"-- {name}\n")[1].split("\n-- ")[0].split("\n")
			assert "last 3" in mine, (language, name, mine)
	(tmp_path / "six").mkdir()
	assert drawn._read_alike(
		TAKEN, [*MESSAGES.values(), *(one[:-1] for one in MESSAGES.values())],
		tmp_path / "six") > 0


@pytest.mark.skipif(shutil.which("pil") is None, reason="no PicoLisp")
def test_picolisp_does_too(tmp_path: Path) -> None:
	subprocess.run(
		[str(ROOT / "bin" / "situc"), "build", "--target", "picolisp",
		 str(_schema(tmp_path)), "--out", str(tmp_path)],
		check=True, capture_output=True, timeout=300)
	asked = "".join(
		f"(prinl (situ_{name}_last '({' '.join(map(str, message))})))\n"
		for name, message in MESSAGES.items())
	(tmp_path / "ask.l").write_text(
		f'(load "{tmp_path}/told.l")\n{asked}(bye)\n', encoding="ascii")
	said = subprocess.run(
		[str(shutil.which("pil")), str(tmp_path / "ask.l")],
		capture_output=True, text=True, timeout=60)
	assert said.stdout.split() == ["3"] * len(MESSAGES), said.stdout + said.stderr


def test_a_size_compares_the_number(tmp_path: Path) -> None:
	"""A comparison in a size asks for a number too. `a >> 32` is a `u64`'s,
	which no signed number holds, and was held before it was compared."""
	asked = ("a % 4294967296 == 0xFFEEDDCC", "a >> 32 == 0xFFEEDDCC",
	         "a / 4294967296 == 0xFFEEDDCC", "max(a >> 32, 7) == 0xFFEEDDCC",
	         "(a >> 32) + 1 == 0xFFEEDDCD")
	text  = "".join(f"struct s{at} {{ u64 a; u8 d[({one}) * 2]; u8 last; }}\n"
	                for at, one in enumerate(asked))
	both  = bytes.fromhex(WORD + WORD) + b"\x01\x02\x03"
	four  = fourway.build(tmp_path, _schema(tmp_path, text))
	for language, command in four.items():
		said = fourway.answers(command, both, tmp_path)
		assert said.count("\nlast 3\n") == len(asked), (language, said)
	(tmp_path / "six").mkdir()
	assert drawn._read_alike(
		text, [both, both[:-1], both[4:], bytes(4) + both, both[:4] + bytes(8)],
		tmp_path / "six") > 0


#: Sizes that divide or compare what may pass 64 bits, a message of each and
#: the bytes it says, whoever reads it.
DIVIDED = {
	"blocks": ("u32 k [min = 1]; u64 v; u8 d[(v + k - 1) / k];",
	           (1 << 30, 4, (3 << 30) + 1, 8), 4),
	"summed": ("u64 a; u64 b; u8 d[(a + b) / 1073741824];",
	           (3 << 30, 8, 2 << 30, 8), 5),
	"signed": ("i64 a [min = 0]; u8 d[(a + 5) / 1073741824];",
	           ((7 << 30) - 5, 8), 7),
	"rest":   ("u64 a; u8 d[(a + 1) % 5];", (4294967298, 8), 4),
	"more":   ("u64 a; u32 b; u8 d[(a + b > 3000000000) * 2];",
	           (3000000000, 8, 1, 4), 2),
	"less":   ("u64 a; u32 b; u8 d[(a + b > 3000000000) * 2];",
	           (2999999999, 8, 1, 4), 0),
}


def _made(numbers: tuple[int, ...]) -> bytes:
	return b"".join(value.to_bytes(width, "big")
	                for value, width in zip(numbers[::2], numbers[1::2]))


def test_a_size_divides_the_number(tmp_path: Path) -> None:
	"""squashfs says how many blocks a file has by dividing its `u64` size:
	one of 3 GiB had those of 2, every read being held to 2^31 - 1 wherever
	the whole might pass 64 bits."""
	text = "".join(f"struct {name} {{ {held} u8 last; }}\n"
	               for name, (held, _, _) in DIVIDED.items())
	four = fourway.build(tmp_path, _schema(tmp_path, text))
	sent = {name: _made(numbers) + bytes(range(1, said + 2))
	        for name, (_, numbers, said) in DIVIDED.items()}
	for name, (_, _, want) in DIVIDED.items():
		for language, command in four.items():
			said = fourway.answers(command, sent[name], tmp_path)
			mine = said.split(f"-- {name}\n")[1].split("\n-- ")[0].split("\n")
			assert f"last {want + 1}" in mine, (language, name, mine)
	(tmp_path / "six").mkdir()
	wide = [_made((one, 8, two, 8)) + b"abcdefgh"
	        for one in (1 << 61, 1 << 62, (1 << 64) - 1) for two in (1, 1 << 63)]
	assert drawn._read_alike(
		text, [*sent.values(), *(one[:-1] for one in sent.values()), *wide],
		tmp_path / "six") > 0


def test_a_size_is_still_held(tmp_path: Path) -> None:
	"""A sum of two such reads as a SIZE is past the message, and no wrap."""
	assert drawn._read_alike(
		"struct s { u32 a; u32 b; u8 d[a + b]; }\n",
		[bytes.fromhex("ffffffff00000002") + b"abc"], tmp_path) > 0
