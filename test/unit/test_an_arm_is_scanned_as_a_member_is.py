"""26.1836: an arm that ends at a delimiter, scanned as a member is.

Each language wrote an arm's scan out again beside the member's, and the
copy knew one plain delimiter. C did not compile where several may end the
arm, a quoted or an escaped delimiter ended it early, and `[trim]` left the
whitespace on -- in all four alike, so only the walkers told.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import fourway								# noqa: E402

from situc.cli import analyse						# noqa: E402
from situc.pack import pack						# noqa: E402
from situc.parser import parse						# noqa: E402
from walker import report						# noqa: E402
from walker.image import load						# noqa: E402

pytestmark = pytest.mark.skipif(not fourway.COMPLETE,
                                reason="a backend is missing")

#: The arm, the bytes behind its case, the length it has, and what stands
#: behind the variant.
CASES = [
	('u8 d[] until ";" | ":"', b"ab:\x07;", 2, 7),
	('u8 d[] until "," | "\\r\\n"', b"ab\r\n\x07,", 2, 7),
	('u8 d[] before ";" | ":"', b"ab:\x07;", 2, 0x3A),
	('u8 d[] until ";" [quoted = "\\""]', b'"a;b";\x07', 5, 7),
	('u8 d[] until ";" | "," [quoted = "\\""]', b'"a;b",\x07', 5, 7),
	('u8 d[] until ";" [escape = "\\\\"]', b"a\\;b;\x07", 4, 7),
	('u8 d[] until ";" [trim]', b" ab\t;\x07", 2, 7),
	('u8 d[] until ";" | ":" max 4 [trim]', b" a :\x07", 1, 7),
	('decimal u32 d[] until ";" | ":" [trim]', b" 12 :\x07", 2, 7),
	('word d until ";" | ":" [trim]', b" get :\x07", 3, 7),
	('decimal i32 d[] until ";" | ":"', b"-12:\x07", 3, 7),
	('scaled i64 d until ";" [trim]', b" 1.5 ;\x07", 3, 7),
]


@pytest.mark.parametrize("lead", ["", "u8 v[n]; "])
@pytest.mark.parametrize("arm,held,length,behind", CASES,
                         ids=[str(at) for at in range(len(CASES))])
def test_five_readers_say_the_same(tmp_path: Path, lead: str, arm: str,
		held: bytes, length: int, behind: int) -> None:
	schema = tmp_path / "unit.situ"
	schema.write_text(
		'target buffer;\nendian big;\ntokens word { get = "get", }\n'
		f"struct r {{ u8 n; {lead}variant q switch (n) {{ case 1: {arm};"
		" default: u8 g; } u8 m; }\n")
	packet = b"\x01" + (b"\x00" if lead else b"") + held
	source, resolved, _ = analyse(schema)
	image  = load(pack(parse(source), resolved, metadata=True)[0])
	want   = [f"q_d ok=1 len={length}", f"m {behind}", "validate 0"]
	said   = {name: fourway.answers(argv, packet, tmp_path)
	          for name, argv in fourway.build(tmp_path, schema).items()}
	said["walker"] = report.listing(image, packet)
	for name, text in said.items():
		lines = text.split("-- r\n")[1].split("\n-- ")[0].splitlines()
		for line in want:
			assert line in lines, (name, line, lines)
