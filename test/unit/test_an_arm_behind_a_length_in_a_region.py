"""26.1832: two answers of the image walkers about a variant that the data
places.

Inside an `authenticated` region an arm was summed past its own variant and
past everything after it in the region, so a valid ICMP message with one
variable member put in front of its body had no body for either walker. And a
variant whose arms are all of one size has that size whatever the
discriminant says -- every backend places what follows by it -- where the
walkers counted none for a discriminant naming no arm.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import fourway								# noqa: E402
import test_walker_c as wc						# noqa: E402

from situc.cli import analyse						# noqa: E402
from situc.pack import pack						# noqa: E402
from situc.parser import parse						# noqa: E402
from walker import report, walk					# noqa: E402
from walker.image import load						# noqa: E402

HEAD = """target buffer;
endian big;
codec inet { kernel = ones_complement(width = 16); }
impl inet derived;
struct lv { u8 l; u8 b[l]; }
struct pt { u8 a; u8 b[2]; u16 c; }
"""

#: One message for each arm, and two that name neither, the last cut short.
MESSAGES = (
	bytes.fromhex("01010902030405060708090a"),
	bytes.fromhex("0200030405020208090a0b0c"),
	bytes.fromhex("0302080203040502010809"),
	bytes.fromhex("030208020304050102"),
)

ARMS = (
	"case 1: pt e; case 2: u8 f[5]; default: error;",
	"case 1: pt e; case 2: lv f; default: error;",
	"case 1: u16 e; case 2: i16 f; default: error;",
	"case 1: pt e; case 2: u8 f; default: pt g;",
)


def _keyed(lines: list[str]) -> dict[str, str]:
	return {line.split(" ")[0]: line for line in lines if line}


@pytest.mark.skipif(not fourway.COMPLETE, reason="a backend is missing")
@pytest.mark.parametrize("arms", ARMS)
@pytest.mark.parametrize("around", [
	"%s", "checksum u8 t[2] covers(m) is inet; authenticated m { %s }"])
def test_six_readers_find_one_arm(tmp_path: Path, around: str,
		arms: str) -> None:
	inside = "lv z; variant v switch (k) { " + arms + " } u8 rest[remaining];"
	schema = tmp_path / "unit.situ"
	schema.write_text(
		HEAD + "struct r { u8 k; " + around % inside + " }\n")
	source, resolved, _ = analyse(schema)
	blob, _ = pack(parse(source), resolved, metadata=True)
	image = load(blob)
	index = next(at for at in range(len(image.structs))
	             if image.struct_name(at) == "r")
	drives: list[tuple[Path, Path]] = []
	for ask in (wc.ARMS, wc.OFFSETS):
		there = tmp_path / f"c{len(drives)}"
		there.mkdir()
		drives.append((there, wc._build_driver(there, blob, ask)))
	commands = fourway.build(tmp_path, schema)
	for message in MESSAGES:
		said = {name: _keyed(fourway.answers(argv, message, tmp_path)
		                     .split("-- r\n")[1].split("\n-- ")[0]
		                     .splitlines())
		        for name, argv in commands.items()}
		for name, lines in said.items():
			assert lines == said["c"], (name, message.hex())
		walked = _keyed(report.listing(image, message)
		                .split("-- r\n")[1].split("\n-- ")[0].splitlines())
		assert any(key.startswith("v_") for key in walked)
		for key, line in walked.items():
			assert said["c"].get(key, line) == line, message.hex()
		(there, asks_arms), (beside, asks_offsets) = drives
		assert wc._run_driver(asks_arms, there, message, index, True) \
			== wc.python_arms(blob, message, index), message.hex()
		shape = image.structs[index]
		view = walk.View(image, message, index, 0, len(message))
		assert wc._run_driver(asks_offsets, beside, message, index, True) \
			== [str(walk.offset_bits(view, held) // 8)
			    for held in range(shape.first_placement,
			                      shape.first_placement + shape.placement_count)]
