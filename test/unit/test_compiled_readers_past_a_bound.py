"""The compiled readers asked about frames nobody has validated (26.1650).

A constraint the solver relies on -- `[max]`, `[min]` -- holds only of a
validated message, and an accessor is asked before `validate`. A sweep of the
C, C++ and Rust readers under sanitizers and overflow checks, over every
example's vectors with each fixed-offset scalar set to its edges, found what
each test here asks: the same frame, the four answering alike, and as the
walker answers.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(Path(__file__).resolve().parent))

import fourway					# noqa: E402

#: What `fourway.build` made, and where.
Built = tuple[dict[str, list[str]], Path]

pytestmark = pytest.mark.skipif(not fourway.COMPLETE,
                                reason="needs gcc, g++ and rustc")


def _vector(schema: str, struct: str, name: str | None = None) -> bytes:
	"""The first vector of `struct` in `schema`'s file, or the one named."""
	path = (ROOT / schema).with_suffix(".vectors")
	for line in path.read_text(encoding="utf-8").splitlines():
		words = line.split()
		if len(words) > 2 and words[0] == struct \
				and (name is None or words[1] == name):
			return bytes.fromhex("".join(words[2:]))
	raise AssertionError(f"no vector of {struct} in {path}")


def _set(data: bytes, at: int, value: int, width: int) -> bytes:
	changed = bytearray(data)
	changed[at:at + width] = value.to_bytes(width, "little")
	return bytes(changed)


def _said(command: dict[str, list[str]], data: bytes, where: Path,
		struct: str, probe: str) -> dict[str, str]:
	"""Each reader's line for `probe` in `struct`'s section."""
	said = {}
	for target, argv in command.items():
		answer  = fourway.answers(argv, data, where)
		section = answer[answer.index(f"-- {struct}\n"):].split("\n-- ")[0]
		said[target] = next(line for line in section.splitlines()
		                    if line.startswith(probe + " "))
	return said


@pytest.fixture(scope="module")
def gpt(tmp_path_factory: pytest.TempPathFactory) -> Built:
	where = tmp_path_factory.mktemp("gpt")
	return fourway.build(where, ROOT / "example/gpt/gpt.situ"), where


@pytest.mark.parametrize("lba", [2**55, 2**55 + 1, 2**63, 2**64 - 1])
def test_gpts_table_past_2_to_the_55(gpt: Built,
		lba: int) -> None:
	"""`table at header.entries_lba * sector`: Rust multiplied in `usize`,
	so past 2^55 it panicked under overflow checks and without them
	placed the table at 0 -- where `* 512` wrapped -- and C, C++ and Python
	refuse it past the message (26.1650)."""
	command, where = gpt
	data = _set(_vector("example/gpt/gpt.situ", "disk"), 512 + 72, lba, 8)
	said = _said(command, data, where, "disk", "table")
	assert len(set(said.values())) == 1, said
	assert said["c"].startswith("table ok=0"), said


@pytest.fixture(scope="module")
def ext4(tmp_path_factory: pytest.TempPathFactory) -> Built:
	where = tmp_path_factory.mktemp("ext4")
	return fourway.build(where, ROOT / "example/ext4/ext4.situ"), where


@pytest.mark.parametrize("log, first", [(32, 2**22 - 1), (40, 2**14 - 1),
                                        (52, 3), (31, 0), (60, 0)])
def test_ext4s_table_shifted_32_to_52(ext4: Built, log: int,
		first: int) -> None:
	"""`(first_data_block + 1) * (1024 << log_block_size)`: Rust held the
	shift against `0x7FFF_FFFF >> by`, a literal typed `i32`, so from 32
	the bound's own shift panicked under overflow checks and was masked
	without them. Unheld, the product wrapped to 0 and the table was read
	there, where the others refuse it past the message (26.1651)."""
	command, where = ext4
	data = _vector("example/ext4/ext4.situ", "ext4", "ext4_1k")
	data = _set(_set(data, 1024 + 24, log, 4), 1024 + 20, first, 4)
	said = _said(command, data, where, "ext4", "table")
	assert len(set(said.values())) == 1, said
	assert said["c"].startswith("table ok=0"), said


def _walked(schema: str, data: bytes, struct: str, probe: str) -> str:
	"""The walker's line for `probe` in `struct`'s section: the reference."""
	from situc import pack
	from situc.cli import analyse
	from situc.parser import parse
	from walker import report
	from walker.image import load
	source, resolved, _ = analyse(ROOT / schema)
	image   = load(pack.pack(parse(source), resolved, metadata=True)[0])
	listing = report.listing(image, data)
	section = listing[listing.index(f"-- {struct}\n"):].split("\n-- ")[0]
	return next(line for line in section.splitlines()
	            if line.startswith(probe + " "))


@pytest.mark.parametrize("incompat", [0x80000000, 0xFFFFFF7F, 0x80000080])
def test_ext4s_descriptor_size_reads_bit_7_whole(ext4: Built,
		incompat: int) -> None:
	"""`32 + ((feature_incompat >> 7) & 1) * (desc_size - 32)`: C, C++ and
	Rust held `feature_incompat` to `LEAF_MAX` before the mask, and
	0x7FFFFFFF has bit 7 set, so at 0x80000000 they measured 64-byte
	descriptors where Python and the walker measure 32 (26.1652)."""
	command, where = ext4
	data = _vector("example/ext4/ext4.situ", "ext4", "ext4_1k")
	data = _set(data, 1024 + 96, incompat, 4)
	said = _said(command, data, where, "ext4", "table")
	said["walker"] = _walked("example/ext4/ext4.situ", data, "ext4", "table")
	assert len(set(said.values())) == 1, said


@pytest.fixture(scope="module")
def pe(tmp_path_factory: pytest.TempPathFactory) -> Built:
	where = tmp_path_factory.mktemp("pe")
	return fourway.build(where, ROOT / "example/pe/pe.situ"), where


@pytest.mark.parametrize("data", ["0107010007012500", "0107010007010080",
                                  "0107010007010000", "0107030007010000"
                                  "0000000000"])
def test_pes_unwind_padding_is_held_to_zero(pe: Built,
		data: str) -> None:
	"""`reserved u16 [code_count & 1]`: C++ and Python checked a reserved
	run only of bytes, so a nonzero pad after an odd count of codes passed
	their `validate` and C's, Rust's and the walker's refused it
	(26.1653). The last two are zero, and every reader admits them."""
	command, where = pe
	packet = bytes.fromhex(data)
	said = _said(command, packet, where, "unwind_info", "validate")
	said["walker"] = _walked("example/pe/pe.situ", packet, "unwind_info",
	                         "validate")
	assert len(set(said.values())) == 1, said
