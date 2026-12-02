"""Two readers of one format, and the bytes they part ways on (0071).

`situ-walk dialect` asks two descriptions of a format the same bytes and
reports where they answer differently: one accepts and the other refuses
(acceptance), or both accept and read different values (meaning). Held
here by each kind found and shrunk on a pair whose difference is known by
construction, by a pair that agrees finding nothing while having read
something, and by the command's exit status.
"""

from __future__ import annotations

import subprocess
import sys
from dataclasses import replace
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from situc import ast					# noqa: E402
from situc.cli import read_source			# noqa: E402
from situc.layout import solve				# noqa: E402
from situc.pack import pack				# noqa: E402
from situc.parser import parse, parse_text		# noqa: E402
from situc.resolve import resolve			# noqa: E402
from walker import dialect				# noqa: E402
from walker.image import load				# noqa: E402

BIG = """target buffer;
endian big;
struct msg { u16 n; u8 tail; }
"""

LITTLE = BIG.replace("endian big", "endian little")


def _packed(schema: ast.Schema) -> bytes:
	return pack(schema, resolve(schema, solve(schema)), metadata=True)[0]


def _of(schema: ast.Schema) -> dialect.Dialect:
	return dialect.Dialect(load(_packed(schema)))


def _json(lax: bool) -> dialect.Dialect:
	text = read_source(ROOT / "example" / "json" / "json.situ")
	if lax:
		text = replace(text, text=text.text.replace(
			"leading_zeros = refused]", "leading_zeros = allowed]"))
	return _of(parse(text))


def test_both_accept_and_read_a_different_number() -> None:
	"""The smuggling shape: neither side refuses, and they disagree."""
	left  = _of(parse_text(BIG))
	right = _of(parse_text(LITTLE))
	seeds = [bytes([1, 2, 3, 4, 5])]
	report = dialect.compare(left, right,
	                         [*seeds, *dialect.mutants(seeds, 50, 71)],
	                         ["msg"])
	assert [one.kind for one in report.found] == [dialect.MEANING]
	found = report.found[0]
	# Shrunk to the three bytes a msg needs: fewer is refused by both.
	assert len(found.data) == 3
	assert found.left.startswith("n ") and found.right.startswith("n ")
	assert found.left != found.right


def test_a_strict_reader_refuses_what_a_lax_one_takes() -> None:
	"""JSON's leading zero (26.1205): RFC 8259 refuses `01`, and a lax
	parser reads it as 1. The search reaches it from `[10,0]` by saying
	a byte twice, and shrinks it to a number of two digits."""
	seeds = [b"[10,0]"]
	report = dialect.compare(_json(False), _json(True),
	                         [*seeds, *dialect.mutants(seeds, 400, 71)],
	                         ["value"])
	kinds = {one.kind: one for one in report.found}
	assert dialect.ACCEPTANCE in kinds, dialect.render(report)
	found = kinds[dialect.ACCEPTANCE]
	assert found.left != "validate 0" and found.right == "validate 0"
	assert found.data[:1] == b"0" and found.data[1:2].isdigit(), found.data


def test_one_description_twice_agrees_having_read_something() -> None:
	"""No disagreement is a claim about what was tried, so the pair must
	have read lines worth comparing -- an empty reading agrees with
	anything."""
	left, right = _json(False), _json(False)
	seeds = [b'{"a":[1,true,null]}']
	assert left.read(seeds[0], "value").lines
	report = dialect.compare(left, right,
	                         [*seeds, *dialect.mutants(seeds, 100, 71)],
	                         ["value"])
	assert report.found == []
	assert report.tried == 101


def test_a_member_only_one_describes_is_not_a_disagreement() -> None:
	"""A field one dialect names and the other does not is a difference
	of description, `situc diff`'s question; the bytes they share still
	read alike."""
	left  = _of(parse_text(BIG))
	right = _of(parse_text(BIG.replace(
		"u8 tail;", "u8 tail; u8 more[remaining];")))
	report = dialect.compare(left, right, [bytes([0, 7, 9])], ["msg"])
	assert report.found == []


def test_a_vectors_file_seeds_with_its_messages_only() -> None:
	text = (ROOT / "example" / "json" / "json.vectors").read_text()
	seeds = dialect.vector_bytes(text)
	assert seeds[0] == bytes.fromhex("22686922")
	assert len(seeds) == sum(1 for line in text.splitlines()
	                         if line[:1].isalpha())


def test_the_command_fails_on_a_disagreement(tmp_path: Path) -> None:
	(tmp_path / "big.image").write_bytes(_packed(parse_text(BIG)))
	(tmp_path / "little.image").write_bytes(_packed(parse_text(LITTLE)))
	command = [sys.executable, str(ROOT / "bin" / "situ-walk"), "dialect",
	           "--bytes", "010203", "--mutations", "20"]
	parted = subprocess.run(command + ["big.image", "little.image"],
	                        cwd=tmp_path, capture_output=True, text=True,
	                        timeout=120)
	assert parted.returncode == 1, parted.stderr
	assert "meaning: msg" in parted.stdout
	agreed = subprocess.run(command + ["big.image", "big.image"],
	                        cwd=tmp_path, capture_output=True, text=True,
	                        timeout=120)
	assert agreed.returncode == 0, agreed.stderr
	assert "no disagreement in what was tried" in agreed.stdout
	assert "inputs tried: 21" in agreed.stdout


NEGOTIATED = """target buffer;
endian big;
struct msg { u16 n; u8 tail; }
struct negotiated {
	parameter u16 block [stream];
	u8        payload[block];
	u16       checksum;
}
"""


def test_a_struct_nothing_read_is_named_not_cleared() -> None:
	"""No disagreement over a struct neither side ever opened is a
	verdict over nothing: a message too short for `msg`, and a struct
	that needs an argument the command cannot supply, are each named."""
	left = right = _of(parse_text(NEGOTIATED))
	report = dialect.compare(left, right, [b"\x01"], ["msg", "negotiated"])
	assert report.found == []
	assert report.needs == ["negotiated"]
	assert report.unread() == ["msg"]
	text = dialect.render(report)
	assert "not read, needs arguments: negotiated" in text
	assert "not read, no input opened: msg" in text
	read = dialect.compare(left, right, [b"\x01\x02\x03"], ["msg"])
	assert read.opened == {"msg": 1} and read.unread() == []


def test_the_command_refuses_to_pass_having_read_nothing(
		tmp_path: Path) -> None:
	(tmp_path / "big.image").write_bytes(_packed(parse_text(BIG)))
	run = subprocess.run(
		[sys.executable, str(ROOT / "bin" / "situ-walk"), "dialect",
		 "--bytes", "01", "--mutations", "0", "big.image", "big.image"],
		cwd=tmp_path, capture_output=True, text=True, timeout=120)
	assert run.returncode == 2, run.stdout
	assert "not read, no input opened: msg" in run.stdout
	assert "nothing was compared" in run.stderr
