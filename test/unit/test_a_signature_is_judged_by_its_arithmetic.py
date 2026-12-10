"""Two ways of grouping one expression are one wire contract (26.1408).

`situc wire --check` compares text, and between 1.0 and 26.1370 the same
schema's signature gained parentheses it did not need: CoAP's was called
BREAKING, "a deployed peer misreads these bytes", over bytes that had not
moved. A check that cries wolf is one its readers learn to wave through.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from situc import wire
from situc.cli import main

ROOT = Path(__file__).resolve().parents[2]
COAP = ROOT / "example/coap/coap.situ"
DECODE = "  options tlv decode escape: "

#: Line by line: what 1.0 wrote, and the same arithmetic grouped for a compiler.
REGROUPED = {
	DECODE + "(tag >> 4) / 15 + (tag & 0x0F) / 15":
		DECODE + "((tag >> 4) / 15) + ((tag & 0x0F) / 15)",
	"  t tlv running number: previous + delta + 1":
		"  t tlv running number: (previous + delta) + 1",
	"  t tlv size 2: computed length - 1 - n":
		"  t tlv size 2: computed (length - 1) - n",
	"  @0x0001   0..9      block      b  args length=max(length-1-n,0) args p=p":
		"  @0x0001   0..9      block      b  args length=max((length-1)-n,0) args p=p",
	"  @0x0001   0..9      u8         b  sized-by=n*2+1":
		"  @0x0001   0..9      u8         b  sized-by=(n*2)+1",
}

#: And where the parentheses are the meaning.
MOVED = {
	DECODE + "(tag >> 4) / 15 + (tag & 0x0F) / 15":
		DECODE + "((tag >> 4) / 15 + (tag & 0x0F)) / 15",
	"  t tlv size 2: computed length - 1 - n":
		"  t tlv size 2: computed length - (1 - n)",
	"  @0x0001   0..9      u8         b  sized-by=n*2+1":
		"  @0x0001   0..9      u8         b  sized-by=n*(2+1)",
}


@pytest.mark.parametrize("was", REGROUPED)
def test_a_pair_of_parentheses_is_no_change(was: str) -> None:
	now = REGROUPED[was]
	assert wire.plain(was) == wire.plain(now)
	before = f"# situ wire signature v4\n\nstruct s size=1..9\n{was}\n"
	assert not wire.compare(before, before.replace(was, now)).findings


@pytest.mark.parametrize("was", MOVED)
def test_a_regrouping_that_moves_bytes_is_one(was: str) -> None:
	before = f"# situ wire signature v4\n\nstruct s size=1..9\n{was}\n"
	assert wire.compare(before, before.replace(was, MOVED[was])).breaking


def test_a_contract_another_situc_grouped_is_current(tmp_path: Path,
		capsys: pytest.CaptureFixture[str]) -> None:
	plain = DECODE + "(tag >> 4) / 15 + (tag & 0x0F) / 15"
	committed = COAP.with_suffix(".situ.wire").read_text()
	assert committed.count(plain) == 1, "the signature states it plainly"

	(tmp_path / "coap.situ").write_text(COAP.read_text())
	signature = tmp_path / "coap.situ.wire"
	signature.write_text(committed.replace(plain, REGROUPED[plain]))
	assert main(["wire", str(tmp_path / "coap.situ"), "--check"]) == 0
	assert "is current" in capsys.readouterr().err

	signature.write_text(committed.replace(plain, MOVED[plain]))
	assert main(["wire", str(tmp_path / "coap.situ"), "--check"]) == 1
	assert "BREAKING" in capsys.readouterr().out
