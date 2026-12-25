"""A dissector says where a run does not end as the readers require
(26.1731).

`validate` refuses a member whose delimiter never comes (`until`, not
`before` and not `| end`), a run of records whose terminator never
stands, and a `while` run the frame stops before its condition does --
the walker's `terminated`. A tshark sweep found 708 such frames shown as
well formed. Each is MALFORMED now, `<member>_terminated`, asked as the
packer writes its row: `must_be_terminated` for a member, `asks_its_end`
for a run of records, and a `| end` run only where it stopped short of
the frame's end.

Asked of tshark, the consumer, and each frame's experts held to the
walker's verdict and the check it names.
"""
from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from test_a_dissector_holds_a_value_to_its_check import shown_by_tshark, \
	walker_says
from walker import report

TSHARK    = shutil.which("tshark")
TEXT2PCAP = shutil.which("text2pcap")

SCHEMA = """target buffer;
endian big;
struct line {
	u8  text[] until "\\r\\n";
}
struct capped {
	u8  text[] until ";" max 4;
}
struct open_line {
	u8  text[] until ";" | end;
}
struct kv {
	u8  key[]   until "=";
	u8  value[] until ";";
}
struct block {
	kv  entries[] until "\\n";
}
struct item {
	u8  more;
	u8  v;
}
struct chain {
	item  links[] while (more != 0);
}
struct open_chain {
	item  links[] while (more != 0) | end;
}
struct capped_chain {
	item  links[] while (more != 0) max 2;
	u8    tail;
}
"""

#: (struct, frame, the walker's refusal, the experts tshark raises).
CASES: list[tuple[str, str, tuple[str, str] | None, set[str]]] = [
	("line", "6162 0d0a", None, set()),
	("line", "0d0a", None, set()),
	("line", "616263", ("text", "terminated"), {"line.text_terminated"}),
	("line", "61620d", ("text", "terminated"), {"line.text_terminated"}),
	("capped", "61623b", None, set()),
	("capped", "6162636465", ("text", "terminated"),
	 {"capped.text_terminated"}),
	("open_line", "616263", None, set()),
	("block", "613d623b 0a", None, set()),
	("block", "613d623b 633d3b 0a", None, set()),
	("block", "613d623b", ("entries", "terminated"),
	 {"block.entries_terminated"}),
	("block", "613d623b 633d643b", ("entries", "terminated"),
	 {"block.entries_terminated"}),
	("chain", "0105 0006", None, set()),
	("chain", "0006", None, set()),
	("chain", "0105 0106", ("links", "terminated"),
	 {"chain.links_terminated"}),
	("open_chain", "0105 0106", None, set()),
	("open_chain", "0105 0006", None, set()),
	("capped_chain", "0105 0106 07", None, set()),
	("capped_chain", "0105 0006 07", None, set()),
]


@pytest.mark.skipif(TSHARK is None or TEXT2PCAP is None,
                    reason="needs tshark and text2pcap")
def test_a_run_that_does_not_end_is_malformed_to_tshark(
		tmp_path: Path) -> None:
	said, image = shown_by_tshark(tmp_path, SCHEMA,
	                              [one[:3] for one in CASES])
	wrong = []
	for (struct, frame, refused, wanted), experts in zip(CASES, said):
		want = {f"situ.{one}" for one in wanted}
		if experts != want:
			wrong.append(f"{struct} {frame}: tshark says {sorted(experts)},"
			             f" wanted {sorted(want)}")
		walked = walker_says(image, struct, bytes.fromhex(frame))
		if walked != (report.CLEAN if refused is None else refused):
			wrong.append(f"{struct} {frame}: the walker says {walked}")
	assert not wrong, "\n".join(wrong)
	# Each shape is met refused: a member, a capped member, a run of
	# records and a `while` run.
	assert {one[0] for one in CASES if one[2] is not None} \
		== {"line", "capped", "block", "chain"}
