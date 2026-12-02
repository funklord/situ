"""A struct nothing recurses through is checked in one pass too (26.1206).

The one-pass check of 26.1196 was a cycle's. A struct holding a member of
no one size placed every member after it by measuring it again, and a
check asks each such offset several times: a DNS message of 134 bytes cost
132,757 instructions in C, its resources re-walking their owner names for
every field read after them and every run of resources re-walked for each
run after it. The same walk now serves any struct that holds a struct of
no one size, children first, each child of the set checked by its own fast
check on the way.

Held as the cycle's is, against every corpus schema that has vectors: its
own vectors and mutations of them, checked by `check` generated with and
without the fast checks, must answer alike -- verdict and `which` -- at
every struct of the set; where a fast check accepts, its span is the
struct's extent and the slow check accepts too; and every vector the slow
check accepts at a struct of the set is accepted by the fast one, so the
fast path is the one taken.
"""

from __future__ import annotations

import random
import re
import struct as packing
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from situc.cli import read_source			# noqa: E402
from situc.codegen.c import emit			# noqa: E402
from situc.codegen.c.vectors import parse_vectors	# noqa: E402
from situc.layout import solve				# noqa: E402
from situc.parser import parse				# noqa: E402
from situc.resolve import resolve			# noqa: E402
from test_validation_walks_once import HOST_CC, _mutated, _run	# noqa: E402

STEMS = sorted(path.parent.name
               for path in ROOT.glob("example/*/*.vectors"))

#: Where the measurement that motivated it was taken, so a change that
#: drops one of them from the set fails here rather than goes unnoticed.
EXPECTED = {"dnsname": {"message", "resource", "question"},
            "http": {"request_head", "response_head"},
            "gzip": {"member"}, "radiotap": {"radiotap"},
            "matroska": {"document"}, "quic": {"initial"}, "pes": {"pes"}}


def _built(stem: str, fast: bool) -> emit.Generated:
	parsed   = parse(read_source(ROOT / "example" / stem / f"{stem}.situ"))
	resolved = resolve(parsed, solve(parsed))
	return emit.generate(parsed, resolved, stem, one_pass=fast)


def _flat(source: str) -> list[str]:
	"""The structs whose `check` tries a fast check without a probe."""
	return sorted(name for name in re.findall(
		r"^situ_err_t situ_(\w+)_check\(situ_view_t view, uint32_t \*which\)"
		r"\n\{", source, re.M)
		if re.search(rf"\n\t\tif \(situ_{name}_check_fast\(view, NULL, 0,",
		             source[source.index(f"situ_err_t situ_{name}_check("):])
		and f"situ_{name}_nesting(" not in source)


def _checks(names: list[str], source: str | None, header: str) -> str:
	lines = []
	for name in names:
		lines.append(f"\t\t{{ situ_err_t got = situ_{name}_check(view, &which);"
		             ' printf("%d/%u ", (int)got, which);')
		if source is not None:
			marked = re.search(rf"situ_{name}_check_fast\(situ_view_t view,"
			                   r"[^)]*uint32_t \*marks", source)
			marks = "uint32_t marks[8]; " if marked else ""
			extent = f' if (span != situ_{name}_extent(view)) printf("SPAN ");' \
				if re.search(rf"\bsitu_{name}_extent\(situ_view_t view\)",
				             header) else ""
			lines.append(
				f"\t\t  {{ {marks}uint32_t span = 0u;"
				f" if (situ_{name}_check_fast(view, NULL, 0, &span"
				f"{', marks' if marked else ''}, 0u) == SITU_OK) {{"
				' printf("fast ");'
				f"{extent}"
				' if (got != SITU_OK) printf("SLOWER ");'
				" } }")
		lines.append("\t\t}")
	return "\n".join(lines)


def test_the_measured_schemas_are_in_the_set() -> None:
	for stem, names in EXPECTED.items():
		got = set(_flat(_built(stem, True).source))
		assert names <= got, f"{stem}: {sorted(names - got)} not checked fast"


@pytest.mark.skipif(HOST_CC is None, reason="no host C compiler")
@pytest.mark.parametrize("stem", STEMS)
def test_the_fast_check_agrees(stem: str, tmp_path: Path) -> None:
	fast = _built(stem, True)
	names = _flat(fast.source)
	if not names:
		pytest.skip(f"{stem}: no struct of the flat set")
	vectors = [case.data for case in
	           parse_vectors(read_source(ROOT / "example" / stem
	                                     / f"{stem}.vectors"))
	           if case.data]
	rng = random.Random(1206)
	data = vectors + [_mutated(rng, rng.choice(vectors))
	                  for _ in range(1200)]
	blob = tmp_path / "inputs"
	blob.write_bytes(b"".join(packing.pack("<I", len(one)) + one
	                          for one in data))
	slow = _built(stem, False)
	before = _run(tmp_path / "slow", stem, slow,
	              _checks(names, None, slow.header), blob)
	after  = _run(tmp_path / "fast", stem, fast,
	              _checks(names, fast.source, fast.header), blob)
	assert len(before) == len(after) == len(data)
	accepted = taken = 0
	for at, (old, new) in enumerate(zip(before, after)):
		words = new.split()
		assert "SPAN" not in words, f"{data[at]!r}: a span not the extent"
		assert "SLOWER" not in words, \
			f"{data[at]!r}: the fast check accepts what check refuses"
		assert old.split() == [word for word in words if word != "fast"], \
			f"{data[at]!r}: {old} became {new}"
		accepted += old.split().count("0/4294967295")
		taken += words.count("fast")
	# Where the measurement was taken the vectors reach the set; elsewhere
	# they may be another struct's, and the agreement above is the test.
	assert accepted or stem not in EXPECTED, \
		f"{stem}: nothing accepted at a struct of the set"
	assert taken == accepted, f"{stem}: {taken} of {accepted} taken fast"


def _measured_once(source: str) -> set[str]:
	"""Every struct with a fast check of its own, worth trying or not."""
	return set(re.findall(r"^static situ_err_t situ_(\w+)_check_fast\("
	                      r"situ_view_t view, uint32_t \*which", source, re.M))


def test_a_streamed_cluster_is_in_the_set() -> None:
	"""A Matroska cluster of unknown size (26.1226): its `peek u8 width`
	behind the element ID had no `_get_from`, and its children, a run
	`before` the next top-level ID `| end`, no `_ended`, so the cluster
	chain stayed out and each cluster's children were walked five times
	per check -- 102 instructions a byte on GStreamer's streamed file."""
	built = _built("matroska", True)
	assert {"cluster", "wide_cluster", "open_cluster"} \
		<= _measured_once(built.source)
	assert "situ_cluster_width_get_from(situ_view_t view, uint32_t known)" \
		in built.source


@pytest.mark.skipif(HOST_CC is None, reason="no host C compiler")
def test_a_streamed_cluster_cut_short_is_refused_alike(tmp_path: Path) -> None:
	"""Every exit of a `before ... | end` walk ends the run, so a child the
	fast check refuses -- it reports no span -- read as the end and the
	document was accepted cut one byte into its last cluster's child,
	which `check` refuses. Every cut through the last two clusters."""
	stream = [case.data for case in parse_vectors(read_source(
		ROOT / "example" / "matroska" / "matroska.vectors"))
		if case.struct == "document"][1]
	data = [stream[:cut] for cut in range(len(stream) - 140, len(stream) + 1)]
	blob = tmp_path / "inputs"
	blob.write_bytes(b"".join(packing.pack("<I", len(one)) + one
	                          for one in data))
	names = ["document", "open_cluster"]
	slow = _built("matroska", False)
	fast = _built("matroska", True)
	before = _run(tmp_path / "slow", "matroska", slow,
	              _checks(names, None, slow.header), blob)
	after  = _run(tmp_path / "fast", "matroska", fast,
	              _checks(names, fast.source, fast.header), blob)
	refused = 0
	for at, (old, new) in enumerate(zip(before, after)):
		words = new.split()
		assert "SLOWER" not in words, f"cut at {len(data[at])}: {new}"
		assert old.split() == [word for word in words if word != "fast"], \
			f"cut at {len(data[at])}: {old} became {new}"
		refused += not old.startswith("0/")
	assert len(before) == len(data) and 0 < refused < len(data)


CODED = """target buffer;
endian little;
codec xz {
	expansion = unbounded;
	granularity = stream;
	not seekable;
	invertible;
}
impl xz extern "lzma";
struct payload { coded stream(xz) { u8 data[remaining]; } }
struct head { u32 size; u8 compressed; }
struct section {
	head hdr;
	variant body[hdr.size] switch (hdr.compressed) {
		case 0: u8 raw[remaining];
		case 1: payload packed;
		default: error;
	}
}
"""


def test_a_member_with_no_closed_length_stays_out(tmp_path: Path) -> None:
	"""openmlx4's `mfa` shape: a section whose arm is a coded stream. The
	flat set reached a member whose length only the codec knows, which no
	cycle had held, and `situc build` died on an assertion."""
	schema = tmp_path / "coded.situ"
	schema.write_text(CODED, encoding="utf-8")
	built = subprocess.run([sys.executable, str(ROOT / "bin" / "situc"),
	                        "build", "--target", "c", "--layer", "edit",
	                        "--out", str(tmp_path), str(schema)],
	                       capture_output=True, text=True, timeout=120)
	assert built.returncode == 0, built.stderr[-2000:]
