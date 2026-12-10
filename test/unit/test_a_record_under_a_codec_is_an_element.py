"""A struct whose region has a computable extent can be measured (26.1384).

The member behind a `sealed` or `coded` region has been placed since 26.35
by putting the interior's length through the codec's expansion, and the
struct holding the region was still no element of a run and no message of a
stream. DTLS puts several records in a datagram, each sealed on its own.
"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "test" / "unit"))

import pytest							# noqa: E402

import fourway							# noqa: E402
from every_schema import load_schema				# noqa: E402
from situc import pack as packer				# noqa: E402
from situc.codegen.c.frame import framed_structs		# noqa: E402
from situc.layout import solve					# noqa: E402
from situc.parser import parse_text				# noqa: E402
from situc.resolve import ResolvedSchema, resolve		# noqa: E402
from situc.traverse import has_computable_extent		# noqa: E402
from walker import report					# noqa: E402
from walker.image import load					# noqa: E402

DTLS = ROOT / "example" / "dtls" / "dtls.situ"

CODECS = """target buffer;
endian big;
codec doubling { expansion = ratio_exact(2, 1); granularity = byte; seekable = linear; invertible; deterministic; }
codec stuffed { expansion = ratio_bounded(2, 1); granularity = stream; invertible; deterministic; }
codec aead { tag_bytes = 2; nonce_bytes = 2; granularity = byte; length_preserving; seekable; authenticated; invertible; deterministic; }
impl doubling extern "a";
impl stuffed extern "b";
impl aead extern "c";
varint_type number { encoding = leb128; max_bits = 32; }
"""


def _resolved(text: str) -> ResolvedSchema:
	parsed = parse_text(CODECS + text)
	return resolve(parsed, solve(parsed))


@pytest.mark.parametrize("text, measured", [
	("struct s { u8 n; coded b(doubling) { u8 c[n]; } u8 z; }", True),
	("struct s { u8 n; u8 i[2]; sealed(aead, nonce = i) { u8 c[n]; } tag u8[2]; }",
	 True),
	# What the codec adds depends on the bytes.
	("struct s { u8 n; coded b(stuffed) { u8 c[n]; } }", False),
	# The length is inside, where the bytes are the codec's output.
	("struct s { u8 n; coded b(doubling) { u8 m; u8 c[m]; } }", False),
	("struct s { u8 n; coded b(doubling) { number m; } }", False),
	# By way of another such struct.
	("struct s { u8 a; t u; }\n"
	 "struct t { u8 n; coded b(doubling) { u8 c[n]; } }", True),
])
def test_what_is_measured(text: str, measured: bool) -> None:
	resolved = _resolved(text)
	assert has_computable_extent(resolved.structs,
	                             resolved.structs["s"]) is measured


@pytest.mark.skipif(not fourway.COMPLETE, reason="a backend is missing")
def test_a_datagram_holds_its_records(tmp_path: Path) -> None:
	vectors = {line.split(" ", 2)[1]: bytes.fromhex(line.split(" ", 2)[2])
	           for line in DTLS.with_suffix(".vectors").read_text(
		           encoding="utf-8").splitlines()
	           if line and not line.startswith("#")}
	one, two = vectors["application_data"], vectors["two_records"]
	command  = fourway.build(tmp_path, DTLS)
	parsed   = load_schema(DTLS)
	resolved = resolve(parsed, solve(parsed))
	image    = load(packer.pack(parsed, resolved, metadata=True)[0])

	def said(raw: bytes) -> dict[str, list[str]]:
		every = {name: fourway.answers(argv, raw, tmp_path)
		         for name, argv in command.items()}
		every["walker"] = report.listing(image, raw)
		return {name: text.split("-- datagram", 1)[1].split("\n-- ", 1)[0]
		        .splitlines() for name, text in every.items()}

	for raw, count, verdict in ((two, 2, 0), (one, 1, 0),
	                            (two[:-1], 1, 1), (two + one[:5], 2, 1)):
		for name, lines in said(raw).items():
			assert f"records count={count}" in lines, (name, len(raw), lines)
			if f"validate {verdict}" not in lines:
				# The tag is the caller's to check, and the walker says so.
				assert name == "walker" and verdict == 0, (name, lines)

	# And a stream of them is one message at a time.
	assert "record" in {struct.name for struct in framed_structs(resolved)}
	for name, argv in command.items():
		asked = next(line for line in fourway.answers(argv, one, tmp_path)
		             .split("-- record", 1)[1].splitlines()
		             if line.startswith("required()"))
		assert asked.split()[-1] == f"*{len(one)}", (name, asked)
