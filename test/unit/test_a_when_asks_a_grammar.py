"""`matches(s.f, g)` in a `when` (26.1493).

Plan D's third step. `[matches = g]` holds a run to a grammar always;
`matches(s.f, g)` asks it where the rest of a predicate does -- an HTTP
field value's grammar depending on the field's name, a value of one kind
digits and of another a token. Each backend renders the grammar check
`[matches]` makes as a helper answering 1 or 0; the image carries a
`MATCHES` instruction, a placement and a grammar's offset, which both
walkers answer with the runner `[matches]` already uses, and the
dissector runs it where it dissected the run.
"""
from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "test" / "unit"))

import fourway							# noqa: E402
from situc.diagnostics import SituError				# noqa: E402
from situc.layout import solve					# noqa: E402
from situc.parser import parse_text				# noqa: E402
from test_walker_c import (c_verdict, packed_text,		# noqa: E402
                           python_verdict, shape_named_text)

SCHEMA = """target buffer;
endian big;
grammar digits = "[0-9]+";
grammar token  = "[a-z]+";
struct field {
	u8 kind;
	u8 n;
	u8 value[n];
}
when field.kind == 1 && !matches(field.value, digits)
	refuse not_digits "a kind-1 value is digits";
when field.kind == 2 && !matches(field.value, token)
	refuse not_token "a kind-2 value is a token";
"""

#: (bytes, verdict): 0 ok, 1 malformed, 2 refused. kind, n, n bytes.
CASES = [
	(bytes.fromhex("0103313233"), "0"),	# kind 1, "123"
	(bytes.fromhex("01033132ff"), "2"),	# kind 1, not digits
	(bytes.fromhex("0100"), "2"),		# kind 1, empty: `+` wants one
	(bytes.fromhex("020361627a"), "0"),	# kind 2, "abz"
	(bytes.fromhex("0203614231"), "2"),	# kind 2, "aB1"
	(bytes.fromhex("030331ff32"), "0"),	# kind 3 asks neither
]


def _validate(said: str, struct: str) -> str:
	lines = said.splitlines()
	at = lines.index(f"-- {struct}")
	return next(line.split()[1] for line in lines[at + 1:]
	            if line.startswith("validate "))


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs all four toolchains")
def test_four_backends_ask_a_grammar_in_a_when(tmp_path: Path) -> None:
	schema = tmp_path / "field.situ"
	schema.write_text(SCHEMA, encoding="ascii")
	command = fourway.build(tmp_path, schema)
	assert set(command) == {"c", "cpp", "rust", "python"}, command
	for raw, want in CASES:
		for name, argv in command.items():
			got = _validate(fourway.answers(argv, raw, tmp_path), "field")
			assert got == want, (name, raw.hex(), got)


@pytest.mark.parametrize("raw, want", CASES)
def test_both_walkers_ask_a_grammar_in_a_when(tmp_path: Path, raw: bytes,
		want: str) -> None:
	blob  = packed_text(SCHEMA)
	shape = shape_named_text(SCHEMA, "field")
	assert python_verdict(blob, raw, shape) == want
	assert c_verdict(tmp_path, blob, raw, shape) == want


@pytest.mark.skipif(shutil.which("tshark") is None
                    or shutil.which("text2pcap") is None,
                    reason="needs tshark and text2pcap")
def test_tshark_asks_a_grammar_in_a_when(tmp_path: Path) -> None:
	"""The dissector answers the grammar where it dissected the run."""
	source = tmp_path / "field.situ"
	source.write_text(SCHEMA, encoding="ascii")
	subprocess.run([sys.executable, "-m", "situc", "gen-dissector",
	                "--out", str(tmp_path), str(source)],
	               check=True, capture_output=True, cwd=ROOT)
	script = tmp_path / "unit.lua"
	script.write_text((tmp_path / "field.lua").read_text("ascii")
	                  + 'DissectorTable.get("wtap_encap")'
	                  ":add(wtap.USER0, field)\n", encoding="ascii")
	whole = [(raw, want) for raw, want in CASES if want != "1"]
	dump = tmp_path / "field.hex"
	dump.write_text("".join(f"0000 {raw.hex(' ')}\n\n" for raw, _ in whole),
	                encoding="ascii")
	capture = tmp_path / "field.pcap"
	subprocess.run(["text2pcap", "-q", "-l", "147", str(dump), str(capture)],
	               check=True, capture_output=True)
	shown = subprocess.run(["tshark", "-r", str(capture),
	                        "-X", f"lua_script:{script}", "-V"],
	                       capture_output=True, text=True, timeout=120)
	assert "Lua: Error" not in shown.stderr, shown.stderr
	said = shown.stdout.split("\nFrame ")
	assert len(said) == len(whole), shown.stdout
	refused = ["is digits" in frame or "is a token" in frame
	           for frame in said]
	assert refused == [want == "2" for _, want in whole], shown.stdout


@pytest.mark.parametrize("call, said", [
	("matches(field.kind, digits)", "reads a run of bytes of the struct"),
	("matches(field.value, nope)", "no grammar `nope`"),
	("matches(field.value)", "takes a run and a grammar's name"),
])
def test_a_matches_call_it_cannot_ask_is_refused(call: str, said: str
		) -> None:
	solve(parse_text(SCHEMA))
	text = SCHEMA.replace("matches(field.value, digits)", call)
	with pytest.raises(SituError) as caught:
		solve(parse_text(text))
	assert said in caught.value.diagnostic.render()
