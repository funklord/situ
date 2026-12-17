"""A sealed region behind a length only the caller knows (26.1539).

A connection ID's: agreed in a handshake and written in no record, in DTLS
(RFC 9146) and QUIC alike, so the struct takes it as an argument and what the
seal holds is placed by it. The gate held the bytes and not the argument, and
neither C++ nor Rust compiled; nor did C, where such a struct is nested.
"""
from __future__ import annotations

from pathlib import Path

import pytest

import fourway

HEAD = """target buffer;
endian big;
codec aead { length_preserving; authenticated; invertible; deterministic; }
impl aead extern "my_aead";
struct outer { u8 n; sealed_one(n = n) one; }
"""
#: name -> (the struct's body, a record, one its open refuses). The first
#: byte is the argument's; the interior starts behind as many of 0xEE.
BODIES = {
	"behind":  ("""u8 cid[n]; u8 clear;
	sealed body(aead) { u8 k [min = 1]; u8 d[2]; }
	tag u8 mac[16] covers(body);""", "03eeeeee07" "01aabb", "03eeeeee07" "00aabb"),
	"sized":   ("""sealed body(aead) { u8 k [min = 1]; u8 d[n]; }
	tag u8 mac[16] covers(body);""", "0201aabb", "0200aabb"),
	"both":    ("""u8 cid[n]; u8 len;
	sealed body(aead) { u8 k [min = 1]; u8 d[len]; u16 last; }
	tag u8 mac[16] covers(body);""", "02eeee01" "01aa0007", "02eeee01" "00aa0007"),
	"aligned": ("""u8 cid[n];
	sealed body(aead) { u16 k [max = 9]; }
	tag u8 mac[16] covers(body);""", "01ee0009", "01ee000a"),
}


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs all four toolchains")
@pytest.mark.parametrize("name", sorted(BODIES))
def test_four_backends_open_it_alike(name: str, tmp_path: Path) -> None:
	body, good, bad = BODIES[name]
	schema = tmp_path / "unit.situ"
	schema.write_text(HEAD + "struct sealed_one {\n\tparameter u8 n [stream];\n\t"
	                  + body + "\n}\n", encoding="ascii")
	command = fourway.build(tmp_path, schema)
	for data in (good, bad):
		# Whole, and then as the driver reads the struct itself: handed 1.
		said = {one: fourway.answers(argv, bytes.fromhex(data) + bytes(16),
		                             tmp_path) for one, argv in command.items()}
		assert len(set(said.values())) == 1, (data, said)
		assert "validate 0" in said["c"].split("-- outer\n")[1].splitlines()
	opened = []
	for k in (1, 0):
		inner = {"behind": [0xEE, 7, k, 0xAA, 0xBB], "sized": [k, 0xAA],
		         "both": [0xEE, 1, k, 0xAA, 0, 7],
		         "aligned": [0xEE, 0, 9 if k else 10]}[name]
		said = {one: fourway.answers(argv, bytes(inner) + bytes(16), tmp_path)
		        .split("-- argued sealed_one\n")[1].split("\n-- ")[0]
		        for one, argv in command.items()}
		assert len(set(said.values())) == 1, (inner, said)
		opened += [line for line in said["cpp"].splitlines()
		           if line.startswith("body refused=")]
	assert opened == ["body refused=1 opened=1", "body refused=1 opened=0"]


READ = """
import sys
import named as m
for data, fine in ((bytes.fromhex(sys.argv[1]), True),
                   (bytes.fromhex(sys.argv[2]), False)):
	data += bytes(16)
	view = m.sealed_one.at(m.Message(bytearray(data[1:])), 0, len(data) - 1,
	                       arg_n=data[0])
	try:
		gate = view.open_body(True)
		assert fine and gate.k
	except m.ConstraintError:
		assert not fine
print("read")
"""


@pytest.mark.parametrize("name", sorted(BODIES))
def test_the_open_reads_where_the_argument_says(name: str, tmp_path: Path
		) -> None:
	import subprocess
	import sys
	root = Path(__file__).resolve().parents[2]
	body, good, bad = BODIES[name]
	(tmp_path / "named.situ").write_text(
		HEAD + "struct sealed_one {\n\tparameter u8 n [stream];\n\t" + body
		+ "\n}\n", encoding="ascii")
	for target in ("python", "cpp", "rust", "c"):
		subprocess.run([sys.executable, str(root / "bin" / "situc"), "build",
		                str(tmp_path / "named.situ"), "--target", target,
		                "--out", str(tmp_path)], check=True,
		               capture_output=True, timeout=300)
	(tmp_path / "read.py").write_text(READ, encoding="ascii")
	ran = subprocess.run([sys.executable, "read.py", good, bad], cwd=tmp_path,
	                     capture_output=True, text=True, timeout=60,
	                     env={"PYTHONPATH": str(root / "runtime" / "python")})
	assert ran.stdout == "read\n", ran.stderr[-800:]
