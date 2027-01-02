"""The PicoLisp builder writes what the Python builder writes (26.1505).

Every corpus struct PicoLisp builds, random arguments -- in range, and
now and then wider than the field or a run longer than its length field
can say: the same bytes from both, or a refusal from both (NIL there, an
exception here). The Python builder is the witness; the four builders
already agree with each other (`test_the_four_builders_agree`).
"""
from __future__ import annotations

import importlib
import random
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "test" / "unit"))

from every_schema import load_schema				# noqa: E402
from situc.codegen.picolisp import generate			# noqa: E402
from situc.layout import solve					# noqa: E402
from situc.resolve import resolve				# noqa: E402

PIL      = shutil.which("pil")
#: The corpus, and the schemas written to break readers: edges' shapes are
#: what a slice that reads the corpus has not yet been asked.
EXAMPLES = sorted((ROOT / "example").glob("*/*.situ")) \
	+ sorted((ROOT / "test" / "schema").glob("*.situ"))
BUILDER  = re.compile(r"^\(de situ_(\w+)_build \(([^)]*)\)$", re.M)


def test_a_rule_it_does_not_ask_leaves_no_validate() -> None:
	"""A `validate` answers for every check the schema states, and an
	`invariant` is one: 1.03 wrote one that asked the fields alone, and the
	builder, which validates what it built, built what Python refuses."""
	from situc.parser import parse_text

	body = "struct s { u8 a; u8 b; u16 total; }\n"
	for rule, has, builds in (
			("", True, True),
			# Asked since 26.1753, and still nothing to build by.
			("invariant s.total == size(s.a) + size(s.b);\n", True, False),
			('when s.a > s.b refuse low "low";\n', True, False),
			# Divided since 26.1633, neither side below zero, and shifted
			# by a field since 26.1634; `popcount` is still a rule it does
			# not ask.
			('when s.a / s.b > 1 refuse low "low";\n', True, False),
			('when s.a << (s.b & 7) > 1 refuse low "low";\n', True, False),
			('when popcount(s.a) > 3 refuse low "low";\n', False, False)):
		schema = parse_text(f"target buffer;\nendian big;\n{body}{rule}")
		text   = generate(schema, resolve(schema, solve(schema)), "x").text
		assert ("(de situ_s_validate" in text) == has, rule
		assert ("(de situ_s_build" in text) == builds, rule


def _value(rng: random.Random, struct: object, name: str,
		markers: dict[str, list[int]] | None = None) -> object:
	held = next(one for one in struct.layout.placements	# type: ignore[attr-defined]
	            if one.name == name)
	# A marker, or an argument typed by one: mostly one of its values, or
	# nearly every call is refused by both, and that compares little.
	values = (markers or {}).get(held.type_name or "")
	if values and rng.random() < 0.85:
		return rng.choice(values)
	if held.kind == "opaque" or held.scalar is not None \
			and held.element_bits == 8 and held.sized_by is not None:
		size = rng.choice([0, 1, 5, 17, 300])
		return bytes(rng.randrange(256) for _ in range(size))
	# A tlv region is its items' bytes: CoAP's and protobuf's, whole and not.
	if held.kind == "tlv":
		return rng.choice([b"", b"\xff", b"\xb1a\xff", b"\x08\x01",
		                   b"\xb1a\x01b", b"\x12\x03abc", b"\x12\x05ab"])
	bits = held.scalar.bits
	low, high = ((-(1 << (bits - 1)), (1 << (bits - 1)) - 1)
	             if held.scalar.signed else (0, (1 << bits) - 1))
	return rng.choice([low, high, rng.randint(low, high), rng.randint(low, high),
	                   high + 1, low - 1])


def _lisp(value: object) -> str:
	if isinstance(value, bytes):
		# `'(...)`: PicoLisp's `quote` returns its arguments as a list,
		# so `(quote (1 2))` is `((1 2))`.
		return "'(" + " ".join(str(one) for one in value) + ")" \
			if value else "NIL"
	return str(value)


@pytest.mark.skipif(PIL is None, reason="no PicoLisp")
@pytest.mark.parametrize("schema", EXAMPLES, ids=lambda p: p.parent.name if p.parent.name != "schema" else p.stem)
def test_picolisp_builds_what_python_builds(schema: Path,
		tmp_path: Path) -> None:
	parsed   = load_schema(schema)
	resolved = resolve(parsed, solve(parsed))
	text     = generate(parsed, resolved, schema.stem).text
	built    = [(name, args.split()) for name, args in BUILDER.findall(text)
	            if name in resolved.structs]
	if not built:
		pytest.skip("no struct this slice builds")
	(tmp_path / f"{schema.stem}.l").write_text(text, encoding="ascii")
	out = tmp_path / "py"
	subprocess.run([sys.executable, str(ROOT / "bin" / "situc"), "build",
	                "--target", "python", "--layer", "edit", str(schema),
	                "--out", str(out)], check=True, capture_output=True,
	               timeout=300)
	sys.path.insert(0, str(ROOT / "runtime" / "python"))
	sys.path.insert(0, str(out))
	for cached in (schema.stem, f"{schema.stem}_build", f"{schema.stem}_edit"):
		sys.modules.pop(cached, None)
	try:
		python = importlib.import_module(f"{schema.stem}_build")
	finally:
		sys.path.remove(str(out))

	from situc import ast
	from situc.traverse import marker_literals
	markers = {decl.name: marker_literals(decl, "little",
	                                      resolved.layout.env)
	           + marker_literals(decl, "big", resolved.layout.env)
	           for decl in parsed.decls
	           if isinstance(decl, ast.EndianMarkerDecl)}
	rng = random.Random(schema.stem)
	compared = refused = 0
	for name, args in built:
		struct = resolved.structs[name]
		# `Arg_order`, a struct's argument, is `arg_order` to Python too.
		fields = [arg.lower().removeprefix("arg_").rstrip("_") for arg in args]
		calls  = [[_value(rng, struct, field, markers) for field in fields]
		          for _ in range(12)]
		lines  = ["(load (opt))"]
		for call in calls:
			lines.append(f"(println (situ_{name}_build"
			             f" {' '.join(_lisp(one) for one in call)}))")
		lines.append("(bye)")
		(tmp_path / "drive.l").write_text("\n".join(lines) + "\n",
		                                  encoding="ascii")
		ran = subprocess.run([PIL or "pil", str(tmp_path / "drive.l"),
		                      str(tmp_path / f"{schema.stem}.l")],
		                     capture_output=True, text=True, timeout=120)
		assert ran.returncode == 0, ran.stderr[-2000:]
		said = ran.stdout.strip().split("\n")
		for call, got in zip(calls, said):
			out_buf = bytearray(4096)
			try:
				length = getattr(python, f"build_{name}")(out_buf, *call)
				want = "(" + " ".join(str(one) for one in
				                      out_buf[:length]) + ")"
				if length == 0:
					want = "NIL"
			except Exception:				# noqa: BLE001
				want = "NIL"
				refused += 1
			assert got == want, (name, call, got, want)
			compared += 1
	assert compared
