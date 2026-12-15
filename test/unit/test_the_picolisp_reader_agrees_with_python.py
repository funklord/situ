"""The PicoLisp backend's first slice reads what the Python backend reads
(26.1505).

Every corpus schema, every struct with a PicoLisp getter, random buffers:
each getter's value is compared with the generated Python's property, and
where PicoLisp emits a `validate` its verdict with Python's. PicoLisp is
the fifth reader, and the Python backend the witness it is held to here;
the four already agree among themselves (the differential).
"""
from __future__ import annotations

import importlib.util
import inspect
import random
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
from situc.codegen.c.names import c_name				# noqa: E402
from situc.codegen.python.emit import py_name			# noqa: E402
from situc.traverse import local_name				# noqa: E402
from situc.layout import solve					# noqa: E402
from situc.resolve import resolve				# noqa: E402

PIL      = shutil.which("pil")
EXAMPLES = sorted((ROOT / "example").glob("*/*.situ"))


def _python(schema: Path, out: Path) -> object:
	subprocess.run([sys.executable, str(ROOT / "bin" / "situc"), "build",
	                "--target", "python", str(schema), "--out", str(out)],
	               check=True, capture_output=True, timeout=300)
	sys.path.insert(0, str(ROOT / "runtime" / "python"))
	spec = importlib.util.spec_from_file_location(
		f"pl_witness_{schema.stem}", out / f"{schema.stem}.py")
	assert spec is not None and spec.loader is not None
	module = importlib.util.module_from_spec(spec)
	spec.loader.exec_module(module)
	return module


def _python_answers(module: object, struct: str, fields: list[str],
		validates: bool, data: bytes,
		arms: list[str] | None = None,
		runs: set[tuple[str, str]] | frozenset[tuple[str, str]] = frozenset()
		) -> list[str] | None:
	cls = getattr(module, struct)
	msg = getattr(module, "Message")(bytearray(data))
	try:
		if "length" in inspect.signature(cls.at).parameters:
			view = cls.at(msg, 0, len(data))
		else:
			view = cls.at(msg, 0)
	except Exception:					# noqa: BLE001
		return None			# no view: nothing for a getter to say
	said = [f"{field} " + (" ".join(str(one) for one in
	                                 bytes(getattr(view, py_name(field))))
	                       if (struct, field) in runs
	                       else str(int(getattr(view, py_name(field)))))
	        for field in fields]
	for local in arms or []:
		try:
			said.append(f"{local} {getattr(view, py_name(local))._at}")
		except Exception:				# noqa: BLE001
			said.append(f"{local} -1")
	if validates:
		try:
			view.validate()
			said.append("validate 1")
		except Exception:				# noqa: BLE001
			said.append("validate 0")
	return said


@pytest.mark.skipif(PIL is None, reason="no PicoLisp")
@pytest.mark.parametrize("schema", EXAMPLES, ids=lambda p: p.parent.name)
def test_picolisp_reads_what_python_reads(schema: Path, tmp_path: Path) -> None:
	parsed   = load_schema(schema)
	resolved = resolve(parsed, solve(parsed))
	text     = generate(parsed, resolved, schema.stem).text
	# By the schema's names, not by splitting the emitted ones: `ifd` and
	# `ifd_entry` are both structs, so `situ_ifd_entry_size` splits two ways.
	asked: dict[str, list[str]] = {}
	for shape in resolved.structs.values():
		for placement in shape.layout.placements:
			if f"(de situ_{shape.name}_{placement.name} (Msg At)" in text \
					and placement.path == f"{shape.name}.{placement.name}":
				asked.setdefault(shape.name, []).append(placement.name)
	# Struct arms: an offset where selected, NIL where not.
	arms: dict[str, list[str]] = {}
	for shape in resolved.structs.values():
		for placement in shape.layout.placements:
			if placement.type_name not in resolved.structs:
				continue
			local = c_name(local_name(shape, placement))
			if f"(de situ_{shape.name}_{local} (Msg At)" in text:
				arms.setdefault(shape.name, []).append(local)
				asked.setdefault(shape.name, [])
	# Byte runs, which carry a `_len` beside them: compared as bytes.
	runs = {(struct, field) for struct, fields in asked.items()
	        for field in fields
	        if f"(de situ_{struct}_{field}:len (Msg At)" in text}
	if not asked:
		pytest.skip("no member this slice reads")
	validates = {struct for struct in asked
	             if f"(de situ_{struct}_validate (Msg At)" in text}
	(tmp_path / f"{schema.stem}.l").write_text(text, encoding="ascii")

	rng     = random.Random(schema.stem)
	module  = _python(schema, tmp_path / "py")
	compared = 0
	for struct, fields in sorted(asked.items()):
		least = resolved.structs[struct].layout.size_bits // 8
		buffers = [bytes(rng.randrange(256) for _ in range(least + extra))
		           for extra in (0, 0, 1, 7, 33)]
		# Values a constraint pins are where `validate` turns, so plant
		# them: every buffer once with the pinned bytes the Python view
		# reads back as zero, as a closed check's edge.
		buffers += [bytes(least)]
		lines = ["(load (opt))"]
		for data in buffers:
			lines.append(f"(setq Msg '({' '.join(str(b) for b in data)}))")
			for field in fields:
				if (struct, field) in runs:
					lines.append(f'(prinl "{field} " (glue " "'
					             f' (situ_{struct}_{field} Msg)))')
				else:
					lines.append(f'(prinl "{field} " (situ_{struct}_{field}'
					             ' Msg))')
			for local in arms.get(struct, []):
				lines.append(f'(prinl "{local} " (or (situ_{struct}_{local}'
				             f' Msg) -1))')
			if struct in validates:
				lines.append(f'(prinl "validate " (if (situ_{struct}_validate'
				             f' Msg) 1 0))')
			lines.append('(prinl "--")')
		lines.append("(bye)")
		(tmp_path / "drive.l").write_text("\n".join(lines) + "\n",
		                                  encoding="ascii")
		ran = subprocess.run([PIL or "pil", str(tmp_path / "drive.l"),
		                      str(tmp_path / f"{schema.stem}.l")],
		                     capture_output=True, text=True, timeout=120)
		assert ran.returncode == 0, ran.stderr[-2000:]
		blocks = ran.stdout.split("--\n")
		for data, block in zip(buffers, blocks):
			want = _python_answers(module, struct, fields, struct in validates,
			                       data, arms.get(struct, []), runs)
			if want is None:
				continue
			got  = [line.rstrip() for line in block.strip().split("\n")]
			want = [line.rstrip() for line in want]
			first = next((pair for pair in zip(got, want)
			              if pair[0] != pair[1]), (len(got), len(want)))
			assert got == want, (struct, data.hex(), first)
			compared += 1
	assert compared, "no buffer reached both readers"
