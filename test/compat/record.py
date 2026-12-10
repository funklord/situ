"""What a release promised, written down once: `record.py v1.0 OUTPUT`.
And what building its schemas costs today: `record.py --cost RELEASE.json.xz`.

Takes the release's own tree out of git, builds each of its schemas with its
own `situc` in four languages, and keeps the schemas, the vectors, the wire
contracts, what the generated code declared and what its Python answered about
every vector. `test/unit/test_what_1_0_promised_still_holds.py` reads it, so
that the check needs neither the tag nor the old compiler, which is slow.

Run at a release and not after: the file is what was shipped. The cost is
the other way about, written again into `cost.json` whenever it has changed
for a reason: the schemas are the release's and stay as they are, so what
moves it is the compiler.
"""

from __future__ import annotations

import io
import json
import lzma
import subprocess
import sys
import tarfile
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT), str(Path(__file__).resolve().parent)]

import surface							# noqa: E402
from situc.diagnostics import Source		# noqa: E402
from situc.codegen.c.vectors import parse_vectors	# noqa: E402


def cases(vectors: Path) -> list[list[str]]:
	"""Each vector's name, struct and bytes; the name made its own by where
	it stands, since two structs may call theirs alike."""
	if not vectors.exists():
		return []
	read = parse_vectors(Source(str(vectors), vectors.read_text()))
	return [[f"{at} {one.struct} {one.name}", one.struct, one.data.hex()]
	        for at, one in enumerate(read)]


def cost(release: str) -> int:
	with lzma.open(release, "rt", encoding="utf-8") as shipped:
		files = json.load(shipped)["files"]
	with tempfile.TemporaryDirectory() as held:
		tree = Path(held) / "tree"
		for name, text in files.items():
			(tree / name).parent.mkdir(parents=True, exist_ok=True)
			(tree / name).write_text(text, encoding="utf-8")

		def one(name: str) -> dict[str, int]:
			calls: dict[str, int] = {}
			surface.build(ROOT, tree / name, Path(held) / "out" / name, calls)
			return calls

		names = sorted(name for name in files if name.endswith(".situ"))
		with ThreadPoolExecutor(8) as pool:
			found = dict(zip(names, pool.map(one, names)))
	(ROOT / "test/compat/cost.json").write_text(
		json.dumps(found, indent="\t", sort_keys=True) + "\n")
	return 0


def main() -> int:
	if sys.argv[1] == "--cost":
		return cost(sys.argv[2])
	tag, output = sys.argv[1:3]
	with tempfile.TemporaryDirectory() as held:
		tree = Path(held) / "tree"
		packed = subprocess.run(["git", "-C", str(ROOT), "archive", tag],
		                        check=True, capture_output=True).stdout
		with tarfile.open(fileobj=io.BytesIO(packed)) as archive:
			archive.extractall(tree, filter="data")

		schemas = sorted(path for pattern in (
			"example/*/*.situ", "std/*.situ", "test/schema/*.situ")
			for path in tree.glob(pattern))

		def one(schema: Path) -> dict[str, object]:
			out   = Path(held) / "out" / schema.stem
			found = surface.build(tree, schema, out)
			asked = cases(schema.with_suffix(".vectors"))
			print(schema.stem, {target: len(names) for target, names
			                    in found.items()}, len(asked), flush=True)
			return {
				"declares": {target: sorted(names)
				             for target, names in found.items()},
				"cases":    asked,
				"answers":  surface.read(tree / "runtime/python",
				                         out / "python" / f"{schema.stem}.py",
				                         asked) if asked else {},
			}

		with ThreadPoolExecutor(8) as pool:
			made = dict(zip((str(path.relative_to(tree)) for path in schemas),
			                pool.map(one, schemas)))
		files = {str(path.relative_to(tree)): path.read_text(encoding="utf-8")
		         for schema in schemas
		         for path in (schema, schema.with_suffix(".situ.wire"))
		         if path.exists()}

	with lzma.open(output, "wt", encoding="utf-8") as out:
		json.dump({"release": tag, "files": files, "schemas": made}, out,
		          sort_keys=True)
	return 0


if __name__ == "__main__":
	sys.exit(main())
