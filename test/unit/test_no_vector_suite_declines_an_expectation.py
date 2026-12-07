"""No language's vector suite declines an expectation in the corpus (26.1312).

A generated suite that cannot compare an expectation says so in its
header -- "N are NOT compared, and why" -- and still passes, so a gap
in one language is a comment nobody reads. Two were found by counting
those comments: C++, Rust and Python compared a byte run the data sizes
as a number or not at all (26.1311), and Rust declined the 28 text
numbers in cpio and ustar that the other three compared (26.1312).

Every corpus vector's expectations are compared in all four languages
now, and this keeps it so: a new vector naming a shape some target
cannot compare fails here, naming the target, the schema and the
reason, rather than passing quietly in that language.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from situc.cli import main

ROOT = Path(__file__).resolve().parents[2]
SUITES = {"c": "_vectors.c", "cpp": "_vectors.cpp", "rust": "_vectors.rs",
          "python": "_vectors.py"}


def _schemas() -> list[Path]:
	return sorted(vectors.with_suffix(".situ")
	              for vectors in [*ROOT.glob("example/*/*.vectors"),
	                              *ROOT.glob("test/schema/*.vectors")]
	              if vectors.with_suffix(".situ").exists())


@pytest.mark.parametrize("target", sorted(SUITES))
def test_every_expectation_is_compared(target: str, tmp_path: Path,
		capsys: pytest.CaptureFixture[str]) -> None:
	schemas = _schemas()
	assert len(schemas) > 50, "the corpus glob found too few schemas"
	declined = []
	for schema in schemas:
		out = tmp_path / schema.stem
		code = main(["gen-tests", str(schema),
		             str(schema.with_suffix(".vectors")),
		             "--target", target, "--out", str(out)])
		capsys.readouterr()
		assert code == 0, f"gen-tests {target} {schema.stem} failed"
		suite = out / f"{schema.stem}{SUITES[target]}"
		assert suite.exists(), suite
		text = suite.read_text(encoding="utf-8")
		if "NOT compared" in text:
			start = text.index("NOT compared")
			declined.append(f"{schema.stem}: {text[start:start + 300]}")
	assert not declined, "\n\n".join(declined)
