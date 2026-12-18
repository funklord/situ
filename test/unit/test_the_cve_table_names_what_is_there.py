"""test/cve/verdict.tsv: what a generated reader does about 266 CVEs (26.1538).

The judgement is a person's reading of each advisory and no test can make it.
What one can hold is that the table is whole and that what it says refuses a
fault is in the schema it names, so a rename or a lost rule is not left
claiming something.
"""
from __future__ import annotations

import re
from collections import Counter
from pathlib import Path

from situc.cli import analyse
from situc.parser import parse

ROOT  = Path(__file__).resolve().parents[2]
TABLE = ROOT / "test" / "cve" / "verdict.tsv"
AREAS = {"authorization", "crypto", "lifetime", "pixel", "random", "resource",
         "state", "text", "undescribed", "unspecified", "writer"}


def _rows() -> list[list[str]]:
	return [line.split("\t") for line in TABLE.read_text().splitlines()
	        if line and not line.startswith("#")]


def test_every_row_is_one_cve_and_one_verdict() -> None:
	rows = _rows()
	assert all(len(row) == 4 and re.fullmatch(r"CVE-\d{4}-\d{4,}", row[0])
	           for row in rows)
	assert len({row[0] for row in rows}) == len(rows) == 266
	for _, _, verdict, where in rows:
		if verdict == "caller":
			assert where in AREAS, where
		else:
			assert (where == "-") == (verdict == "out"), (verdict, where)
			assert verdict in ("out", "prevents", "narrows"), verdict


def test_what_refuses_it_is_in_the_schema_named() -> None:
	named = {where for _, _, verdict, where in _rows()
	         if verdict in ("prevents", "narrows")}
	assert len(named) > 25
	held: dict[str, set[str]] = {}
	for where in sorted(named):
		stem, _, name = where.partition(":")
		if stem not in held:
			source, resolved, _ = analyse(
				ROOT / "example" / stem / f"{stem}.situ")
			parsed = parse(source)
			held[stem] = set(resolved.structs) | {
				one.name for one in parsed.whens()} | {
				one.name for one in parsed.relations()}
		assert name in held[stem], where


def test_the_figures_the_readme_quotes_are_the_tables() -> None:
	"""The README's copy of the same figures, *What a generated reader
	prevents*, held as project.md's is."""
	counted = Counter(row[2] for row in _rows())
	text = " ".join((ROOT / "README.md").read_text(encoding="utf-8").split())
	scope = sum(counted.values()) - counted["out"]
	assert (f"{sum(counted.values())} of them" in text
	        and f"Of the {scope} in scope {counted['prevents']} "
	        f"({round(100 * counted['prevents'] / scope)}%) are prevented and "
	        f"{counted['narrows']} ({round(100 * counted['narrows'] / scope)}%) "
	        "narrowed" in text and f"The other {counted['out']}" in text)


def test_the_figures_project_md_quotes_are_the_tables() -> None:
	"""A figure written by hand is the copy nobody recounts."""
	counted = Counter(row[2] for row in _rows())
	text = (ROOT / "project.md").read_text(encoding="utf-8")
	start = text.index("### 26.1538 ")
	section = text[start:text.index("\n### ", start)]
	scope = sum(counted.values()) - counted["out"]
	assert (f"Of the {scope} in scope {counted['prevents']} "
	        f"({round(100 * counted['prevents'] / scope)}%) are prevented and "
	        f"{counted['narrows']} ({round(100 * counted['narrows'] / scope)}%) "
	        "narrowed") in " ".join(section.split())
