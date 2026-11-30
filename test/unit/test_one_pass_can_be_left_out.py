"""`situc build --no-one-pass` leaves the one-pass checks out (26.1201).

They make a recursive struct's check O(n) and cost code: json's C object at
`-Os` grows from 16.8 to 22.7 KB. Which matters is the deployment's
choice, so the flag gives each target the check it had before 26.1196:
no fast function, nothing calling one, and so less code. Verdicts are
the same either way; the four `test_validation_walks_once*` files compare
the two builds on every input.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from situc.cli import main				# noqa: E402

#: What each target's fast check is called.
FAST = {"c": r"_check_fast\(", "cpp": r"check_fast\(",
        "rust": r"fn check_fast\(", "python": r"def _check_fast\("}


def _build(tmp: Path, target: str, *extra: str) -> str:
	tmp.mkdir()
	schema = ROOT / "example" / "json" / "json.situ"
	assert main(["build", str(schema), "--target", target, "--out", str(tmp),
	             *extra]) == 0
	return "".join(path.read_text(encoding="utf-8")
	               for path in sorted(tmp.iterdir()) if path.is_file())


@pytest.mark.parametrize("target", sorted(FAST))
def test_the_flag_leaves_the_fast_checks_out(target: str,
		tmp_path: Path) -> None:
	default = _build(tmp_path / "default", target)
	without = _build(tmp_path / "without", target, "--no-one-pass")
	assert re.search(FAST[target], default), f"{target}: no fast check at all"
	assert not re.search(FAST[target], without), \
		f"{target}: --no-one-pass kept a fast check"
	assert "fast" not in without.lower(), \
		f"{target}: --no-one-pass kept something fast"
	assert len(without) < len(default)
