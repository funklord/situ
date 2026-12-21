"""A check asks which arm is present before opening it (26.1214, 26.1215).

A variant's check validated each struct arm through the arm's accessor,
which refuses an arm that is not present -- so a JSON value opened all
five of its arms, and each absent one read `kind` behind its whitespace
before refusing. Python raised and caught four exceptions per value; C,
C++ and Rust each read the discriminant five more times.

Each backend now asks the arm's present test first, spelled by the same
helper as the accessor's refusal, and holds the discriminant once where
its getter guards its own read. C++ and Rust guard only a discriminant
of no static offset: at a static one the test is one more read for the
arm that is present, and their HPACK blocks paid 10 to 14 per cent for it.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from situc.cli import read_source			# noqa: E402
from situc.codegen.c import emit as c_emit		# noqa: E402
from situc.codegen.cpp import emit as cpp_emit		# noqa: E402
from situc.codegen.python import emit as python_emit	# noqa: E402
from situc.codegen.rust import emit as rust_emit	# noqa: E402
from situc.layout import solve				# noqa: E402
from situc.parser import parse				# noqa: E402
from situc.resolve import resolve			# noqa: E402


def _texts(stem: str) -> dict[str, str]:
	parsed   = parse(read_source(ROOT / "example" / stem / f"{stem}.situ"))
	resolved = resolve(parsed, solve(parsed))
	return {
		"c": c_emit.generate(parsed, resolved, stem).source,
		"cpp": "\n".join(cpp_emit.generate(parsed, resolved, stem)
		                 .files().values()),
		"rust": "\n".join(rust_emit.generate(parsed, resolved, stem)
		                  .files().values()),
		"python": python_emit.generate(parsed, resolved, stem).module,
	}


def _function(text: str, head: str) -> str:
	start = text.index(head)
	return text[start:text.index("\n}\n", start)]


def test_json_value_asks_for_its_arm_once() -> None:
	texts = _texts("json")
	body = _function(texts["c"], "static situ_err_t situ_value_check_below("
	                 "situ_view_t view, uint32_t *which)\n{")
	assert body.count("situ_value_kind_get(view)") == 1, body
	held = re.search(r"const uint8_t (at_once_\d+) = situ_value_kind_get", body)
	assert held is not None
	for value, arm in ((123, "object"), (91, "array"), (34, "string")):
		assert (f"!({held.group(1)} != {value}u) ? situ_value_body_as_{arm}"
		        "_view(view, &arm) : SITU_ERR_VERSION") in body, arm
	assert "match if (at_once_0 as usize) == 34 { self.body_as_string() }" \
		" else { Err(Error::Version) } {" in texts["rust"]
	assert re.search(r"got = !\((?:at_once_\d+|this->kind\(\)) != 34u\)"
	                 r" \? body_as_string\(arm\)"
	                 r" : ::situ::rt::err::version;", texts["cpp"])
	# Inside the `try` a recursive method has for its frames (26.1585).
	assert re.search(r"\n\t\t\tif at_once_\d+ == 34:\n\t\t\t\ttry:\n"
	                 r"\t\t\t\t\t_arm_body_as_string = self\.body_as_string\n",
	                 texts["python"])


def test_a_static_discriminant_is_not_asked_twice_in_cpp_or_rust() -> None:
	"""HPACK's representation is read at the start of its field: asked
	ahead of the accessor it was a second read of the arm present."""
	texts = _texts("hpack")
	assert "match if " not in texts["rust"]
	assert "? ::situ::rt::err::version" not in texts["cpp"] \
		and not re.search(r"got = !\(.*\) \? \w+\(arm\)", texts["cpp"])
