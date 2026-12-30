"""A struct is measured though one of its arms is a run of records (26.1788).

    struct it { parameter u8 n [stream]; u8 z[n]; }
    struct s  { u8 n; variant v switch (n) { case 0: none none;
                                             default: it(n = n) x[2]; } }
    struct r  { u8 k; s run[remaining]; }

`traverse` said that an `s` can be measured, and no backend's arm gave such a
run a length. C wrote no walk of `run`, and did not build at all where one `s`
stood alone; C++ and Rust called an `extent` nobody wrote; Python raised
AttributeError from every accessor of the run and from `validate`.

One with a member of no fixed size behind that arm was measured by none of the
four, which placed no such member; since 26.1877 it is as any other.

Each way an arm's run ends, and each place an `s` may stand, is asked of the
four, of both walkers and of PicoLisp, over messages drawn from few bytes so
that most of them parse a good way; and of tshark over some of them.
"""
from __future__ import annotations

import random
import re
import shutil
from pathlib import Path

import pytest

import fourway
from test_a_dissector_holds_a_value_to_its_check import (
	shown_by_tshark, walker_says)
from test_the_picolisp_reader_agrees_with_python import _reads_as_python
from test_walker_c import (VERDICT, _build_driver, _inline_image, c_verdict,
                           python_verdict, shape_named_text)
from walker import report

TSHARK    = shutil.which("tshark")
TEXT2PCAP = shutil.which("text2pcap")

HEAD = """target buffer;
endian big;
struct none { }
struct it { parameter u8 n [stream]; u8 z[n]; }
struct jt { u8 l; u8 z[l]; }
struct tree [depth = 6] { u8 l; tree kids[l]; }
struct two { u8 a [max = 3]; u8 b; }
"""

#: What `s` holds in its other arms, and where it stands.
ARM   = "struct s { u8 n; variant v switch (n) { case 0: none none; %s } }\n"
TO_THE_END = "struct r { u8 k; s run[remaining]; }\n"
COUNTED    = "struct r { u8 k; s run[k]; u8 e; }\n"
ALONE      = "struct r { u8 k; s one; u8 e; }\n"

SHAPES = {
	"argued":            ARM % "default: it(n = n) x[2];" + TO_THE_END,
	"argued_counted":    ARM % "default: it(n = n) x[n];" + COUNTED,
	"argued_alone":      ARM % "default: it(n = n) x[2];" + ALONE,
	"argued_single":     ARM % "default: it(n = n) x;" + TO_THE_END,
	"no_variant":        "struct s { u8 n; it(n = n) x[2]; }\n" + TO_THE_END,
	"two_arms":          ARM % "case 1: it(n = n) y[n]; default: jt x[2];"
	                     + COUNTED,
	"plain":             ARM % "default: jt x[2];" + TO_THE_END,
	"plain_alone":       ARM % "default: jt x[n];" + ALONE,
	"by_a_field_before": "struct s { u8 c; u8 n; variant v switch (n) {"
	                     " case 0: none none; default: jt x[c]; } }\n"
	                     + COUNTED,
	"terminated":        ARM % 'default: jt x[] until "\\xff";' + TO_THE_END,
	"terminated_alone":  ARM % 'default: jt x[] until "\\xff";' + ALONE,
	"terminated_fixed":  ARM % 'default: two x[] until "\\xff";' + COUNTED,
	"ruled":             ARM % "default: jt x[] while (l != 0);" + TO_THE_END,
	"ruled_capped":      ARM % "default: jt x[] while (l != 0) max 2;"
	                     + COUNTED,
	"to_the_end":        ARM % "case 1: u8 w; default: jt x[remaining];"
	                     + "struct r { u8 k; s one; }\n",
	"followed":          "struct s { u8 n; variant v switch (n) {"
	                     " case 0: none none; default: jt x[2]; } u8 t; }\n"
	                     + COUNTED,
	"before_the_rest":   "struct s { u8 n; variant v switch (n) {"
	                     " case 0: none none; default: jt x[2]; }"
	                     " u8 t[remaining]; }\nstruct r { u8 k; s one; }\n",
	"of_a_tree":         ARM % "default: tree x[2];" + COUNTED,
	"counted_from_outside":
		"struct s { parameter u8 m [stream]; u8 n; variant v switch (n) {"
		" case 0: none none; default: jt x[m]; } }\n"
		"struct r { u8 k; s(m = k) run[2]; u8 e; }\n",
}

#: What may stand behind that arm, each of a length the bytes say (26.1877).
BEHIND = {
	"counted_bytes": "u8 m; u8 y[m];",
	"counted_kids":  "u8 c; s kids[c];",
	"a_record":      "jt y;",
	"a_variant":     "u8 m; variant w switch (m) { case 0: none no;"
	                 " default: jt y; }",
	"its_own_value": "variant w switch (n) { case 0: none no;"
	                 " default: jt y; }",
}
SHAPES.update({
	f"behind_{name}": (ARM % "default: jt x[2];").replace(
		"struct s", "struct s [depth = 24]" if "kids" in name
		else "struct s").replace("} }", "} " + behind + " }") + COUNTED
	for name, behind in BEHIND.items()})

ALPHABET = b"\x00\x00\x01\x01\x02\x02\x03\xff"


def _messages(name: str, how_many: int) -> list[bytes]:
	rng = random.Random(name)
	return [bytes(rng.choice(ALPHABET) for _ in range(rng.randrange(1, 16)))
	        for _ in range(how_many)]


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs gcc, g++ and rustc")
@pytest.mark.parametrize("name", SHAPES)
def test_every_reader_measures_it_alike(name: str, tmp_path: Path) -> None:
	text   = HEAD + SHAPES[name]
	schema = tmp_path / "unit.situ"
	schema.write_text(text, encoding="ascii")
	drivers = fourway.build(tmp_path, schema)
	image   = _inline_image(text)
	shape   = shape_named_text(text, "r")
	walker  = _build_driver(tmp_path, image, VERDICT)
	wrong: list[str] = []
	verdicts: dict[str, int] = {}
	for frame in _messages(name, 60):
		said = {target: fourway.answers(command, frame, tmp_path)
		        for target, command in drivers.items()}
		wrong += [f"{frame.hex(' ')}: {target} differs from C"
		          for target, one in said.items() if one != said["c"]]
		# The root's own verdict: a frame below its least has no view.
		own    = re.search(r"^-- r\n(?:(?!-- ).*\n)*?validate (\d)", said["c"],
		                   re.M)
		judged = own[1] if own else "1"
		walked = python_verdict(image, frame, shape)
		# A tree past its `[depth]` the walkers do not follow, wherever it is.
		if walked != judged and (walked, judged == "0") != ("cannot-say", False):
			wrong.append(f"{frame.hex(' ')}: C {judged}, walker {walked}")
		compiled = c_verdict(tmp_path, image, frame, shape, drive=walker)
		if compiled != walked:
			wrong.append(f"{frame.hex(' ')}: walkers {walked}, {compiled}")
		verdicts[walked] = verdicts.get(walked, 0) + 1
	assert not wrong, f"{len(wrong)}:\n" + "\n".join(wrong[:12])
	# Some taken and some refused, or the agreement is of one path.
	assert verdicts.get("0", 0) >= 5 and len(verdicts) >= 2, verdicts


#: A record whose codec says no length, which nobody steps over.
LUMP = """codec c { expansion = ratio_bounded(2, 1); seekable = none; }
struct lump { u8 len; coded x(c) { u8 d[len]; } }
"""


def test_what_none_can_measure_is_declined_by_all(tmp_path: Path) -> None:
	"""The arm's records say no length, so neither does the variant nor `s`,
	and `run` steps over none."""
	schema = tmp_path / "unit.situ"
	schema.write_text(
		HEAD + LUMP + (ARM % "default: lump x[2];").replace(
			"} }", "} u8 m; u8 y[m]; }") + COUNTED, encoding="ascii")
	# Built: a header calling what it declined to write does not get here.
	fourway.build(tmp_path, schema)
	for suffix in ("h", "hpp", "rs", "py"):
		(written,) = tmp_path.rglob(f"unit.{suffix}")
		text = " ".join(written.read_text(encoding="ascii").split())
		assert "one `s` cannot be" in text, suffix


@pytest.mark.skipif(shutil.which("pil") is None, reason="no PicoLisp")
@pytest.mark.parametrize("name", SHAPES)
def test_picolisp_measures_it_as_python_does(name: str, tmp_path: Path) -> None:
	schema = tmp_path / "unit.situ"
	schema.write_text(HEAD + SHAPES[name], encoding="ascii")
	schema.with_suffix(".vectors").write_text("".join(
		f"r case{at} {frame.hex(' ')}\n"
		for at, frame in enumerate(_messages(name, 60))), encoding="ascii")
	_reads_as_python(schema, tmp_path)


@pytest.mark.skipif(TSHARK is None or TEXT2PCAP is None,
                    reason="needs tshark and text2pcap")
@pytest.mark.parametrize("name", SHAPES)
def test_tshark_calls_malformed_what_is_refused(name: str,
		tmp_path: Path) -> None:
	cases = [("r", frame.hex(" "), None) for frame in _messages(name, 60)]
	said, image = shown_by_tshark(tmp_path, HEAD + SHAPES[name], cases)
	wrong = []
	for (struct, frame, _), experts in zip(cases, said):
		walked = walker_says(image, struct, bytes.fromhex(frame))
		if bool(experts) == (walked == report.CLEAN):
			wrong.append(f"{frame}: tshark {sorted(experts)}, walker {walked}")
	assert not wrong, f"{len(wrong)}:\n" + "\n".join(wrong[:12])
