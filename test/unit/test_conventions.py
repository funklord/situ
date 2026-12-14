"""The source conventions of project.md section 25 are checked by the test
suite, not only by `make lint`, so a violation fails CI wherever it enters."""

from __future__ import annotations

import io
import re
import shutil
import subprocess
import tokenize
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tool"))

import pytest

from situc.cli import FUTURE_LAYERS
from situc.layers import LAYERS
from situc.parser import ATTRIBUTE_NAMES

import python_floor  # noqa: E402
import style_gate  # noqa: E402
from python_floor import declared_floor  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
CFG  = style_gate.load_config(ROOT)


def test_tree_follows_conventions() -> None:
	problems = []
	# `discover` returns the kept list, the raw population it was filtered
	# from and the files each shipped suffix leaves out; the last two exist
	# for the collapse floor and are not this test's business.
	files, _, _ = style_gate.discover(ROOT, CFG)
	for path in files:
		problems.extend(style_gate.check_file(path, ROOT, CFG))

	assert not problems, "\n" + "\n".join(str(problem) for problem in problems)


def test_linter_flags_space_indent(tmp_path: Path) -> None:
	source = tmp_path / "sample.c"
	source.write_text("int main(void)\n{\n    return 0;\n}\n", encoding="ascii")

	problems = style_gate.check_file(source, tmp_path, CFG)

	assert [problem.message for problem in problems] == ["indented 0 tab(s), structure says 1"]


def test_linter_flags_space_before_tab(tmp_path: Path) -> None:
	source = tmp_path / "sample.c"
	source.write_text("int main(void)\n{\n \treturn 0;\n}\n", encoding="ascii")

	problems = style_gate.check_file(source, tmp_path, CFG)

	assert "space before tab in indent" in [problem.message for problem in problems]


def test_linter_allows_alignment_after_tab(tmp_path: Path) -> None:
	source = tmp_path / "sample.c"
	source.write_text("void f(void)\n{\n\tg(a,\n\t  b);\n}\n", encoding="ascii")

	assert style_gate.check_file(source, tmp_path, CFG) == []


def test_linter_allows_block_comment_continuation(tmp_path: Path) -> None:
	source = tmp_path / "sample.c"
	source.write_text("/* one\n * two\n */\n", encoding="ascii")

	assert style_gate.check_file(source, tmp_path, CFG) == []


def test_linter_flags_non_ascii_in_a_c_comment(tmp_path: Path) -> None:
	"""A comment is prose, and prose is ASCII.

	This asserted `non-ASCII byte` until `c_ascii_problems` arrived and gave
	C the same literal exemption Python has. The detection never lapsed --
	only the wording did -- which is the shape of a stale expectation worth
	spelling out: the gate was right and the test was describing an older
	one.
	"""
	source = tmp_path / "sample.c"
	# Spelled as bytes so this file stays ASCII and passes its own check.
	source.write_bytes(b"/* caf\xc3\xa9 */\n")

	problems = style_gate.check_file(source, tmp_path, CFG)

	assert len(problems) == 1
	assert problems[0].message == "non-ASCII '\u00e9' outside a literal"
	assert (problems[0].line, problems[0].col) == (1, 7)


def test_linter_allows_non_ascii_inside_a_c_literal(tmp_path: Path) -> None:
	"""A glyph a program prints is output, in C as in Python.

	The rule's own example is `GREEN('gpg ')`, which is C -- so a scanner
	that exempted only Python literals would have left the rule unenforced
	in the language it was written about.
	"""
	source = tmp_path / "sample.c"
	source.write_text('const char *tick = "\u2713";\n', encoding="utf-8")

	assert style_gate.check_file(source, tmp_path, CFG) == []


def test_linter_allows_non_ascii_inside_a_c_char_literal(
		tmp_path: Path) -> None:
	source = tmp_path / "sample.c"
	source.write_text("static const char c = '\u00e9';\n", encoding="utf-8")

	assert style_gate.check_file(source, tmp_path, CFG) == []


def test_linter_falls_back_to_bytes_when_c_will_not_lex(
		tmp_path: Path) -> None:
	"""An unterminated comment means the scanner lost its place.

	Same contract as the Python side: a file whose literals cannot be
	located is not a file whose prose has been cleared, so the stricter
	whole-file check decides.
	"""
	source = tmp_path / "sample.c"
	source.write_bytes(b"/* caf\xc3\xa9\n")

	problems = style_gate.check_file(source, tmp_path, CFG)

	assert len(problems) == 1
	assert problems[0].message.startswith("non-ASCII byte")


def test_linter_allows_non_ascii_inside_a_python_literal(tmp_path: Path) -> None:
	"""A tick a program prints is output, not prose.

	The ASCII rule governs the text the repository writes about itself, and a
	whole-file byte check cannot tell that from what a program emits. The one
	project that prints status ticks switched the check off to keep them,
	which switched it off for its comments too, and an em dash arrived in
	one. Spelled with escapes so this file stays ASCII bytes throughout.
	"""
	source = tmp_path / "sample.py"
	source.write_text('TICK = "\u2713 ok"\n', encoding="utf-8")

	assert style_gate.check_file(source, tmp_path, CFG) == []


def test_linter_allows_non_ascii_inside_a_python_fstring(tmp_path: Path) -> None:
	"""3.12 splits an f-string into START/MIDDLE/END; 3.11 emits one STRING.

	Both spellings have to allow it, which is why the literal set is built by
	name lookup rather than by naming a token type that 3.11 does not have.
	"""
	source = tmp_path / "sample.py"
	source.write_text('def f(n):\n\treturn f"\u2713 {n}"\n', encoding="utf-8")

	assert style_gate.check_file(source, tmp_path, CFG) == []


def test_linter_flags_non_ascii_in_a_python_comment(tmp_path: Path) -> None:
	source = tmp_path / "sample.py"
	source.write_text("# an em dash \u2014 here\n", encoding="utf-8")

	problems = style_gate.check_file(source, tmp_path, CFG)

	assert len(problems) == 1
	assert "outside a string literal" in problems[0].message
	assert (problems[0].line, problems[0].col) == (1, 14)


def test_linter_falls_back_to_bytes_when_python_will_not_tokenise(
		tmp_path: Path) -> None:
	"""A file nobody can parse is not a file that has been cleared.

	The Python path returns None rather than an empty list when tokenize
	gives up, so the caller reaches the stricter whole-file check instead of
	reading the failure as a pass.
	"""
	source = tmp_path / "sample.py"
	source.write_text("X = (\u2014,\n", encoding="utf-8")

	problems = style_gate.check_file(source, tmp_path, CFG)

	assert len(problems) == 1
	assert problems[0].message.startswith("non-ASCII byte")


def test_linter_flags_trailing_whitespace(tmp_path: Path) -> None:
	source = tmp_path / "sample.c"
	source.write_text("int x;\t\n", encoding="ascii")

	problems = style_gate.check_file(source, tmp_path, CFG)

	assert [problem.message for problem in problems] == ["trailing whitespace"]


def test_linter_flags_missing_final_newline(tmp_path: Path) -> None:
	source = tmp_path / "sample.c"
	source.write_text("int x;", encoding="ascii")

	problems = style_gate.check_file(source, tmp_path, CFG)

	assert [problem.message for problem in problems] == ["no newline at end of file"]


def test_linter_ignores_python_string_content(tmp_path: Path) -> None:
	"""Golden diagnostic texts have a space gutter that is content, not indent."""
	source = tmp_path / "sample.py"
	source.write_text('EXPECTED = """\n   |\n41 | require x;\n   | ^^^^^^^^^^\n"""\n',
	                  encoding="ascii")

	assert style_gate.check_file(source, tmp_path, CFG) == []


# -- the repository layout section (23) -------------------------------------


def test_the_layout_section_lists_every_compiler_module() -> None:
	"""Section 23 is a map of the tree, and `unparse.py` was missing from it.

	A map with a module absent is worse than no map: a reader looking for
	where an expression becomes text again concludes there is nowhere, which
	is how a sixth copy of something gets written.
	"""
	text    = (ROOT / "project.md").read_text(encoding="utf-8")
	section = text[text.index("## 23. Repository layout"):text.index("### 23.1")]
	block   = section[section.index("  situc/"):]
	# To the next entry at exactly two spaces. Slicing at `"\n  "` cut at the
	# first *four*-space line instead, because two spaces is a prefix of four,
	# and the block came out one line long.
	end     = re.search(r"\n  (?=\S)", block[1:])
	block   = block if end is None else block[:end.end()]

	listed = set(re.findall(r"^\s{4}([a-z_0-9]+\.py)\b", block, re.M))
	real   = {path.name for path in (ROOT / "situc").glob("*.py")}

	assert listed == real


# -- the failure classes, across four runtimes ------------------------------


def failure_classes() -> set[str]:
	"""The classes `situ_err_t` names, lowercased and unprefixed."""
	header = (ROOT / "runtime" / "c" / "situ.h").read_text(encoding="utf-8")
	body   = header.split("} situ_err_t;")[0]
	return {name.lower()
	        for name in re.findall(r"SITU_ERR_(\w+)\b", body)}


def test_the_failure_classes_match_the_runtimes() -> None:
	"""One list, four runtimes, and section 20.2 claiming to name it.

	A class C can report and Rust cannot is a condition a Rust consumer has no
	way to express. `truncated` was added to all four by hand, and the fact
	that nothing would have caught a fourth omission is the reason this
	exists. Section 20.2 had listed five of the seven -- `stale` had been
	missing since long before `truncated` was.
	"""
	classes = failure_classes()
	assert classes, "the C enum parses"

	spec = (ROOT / "project.md").read_text(encoding="utf-8")
	line = next(one for one in spec.splitlines()
	            if "distinct codes per failure class" in one)
	listed = spec[spec.index(line):spec.index(line) + 400]
	for name in classes:
		assert name in listed, f"section 20.2 does not name `{name}`"

	# C++ shares the values outright; the other two spell their own.
	cpp    = (ROOT / "runtime" / "cpp" / "situ.hpp").read_text(encoding="utf-8")
	rust   = (ROOT / "runtime" / "rust" / "situ_rt.rs").read_text(encoding="utf-8")
	python = (ROOT / "runtime" / "python" / "situ_runtime.py").read_text(
		encoding="utf-8")

	# Rust has no `Stale`: invalidation there is the borrow checker, so a view
	# outliving a layout-shifting write does not compile and there is no
	# run-time condition to name (26.18). The one exemption, and it is here
	# rather than absent so that a second one has to be argued for.
	compiled_away = {"rust": {"stale"}}

	for name in classes:
		assert f"= SITU_ERR_{name.upper()}" in cpp, f"C++ lacks `{name}`"
		if name not in compiled_away["rust"]:
			assert re.search(rf"^\t{name.capitalize()},", rust, re.M), \
				f"Rust lacks `{name}`"
		# Python raises rather than returning, so a class is an exception
		# type -- `StaleViewError` for `stale`, and so on.
		assert re.search(rf"^class {name.capitalize()}\w*Error", python, re.M), \
			f"Python lacks `{name}`"


# -- the interpreter floor --------------------------------------------------


def test_the_man_page_does_not_say_a_built_rung_is_unbuilt() -> None:
	"""The ladder's documentation, tied to the ladder's own list (26.602).

	`man situc` said four of the six rungs were *decided and not built, and
	asking for one says which phase adds it* -- while `FUTURE_LAYERS` was
	empty and all six built, so a reader was told four features did not
	exist. Nothing caught it: a status claim about what is built goes stale
	in silence, and its falsifier is a commit nobody connects to it.

	So the claim is checked against the structure that decides it rather
	than re-read periodically. `FUTURE_LAYERS` is the CLI's own record of
	which rungs are accepted and then refused by name, so it answers both
	directions: empty means the page must not call any rung unbuilt, and
	non-empty means each named rung must be called unbuilt.
	"""
	page = (ROOT / "packaging" / "situc.1").read_text(encoding="utf-8")
	start = page.index(r"\-\-layer")
	end   = page.index(".TP", start)
	about = page[start:end]

	# `.I <rung>` ON ITS OWN LINE, which is how the page introduces each
	# one -- not `rung in about`. That was the first version and it passed
	# with a rung's description deleted, because the paragraph also says
	# `dns_converse` and `its converse and drive output`: a substring
	# cannot tell a described term from a mention of the same word.
	introduced = {line[3:].strip() for line in about.splitlines()
	              if line.startswith(".I ")}
	for rung in LAYERS:
		assert rung in introduced, (
			f"`man situc` does not introduce the `{rung}` rung as a term; "
			f"it introduces {sorted(introduced)}")

	if not FUTURE_LAYERS:
		assert "not built" not in about, (
			"every rung is built -- `FUTURE_LAYERS` is empty -- and the man "
			"page still says some are not")
	else:
		for rung in FUTURE_LAYERS:
			assert rung in about and "not built" in about, (
				f"`{rung}` is refused by name and the man page does not say "
				f"so")


def test_a_rung_is_numbered_and_a_layer_is_named() -> None:
	"""25.2's convention, checked rather than merely observed.

	`layer` is the axis and its named values -- `--layer relate` -- and `rung`
	is a numbered position on it. "Rung 3" and "`--layer relate`" name the
	same thing from two directions, and neither "layer 3" nor "rung relate"
	is written.

	The reason is that `layer` is already taken. This document says
	"upper-layer protocol", "link-layer CRC", "stuffing at the outermost
	layer" and "the segment length is the IP layer's", because that is the
	word the subject uses; a tool for describing protocol layers cannot
	number its own layers 1 to 6 without colliding with the reader's other
	meaning on every page.

	`doc/decision/` is exempt and stays that way: rule 5 makes those records
	append-only, and the eight uses of `layer <n>` in 0031 and 0032 are
	inside them. Everywhere the text can change, it already follows this.

	**Section 25.2 itself is exempt, and it is the first thing this caught.**
	The section states the rule by naming the spellings it refuses -- neither
	"layer 3" nor "rung relate" is written -- and a regex cannot tell a use
	from a mention. Naming what not to write is what makes a convention
	teachable, so the section stays as written and the sweep skips it. That
	the check found its own definition before it found anything else is the
	evidence that it discriminates.
	"""
	pattern = re.compile(r"\blayer\s+[1-6]\b", re.I)
	rungs   = re.compile(r"\brung\s+(view|edit|relate|frame|converse|drive)\b",
	                     re.I)

	def defining_section(lines: list[str]) -> range:
		"""The span of 25.2, which is allowed to spell what it forbids."""
		start = next((i for i, l in enumerate(lines)
		              if l.startswith("### 25.2 ")), None)
		if start is None:
			return range(0)
		end = next((i for i in range(start + 1, len(lines))
		            if lines[i].startswith(("### ", "## "))), len(lines))
		return range(start, end)

	offences = []
	for path in (ROOT / "project.md", ROOT / "README.md"):
		lines  = path.read_text(encoding="ascii").splitlines()
		exempt = defining_section(lines)
		for number, line in enumerate(lines, start=1):
			if number - 1 in exempt:
				continue
			for found in pattern.finditer(line):
				offences.append(f"{path.name}:{number}: `{found.group(0)}` "
				                f"-- a numbered position is a rung (25.2)")
			for found in rungs.finditer(line):
				offences.append(f"{path.name}:{number}: `{found.group(0)}` "
				                f"-- a named value is a layer (25.2)")

	assert not offences, "\n  ".join(["25.2 is not being followed:"] + offences)

	# The control: a sweep that finds no offences is only evidence if the
	# thing it is checking is there to be got wrong. The two files hold 20
	# uses of `rung <n>` between them, so a floor of 12 leaves room for the
	# prose to move and still fails a document that stopped using the word.
	numbered = sum(len(re.findall(r"\brung\s+[1-6]\b",
	                              (ROOT / name).read_text(encoding="ascii"),
	                              re.I))
	               for name in ("project.md", "README.md"))
	assert numbered >= 12, (
		f"only {numbered} uses of `rung <n>` across project.md and "
		f"README.md; "
		f"this guard is reading the wrong thing, or the convention has been "
		f"abandoned")


def test_section_22_and_pyproject_agree_on_the_floor() -> None:
	"""Two statements of one number, and the section is the one people read."""
	spec = (ROOT / "project.md").read_text(encoding="utf-8")

	assert f"Python {declared_floor()}+" in spec


#: Known-bad and known-good f-strings, the first three legal only from 3.12.
#: The good half is the half that matters: a detector that refuses valid code
#: is worse than the silence it replaces, and three of the four are shapes a
#: naive version gets wrong -- a *different* quote inside the expression, a
#: backslash in the *literal* part, and triple quotes, which may span lines in
#: every version.
_PEP_701_BAD = [
	('x = f"{d["key"]}"\n',        "a string reusing"),
	('x = f"{a +\n     b}"\n',     "split across lines"),
	("x = f\"{'\\n'.join(y)}\"\n", "a backslash inside"),
]
_PEP_701_GOOD = [
	"x = f\"{d['key']}\"\n",
	'x = f"a\\nb {v}"\n',
	'x = f"""\n{v}\n"""\n',
	'x = f"{a}" f"{b}"\n',
]


def test_below_floor_catches_grammar_as_well_as_tokens() -> None:
	"""`below_floor` is two instruments and each is blind where the other sees.

	The f-string control below exercises the tokenizer half. This is the other:
	`ast.parse(feature_version=...)` sees grammar added since the floor, which
	is most of what a new version brings and none of what PEP 701 did. A
	control over one half would leave the other able to break silently, which
	is the mistake the C++ standards work made one language over -- a tool that
	inspects one thing answers for that thing only.

	`match` is the case that keeps this honest: it arrived in 3.10, so it is
	*below* the floor and must pass. A check keyed on "looks modern" fails it.
	"""
	for source in ("type X = int\n", "def f[T](x: T) -> T:\n\treturn x\n"):
		assert python_floor.below_floor(source) != [], source

	for source in ("match x:\n\tcase 1:\n\t\tpass\n", "x = 1\n"):
		assert python_floor.below_floor(source) == [], source


def test_the_f_string_detector_finds_what_it_claims_to() -> None:
	"""The control, and the reason to trust the checks' silence.

	Every module in this tree is clean, so they pass -- and would pass just
	as loudly if the detector were broken. These samples separate the two.
	"""
	if python_floor.FSTRING_START is None:
		pytest.skip("running on 3.11, where the interpreter is the check")

	for source, expected in _PEP_701_BAD:
		found = python_floor.pep_701(source)
		assert any(expected in why for _, why in found), \
			f"missed {expected!r} in {source!r}"

	for source in _PEP_701_GOOD:
		assert python_floor.pep_701(source) == [], f"false positive on {source!r}"


def test_no_module_uses_a_construct_the_floor_cannot_parse() -> None:
	"""The floor check that runs on the machine the code is written on.

	`test_every_module_parses_at_the_declared_floor` below is stronger and
	runs a real interpreter -- where one is installed. It was not installed
	here, and that is the condition its own docstring records as having cost
	six phases: "the machine this was written on runs 3.13 and every test
	passed there". A guard that only fires somewhere else did not fire.

	So this one never skips below a 3.12 floor. It cannot replace running
	3.11 -- `below_floor` knows the grammar plus three tokenizer changes
	where the interpreter knows the language -- but it closes the gap that
	actually opened, and closes it where the code is authored.

	It reads `floor_modules()` rather than `shipped_modules()`, which is a
	wider list by the whole test suite. CI runs the suite at the declared
	floor, so a construct the floor cannot tokenize fails there at collection
	-- and 83 of the 185 modules the floor has to parse were outside this
	gate until that list existed.
	"""
	if python_floor.floor_version() >= (3, 12):
		pytest.skip(f"the floor is {declared_floor()}, where PEP 701 is available")

	failed = []
	for path in python_floor.floor_modules():
		for line, why in python_floor.below_floor(path.read_text(encoding="utf-8")):
			failed.append(f"{path.relative_to(ROOT)}:{line}: {why}")

	assert failed == [], (
		f"Python {declared_floor()} is the declared floor and cannot parse these:\n  "
		+ "\n  ".join(failed))


def test_every_module_parses_at_the_declared_floor() -> None:
	"""An interpreter of the declared version, over every module here.

	`situc` claims Python 3.11 and had not run on it for six phases: one f-string
	in the C++ backend split an expression across lines, which is PEP 701 and
	therefore 3.12. Nothing noticed, because the machine this was written on runs
	3.13 and every test passed there.

	`ast.parse(feature_version=...)` does not catch it -- PEP 701 is a tokenizer
	change and the flag does not reach the tokenizer -- so this runs the real
	interpreter, and skips where that version is not installed. The claim is
	worth a check that sometimes skips: it is the difference between vendoring
	into an embedded build environment and not.
	"""
	floor  = declared_floor()
	python = shutil.which(f"python{floor}")
	if python is None:
		pytest.skip(f"no python{floor} on PATH")

	modules = python_floor.floor_modules()

	failed = []
	for path in modules:
		result = subprocess.run(
			[python, "-c", "import ast, sys; ast.parse(open(sys.argv[1]).read())",
			 str(path)],
			capture_output=True, text=True)
		if result.returncode != 0:
			failed.append(f"{path.relative_to(ROOT)}: "
			              f"{result.stderr.strip().splitlines()[-1]}")

	assert not failed, (
		f"these do not parse on python{floor}, which section 22 and "
		f"pyproject.toml both promise:\n  " + "\n  ".join(failed))


# -- the generated-C build's own list of schemas -----------------------------


def test_a_generated_code_list_has_one_home() -> None:
	"""Which codes generate is one list per family, and it has been three.

	`codegen/c/derived.py` carries a note reading "one list because there
	were two" -- a dispatch and a prototype gate, consolidated after adding a
	code to one of them emitted a definition nothing declared. That pass did
	not find a third copy of `DERIVED_STUFFING` in `traverse.py`, which is
	the one every backend asks the *shape* question of: whether a region's
	decode has a settled interface to call.

	It cost exactly what the first two cost. Adding `slip` and `ppp_async` to
	the generator's copy left `traverse` at three codes, so every backend was
	told a SLIP region had no settled decode and declined an accessor all
	four could have emitted -- the C runtime function present, Rust's safe
	wrapper around it written, and nothing calling either.

	So this asks the question of every such list rather than of the one that
	failed. `DERIVED_LINEAR` exists because of it: `"hamming_7_4"` was a
	literal in the same two places, one code short of the same bug.

	None of this is visible in a diff of the file being edited, which is why
	it is asserted rather than remembered.
	"""
	homes: dict[str, list[str]] = {}
	for path in sorted(ROOT.glob("situc/**/*.py")):
		for name in re.findall(r"^(DERIVED_\w+)\s*=",
		                       path.read_text(encoding="ascii"), re.MULTILINE):
			homes.setdefault(name, []).append(str(path.relative_to(ROOT)))

	assert homes, (
		"no DERIVED_* list found under situc/ -- this is reading the wrong "
		"thing, and an empty set passes as loudly as a real one")

	twice = {name: where for name, where in homes.items() if len(where) > 1}
	assert not twice, (
		f"defined more than once: {twice}; two lists of which codes generate "
		f"is how one of them goes stale without a symptom")


def test_the_generator_reads_the_stuffing_list_it_is_defined_in() -> None:
	"""The other half, which a definition count cannot see.

	`DERIVED_STUFFING` is built in `traverse` from `kernels.STUFFING_BOUNDS`,
	and `codegen.c.derived` imports it from there -- the only direction
	available, since the generator already imports `traverse`. A copy that
	agreed today would satisfy the count above and be exactly the state this
	is about, so the check is object identity rather than equality.
	"""
	from situc.codegen.c import derived
	from situc import traverse

	assert derived.DERIVED_STUFFING is traverse.DERIVED_STUFFING, (
		"the generator does not read the list it is defined in")


def test_the_generated_build_lists_every_schema() -> None:
	"""`test/generated/Makefile` names the schemas it builds, by hand.

	It is the third place in this repository that answers "which schemas are
	there" -- `test/unit/every_schema.py` and the two agreement checks are
	the others -- and the only one nothing held to the tree. That is the shape
	that let `test/schema/edges.situ` go unbuilt in C++ for weeks: a list
	somebody has to remember to extend, extended by somebody who did not.

	The cost of forgetting here is larger than a compile check. Every schema
	in that list gets a capability-conformance suite, a fuzz harness and a
	compiled object, so one left out is a schema whose generated C nothing in
	the build ever runs.
	"""
	block = (ROOT / "test" / "generated" / "Makefile").read_text(
		encoding="utf-8").split("SCHEMAS\t\t:=", 1)[1].split("\nGEN_NAMES", 1)[0]
	listed = set(re.findall(r"[\w./]+\.situ", block))

	real = {str(path.relative_to(ROOT))
	        for path in [*ROOT.glob("example/*/*.situ"),
	                     *ROOT.glob("test/schema/*.situ"),
	                     *ROOT.glob("std/*.situ")]}

	# `std/codecs.situ` declares codec signatures and nothing else: it has no
	# struct, so its generated C is an include guard and a comment, and there
	# is nothing for a check suite or a fuzz harness to reach. `kernels.situ`
	# beside it carries the derived-codec path that does generate code.
	exempt = {"std/codecs.situ"}

	assert listed | exempt == real | exempt, (
		f"in the tree and not built: {sorted(real - listed - exempt)}; "
		f"built and not in the tree: {sorted(listed - real)}")


# ---------------------------------------------------------------------------
# Vocabularies the documents share with the tree
#
# Each of these exists once in code and is repeated in prose, which is the
# shape that goes stale without anybody editing it (26.169, 26.170). The
# check reads the code, never a list written here: a list in the test is a
# third copy, and then two of the three have to be right.


DOCUMENTS = ("README.md", "project.md")


def document(name: str) -> str:
	return (ROOT / name).read_text(encoding="ascii")


def makefile_targets() -> set[str]:
	return set(re.findall(r"^([a-z][a-z0-9-]*):", (ROOT / "Makefile").read_text(
		encoding="ascii"), re.M))


def invoked_make_targets(text: str) -> set[str]:
	"""`make X` where it is a command rather than a verb.

	Which is inside a code span or a fenced block, and nowhere else: prose
	says "make it allocatable" and a pattern that reads the two the same way
	reports `it` as a missing target.
	"""
	found = set(re.findall(r"`make ([a-z][a-z0-9-]*)[^`]*`", text))
	fenced = False
	for line in text.splitlines():
		if line.startswith("```"):
			fenced = not fenced
			continue
		if fenced:
			# One space: the reference list writes a bare `make` in a
			# column, and `make            build the C runtime` names no
			# target called `build`.
			opens = re.match(r"\s*(?:\$ )?make ([a-z][a-z0-9-]*)", line)
			if opens:
				found.add(opens.group(1))
	return found


def test_every_documented_make_target_exists() -> None:
	"""A target renamed out from under a document leaves a command that
	fails, which is worse than one that is missing: a reader runs it."""
	real = makefile_targets()
	for name in DOCUMENTS:
		for target in sorted(invoked_make_targets(document(name))):
			assert target in real, (
				f"{name} names `make {target}`, which the Makefile has no "
				f"rule for")


#: Suffixes worth reading for a cross-reference. Anything else in the tree
#: is generated, binary, or has no prose to carry one.
CITING_SUFFIXES = frozenset({".py", ".c", ".h", ".cpp", ".hpp", ".rs", ".md",
                             ".lua", ".ebnf", ".toml"})


def project_headings() -> tuple[set[str], set[str]]:
	"""Every numbered heading in project.md, and the top-level ones."""
	headings: set[str] = set()
	top:      set[str] = set()
	for line in document("project.md").splitlines():
		found = re.match(r"(#{2,5}) (\d+(?:\.\d+)*)", line)
		if not found:
			continue
		headings.add(found.group(2))
		if len(found.group(1)) == 2:
			top.add(found.group(2))
	return headings, top


def test_every_section_this_tree_cites_exists() -> None:
	"""A citation is a pointer, and a dangling one costs a reader the wrong
	look rather than no look at all.

	`test_walker.py` cited 26.252 for why its probe is 128 bytes long, and
	26.252 was never written -- the single gap in a run of 366 entries, and
	invisible to everything here, because the checks in this file ask
	whether what a document names EXISTS in the tree and none of them asked
	whether what the tree names exists in the document.

	`example/` is excluded: those schemas cite the specifications they
	implement, and MQTT's section 3.3.1 is not this document's. So is
	section 0, which has no subsections and would read every decimal
	fraction in the tree as a citation of one.

	**And so is the next section 26 entry, which may be cited before it is
	written.** 25.0 lands a finding as two commits and the work half cites
	the entry the fold half adds, so without that window the first commit
	of every pair is red here -- not a defect in either commit, but a thing
	somebody bisecting would read as one. One number wide, section 26 only,
	and closing on the next fold; the comment below says what it costs.
	"""
	headings, top = project_headings()
	records = {path.name.split("-")[0]
	           for path in (ROOT / "doc" / "decision").glob("*.md")}
	assert len(records) > 40 and "26" in top, "the population moved"

	# One number may be cited before it is written: the NEXT section 26
	# entry. 25.0 lands a finding as two commits -- the work, then the fold
	# carrying its entry -- and the work's own comments cite that entry by
	# number, so the first half of every pair was red here. Measured on
	# `cfee775`, which cited 26.501 the commit before 26.501 existed.
	#
	# Exactly the next, and only in section 26. A citation of any other
	# absent number is the dangling pointer this test exists for, and the
	# case that produced it is untouched: 26.252 was a gap far BELOW the
	# highest entry rather than beyond it, and 26.419 still is.
	#
	# What this cannot see is a citation of `max + 1` that nobody ever
	# writes, which stops being dangling the moment somebody writes that
	# entry about something else. The window is one number wide and closes
	# on the next fold, which is the narrowest form of the exception that
	# lets the two-commit practice work at all.
	log = sorted(int(name.split(".")[1]) for name in headings
	             if name.startswith("26.") and name.count(".") == 1)
	pending = f"26.{log[-1] + 1}" if log else ""

	listed = subprocess.run(["git", "ls-files"], cwd=ROOT, check=True,
	                        capture_output=True, text=True).stdout.split()
	dangling = []
	for name in listed:
		path = ROOT / name
		if path.suffix not in CITING_SUFFIXES or name.startswith("example/"):
			continue
		for number, line in enumerate(
				path.read_text(encoding="utf-8").splitlines(), 1):
			for cited in re.findall(r"\((\d{1,2}\.\d+(?:\.\d+)?)\)", line):
				if cited.split(".")[0] in top - {"0"} \
						and cited not in headings and cited != pending:
					dangling.append(f"{name}:{number}: section {cited}")
			for cited in re.findall(r"\((00\d\d)\)", line):
				if cited not in records:
					dangling.append(f"{name}:{number}: decision {cited}")

	assert not dangling, "cited and not written:\n" + "\n".join(dangling)


def test_the_documented_check_names_what_check_runs() -> None:
	"""`make check` is the one a contributor is told to run before a commit,
	so what it is said to run has to be what it runs.

	project.md credited `make test` with "pytest, mypy strict, lint, cmocka,
	cross" -- three of which it has never run. `test` is `test-py test-c`;
	the types, the lint and the cross build are `check`. A reader who ran
	`make test` and believed the line had run neither mypy nor the linter,
	which is exactly how this tree spent eight commits with a red
	`typecheck` while its tests passed.

	The README said it correctly the whole time. Two documents in one tree
	described one target two ways, and nothing compared them.
	"""
	makefile = (ROOT / "Makefile").read_text(encoding="ascii")
	needs    = re.search(r"^check:(.*)$", makefile, re.M)
	assert needs, "the Makefile no longer has a `check` rule"
	wanted = needs.group(1).split()
	assert wanted, "`check` has no prerequisites to document"

	described = re.search(r"^make check\s+(.*(?:\n {4,}.*)*)", document("project.md"),
	                      re.M)
	assert described, "project.md no longer describes `make check`"
	for target in wanted:
		assert target in described.group(1), (
			f"project.md's `make check` does not name `{target}`, which is "
			f"one of the targets it runs")


def test_every_require_predicate_is_documented() -> None:
	"""The predicate table is what a schema author writes `require` against,
	and one that exists without being written down is one nobody uses."""
	from situc.requirements import DEFERRED_PREDICATES, PREDICATES

	known = set(PREDICATES) | set(DEFERRED_PREDICATES)

	# The table, not the document. Searching the whole of project.md finds
	# every predicate, because each is discussed in prose somewhere -- so the
	# check passed with the table deleted, and passed a sabotage that renamed
	# a row in it. Found by that sabotage; the first version of this test is
	# the reason the block is located rather than grepped.
	table: list[str] = []
	fenced = False
	for line in document("project.md").splitlines():
		if line.startswith("```"):
			if fenced and any("absolute_static(X)" in held for held in table):
				break
			fenced, table = not fenced, []
			continue
		if fenced:
			table.append(line)
	assert any("absolute_static(X)" in line for line in table), \
		"project.md no longer has a block listing the `require` predicates"

	# `no_realloc(expr)` takes an expression rather than a path, so the
	# argument's spelling is not what identifies the form.
	written = set(re.findall(r"(\w+)\s*\(", "\n".join(table)))
	assert not known - written, (
		f"the `require` table in project.md has no row for: "
		f"{sorted(known - written)}")


# ---------------------------------------------------------------------------
# The README carries every keyword (25.-1)
# ---------------------------------------------------------------------------

def _readme_as_code() -> str:
	"""Every fenced block and inline code span in the README, joined.

	The code spans rather than the whole file, because the prose uses these
	words in other senses: "eight bits with no numeric reading" is not
	`[bits]`, and "the version" is not `[version]`. Matching anywhere in the
	file passes for those two the moment somebody writes an ordinary
	sentence, which is a check that inspected the wrong thing rather than
	nothing.

	Inline spans are matched across newlines: the README hard-wraps, so a
	span like `preamble u8[4] = "..."` runs over the break. A version that
	stopped at the newline reported `preamble` missing while it was there,
	which is the same fault from the other side. (The example carried a
	member name until 26.477 -- `preamble` is anonymous and the named form
	does not parse. The test never depended on that, needing only the
	keyword inside a span, but a docstring quoting a README line should
	quote the line that is there.)
	"""
	readme = (ROOT / "README.md").read_text(encoding="utf-8")
	fenced = re.findall(r"```[\w]*\n(.*?)\n```", readme, re.S)
	prose  = re.sub(r"```[\w]*\n.*?\n```", "\n", readme, flags=re.S)
	return "\n".join(fenced + re.findall(r"`([^`]+)`", prose, re.S))


def _parser_keywords() -> tuple[list[str], list[str]]:
	"""The declaration and member keywords, read off the parser's own source.

	Derived rather than listed, for `test_the_affixes_match_the_emitter`'s
	reason: a hand-written list is a second thing to keep in step, and the
	one it would be checking is the README.
	"""
	source = (ROOT / "situc" / "parser.py").read_text(encoding="ascii")
	decls  = set(re.findall(r'^\t\t\t"(\w+)":\s*self\.parse_\w+,', source, re.M))
	# `tag` and `checksum` share one dispatch line and are spelled `in (...)`.
	members = set(re.findall(r'if token\.text == "(\w+)":', source))
	return sorted(decls), sorted(members | {"tag", "checksum"})


def test_the_readme_names_every_keyword() -> None:
	"""A keyword the README does not carry is one nobody outside this tree
	can find (project.md 25.-1).

	It paid on the first run: `namespace`, `pad_random`, `[non_canonical]`,
	`[require_aligned]`, `[timeout_ms]` and `[retries]` were in the language
	and in no table, and two of them had been for phases.

	No held-out set, deliberately. Every name the parser dispatches on is a
	thing a schema author can write, so "documented somewhere" is the right
	rule for all of them -- and an exemption list here would be the first
	place a new keyword went to avoid the work.
	"""
	held  = _readme_as_code()
	decls, members = _parser_keywords()

	missing = {
		"declaration": [one for one in decls
		                if not re.search(rf"\b{re.escape(one)}\b", held)],
		"member":      [one for one in members
		                if not re.search(rf"\b{re.escape(one)}\b", held)],
		"attribute":   [one for one in sorted(ATTRIBUTE_NAMES)
		                if not re.search(rf"\b{re.escape(one)}\b", held)],
	}

	assert not any(missing.values()), (
		f"the README names no code for these: {missing}. A keyword that "
		f"lands, lands in the README too -- the construct tables and the "
		f"attribute table (project.md 25.-1).")


def test_a_backend_that_did_not_build_fails_the_test() -> None:
	"""`BuildFailed` is a compiler refusing generated code, never a missing one.

	Twelve call sites turned it into a skip reading "could not be built here".
	So a generated header that stopped compiling left the suite green, and
	`test_a_bound_may_name_an_element` compared nothing for eleven days (26.876).
	"""
	skipping = re.compile(r"except fourway\.BuildFailed[^\n]*\n\s*pytest\.skip")
	here = Path(__file__).parent
	found = sorted(path.name for path in here.glob("*.py")
	               if path.name != Path(__file__).name
	               and skipping.search(path.read_text(encoding="utf-8")))
	assert found == []
	# The pattern has to be able to speak, or the empty list above says nothing.
	assert skipping.search("except fourway.BuildFailed as failed:\n"
	                       "\t\tpytest.skip(f\"{failed}\")")


def test_the_readme_check_can_fail() -> None:
	"""The control, and it is not a formality: the scan is three regexes
	over a file, and a wrong one reports everything present.

	A name no parser dispatches on has to come back missing, or the check
	above would pass for a README that said nothing at all.
	"""
	held = _readme_as_code()
	assert not re.search(r"\bnot_a_situ_keyword\b", held)
	assert re.search(r"\bstruct\b", held), "and a real one has to be found"


# ---------------------------------------------------------------------------
# The open register against the records it cites
# ---------------------------------------------------------------------------

def _register_items() -> list[tuple[str, str]]:
	"""26.144's bullets, as (text-with-corrections-applied, raw).

	Strike-through is how this document records a correction, so a struck
	claim is one the entry has already withdrawn and must not be read as
	live. Dropping those spans first is the difference between checking
	what the register SAYS and checking every sentence it has ever said.
	"""
	text = (ROOT / "project.md").read_text(encoding="utf-8")
	start = text.index("### 26.144 ")
	body  = text[start:text.index("\n### ", start + 10)]

	# **Follow the pointer.** The cited entries moved to their own records
	# (26.656), so what stands here is a heading over `Moved to <path>`
	# and the register itself is in the record. Reading the stub parsed
	# zero bullets and the gate said `only 0 register items parsed` --
	# which is this file's own assertion doing its job, since a parser
	# that finds nothing otherwise reports perfect agreement.
	#
	# Written to work on either side of the move rather than switched to
	# the new path: the entry is cited from here by NUMBER, and the number
	# is what survives both.
	moved = re.search(r"Moved to `([^`]+)`", body)
	if moved:
		body = (ROOT / moved.group(1)).read_text(encoding="utf-8")

	found = []
	for raw in re.split(r"\n- ", body)[1:]:
		item = re.sub(r"~~.*?~~", "", raw, flags=re.S)
		found.append((item, raw))
	return found


def test_every_record_opens_with_a_readable_date() -> None:
	"""`Date:` is the shelf-life field, and 643 of them were not dates.

	The bulk move of 2026-10-17 spliced a diff hunk header into the field
	in 643 of 776 records:

	    Date: @ -21417,0 +21418,56 @@ where they parted, twice, in the...

	A record in this directory opens with `Status:` and `Date:` -- that is
	the shape every one of them claims -- so it was broken in 643 places by
	a tool whose output nobody checked, and **nothing in this file looked at
	the field**, which is why it stayed broken for eleven days while the
	`Status:` line beside it was gated.

	26.689 found it and left it, naming the proof a mechanical change over
	many files has to carry. 26.712 did it, and this is the guard: the
	cheapest half of that proof, standing where the next bulk move will meet
	it.

	A date and not merely non-empty, because the value's whole job is to
	tell a reader how old a claim is -- `evidence.md`'s shelf-life rule, in
	the field that exists to serve it.
	"""
	records = sorted((ROOT / "doc" / "decision").glob("*.md"))
	assert len(records) > 400, f"only {len(records)} records; the population moved"

	wrong = []
	for path in records:
		first = re.search(r"^Date:(.*)$", path.read_text(encoding="utf-8"),
		                  re.M)
		if first is None:
			wrong.append(f"{path.name}: no `Date:` line")
		elif not re.match(r"^ \d{4}-\d{2}-\d{2}$", first.group(1)):
			wrong.append(f"{path.name}: `Date:{first.group(1)[:40]}`")

	assert not wrong, ("a record's date is not a date:\n  "
	                   + "\n  ".join(wrong[:8]))


def test_a_record_says_which_rule_governs_it() -> None:
	"""`doc/decision/` holds two kinds of record under two rules.

	A DECISION is append-only: amending one rewrites a position somebody
	may have relied on, so a later record supersedes it instead. A FINDING
	is a running record of what the code does -- struck through when it is
	overtaken, amended when it is wrong -- which is how section 26 was
	written and why 512 of its entries moved here (26.656). The holder set
	the exemption 2026-10-17.

	**So the `Status:` line has to say which rule applies**, because a
	distinction between two kinds of file that lives only in prose is one
	that drifts: the next finding written by hand takes `accepted` from
	the file beside it and is append-only by accident.

	Keyed on the filename, which is the other half of the same
	convention -- `26.NNN-slug.md` keeps the number it is cited by, where
	a decision takes the next in the `NNNN` sequence.

	**It asks for the word `recorded` and not for the word `accepted`,
	which is the first thing this test got wrong.** A decision's status
	is a SENTENCE its author writes: 0031's reads *"the enumeration is
	accepted; the mechanism is superseded in part"*, and three more carry
	a clause about when or how far. That is more informative than a
	keyword and not something a convention test should flatten. What has
	to be unambiguous is only which RULE governs the file, so this checks
	that a finding says `recorded` and that a decision does not.
	"""
	records = sorted((ROOT / "doc" / "decision").glob("*.md"))
	assert len(records) > 400, f"only {len(records)} records; the population moved"

	wrong = []
	for path in records:
		first = re.search(r"^Status:\s*(\S+)", path.read_text(encoding="utf-8"),
		                  re.M)
		said = (first.group(1).strip().rstrip(".,;").lower() if first
		        else "(no Status line)")
		finding = path.name.startswith("26.")
		if finding and said != "recorded":
			wrong.append(f"{path.name}: a finding says {said!r}, not 'recorded'")
		elif not finding and said == "recorded":
			wrong.append(f"{path.name}: a decision says 'recorded', so the "
			             f"append-only rule reads as exempt")

	assert not wrong, ("a record does not say which rule governs it:\n  "
	                   + "\n  ".join(wrong[:8]))


def test_the_open_register_agrees_with_the_records_it_cites() -> None:
	"""26.144 says which decision records are built; the records say too.

	A register is written as STATUS, so nothing in it goes stale loudly --
	its own opening paragraph says exactly that and answers it with a
	dated manual check. That check was 23 days old when this was written
	and its first claim was false: it said 0045 and 0046 still read
	`Status: proposed`, and both had been accepted the day after and built
	since. Three of the four items reading "not yet built" had been built,
	each on a date the record itself carries.

	So the duplication is the problem and a fresher date is not the fix. A
	record's `Status:` line is machine-readable and the register restates
	it in prose; this asks the two to agree, which is the only version
	that cannot rot between readings.

	It checks one direction. A record saying `built` under an item saying
	`not yet built` is a contradiction. The reverse -- a register calling
	something built that the record does not -- is not asserted here,
	because a record's Status is the author's summary and lags a build by
	however long it takes them to write the line.

	**What it cannot see, pinned rather than left to be discovered.** It
	compares two PROSE claims, so it is satisfied whenever they agree --
	and two copies of one stale sentence agree perfectly. 0017's Rust
	item read `Not yet built` in the register and `**Not yet built.**` in
	the record's own amendment, both of them written the day before the
	thing was built, and no comparison between them could have said so.
	What caught it was generating the code and looking: the Rust module
	for a codec-using schema holds zero `extern "C"`.

	So a cited record whose `Status:` never says `built` -- 0017's says
	`accepted`, recording its builds in the body -- is invisible to the
	loop below even when cited. The assertion at the end closes the
	uncited half, which is the half that can be closed mechanically.
	"""
	statuses = {}
	for path in sorted((ROOT / "doc" / "decision").glob("*.md")):
		text  = path.read_text(encoding="ascii")
		# The Status block, which runs to the next `Key:` line: these
		# records write a status as a sentence and wrap it, so the first
		# line alone says `accepted 2026-09-04;` and drops the half that
		# says when it was built.
		block = re.search(r"^Status:(.*?)(?=^[A-Z][a-z]+:)", text,
		                  re.S | re.M)
		statuses[path.name.split("-")[0]] = (
			block.group(1).strip().lower() if block else "")

	assert len(statuses) > 40, "the population moved"

	items = _register_items()
	assert len(items) > 8, f"only {len(items)} register items parsed"

	# The instrument, before the finding. Every piece of it has to be shown
	# alive, and NOT by requiring that a disagreement exist: the first
	# version asserted that some item both cited a record and claimed to be
	# unbuilt, which passed while the register was wrong and went red the
	# moment it was corrected. An assertion that demands the bad state
	# persist is worse than none -- it is 26.510's dead-cell loop with the
	# polarity flipped, and it fails in the commit that fixes the thing.
	seen = {number for _, raw in items
	        for number in re.findall(r"doc/decision/(\d{4})-", raw)}
	assert seen, "no register item cites a decision record"
	assert seen <= set(statuses), f"cited but absent: {sorted(seen - set(statuses))}"
	assert any("built" in statuses[number] for number in seen), (
		"no cited record's Status says `built`, so this cannot tell a "
		"built one from an unbuilt one")

	wrong = []
	for item, raw in items:
		# The CLAIM is read from the corrected text and the CITATION from
		# the raw: an item's record path usually sits inside the struck
		# span, because what was struck is the sentence naming the record
		# and its old status. Reading both from the stripped text finds no
		# citation at all.
		if not re.search(r"not (yet )?built", item, re.I):
			continue
		for number in set(re.findall(r"doc/decision/(\d{4})-", raw)):
			status = statuses.get(number, "")
			if "built" in status:
				summary = " ".join(status.split())[:110]
				wrong.append(f"{number}: the register says it is not built "
				             f"and the record says {summary!r}")

	assert not wrong, "the register and the records disagree:\n  " \
	                  + "\n  ".join(wrong)

	# The population, not the cell. Everything above runs only for an item
	# that CITES a record, so an item claiming to be unbuilt and naming no
	# record is outside the check entirely -- and the loop over an empty
	# set passes exactly as loudly as a real one.
	#
	# That is not hypothetical: it is how 0017's Rust item stayed stale for
	# 25 days. It was the only item in the register claiming `not yet
	# built`, it cited no record, so `wrong` was computed over nothing and
	# this test was green throughout. Asserting the partition is what stops
	# the next such item being added silently.
	uncited = [" ".join(item.split())[:90] for item, raw in items
	           if re.search(r"not (yet )?built", item, re.I)
	           and not re.findall(r"doc/decision/(\d{4})-", raw)]
	assert not uncited, (
		"a register item claims it is not yet built and cites no decision "
		"record, so nothing above can check it:\n  " + "\n  ".join(uncited))


#: One axis row: the domain and the meaning, whitespace-flattened, because
#: the two files wrap their table differently and a wrap is not a
#: disagreement about the lattice.
def _axis_rows(text: str) -> dict[str, tuple[str, str]]:
	out: dict[str, tuple[str, str]] = {}
	for line in text.splitlines():
		found = re.match(r"\|\s*`(\w+)`\s*\|(.*?)\|(.*?)\|\s*$", line)
		if found:
			out[found.group(1)] = (" ".join(found.group(2).split()),
			                       " ".join(found.group(3).split()))
	return out


def test_the_extracted_axes_document_matches_section_11_1() -> None:
	"""`doc/capability-axes.md` is a copy, and nothing was checking it.

	Its own header says it is extracted from project.md section 11.1 and
	that "where the two disagree, project.md is authoritative and this file
	is the bug". That is a rule with nothing enforcing it, which is the
	same shape as a vendored file nobody diffs against upstream.

	Measured when this was written: 7 of the 13 rows disagreed, and two of
	them disagreed about the LATTICE rather than the prose -- the doc's
	`offset` was missing `DataPlaced` and `Scanned`, and its `repr` was
	missing `TextConverted`. A normative document was declaring domains
	with values left out, and had been since the text-vocabulary work added
	them. The `auth` row still said `Covered(tag)` where 11.1 says
	`Covered(obligation)`.

	Nothing surfaced it because nothing read the file: one comment in
	`situc/capability.py` cites it and no test did.
	"""
	spec = (ROOT / "project.md").read_text(encoding="ascii")
	start, end = spec.index("### 11.1"), spec.index("### 11.2")

	theirs = _axis_rows(spec[start:end])
	ours   = _axis_rows((ROOT / "doc" / "capability-axes.md")
	                    .read_text(encoding="ascii"))

	# The population first. An extraction that silently matches nothing
	# would make every assertion below vacuous, and a table that grows an
	# axis has to be noticed rather than skipped.
	assert len(theirs) == 13, f"11.1 has {len(theirs)} axis rows, not 13"
	assert len(ours) == 13, f"the axes document has {len(ours)} rows, not 13"

	assert set(theirs) == set(ours), (
		f"only in 11.1: {sorted(set(theirs) - set(ours))}; "
		f"only in the document: {sorted(set(ours) - set(theirs))}")

	wrong = [f"{axis}:\n    11.1: {theirs[axis]}\n    doc : {ours[axis]}"
	         for axis in sorted(theirs) if theirs[axis] != ours[axis]]
	assert not wrong, ("the extracted axes document has drifted from "
	                   "section 11.1, which is authoritative:\n  "
	                   + "\n  ".join(wrong))
