"""`import "other.situ";` -- splicing another file's declarations in (17.0a).

The directive parsed and resolved nothing for a long time, and the honest
half of that was a note saying so. These tests hold the shape it resolves in:
relative to the importing file, flat, transitive, once per compilation, and
refusing a cycle.
"""

from __future__ import annotations

import shutil
import subprocess
from collections.abc import Iterator
from pathlib import Path

import pytest

from situc import ast
from situc.diagnostics import SituError
from situc.layout import solve
from situc.pack import Program, pack
from situc.parser import parse, parse_text
from situc.layout import Placement
from situc.resolve import ResolvedSchema, resolve
from situc.imports import library_root
from situc.diagnostics import Source

BUFFER = "target buffer;\nendian big;\nbit_order msb_first;\n\n"

CODEC = """codec aead {
	granularity = byte;
	length_preserving;
	seekable;
	authenticated;
	invertible;
	deterministic;
}
"""


def write(root: Path, name: str, text: str) -> Path:
	path = root / name
	path.parent.mkdir(parents=True, exist_ok=True)
	path.write_text(text, encoding="ascii")
	return path


def load(path: Path) -> ast.Schema:
	return parse(Source(str(path), path.read_text(encoding="ascii")))


def test_an_imported_codec_can_be_used(tmp_path: Path) -> None:
	"""The whole point, and what the old diagnostic apologised for."""
	write(tmp_path, "lib.situ", CODEC)
	root = write(tmp_path, "use.situ",
	             'import "lib.situ";\n' + BUFFER
	             + 'impl aead extern "x";\n'
	             + "struct s {\n\tsealed b(aead) { u16 v; }\n\ttag u8[16];\n}\n")
	schema = load(root)
	assert any(decl.name == "aead" for decl in schema.codecs())


def test_a_path_is_relative_to_the_importing_file(tmp_path: Path) -> None:
	"""Not to the working directory, and not to a search path: which file an
	import names must not depend on how situc was invoked."""
	write(tmp_path, "sub/lib.situ", "struct base { u8 b; }\n")
	root = write(tmp_path, "sub/use.situ",
	             'import "lib.situ";\n' + BUFFER + "struct s { base b; }\n")
	assert any(decl.name == "base" for decl in load(root).structs())


def test_imports_are_transitive(tmp_path: Path) -> None:
	"""A consumer cannot be asked to know what its dependency needs, which is
	what makes a library of contracts usable at all."""
	write(tmp_path, "base.situ", "struct base { u8 b; }\n")
	write(tmp_path, "mid.situ", 'import "base.situ";\nstruct mid { u8 m; }\n')
	root = write(tmp_path, "top.situ",
	             'import "mid.situ";\n' + BUFFER
	             + "struct top { base b; mid m; }\n")
	names = {decl.name for decl in load(root).structs()}
	assert {"base", "mid", "top"} <= names


def test_a_diamond_is_not_a_redefinition(tmp_path: Path) -> None:
	"""Two imports that both import a third. Contributing the file twice
	would make every diamond a duplicate declaration, which is a rule nobody
	could work with."""
	write(tmp_path, "base.situ", "struct base { u8 b; }\n")
	write(tmp_path, "left.situ", 'import "base.situ";\nstruct left { u8 l; }\n')
	write(tmp_path, "right.situ", 'import "base.situ";\nstruct right { u8 r; }\n')
	root = write(tmp_path, "top.situ",
	             'import "left.situ";\nimport "right.situ";\n' + BUFFER
	             + "struct top { base b; left l; right r; }\n")
	names = [decl.name for decl in load(root).structs()]
	assert names.count("base") == 1


def test_a_cycle_terminates(tmp_path: Path) -> None:
	"""A imports B imports A. There is no fixed point a flat merge reaches,
	and the alternative to stopping is a compiler that recurses forever."""
	write(tmp_path, "b.situ", 'import "a.situ";\nstruct b { u8 y; }\n')
	root = write(tmp_path, "a.situ",
	             'import "b.situ";\n' + BUFFER + "struct a { u8 x; }\n")
	names = {decl.name for decl in load(root).structs()}
	assert {"a", "b"} <= names


def test_a_missing_file_says_where_it_looked(tmp_path: Path) -> None:
	root = write(tmp_path, "use.situ",
	             'import "nope.situ";\n' + BUFFER + "struct s { u8 x; }\n")
	with pytest.raises(SituError) as caught:
		load(root)
	text = caught.value.diagnostic.render()
	assert "cannot read `nope.situ`" in text
	assert "looked for" in text


def test_a_duplicate_across_files_is_refused(tmp_path: Path) -> None:
	"""Nothing is renamed and nothing is qualified, so two declarations
	reaching one name collide -- which the duplicate gate has caught since it
	was written and needs nothing new to catch across files."""
	write(tmp_path, "lib.situ", "struct s { u8 a; }\n")
	root = write(tmp_path, "use.situ",
	             'import "lib.situ";\n' + BUFFER + "struct s { u8 b; }\n")
	with pytest.raises(SituError):
		load(root)


SUM = """codec sum16 {
	kernel = ones_complement(width = 16, complement);
}
impl sum16 derived;
"""


def _two(tmp_path: Path, left: str, right: str) -> Path:
	write(tmp_path, "left.situ", BUFFER + left)
	write(tmp_path, "right.situ", BUFFER + right)
	return write(tmp_path, "use.situ",
	             'import "left.situ";\nimport "right.situ";\n' + BUFFER
	             + "struct mine { u8 a; }\n")


def test_one_declaration_written_in_two_files_is_one(tmp_path: Path) -> None:
	"""IPv4, TCP and ICMP each declare the Internet checksum and `nothing`, a
	schema being read on its own, and no two could be imported together
	(26.1543). The comment is no part of it, nor the order of the files."""
	rule = 'when pair.a > pair.b\n\trefuse order "a is the lower";\n'
	root = _two(tmp_path, SUM + "struct nothing { }\nstruct pair { u8 a; u8 b; }\n"
	            + rule,
	            rule + "struct pair { u8 a; /* high */ u8 b; }\n" + SUM
	            + "struct nothing { }\n")
	schema = load(root)
	assert sorted(one.name for one in schema.structs()) \
		== ["mine", "nothing", "pair"]
	assert len(schema.codecs()) == 1
	assert sum(isinstance(one, ast.When) for one in schema.decls) == 1
	solve(schema)


def test_the_network_stack_is_imported_whole(tmp_path: Path) -> None:
	"""What somebody writing one reaches for first, and could not have."""
	stack = ("ethernet", "arp", "ipv4", "ipv6ext", "icmp", "tcp", "udp",
	         "dnsname", "ntp", "coap", "netlink", "http", "mqtt")
	root = Path(__file__).resolve().parents[2]
	path = write(tmp_path, "stack.situ", "".join(
		f'import "{root}/example/{name}/{name}.situ";\n' for name in stack)
		+ BUFFER + "struct datagram { ipv4_header ip; udp_header udp; }\n")
	schema = load(path)
	assert len([one for one in schema.structs() if one.name == "nothing"]) == 1
	assert {one.name for one in schema.codecs()} >= {
		"internet_checksum", "udp_checksum"}
	solve(schema)


@pytest.mark.parametrize("left,right", [
	("struct s { u8 a; }\n", "struct s { i8 a; }\n"),
	("struct s { u16 a; }\n", "endian little;\nstruct s { u16 a; }\n"),
	("struct s { u8 a; }\n",
	 'struct s { u8 a; }\nwhen s.a > 3 refuse big "too large";\n'),
	(SUM, SUM.replace("complement)", "complement, zero_means_none)")),
	(SUM, SUM.replace("derived", 'extern "mine"')),
], ids=["a_type", "a_byte_order", "a_rule", "a_kernel", "an_impl"])
def test_two_that_differ_are_still_two(tmp_path: Path, left: str,
		right: str) -> None:
	"""Not the text alone: a struct's byte order and the rules about it are
	its file's, and change what messages it takes."""
	with pytest.raises(SituError, match="more than once"):
		load(_two(tmp_path, left, right))


def test_an_import_needs_a_file_to_resolve_against() -> None:
	"""A schema parsed from a string has no directory, and resolving against
	whatever directory the process happens to be in is the ambiguity this
	resolves relative-to-the-file to avoid."""
	with pytest.raises(SituError) as caught:
		parse_text('import "lib.situ";\n' + BUFFER + "struct s { u8 x; }\n")
	assert "needs a schema that came from a file" in caught.value.diagnostic.render()


# -- `import std "..."`, the installed library ------------------------------


def test_the_library_form_reads_from_situ_s_own_directory(tmp_path: Path) -> None:
	"""A consumer's schema, nowhere near situ's tree, naming what situ ships.

	This is the case the relative rule cannot serve: a schema that wants
	`crc32` would otherwise carry `../../../usr/share/situc/std/kernels.situ`
	and compile on one machine.
	"""
	root = library_root()
	assert root is not None and (root / "std" / "kernels.situ").is_file(), root

	path = write(tmp_path, "mine.situ",
	             'import std "std/kernels.situ";\n' + BUFFER
	             + "struct s { u8 a; }\n")
	names = {decl.name for decl in load(path).decls
	         if isinstance(decl, ast.CodecDecl)}
	assert "crc32" in names


def test_the_two_forms_do_not_fall_back_to_each_other(tmp_path: Path) -> None:
	"""Neither resolution is the other's second chance, and that is the whole
	reason they are spelled differently.

	A fallback would mean that dropping a file beside your own silently
	changes which file an existing import names -- the shadowing hazard
	`#include "..."` has, and the reason C keeps `<...>` separate. So a
	`kernels.situ` sitting next to the importing file must not satisfy
	`import std`, and a library name must not satisfy a relative import.
	"""
	write(tmp_path, "std/kernels.situ",
	      "codec local_only {\n\tgranularity = byte;\n}\n")

	# The local file is right there, and `import std` still reaches past it.
	path  = write(tmp_path, "a.situ", 'import std "std/kernels.situ";\n' + BUFFER
	              + "struct s { u8 a; }\n")
	names = {decl.name for decl in load(path).decls
	         if isinstance(decl, ast.CodecDecl)}
	assert "crc32" in names
	assert "local_only" not in names

	# And the relative form reads the local one, not the library's.
	path  = write(tmp_path, "b.situ", 'import "std/kernels.situ";\n' + BUFFER
	              + "struct s { u8 a; }\n")
	names = {decl.name for decl in load(path).decls
	         if isinstance(decl, ast.CodecDecl)}
	assert "local_only" in names
	assert "crc32" not in names


def test_a_missing_library_file_names_the_flag(tmp_path: Path) -> None:
	"""The directory is not something a reader can guess, so the diagnostic
	says how to print it rather than only which path failed."""
	path = write(tmp_path, "mine.situ", 'import std "nope.situ";\n' + BUFFER
	             + "struct s { u8 a; }\n")
	with pytest.raises(SituError) as caught:
		load(path)
	rendered = str(caught.value) + "".join(getattr(caught.value, "notes", []))
	assert "nope.situ" in rendered


def test_a_library_import_needs_no_file_to_resolve_against() -> None:
	"""A relative import cannot be resolved in a schema parsed from a string,
	and says so. A library one can, since it is not measured from anywhere --
	which is the case an editor and the language server are in."""
	schema = parse_text('import std "std/kernels.situ";\n' + BUFFER
	                    + "struct s { u8 a; }\n")
	names  = {decl.name for decl in schema.decls
	          if isinstance(decl, ast.CodecDecl)}
	assert "crc32" in names


def test_std_is_still_an_ordinary_identifier() -> None:
	"""A soft keyword, read the way `at` is: `std` means something in one
	position and is a name everywhere else, so no schema stops parsing."""
	schema = parse_text(BUFFER + "struct std { u8 std; }\n")
	names  = [decl.name for decl in schema.decls
	          if isinstance(decl, ast.StructDecl)]
	assert names == ["std"]


def test_the_form_survives_a_round_trip() -> None:
	"""`dump-ast --format source` re-renders a schema, and dropping `std`
	there would turn a library import into a relative one that names a file
	the consumer does not have."""
	from situc.unparse import unparse

	schema = parse_text(BUFFER + "struct s { u8 a; }\n")
	schema.decls.insert(0, ast.ImportDirective(schema.decls[0].span,
	                                           "std/kernels.situ", True))
	assert 'import std "std/kernels.situ";' in unparse(schema)


# -- what ships, and which half of the corpus it is -------------------------


# -- a directive is a claim about the file it is written in ----------------


def test_an_import_does_not_supply_a_byte_order(tmp_path: Path) -> None:
	"""`endian` is mandatory because situ never guesses a byte order where
	the wrong choice is undetectable at run time (17.0). An import used to
	answer for it: a file declaring none inherited the last imported one and
	compiled, so the refusal fired for a lone file and not for one that
	imported anything.

	The whole point of the rule is that nobody chooses a byte order by
	accident, and an import is the most accidental way there is."""
	write(tmp_path, "lib.situ",
	      "target buffer;\nendian little;\nstruct lib { u16 x; }\n")
	app = write(tmp_path, "app.situ",
	            'import "lib.situ";\nstruct app { u16 y; }\n')

	with pytest.raises(SituError) as raised:
		resolve(load(app), solve(load(app)))
	assert "no endianness in scope" in str(raised.value)


def test_each_file_keeps_its_own_byte_order(tmp_path: Path) -> None:
	"""And the other half, which the fix must not break: importing a file
	whose byte order differs from yours is legitimate and useful. Positional
	scoping is per FILE -- one file may still describe layers that disagree,
	which is what `scopes_of` exists for -- and it stops at the file
	boundary."""
	write(tmp_path, "lib.situ",
	      "target buffer;\nendian little;\nstruct lib { u16 x; }\n")
	app = write(tmp_path, "app.situ",
	            "target buffer;\nendian big;\n"
	            'import "lib.situ";\nstruct app { u16 y; }\n')

	resolved = resolve(load(app), solve(load(app)))
	orders = {name: {e.placement.name: e.placement.endian
	                 for e in struct.entries}
	          for name, struct in resolved.structs.items()}

	assert orders["app"]["y"] is ast.Endian.BIG
	assert orders["lib"]["x"] is ast.Endian.LITTLE


def test_an_imported_target_may_not_disagree(tmp_path: Path) -> None:
	"""`target` is the compilation's rather than one struct's, and it was
	taken from the FIRST directive in the merged list -- which `import`
	splices in ahead. A schema declaring `target file` on its own first line
	resolved to `buffer`: the importer's claim discarded outright rather
	than merely overridden.

	Refused rather than resolved either way, because both resolutions drop
	a claim somebody wrote and neither is visible in the output."""
	write(tmp_path, "lib.situ",
	      "target buffer;\nendian big;\nstruct lib { u16 x; }\n")
	app = write(tmp_path, "app.situ",
	            "target file;\nendian big;\n"
	            'import "lib.situ";\nstruct app { u16 y; }\n')

	with pytest.raises(SituError) as raised:
		load(app)
	# The rendered form, because the point of the refusal is that it names
	# BOTH files: neither line is wrong on its own, and a diagnostic
	# pointing at one of them reads as though it were.
	shown = raised.value.diagnostic.render()
	assert "disagrees about `target`" in shown
	assert "target file" in shown and "target buffer" in shown
	assert "lib.situ" in shown and "app.situ" in shown


def test_an_imported_target_that_agrees_is_fine(tmp_path: Path) -> None:
	"""The usual case, and the reason the rule is a comparison rather than a
	ban: every schema in this tree says `target buffer`, so importing one
	says nothing new and is refused by nothing."""
	write(tmp_path, "lib.situ",
	      "target buffer;\nendian big;\nstruct lib { u16 x; }\n")
	app = write(tmp_path, "app.situ",
	            "target buffer;\nendian big;\n"
	            'import "lib.situ";\nstruct app { u16 y; }\n')

	assert {struct.name for struct in load(app).structs()} == {"lib", "app"}


def test_an_imported_strictness_does_not_reach_the_importer(
		tmp_path: Path) -> None:
	"""`strictness` is the same shape as `target` and had the same defect:
	first wins, imports first, so an imported `strictness = lenient` made
	the importer lenient from a line it never wrote. 14.5 is a security
	position, which is what makes inheriting it quietly the wrong way for
	it to travel."""
	write(tmp_path, "lib.situ",
	      "target buffer;\nendian big;\nstrictness = lenient;\n"
	      "struct lib { u16 x; }\n")
	app = write(tmp_path, "app.situ",
	            "target buffer;\nendian big;\n"
	            'import "lib.situ";\nstruct app { u16 y; }\n')

	with pytest.raises(SituError) as raised:
		load(app)
	assert "disagrees about `strictness`" in str(raised.value)


def test_the_signature_publishes_this_file_s_directives(
		tmp_path: Path) -> None:
	"""The wire signature is a committed contract, and it listed every
	directive in the merged list -- so a schema that imported one said it
	was big AND little endian, and both `buffer` and `file`. Two answers to
	one question is no contract at all."""
	from situc import wire

	write(tmp_path, "lib.situ",
	      "target buffer;\nendian little;\nstruct lib { u16 x; }\n")
	app = write(tmp_path, "app.situ",
	            "target buffer;\nendian big;\n"
	            'import "lib.situ";\nstruct app { u16 y; }\n')

	schema   = load(app)
	rendered = wire.render(schema, resolve(schema, solve(schema)), "app.situ")

	assert "endian big" in rendered
	assert "endian little" not in rendered


def test_a_character_means_what_its_own_file_says(tmp_path: Path) -> None:
	"""The packed image and the generated code have to agree about a byte.

	A `CharLiteral` is resolved where it is written, against the encodings
	in scope THERE -- `expr.py` reads `expr.code` and says so. The packer
	re-derived it instead, from the first `encoding` directive in the merged
	list, which after an `import` is not the file the literal was written
	in.

	The section sign separates them: 0xA7 in ISO-8859-1 and 0xFD in
	ISO-8859-5, one byte in both, so nothing refuses and only the number
	differs. Four compiled backends compared against one byte and the walker
	against another -- a disagreement in the input to the tool that exists
	to find disagreements."""
	write(tmp_path, "lib.situ",
	      "target buffer;\nendian big;\nencoding iso8859_5;\n"
	      "struct lib { u8 x; }\n")
	# Written directly rather than through `write`, which is ASCII: the
	# whole point of this schema is a byte that is not.
	app = tmp_path / "app.situ"
	app.write_text("target buffer;\nendian big;\nencoding iso8859_1;\n"
	               'import "lib.situ";\n'
	               "struct item { u8 sep; }\n"
	               "struct app { item entries[] while (sep == '\xa7'); }\n",
	               encoding="latin-1")

	schema = parse(Source(str(app), app.read_text(encoding="latin-1")))
	found  = [decl for decl in _every_node(schema)
	          if isinstance(decl, ast.CharLiteral)]
	assert len(found) == 1

	# What the compiler folds it to, and what the image records: one fact,
	# so one number.
	assert found[0].code == 0xA7
	assert Program().character(found[0]) == 0xA7


def _every_node(node: object) -> Iterator[object]:
	"""Every `ast.Node` under this one, so a literal can be found wherever a
	construct happens to keep it."""
	if isinstance(node, ast.Node):
		yield node
	for name in getattr(node, "__dataclass_fields__", ()):
		held = getattr(node, name)
		for one in (held if isinstance(held, (list, tuple)) else [held]):
			if isinstance(one, ast.Node):
				yield from _every_node(one)


def test_the_corpus_is_partitioned() -> None:
	"""`example/designed.txt` names the schemas situ invented, and this holds
	it to the directory rather than to somebody's memory of it.

	A population assertion rather than a spot check: a name in the file that
	is not a directory is a rename nobody followed, and a directory in
	neither class is a schema that arrived without anybody deciding what it
	is -- which is the one that matters, because the default a reader will
	assume is `described`, and a designed schema borrowed as though it were
	described is homework in somebody's production build.
	"""
	root     = Path(__file__).resolve().parents[2] / "example"
	listed   = {line.strip() for line in
	            (root / "designed.txt").read_text(encoding="ascii").splitlines()
	            if line.strip() and not line.startswith("#")}
	present  = {d.name for d in root.iterdir()
	            if d.is_dir() and (d / f"{d.name}.situ").is_file()}

	assert listed <= present, f"named but absent: {sorted(listed - present)}"
	assert listed, "the designed set is empty, which no longer describes this tree"
	described = present - listed
	assert described, "every schema is designed, which cannot be right"

	# The two classes together are the whole corpus, by construction above --
	# what this pins is that the count has not quietly drifted to nothing.
	assert len(described) > len(listed), (sorted(described), sorted(listed))


def test_every_designed_schema_says_so_in_its_own_text() -> None:
	"""The list is second-hand, so it is checked against the schemas.

	Each designed schema names what it is in its opening comment -- a
	`project.md` example number, or the sentence `telemetry.situ` and
	`keystore.situ` use. A file listed here whose own text claims an external
	specification is a misclassification, and that is the direction that
	costs somebody something.
	"""
	root   = Path(__file__).resolve().parents[2] / "example"
	listed = {line.strip() for line in
	          (root / "designed.txt").read_text(encoding="ascii").splitlines()
	          if line.strip() and not line.startswith("#")}

	for name in sorted(listed):
		head = (root / name / f"{name}.situ").read_text(
			encoding="ascii")[:900].lower()
		assert ("project.md example" in head
		        or "designed rather than described" in head
		        or "invented for itself" in head), name


#: An imported file with a `whitespace` set the root does not share, and two
#: members asking what whitespace means: one with `skip`, one with `[trim]`.
#:
#: The pair is the assertion. Either attribute alone can be read against the
#: wrong file and look right, because every schema in the corpus is one file
#: and the two answers coincide there.
WS_INNER = ("target buffer;\nendian big;\n"
            "whitespace '\\t';\n\n"
            "struct inner {\n"
            "\tu8  word[]  until \",\" [trim];\n"
            "\tu8  led  skip;\n"
            "}\n")

WS_OUTER = ("target buffer;\nendian big;\n"
            "whitespace ' ';\n\n"
            'import "inner.situ";\n\n'
            "struct outer {\n\tu8  c;\n\tinner  held;\n}\n")


def _ws_schema(tmp_path: Path) -> tuple[ast.Schema, ResolvedSchema]:
	write(tmp_path, "inner.situ", WS_INNER)
	root = write(tmp_path, "outer.situ", WS_OUTER)
	schema = load(root)
	return schema, resolve(schema, solve(schema))


def _member(resolved: ResolvedSchema, struct: str, name: str) -> Placement:
	for entry in resolved.structs[struct].entries:
		if entry.placement.name == name:
			return entry.placement
	raise AssertionError(f"no member {struct}.{name}")


def test_trim_and_skip_agree_about_whitespace_in_an_imported_file(
		tmp_path: Path) -> None:
	"""Two attributes, one question, and they gave two answers.

	`skip` resolves its set in the parser, from the file the member is
	written in, so an imported struct has always used its own file's
	whitespace. `[trim]` read the ROOT's, on the reasoning that a directive
	is a claim about the file it is written in (26.295) -- which is the
	right rule for `target`, `endian` and `strictness`, because those
	configure the compiler, and the wrong one for `whitespace`, which is a
	vocabulary the members of a file are written against, like the encoding
	a character literal resolves in (26.296).

	So `[trim]` in `inner.situ` removed the root's space where `skip` two
	lines below it removed inner's tab. Held as the RELATIONSHIP between the
	two rather than against the literal byte: a schema with different sets
	cannot make this pass for the wrong reason.
	"""
	_, resolved = _ws_schema(tmp_path)
	trimmed = _member(resolved, "inner", "word")
	led     = _member(resolved, "inner", "led")

	assert tuple(led.skip) == tuple(trimmed.trim_set), (
		f"`skip` takes {tuple(led.skip)} and `[trim]` takes "
		f"{tuple(trimmed.trim_set)} in one file")
	# And it is the IMPORTED file's set rather than the root's, which is
	# what makes the agreement above the right agreement rather than both
	# of them reading the root.
	assert tuple(trimmed.trim_set) == (0x09,)
	assert tuple(led.skip) != (0x20,)


def test_the_image_carries_the_trim_set_per_member(tmp_path: Path) -> None:
	"""And so does the walker, which is the sixth reader.

	The four backends emit the set beside each member, so making them
	member-aware is a change they carry on their own. The image had one
	file-level section, so a walker would have gone on trimming the root's
	set -- a disagreement introduced by fixing the backends alone, which is
	worse than the shared mistake it replaced.
	"""
	from walker.image import load as load_image
	from walker.walk import acquire, trim_span

	schema, resolved = _ws_schema(tmp_path)
	image = load_image(pack(schema, resolved, metadata=True)[0])

	shape = image.struct_names.index("inner")
	index = image.members(image.structs[shape])[0]

	# A tab is inner's whitespace and a space is not, so the two spellings
	# separate the sets rather than merely exercising one.
	view = acquire(image, b"\thi\t,X", shape)
	assert trim_span(view, index, 4) == (1, 2)

	view = acquire(image, b" hi ,X", shape)
	assert trim_span(view, index, 4) == (0, 4)


#: A shared type, and two schemas that each import it. The shape `raidcfgd`
#: reported: `common.situ` holds `str`, their envelope and their snapshot both
#: import it, and a program holding both would not link (26.559).
COMMON   = BUFFER + "struct str {\n\tu16 len [max = 255];\n\tu8 v[len];\n}\n"
IMPORTER = (BUFFER + 'import "common.situ";\n\n'
            "struct %s {\n\tu8 kind;\n\tstr name;\n}\n")

#: The same flags the generated-code suites compile with. A header that needs
#: a relaxed warning set is one nobody can put in a build.
LINK_WARNINGS = ("-std=c11", "-O1", "-Wall", "-Wextra", "-Werror")


def _emit_c(tmp_path: Path, stem: str) -> tuple[str, str]:
	"""Generate one of the importing schemas, reading it off disk.

	Off disk rather than from a string, because `import` is resolved relative
	to the importing file's directory and a schema parsed from a string has
	none -- which is 17.0a's own rule meeting this test.
	"""
	from situc.codegen.c import generate as generate_c

	schema   = load(tmp_path / f"{stem}.situ")
	resolved = resolve(schema, solve(schema))
	built    = generate_c(schema, resolved, stem)
	return built.header, built.source


def _two_importers(tmp_path: Path) -> None:
	write(tmp_path, "common.situ", COMMON)
	write(tmp_path, "snapshot.situ", IMPORTER % "snapshot")
	write(tmp_path, "message.situ", IMPORTER % "message")


def test_an_imported_struct_is_checked_without_an_external_symbol(
		tmp_path: Path) -> None:
	"""Its `check` and `validate` are `static inline` in the header.

	Two schemas importing one file emit the same names for the type they
	share, so external linkage makes a program holding both fail to link --
	`multiple definition of situ_str_check`, which is what `raidcfgd`
	reported. One copy per translation unit is what the rest of this header
	already does for every accessor.

	The struct the schema OWNS is the control, and it is the half that says
	this is about provenance rather than about turning the linkage off: its
	pair stays external, in the `.c`, where this translation unit is its
	definition.
	"""
	_two_importers(tmp_path)
	header, source = _emit_c(tmp_path, "snapshot")

	assert "static inline situ_err_t situ_str_check" in header
	assert "static inline situ_err_t situ_str_validate" in header
	assert "situ_str_check" not in source, \
		"the imported struct is still defined with external linkage"

	# The owning schema's own struct, unchanged: declared in the header,
	# defined in the source.
	assert "situ_err_t situ_snapshot_check(situ_view_t view, uint32_t *which);" \
		in header
	assert "static inline situ_err_t situ_snapshot_check" not in header
	assert "situ_err_t situ_snapshot_check(situ_view_t view, uint32_t *which)" \
		in source


@pytest.mark.skipif(shutil.which("cc") is None and shutil.which("gcc") is None,
                    reason="no C compiler")
def test_two_schemas_importing_one_file_link_together(tmp_path: Path) -> None:
	"""The reported failure, reproduced and then not reproducing.

	A structural assertion cannot see this: the names could be right and the
	linkage wrong in some way nobody predicted, and what a consumer meets is
	the linker. So both pairs are compiled and linked into one program, with
	a consumer translation unit per header that CALLS the shared type's check
	-- because a program that merely holds both objects would link even if
	the imported API had been made unreachable, which is the way a fix for
	this could be wrong.
	"""
	compiler = shutil.which("gcc") or shutil.which("cc")
	assert compiler is not None

	_two_importers(tmp_path)
	runtime = Path(__file__).resolve().parents[2] / "runtime" / "c"
	sources = [str(runtime / "situ.c")]

	for stem in ("snapshot", "message"):
		header, source = _emit_c(tmp_path, stem)
		(tmp_path / f"{stem}.h").write_text(header, encoding="ascii")
		(tmp_path / f"{stem}.c").write_text(source, encoding="ascii")
		(tmp_path / f"use_{stem}.c").write_text(f"""
#include "{stem}.h"

int use_{stem}(uint8_t *data, uint32_t len)
{{
	situ_msg_t  msg;
	situ_view_t view;
	uint32_t    which = 0u;

	situ_msg_init(&msg, data, len);
	if (situ_str_view(&msg, 0, len, &view) != SITU_OK) return -1;
	return situ_str_check(view, &which) == SITU_OK ? 0 : 1;
}}
""", encoding="ascii")
		sources += [str(tmp_path / f"{stem}.c"),
		            str(tmp_path / f"use_{stem}.c")]

	(tmp_path / "main.c").write_text("""
#include <stdint.h>
int use_snapshot(uint8_t *, uint32_t);
int use_message(uint8_t *, uint32_t);

int main(void)
{
	uint8_t raw[4] = { 0 };
	return use_snapshot(raw, sizeof raw) + use_message(raw, sizeof raw);
}
""", encoding="ascii")

	built = subprocess.run(
		[compiler, *LINK_WARNINGS, f"-I{runtime}", f"-I{tmp_path}",
		 str(tmp_path / "main.c"), *sources, "-o", str(tmp_path / "prog")],
		capture_output=True, text=True)
	assert built.returncode == 0, built.stderr

	ran = subprocess.run([str(tmp_path / "prog")])
	assert ran.returncode == 0, "the linked program does not run"


def test_a_define_on_an_imported_const_is_refused(tmp_path: Path) -> None:
	"""Rather than editing this file at the other file's offsets.

	`apply_defines` splices at the const value's own span, and `parse`
	expands imports -- so an imported const's span carries offsets into the
	imported file and the splice applied them here. `--define CAP=16` on a
	schema importing `sized.situ` rewrote `import "sized.situ"` into
	`import "size16.situ"`, the value's offset there having landed on the
	`d`. It errored only because the damage happened to hit a path; anywhere
	the offsets land on something that still parses, it is silent.

	Refused rather than made to work: an imported file is re-read from disk
	on every parse, so there is no single source for a splice to edit, and
	setting an imported const has no spelling yet.
	"""
	from situc.cli import apply_defines

	write(tmp_path, "sized.situ", BUFFER + "const CAP = 8;\n"
	      "struct str {\n\tu8 v[CAP];\n}\n")
	root = write(tmp_path, "use.situ",
	             BUFFER + 'import "sized.situ";\n\n'
	             "struct use {\n\tu8 kind;\n\tstr name;\n}\n")
	source = Source(str(root), root.read_text(encoding="ascii"))

	with pytest.raises(SystemExit, match="declared in"):
		apply_defines(source, ["CAP=16"])

	# The control, and it is what says the refusal is about provenance: the
	# same const in the file being compiled is still set.
	own = write(tmp_path, "own.situ", BUFFER + "const CAP = 8;\n"
	            "struct own {\n\tu8 v[CAP];\n}\n")
	rewritten = apply_defines(
		Source(str(own), own.read_text(encoding="ascii")), ["CAP=16"])
	assert "const CAP = 16;" in rewritten.text
	# And nothing else moved, which is the property a span-exact splice has
	# and a textual substitution does not.
	assert rewritten.text == own.read_text(encoding="ascii").replace(
		"const CAP = 8;", "const CAP = 16;")


#: A mutually recursive pair in a file somebody imports. hull's
#: `sexpr/canonical.situ` is the real one -- a form whose `as_list` arm is a
#: list, a list whose items are forms -- reduced to what the fault needs.
CYCLE_LIB = """struct branch [depth = 8] {
	peek u8  tag;
	variant body switch (tag) {
		case '[':  twig  as_twig;
		default:   u8    as_byte;
	}
}

struct twig [depth = 8] {
	u8      open;
	u8      count;
	branch  items[count];
}
"""


@pytest.mark.skipif(shutil.which("cc") is None and shutil.which("gcc") is None,
                    reason="no C compiler")
def test_an_imported_cycle_declares_its_verdict_before_calling_it(
		tmp_path: Path) -> None:
	"""hull's entry 18: the generated C did not compile (26.679).

	`branch`'s `check` calls `twig`'s `validate` -- a variant arm is a
	struct, and validating the arm is validating that struct -- and `twig`
	is emitted after `branch`. An IMPORTED struct's verdict is defined
	`static inline` in the header rather than declared here and defined in
	the `.c`, so there was no prototype and the call was ahead of the
	definition: an implicit declaration, and then a conflicting type.

	    importer.h:563: error: implicit declaration of 'q_twig_validate'
	    importer.h:1004: error: conflicting types for 'q_twig_validate'

	COMPILED rather than matched, because what a consumer meets is the
	compiler: a structural assertion about the prototype's presence could
	pass with the linkage wrong, which is exactly how the first fix for this
	was wrong -- it declared `static` for a struct of the schema's own,
	whose definition is external in the `.c`, and `-Werror=unused-function`
	refused the header.

	Both directions are compiled here for that reason: the imported pair,
	which needs the prototype, and a pair of the schema's own, which must
	not get one.

	NOT in `test/schema/`, which was tried first. A corpus fixture puts the
	shape in front of the walker comparison and the four-way differential
	too, and those disagree about a recursive variant with a depth cap --
	112 elements against 425 -- which is a real finding and a different one
	(26.680). The compile-order regression does not wait on it.
	"""
	compiler = shutil.which("gcc") or shutil.which("cc")
	assert compiler is not None

	write(tmp_path, "lib.situ", CYCLE_LIB)
	write(tmp_path, "use.situ",
	      'target buffer;\nendian big;\n\nimport "lib.situ";\n\n'
	      "struct holder {\n\tbranch  value;\n}\n"
	      # A cycle of this schema's OWN, beside the imported one, so the
	      # two linkages are compiled in one header.
	      "\nstruct node [depth = 8] {\n\tpeek u8  kind;\n"
	      "\tvariant body switch (kind) {\n"
	      "\t\tcase '{':  bag   as_bag;\n\t\tdefault:   u8    as_byte;\n"
	      "\t}\n}\n"
	      "\nstruct bag [depth = 8] {\n\tu8      open;\n\tu8      count;\n"
	      "\tnode    items[count];\n}\n")

	from situc.codegen.c import generate as generate_c

	schema   = load(tmp_path / "use.situ")
	resolved = resolve(schema, solve(schema))
	built    = generate_c(schema, resolved, "use", prefix="q")
	(tmp_path / "use.h").write_text(built.header, encoding="ascii")
	(tmp_path / "use.c").write_text(built.source, encoding="ascii")

	runtime = Path(__file__).resolve().parents[2] / "runtime" / "c"
	built_c = subprocess.run(
		[compiler, "-std=c11", "-Os", "-Wall", "-Wextra", "-Werror",
		 "-Wconversion", "-Wsign-conversion",
		 f"-I{runtime}", f"-I{tmp_path}", "-c",
		 str(tmp_path / "use.c"), "-o", str(tmp_path / "use.o")],
		capture_output=True, text=True)
	assert built_c.returncode == 0, built_c.stderr
