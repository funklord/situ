"""`import "other.situ";` -- splicing another file's declarations in.

WHAT IS RESOLVED, AND WHERE. A path is read relative to the *importing file's
directory*, the way `#include "..."` is and for the same reason: there is no
search path, so which file an import names does not depend on how the compiler
was invoked. A search path would make that ambiguous, and 17.0 refuses an
ambiguity rather than picking a default nobody can see.

AND `import std "..."` READS FROM WHERE SITU INSTALLED ITS OWN SCHEMAS, which
is the other half of that rule rather than an exception to it. 17.0's
objection is to a search *path* -- a list, where "which of these won?" has no
visible answer. This is one directory, which situc finds the way `bin/situc`
finds its own package, so an import still names exactly one file and still
does not depend on the invocation. What it does depend on is which situ is
installed, and that is the point: a consumer describing a JSON-based format
should not have to write `../../../usr/share/situc/std` into a schema that
then only compiles on one machine.

The two are spelled differently on purpose and neither falls back to the
other. A fallback would mean that adding a file beside your own silently
changes which file an existing import names, which is the shadowing hazard
`#include "..."` has and the reason C keeps `<...>` separate.

WHAT ARRIVES. Every top-level declaration of the imported file, merged into
one flat namespace. Nothing is renamed and nothing is qualified: an imported
`codec aes_gcm_128` is `aes_gcm_128` here. Two declarations reaching one name
are refused by `check_unique_declarations`, which has caught that since it was
written and needs nothing new to catch it across files.

TRANSITIVELY, because a file's imports are expanded before its declarations
are handed back. `std/kernels.situ` importing something would carry it to
whoever imports `std/kernels.situ`, which is what makes a library of contracts
usable at all -- a consumer cannot be asked to know what its dependency needs.

ONCE PER COMPILATION. A file imported twice contributes its declarations once,
so the diamond -- two imports that both import a third -- is not a redefinition.
Without that the flat namespace would make every diamond an error, which is a
rule nobody could work with.

AND ONE DECLARATION WRITTEN IN TWO FILES IS ONE. A schema meant to be read on
its own declares what it uses, so IPv4's, TCP's and ICMP's each declare the
Internet checksum, and a stack could import only one of them. Written alike,
in the same byte order and under the same rules, they say one thing (26.1543);
anything else of one name is refused as it was.

AND AN IMPORT INSIDE A NAMESPACE ARRIVES IN IT. Two versions of one protocol,
TLS and DTLS or MQTT and MQTT 5, each a whole description of a `record` or a
`control_kind`, can be read side by side only as two namespaces:
`namespace dtls { import "dtls.situ"; }` makes them `dtls::record` and the
rest, by the flattening a namespace already does (0012). Once per namespace, so
one file may be read at the top and inside a block; one level, so a file
holding a namespace of its own is refused there (26.1558). What those files
import from `std` is the exception: situ's own library is the same in every
block, so it arrives at the top, once, where both versions' grammars name it.

AND CYCLES ARE REFUSED. A imports B imports A has no fixed point that a flat
merge can reach, and the alternative to refusing is a compiler that either
recurses forever or silently drops one edge.
"""

from __future__ import annotations

import re
from pathlib import Path

from situc import ast
from situc.diagnostics import Source, error

__all__ = ["expand", "once"]


#: What a rule, a relation or an `impl` is written about.
_TYPES = (ast.StructDecl, ast.EnumDecl, ast.ConstDecl, ast.VarintDecl,
          ast.EndianMarkerDecl, ast.CodecDecl, ast.RegistryDecl,
          ast.PolicyDecl, ast.TokensDecl, ast.GrammarDecl)


def once(schema: ast.Schema) -> None:
	"""Drop each declaration another file of this schema already makes.

	The same declaration is the same text, and for a struct three more things
	its text does not hold: the byte and bit order its file puts it under, and
	the rules that file writes about it. Two files that agree on the members
	and not on a rule do not agree on the messages.
	"""
	from situc.unparse import decl_lines

	kept: list[ast.Decl] = []
	by_text: dict[str, tuple[str, tuple[object, ...]]] = {}
	if len({decl.span.source.path for decl in schema.decls}) < 2:
		return

	# A namespace block is kept whole: its own imports were made once
	# within it, and a block has no text of one declaration to compare. It
	# reached `decl_lines` and crashed every file holding both an import and
	# a namespace (26.1558).
	texts = {id(decl): "\n".join(decl_lines(decl)) for decl in schema.decls
	         if not isinstance(decl, ast.NamespaceDecl)}
	said: dict[str, list[str]] = {}
	for decl in schema.decls:
		if isinstance(decl, ast.NamespaceDecl):
			continue
		# A `require` judges the layout, and changes no message.
		if not isinstance(decl, (*_TYPES, ast.Requirement)):
			# Without the words it refuses with, which may be anybody's.
			said.setdefault(decl.span.source.path, []).append(
				re.sub(r'"(?:[^"\\]|\\.)*"', '""', texts[id(decl)]))

	order: dict[tuple[str, type], object] = {}
	for decl in schema.decls:
		if isinstance(decl, ast.NamespaceDecl):
			kept.append(decl)
			continue
		where = decl.span.source.path
		text  = texts[id(decl)]
		if isinstance(decl, (ast.EndianDirective, ast.BitOrderDirective)):
			order[where, type(decl)] = text
		if isinstance(decl, (ast.TargetDirective, ast.EndianDirective,
		                     ast.BitOrderDirective, ast.EncodingDirective,
		                     ast.WhitespaceDirective, ast.StrictnessDirective)):
			kept.append(decl)
			continue
		name  = getattr(decl, "name", None)
		about = [] if not isinstance(decl, _TYPES) else sorted(
			one for one in said.get(where, [])
			if re.search(rf"\b{re.escape(str(name))}\b", one))
		placed = (order.get((where, ast.EndianDirective)),
		          order.get((where, ast.BitOrderDirective))) \
			if isinstance(decl, ast.StructDecl) and decl.members else ()
		means = (*placed, *about)
		first = by_text.get(text)
		if first is not None and first[0] != where and first[1] == means:
			continue
		if first is None:
			by_text[text] = (where, means)
		kept.append(decl)
	schema.decls[:] = kept


def expand(schema: ast.Schema, source: Source,
		seen: set[str] | None = None, space: str = "",
		taken: set[tuple[str, str]] | None = None,
		top: list[ast.Decl] | None = None, block: bool = False) -> set[str]:
	"""Replace every `import` in `schema` with the named file's declarations.

	`seen` carries the files already spliced into this compilation, so a
	diamond costs nothing and a cycle is caught. It holds resolved absolute
	paths, because two spellings of one file are one file.

	**And it is returned, because it is also the list of files this
	compilation read.** That is what a build system needs to know when a
	generated header has to be rebuilt, and fmake asked for it on
	2026-10-08 having in its absence grown its own copy of the three rules
	above -- relative resolution, `std`, transitivity (26.596).

	Seeded before the early return, so a schema that imports nothing
	answers with itself rather than with nothing. "Read one file" and "was
	never asked" are different facts, and a caller writing a dependency
	list cannot tell them apart from an empty set.
	"""
	if seen is None:
		seen = {_key(Path(source.path))}
	# Which files have arrived in which namespace, apart from `seen`, which
	# is the files read and goes to a build system as paths.
	if taken is None:
		taken = {(space, key) for key in seen}

	hoisted: list[ast.Decl] = []
	for held in schema.decls:
		if isinstance(held, ast.NamespaceDecl) and any(
				isinstance(decl, ast.ImportDirective) for decl in held.decls):
			_into_namespace(held, source, seen, taken, hoisted)
	if hoisted:
		schema.decls[:0] = hoisted

	directives = [decl for decl in schema.decls
	              if isinstance(decl, ast.ImportDirective)]
	if not directives:
		return seen

	# The importing file's directory is needed only by a relative import, and
	# asking for it unconditionally would refuse a schema parsed from a string
	# that imports nothing but `std` -- which is the case an editor and the
	# language server are in.
	here = (_directory(source, next(d for d in directives if not d.library))
	        if any(not d.library for d in directives) else None)

	arrived: list[ast.Decl] = []
	for directive in directives:
		if directive.library:
			target = _library_target(directive)
		else:
			assert here is not None
			target = (here / directive.path).resolve()
		# What a block names arrives in it, `std` or not; what the files it
		# took in import from `std` is the library, the same in every block.
		lands = "" if directive.library and not block else space
		if (lands, _key(target)) in taken:
			# Already here, whether from a diamond or a cycle. Both are
			# answered by contributing nothing a second time.
			continue

		text = _read(target, directive)
		seen.add(_key(target))
		taken.add((lands, _key(target)))

		from situc.parser import parse_decls

		inner_source = Source(str(target), text)
		inner = parse_decls(inner_source)
		if lands:
			_no_namespace_within(inner, lands, directive)
		expand(inner, inner_source, seen, lands, taken, top)
		if lands != space and top is not None:
			top.extend(inner.decls)
		else:
			arrived.extend(inner.decls)

	# The directives go, and what they named takes their place -- ahead of
	# this file's own declarations, so a type is declared before the struct
	# that names it in any listing of the merged schema.
	schema.decls[:] = [*arrived,
	                   *(decl for decl in schema.decls
	                     if not isinstance(decl, ast.ImportDirective))]
	return seen


def _into_namespace(block: ast.NamespaceDecl, source: Source,
		seen: set[str], taken: set[tuple[str, str]],
		top: list[ast.Decl]) -> None:
	"""Splice the files `block` imports into it, ahead of its own
	declarations, so flattening qualifies them as it does those; what they
	import from `std` goes into `top`."""
	held = ast.Schema(block.span, list(block.decls))
	expand(held, source, seen, block.name, taken, top, block = True)
	once(held)
	block.decls[:] = held.decls


def _no_namespace_within(inner: ast.Schema, space: str,
		directive: ast.ImportDirective) -> None:
	"""A file imported into a namespace that declares one of its own would
	nest them, which 0012 holds to one level."""
	for decl in inner.decls:
		if isinstance(decl, ast.NamespaceDecl):
			raise error(
				f"`{directive.path}` declares the namespace `{decl.name}`, "
				f"and is imported inside `{space}`",
				directive.span,
				label = "would nest one namespace in another",
				notes = ["a namespace is one level deep (decision 0012)",
				         "import it at the top, where its namespace stands "
				         "on its own"])


def library_root() -> Path | None:
	"""The directory situ's own schemas live in, or None.

	Found the way `bin/situc` finds its package and for the same reason:
	situc has to run from a bare interpreter with nothing installed, so it
	locates itself rather than being told where it is. Two shapes, checked in
	order -- the source tree, and an installed prefix where `make install`
	puts the package in `<prefix>/lib/situc`.

	**It is the root that HOLDS the schema directories, not one of them**,
	so that `<prefix>/share/situc` mirrors the source tree entry for entry
	and one path names the same file in both. The alternative -- a root of
	`<tree>/std`, which this returned for an hour -- makes an installed
	layout that categorises schemas impossible to mirror in a source tree
	that does not, and the two then disagree about what
	`import std "protocol/x.situ"` means. Mirroring costs a `std/` in the
	spelling and buys the property that matters: a schema that compiles here
	compiles against an installed situ, unchanged.

	`situc --print-std-dir` prints what this returns, so a build system can
	compute the path without a schema having to contain one.
	"""
	package = Path(__file__).resolve().parent
	for candidate in (package.parent,
	                  package.parent.parent / "share" / "situc"):
		if (candidate / "std").is_dir():
			return candidate
	return None


def _library_target(directive: ast.ImportDirective) -> Path:
	"""Where `import std "x"` reads from, or a diagnostic saying why not."""
	root = library_root()
	if root is None:
		raise error(
			f"cannot find situ's own schemas to read `{directive.path}` from",
			directive.span,
			label = "no installed schema directory",
			notes = ["`import std` reads from the directory `make install` "
			         "puts `std/*.situ` in, and situc could not locate it "
			         "from its own package",
			         "`situc --print-std-dir` prints where it looked",
			         "an import without `std` is read relative to this file "
			         "and needs nothing installed"],
		)
	return (root / directive.path).resolve()


def _key(path: Path) -> str:
	"""One file, one name. `resolve()` collapses `..` and follows links, so
	`std/codecs.situ` and `./std/../std/codecs.situ` are not two imports."""
	return str(path.resolve())


def _directory(source: Source, directive: ast.ImportDirective) -> Path:
	"""Where a relative import is measured from.

	The importing file's own directory, which needs the importing file to
	*have* one. A schema parsed from a string has no location, so an import
	in it names nothing -- and saying so is better than resolving against
	whatever directory the process happens to be in, which is the ambiguity
	this module exists to avoid.
	"""
	path = Path(source.path)
	if not path.name or source.path.startswith("<"):
		raise error(
			"`import` needs a schema that came from a file",
			directive.span,
			label = f"nothing to resolve `{directive.path}` against",
			notes = ["an import is read relative to the importing file's "
			         "directory, and this schema was parsed from text",
			         "compile the file itself, or declare what it needs here"],
		)
	return path.parent


def _read(target: Path, directive: ast.ImportDirective) -> str:
	try:
		return target.read_text(encoding="utf-8")
	except OSError as exc:
		raise error(
			f"cannot read `{directive.path}`",
			directive.span,
			label = exc.strerror or "unreadable",
			notes = [f"looked for {target}",
			         "`import std` reads from situ's own schema directory, "
			         "which `situc --print-std-dir` prints"
			         if directive.library else
			         "an import is read relative to the importing file's "
			         "directory, not from a search path: which file it names "
			         "does not depend on how situc was invoked"],
		) from exc
	except UnicodeDecodeError as exc:
		raise error(
			f"`{directive.path}` is not UTF-8 text",
			directive.span,
			label = f"byte 0x{exc.object[exc.start]:02x} at offset {exc.start}",
			notes = [f"read {target}", "a schema is text"],
		) from exc
