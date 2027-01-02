"""Command-line entry point.

Only the subcommands the current phase supports are wired up. The rest of the
surface in project.md section 21 is declared here as it arrives, so that an
unimplemented command reports its phase rather than an argparse error.
"""

from __future__ import annotations

import argparse
import difflib
import json
import re
import sys
from collections.abc import Callable, Sequence
from dataclasses import replace
from pathlib import Path
from typing import NoReturn, Protocol, cast

from situc import __version__, ast, capmap, requirements
from situc import layers
from situc.layers import LAYERS
from situc.diagnostics import Diagnostic, Source, SituError
from situc.dump import dump
from situc.layout import solve
from situc.parser import parse
from situc.resolve import ResolvedSchema, resolve
from situc.unparse import unparse
from situc import versions
from situc.versions import described, worded

# Subcommands named in section 21 but not yet built, with the phase that adds
# each one. Listed so `situc advise` says "phase 9" rather than "invalid choice".
#: Subcommands named in section 21 but not yet built, with the phase that adds
#: each one. Every one of them has now landed; the mechanism stays because the
#: parser needs a name to be a choice before it can explain itself, and the
#: next command to be planned will want it.
FUTURE_COMMANDS: dict[str, int] = {}

#: Rungs that are decided and not built, with the phase that adds each. A
#: choice the parser accepts and the compiler then refuses by name beats
#: "invalid choice", which tells a reader the rung does not exist rather than
#: that it has not arrived -- the same reasoning as FUTURE_COMMANDS above.
FUTURE_LAYERS: dict[str, str] = {
}

#: The driver axis (decision 0033): an additive artifact that pumps the rung-6
#: state machine, selected by `--driver`. A driver crosses the backend axis
#: and not every cell is meaningful -- `--driver epoll --target python` is a
#: worse asyncio -- so each names the backends it is available for, and an
#: unavailable pair is refused naming both.
#:
#: The first six are C event loops over a descriptor. `qt` and `asyncio` are
#: the cells that are not C: host runtimes rather than OS facilities, so each
#: lives where its runtime does (0033 names both).
DRIVER_BACKENDS: dict[str, tuple[str, ...]] = {
	"epoll": ("c",),
	"poll": ("c",),
	"select": ("c",),
	"ppoll": ("c",),
	"blocking": ("c",),
	"io_uring": ("c",),
	"qt": ("cpp",),
	"asyncio": ("python",),
	"tokio": ("rust",),
}
DRIVERS = tuple(DRIVER_BACKENDS)


#: The copyright holder, named in `--version` and in the README -- the two
#: surfaces situ has of the three `harmonization.md` asks for; there is no
#: About window.
#:
#: Attribution, not a licence grant: naming the holder states a fact. The
#: licence is in LICENSE and LICENSE-EXCEPTION, and is the holder's alone.
COPYRIGHT = "Copyright (C) 2026 Nabeel Sowan <nabeel@vibes.se>"


class _PrintStdDir(argparse.Action):
	"""`--print-std-dir`, so a build system can find what situ installed.

	`import std "kernels.situ"` is the answer inside a schema; this is the
	answer outside one, for a Makefile that wants to copy a schema, add a
	dependency on it, or pass it to a tool that is not situc. It prints one
	line and exits, and it exits non-zero with a diagnostic where the
	directory cannot be found, rather than printing nothing and exiting 0 --
	which a shell would read as an empty path and use.
	"""

	def __call__(self, parser: argparse.ArgumentParser, namespace: object,
			values: object, option_string: str | None = None) -> None:
		from situc.imports import library_root

		root = library_root()
		if root is None:
			sys.stderr.write(
				"situc: cannot find situ's own schema directory.\n"
				"       The directory printed CONTAINS std/: it is the\n"
				"       tree root when run from the source tree, and\n"
				"       <prefix>/share/situc when installed.\n")
			parser.exit(1)
		sys.stdout.write(f"{root}\n")
		parser.exit()


class _Version(argparse.Action):
	"""`--version`, printed rather than passed through the help formatter.

	argparse's own `version` action hands the string to `HelpFormatter`,
	which wraps it and folds whitespace, so a newline between the version
	and the copyright line comes out as a space:

	    situc 1.0 Copyright (C) 2026 Nabeel Sowan <nabeel@vibes.se>

	Two lines is what every other tool prints and what a reader scanning for
	a version expects, so this writes them itself.
	"""

	def __call__(self, parser: argparse.ArgumentParser,
			namespace: argparse.Namespace, values: object,
			option_string: str | None = None) -> None:
		print(f"situc {__version__}")
		print(COPYRIGHT)
		parser.exit()


_READ = ("what a message says under a schema is `situ-edit SCHEMA FILE`, or "
         "`situ-edit-tui` on a terminal")

#: A command by the name somebody tries first, and what does it (26.2120).
MEANT = {
	**{name: _READ for name in ("read", "decode", "parse", "show", "view",
	                            "print", "dump", "inspect", "dissect", "hex",
	                            "hexdump", "open", "edit")},
	**{name: "`situc build SCHEMA --target c` writes the code"
	   for name in ("compile", "generate", "gen", "gen-code", "codegen")},
	**{name: "`situc map SCHEMA` checks the schema, and `situc verify SCHEMA "
	         "VECTORS` messages against it"
	   for name in ("check", "validate", "lint", "test")},
	**{name: "`situc dump-ast --format source SCHEMA` writes it out again"
	   for name in ("fmt", "format")},
	"dissector": "`situc gen-dissector SCHEMA`",
	"wireshark": "`situc gen-dissector SCHEMA`",
	"fuzz":      "`situc gen-fuzz SCHEMA`",
	"version":   "`situc --version`",
	"help":      "`situc --help`, and `situc COMMAND --help`",
}


class _Parser(argparse.ArgumentParser):
	"""One that says what was meant where the command is not one of ours."""

	def error(self, message: str) -> NoReturn:
		named = re.match(r"argument command: invalid choice: '([^']*)'",
		                 message)
		if named is not None:
			meant = MEANT.get(named[1].lower())
			if meant is None and named[1].endswith(".situ"):
				meant = ("a command stands before the schema: `situc map "
				         f"{named[1]}`, `situc build {named[1]} --target c`")
			if meant is not None:
				self.exit(2, f"situc: no command `{named[1]}`: {meant}\n"
				             "`situc --help` lists them all\n")
		super().error(message)


def build_parser() -> argparse.ArgumentParser:
	parser = _Parser(
		prog        = "situc",
		description = "compiler for situ schemas",
		epilog      = f"{_READ}.",
	)
	parser.add_argument("--diagnostics", choices=("text", "json"), default="text",
	                    help="diagnostic output format")
	# What the compiler decided on the way, to stderr: a decline at info,
	# the finer decisions at debug. Warnings and above by default.
	parser.add_argument("--log-level", choices=("warning", "info", "debug"),
	                    default="warning",
	                    help="what the compiler logs to stderr")

	# A packaged tool that cannot say which version it is cannot be evaluated,
	# and the number comes from the package rather than from a second copy
	# here: `situc/__init__.py` is what the Debian packaging reads too.
	# The copyright line is attribution, not the licence, which is in
	# LICENSE and LICENSE-EXCEPTION.
	parser.add_argument("--version", action=_Version, nargs=0, default=None,
	                    help="print the version and exit")

	# Where `import std "..."` reads from, for whoever is outside a schema.
	parser.add_argument("--print-std-dir", action=_PrintStdDir, nargs=0,
	                    default=None,
	                    help="print the directory `import std` reads from")

	sub = parser.add_subparsers(dest="command", required=True)

	dump_cmd = sub.add_parser("dump-ast", help="print the parsed AST")
	dump_cmd.add_argument("schema", type=Path)
	dump_cmd.add_argument(
		"--define", action="append", metavar="NAME=VALUE",
		help="set a declared `const` before the layout is solved "
		     "(decision 0050)")
	dump_cmd.add_argument("--format", choices=("tree", "source"), default="tree",
	                      help="structural dump, or the AST rendered back to situ source")

	build_cmd = sub.add_parser("build", help="generate accessor code")
	build_cmd.add_argument("schema", type=Path)
	build_cmd.add_argument(
		"--define", action="append", metavar="NAME=VALUE",
		help="set a declared `const` before the layout is solved "
		     "(decision 0050)")
	build_cmd.add_argument("--out", type=Path, default=Path("."),
	                       help="output directory (default: the current one)")
	build_cmd.add_argument("--deps", type=Path, default=None, metavar="FILE",
	                       help="write a make-style dependency list here: "
	                            "what was generated as the targets, and every "
	                            "schema this compilation read -- imports, "
	                            "transitively, `std` ones included -- as "
	                            "their prerequisites. A build system needs it "
	                            "to rebuild a generated header when an "
	                            "imported schema changed (26.596)")
	build_cmd.add_argument("--target",
	                       choices=("c", "cpp", "python", "rust", "picolisp"),
	                       default="c",
	                       help="backend for the generated accessors "
	                            "(picolisp: a first slice, 26.1505)")
	build_cmd.add_argument("--prefix", default="situ",
	                       help="identifier prefix for generated symbols")
	build_cmd.add_argument("--linked", action="append", metavar="FILE=PREFIX",
	                       help="an imported FILE whose types another C unit "
	                            "emits, generated with PREFIX: include its "
	                            "header and call its functions rather than "
	                            "emitting them again (c only; repeatable)")
	build_cmd.add_argument("--single-file", action="store_true",
	                       help="inline the parts of the Python runtime this "
	                            "schema reaches, so the output is one module "
	                            "importing only the standard library "
	                            "(python only; 26.70)")
	build_cmd.add_argument("--arena", action="store_true",
	                       help="also emit an owned struct whose byte "
	                            "runs, nested structs and runs of structs are "
	                            "copied into an arena the caller supplies and "
	                            "frees whole (C only; 26.1510, 26.1513)")
	build_cmd.add_argument("--owned", action="store_true",
	                       help="also emit a fixed-size C struct per layout "
	                            "and a decode that copies into it, for callers "
	                            "that hold the value after the bytes are gone "
	                            "(C only; 26.69)")
	build_cmd.add_argument("--materialize", action="store_true",
	                       help="also emit the second accessor family: an "
	                            "index over each capped run, so reaching an "
	                            "element is arithmetic rather than a walk "
	                            "(decision 0022)")
	build_cmd.add_argument("--messages", action="store_true",
	                       help="also emit the default rendering of each "
	                            "`when` beside its id. The id is always "
	                            "emitted and costs a small integer; the text "
	                            "needs a locale and a flash budget situ "
	                            "cannot choose (decision 0051)")
	build_cmd.add_argument("--no-one-pass", dest="one_pass",
	                       action="store_false",
	                       help="leave out the one-pass check each recursive "
	                            "struct is given, and each struct holding a "
	                            "run of structs or a member behind one. "
	                            "Without it, checking a recursive message "
	                            "costs time in proportion to its size times "
	                            "its depth rather than to its size, a member "
	                            "behind a struct is found by measuring the "
	                            "struct again, and the generated code is "
	                            "smaller; verdicts are the same (26.1201, "
	                            "26.1206 to 26.1210)")
	build_cmd.add_argument("--layer", choices=LAYERS, default="view",
	                       help="how much of the schema becomes code. Each rung "
	                            "emits everything below it: `view` is accessors "
	                            "over bytes the caller owns, `relate` adds a "
	                            "predicate per relation (decision 0032)")
	build_cmd.add_argument("--refuse-ungenerated", action="store_true",
	                       help="exit non-zero where a relation the schema "
	                            "declares reaches no generated code. A notice "
	                            "and exit 0 by default, because such a schema "
	                            "is not wrong -- but a declaration that "
	                            "compiles to nothing is worth failing a build "
	                            "over where a project wants it to "
	                            "(suggestion/fuzznet.md)")
	build_cmd.add_argument("--driver", choices=DRIVERS, default=None,
	                       help="also emit a driver that pumps the rung-6 state "
	                            "machine, an additive artifact over the same "
	                            "schema: `epoll` adds `<name>_epoll.c`, a Linux "
	                            "event loop over `--layer drive` (decision 0033)")

	tests_cmd = sub.add_parser("gen-tests", help="generate golden-vector tests")
	tests_cmd.add_argument("schema", type=Path)
	tests_cmd.add_argument(
		"--define", action="append", metavar="NAME=VALUE",
		help="set a declared `const` before the layout is solved "
		     "(decision 0050)")
	tests_cmd.add_argument("vectors", type=Path)
	tests_cmd.add_argument("--out", type=Path, default=Path("."))
	tests_cmd.add_argument("--prefix", default="situ")
	# Section 1 names four languages for the accessors and four artifacts
	# beside them, and this one reached C alone until 26.829. All four now,
	# which makes it the first of the four artifacts to reach all four of
	# the languages section 1 names.
	tests_cmd.add_argument(
		"--target", choices=("c", "cpp", "python", "rust", "picolisp"),
		default="c",
		help="language of the generated suite (c, cpp, python, rust,"
		     " picolisp)")

	codec_cmd = sub.add_parser(
		"gen-codec-tests", help="generate property tests from codec signatures")
	codec_cmd.add_argument("schema", type=Path)
	codec_cmd.add_argument(
		"--define", action="append", metavar="NAME=VALUE",
		help="set a declared `const` before the layout is solved "
		     "(decision 0050)")
	codec_cmd.add_argument("--out", type=Path, default=Path("."))
	codec_cmd.add_argument("--prefix", default="situ")

	tamper_cmd = sub.add_parser(
		"gen-tamper", help="generate the harness that watches a tag's gate refuse")
	tamper_cmd.add_argument("schema", type=Path)
	tamper_cmd.add_argument(
		"--define", action="append", metavar="NAME=VALUE",
		help="set a declared `const` before the layout is solved "
		     "(decision 0050)")
	tamper_cmd.add_argument("--out", type=Path, default=Path("."))
	tamper_cmd.add_argument("--prefix", default="situ")
	tamper_cmd.add_argument(
		"--target", choices=["c", "cpp", "python", "rust"], default="c",
		help="the language of the harness, to call a verifier written in it")

	proto_cmd = sub.add_parser(
		"import-proto", help="import a .proto as a description of its wire format")
	proto_cmd.add_argument("proto", type=Path)
	proto_cmd.add_argument("-o", "--out", type=Path, required=True)
	proto_cmd.add_argument("-I", "--include", type=Path, action="append",
	                       default=[], metavar="DIR",
	                       help="where the files it imports are, as protoc's "
	                            "`-I`; the file's own directory and protoc's "
	                            "are looked in as well")
	proto_cmd.add_argument("--accept-lossy", action="store_true",
	                       help="take the schema anyway, with the fidelity "
	                            "report as warnings")

	svd_cmd = sub.add_parser(
		"import-svd", help="import a CMSIS-SVD device description as a "
		                   "`target mmio` schema (26.1266)")
	svd_cmd.add_argument("svd", type=Path)
	svd_cmd.add_argument("-o", "--out", type=Path, required=True)
	svd_cmd.add_argument("--accept-lossy", action="store_true",
	                     help="take the schema anyway, with the fidelity "
	                          "report as warnings")

	ksy_cmd = sub.add_parser(
		"import-ksy", help="import a Kaitai Struct .ksy description as a "
		                   "schema (26.1320)")
	ksy_cmd.add_argument("ksy", type=Path)
	ksy_cmd.add_argument("-o", "--out", type=Path, required=True)
	ksy_cmd.add_argument("--accept-lossy", action="store_true",
	                     help="take the schema anyway, with what it could "
	                          "not say as warnings")
	ksy_cmd.add_argument("-I", "--import-path", action="append", default=[],
	                     type=Path, metavar="DIR",
	                     help="a directory an absolute import (`/common/x`) "
	                          "is looked for under; the file's own ancestors "
	                          "are looked in too")

	derived_cmd = sub.add_parser(
		"gen-derived", help="generate implementations from kernel descriptions")
	derived_cmd.add_argument("schema", type=Path)
	derived_cmd.add_argument(
		"--define", action="append", metavar="NAME=VALUE",
		help="set a declared `const` before the layout is solved "
		     "(decision 0050)")
	derived_cmd.add_argument("--out", type=Path, default=Path("."))
	derived_cmd.add_argument("--prefix", default="situ")
	derived_cmd.add_argument("--target", choices=("c", "rust", "python"),
	                         default="c")
	derived_cmd.add_argument(
		"--inline", action="store_true",
		help="write `<name>_derived.h`, the codecs as static inline functions "
		     "to include before `<name>.h`, so a check is compiled with "
		     "its codec without link-time optimisation (c, and C++ which "
		     "links C's; 26.1568)")

	checks_cmd = sub.add_parser(
		"gen-checks",
		help="generate tests holding the accessors to the capability map")
	checks_cmd.add_argument("schema", type=Path)
	checks_cmd.add_argument(
		"--define", action="append", metavar="NAME=VALUE",
		help="set a declared `const` before the layout is solved "
		     "(decision 0050)")
	checks_cmd.add_argument("--out", type=Path, default=Path("."))
	checks_cmd.add_argument("--prefix", default="situ")
	# C emits all nine kinds; Python emits the bounds check, which is the
	# one section 12.3 calls the single check everything after it trusts
	# (26.829, 26.831, 26.843). `--target python` emits all nine and
	# `--target cpp` emits eight of them; each generated file says
	# which kinds it emits and what each one declines per member.
	checks_cmd.add_argument(
		"--target", choices=("c", "cpp", "python", "rust"), default="c",
		help="language of the generated checks (c, cpp, python, rust)")

	doc_cmd = sub.add_parser(
		"doc", help="RFC-style byte-layout diagrams and a field reference")
	doc_cmd.add_argument("schema", type=Path)
	doc_cmd.add_argument(
		"--define", action="append", metavar="NAME=VALUE",
		help="set a declared `const` before the layout is solved "
		     "(decision 0050)")
	doc_cmd.add_argument("--format", choices=("ascii", "markdown"), default="ascii",
	                     help="plain text, or markdown with fenced diagrams")
	doc_cmd.add_argument("--out", type=Path, default=None,
	                     help="write to a file in this directory instead of stdout")

	sub.add_parser(
		"lsp", help="run a language server over stdio (section 26.19)")

	dissector_cmd = sub.add_parser(
		"gen-dissector", help="generate a Wireshark dissector in Lua")
	dissector_cmd.add_argument("schema", type=Path)
	dissector_cmd.add_argument(
		"--define", action="append", metavar="NAME=VALUE",
		help="set a declared `const` before the layout is solved "
		     "(decision 0050)")
	dissector_cmd.add_argument("--out", type=Path, default=None,
	                           help="write to a file in this directory instead of stdout")

	svd_out_cmd = sub.add_parser(
		"gen-svd", help="write a `target mmio` schema's registers as a "
		                "CMSIS-SVD file, for debuggers (26.1269)")
	svd_out_cmd.add_argument("schema", type=Path)
	svd_out_cmd.add_argument(
		"--define", action="append", metavar="NAME=VALUE",
		help="set a declared `const` before the layout is solved "
		     "(decision 0050)")
	svd_out_cmd.add_argument("--out", type=Path, default=None,
	                         help="write to a file in this directory instead "
	                              "of stdout")

	fuzz_cmd = sub.add_parser("gen-fuzz", help="generate a fuzz harness")
	fuzz_cmd.add_argument("schema", type=Path)
	fuzz_cmd.add_argument(
		"--define", action="append", metavar="NAME=VALUE",
		help="set a declared `const` before the layout is solved "
		     "(decision 0050)")
	fuzz_cmd.add_argument("--out", type=Path, default=Path("."))
	fuzz_cmd.add_argument("--prefix", default="situ")
	# C++ is the other memory-unsafe backend and had no harness at all until
	# one found two overreads in its first minute (26.325). Its harness is
	# the differential's own driver, which already names every accessor and
	# reads them over a byte buffer -- so it is that source with the entry
	# point libFuzzer wants, rather than a second list of accessors to keep
	# in step with the first.
	fuzz_cmd.add_argument("--target",
	                      choices=("c", "cpp", "python", "rust"),
	                      default="c",
	                      help="which backend's accessors to drive")

	advise_cmd = sub.add_parser("advise", help="ranked, costed schema suggestions")
	advise_cmd.add_argument("schema", type=Path)
	advise_cmd.add_argument(
		"--define", action="append", metavar="NAME=VALUE",
		help="set a declared `const` before the layout is solved "
		     "(decision 0050)")
	advise_cmd.add_argument("--format", choices=("text", "json"), default="text")

	diff_cmd = sub.add_parser("diff", help="capability changes between two revisions")
	diff_cmd.add_argument("old", type=Path)
	diff_cmd.add_argument("new", type=Path)
	diff_cmd.add_argument("--format", choices=("text", "json"), default="text")

	wire_cmd = sub.add_parser(
		"wire", help="emit the byte-level contract, or check the committed one")
	wire_cmd.add_argument("schema", type=Path)
	wire_cmd.add_argument(
		"--define", action="append", metavar="NAME=VALUE",
		help="set a declared `const` before the layout is solved "
		     "(decision 0050)")
	wire_cmd.add_argument("--check", action="store_true",
	                      help="compare against the committed .situ.wire and "
	                           "classify what changed")

	map_cmd = sub.add_parser("map", help="emit the capability map")
	map_cmd.add_argument("schema", type=Path)
	map_cmd.add_argument(
		"--define", action="append", metavar="NAME=VALUE",
		help="set a declared `const` before the layout is solved "
		     "(decision 0050)")
	map_cmd.add_argument("--format", choices=("text", "summary"), default="text",
	                     help="the committable map, or a per-struct digest")
	map_cmd.add_argument("--check", action="store_true",
	                     help="compare against the committed *.situ.map and fail "
	                          "if it differs")

	pack_cmd = sub.add_parser(
		"pack", help="emit the packed layout image a walker reads")
	pack_cmd.add_argument("schema", type=Path)
	pack_cmd.add_argument(
		"--define", action="append", metavar="NAME=VALUE",
		help="set a declared `const` before the layout is solved "
		     "(decision 0050)")
	pack_cmd.add_argument("-o", "--out", type=Path,
	                      help="write here rather than to stdout, which is "
	                           "binary and should not be piped by accident")
	pack_cmd.add_argument("--metadata", action="store_true",
	                      help="append names and capability vectors, which a "
	                           "tooling walker wants and a device does not")
	pack_cmd.add_argument("--coverage", action="store_true",
	                      help="report what went into the image, and what "
	                           "could not be encoded, rather than the image")

	verify_cmd = sub.add_parser(
		"verify", help="check that real bytes conform to the schema")
	verify_cmd.add_argument("schema", type=Path)
	verify_cmd.add_argument(
		"--define", action="append", metavar="NAME=VALUE",
		help="set a declared `const` before the layout is solved "
		     "(decision 0050)")
	verify_cmd.add_argument(
		"--arg", action="append", metavar="NAME=VALUE",
		help="supply a `parameter` the schema declares: an argument the "
		     "message does not carry, which its layout follows (decision "
		     "0050). One value for the whole corpus, which is what a "
		     "per-stream fact is")
	verify_cmd.add_argument("vectors", type=Path, nargs="?")
	verify_cmd.add_argument(
		"--trace", type=Path, metavar="FILE",
		help="hold a trace of register accesses, `R|W <address> <value>` "
		     "a line, to the schema's `sequence` declarations (26.1265)")

	identify_cmd = sub.add_parser(
		"identify", help="which format each file is, from the schemas' "
		                 "`identify` declarations (26.1124)")
	identify_cmd.add_argument(
		"-s", "--schema", action="append", type=Path, required=True,
		help="a schema whose `identify` declarations are asked; repeat "
		     "it, and every format is judged from one read per file")
	identify_cmd.add_argument(
		"--magic", action="store_true",
		help="print the `certain` verdicts as magic(5) rules for file(1) "
		     "instead of judging files")
	identify_cmd.add_argument(
		"--c", action="store_true",
		help="print one C file holding every format's tests and "
		     "`situ_id_judge`, for a search tool to include")
	identify_cmd.add_argument(
		"--mime", action="store_true",
		help="print a shared-mime-info package for the desktop's own "
		     "detector")
	identify_cmd.add_argument(
		"--json", action="store_true",
		help="one JSON object per file: the format, its level and media "
		     "type, and the schema and struct that read it")
	identify_cmd.add_argument("files", nargs="*", type=Path)

	explain_cmd = sub.add_parser(
		"explain", help="one path's capability vector and its blame chains")
	explain_cmd.add_argument("schema", type=Path)
	explain_cmd.add_argument(
		"--define", action="append", metavar="NAME=VALUE",
		help="set a declared `const` before the layout is solved "
		     "(decision 0050)")
	explain_cmd.add_argument("path", help="a struct or field path, e.g. Header.seq")

	for name in sorted(FUTURE_COMMANDS):
		future = sub.add_parser(name, help=f"not yet implemented (phase {FUTURE_COMMANDS[name]})")
		future.add_argument("args", nargs="*")

	return parser


def read_source(path: Path) -> Source:
	try:
		text = path.read_text(encoding="utf-8")
	except OSError as exc:
		raise SystemExit(f"situc: cannot read {path}: {exc.strerror}") from exc
	except UnicodeDecodeError as exc:
		# A schema or a vectors file is text. Handed a capture -- the
		# bytes `verify` checks are written as hex in a vectors file --
		# this ended in a Python traceback.
		raise SystemExit(
			f"situc: {path} is not UTF-8 text: byte "
			f"0x{exc.object[exc.start]:02x} at offset {exc.start}; a "
			"schema and a vectors file are text, with message bytes "
			"written as hex") from exc
	return Source(str(path), text)


def read_committed(path: Path) -> str:
	"""A committed signature or map, which situc writes as ASCII."""
	try:
		return path.read_text(encoding="ascii")
	except UnicodeDecodeError as exc:
		raise SystemExit(
			f"situc: {path} is not what situc writes: byte "
			f"0x{exc.object[exc.start]:02x} at offset {exc.start} is not "
			"ASCII; write it again with the command its name gives") from exc


def apply_defines(source: Source, defines: Sequence[str] | None) -> Source:
	"""`--define name=value`: a declared `const` set at generation (0050).

	The cheap half of external arguments, and most of the real cases: a
	deployment constant -- this product uses 4 KiB blocks -- fixed before the
	code is generated. No lattice change, no new syntax, and the layout is as
	static afterwards as it was before, because a const is what it already
	was and only its value moved.

	`const` has parsed and scoped since the beginning with no way to set one
	from outside, so even this case had no spelling. What it is NOT is a
	run-time argument: that is `parameter`, the half of 0050 this does not
	build, and the half that has to answer what a moving member costs the
	descriptions that walk a cursor.

	A name that is not a declared const is refused rather than ignored. A
	define nobody reads is a deployment that thinks it configured something.

	Applied to the SOURCE rather than to the tree, by splicing at the value's
	own span. Every command re-parses its source -- `build` alone does it
	eight times, for the backends and the relation and frame layers -- so a
	tree rewritten once would have been a tree the next `parse(source)` threw
	away, silently, leaving a resolved schema and a generated module that
	disagree about a constant. The span comes from the parse, so this is
	exact rather than a substitution over text that looks like a
	declaration, and what every later stage reads is real source: a
	diagnostic still points at a line somebody can read.
	"""
	if not defines:
		return source

	# `parse` EXPANDS IMPORTS, so a const declared in an imported file is in
	# this mapping with a span whose offsets are into THAT file -- and the
	# splice below applies them to this one. `--define CAP=16` on a schema
	# importing `sized.situ` rewrote `import "sized.situ"` into
	# `import "size16.situ"`, because the value's offset in the imported file
	# happened to land on the `d`. A silent corruption wherever the offsets
	# land somewhere that still parses (26.559).
	#
	# Split rather than filtered, so the refusal can name the file: a define
	# that silently did nothing would be "a deployment that thinks it
	# configured something", which is what the refusal below already exists
	# to prevent.
	root     = parse(source)
	declared = {decl.name: decl for decl in root.consts()}
	named    = {name: decl for name, decl in declared.items()
	            if decl.span.source.path == root.root}
	elsewhere = {name: decl.span.source.path
	             for name, decl in declared.items() if name not in named}

	edits: list[tuple[int, int, str]] = []
	for entry in defines:
		name, sep, text = entry.partition("=")
		if not sep or not name:
			raise SystemExit(
				f"situc: --define wants `name=value`, found `{entry}`")
		if name in elsewhere:
			raise SystemExit(
				f"situc: --define {name}: `{name}` is declared in "
				f"`{elsewhere[name]}`, not in the file being compiled. A "
				"define edits the source it is given, and an imported file "
				"is re-read from disk on every parse -- so setting one there "
				"has no spelling yet. Set it in that file, or move the "
				"`const` into this one.")
		if name not in named:
			known = ", ".join(sorted(named)) or "none"
			raise SystemExit(
				f"situc: --define {name}: the schema declares no `const` by "
				f"that name (it declares: {known})")
		try:
			value = int(text, 0)
		except ValueError:
			raise SystemExit(
				f"situc: --define {name}={text}: not an integer literal"
			) from None
		span = named[name].value.span
		edits.append((span.start, span.end, str(value)))

	# Back to front, so an earlier edit does not move a later one's offsets.
	rewritten = source.text
	for start, end, text in sorted(edits, reverse=True):
		rewritten = rewritten[:start] + text + rewritten[end:]
	return Source(source.path, rewritten)


def analyse(path: Path, defines: Sequence[str] | None = None,
		read: set[str] | None = None
		) -> tuple[Source, ResolvedSchema, list[requirements.Outcome]]:
	"""Parse, solve, resolve and discharge. The common front half of every
	command that needs more than an AST.

	`read` gains every file the parse read, for `--deps` (26.596). One
	collection is enough even in a command that parses again later: the
	second parse is of the same source and reads the same imports.
	"""
	source   = apply_defines(read_source(path), defines)
	schema   = parse(source, read)
	resolved = resolve(schema, solve(schema))
	# What C++ and Rust spell with a trailing `_`, computed when one of
	# them first spells a name (`mangle`).
	from situc.codegen import mangle
	mangle.use(schema, resolved)
	# A registry's defaults, each a cell of its type (0070).
	from situc import registry_defaults
	registry_defaults.check(schema, resolved)
	outcomes = requirements.discharge(schema, resolved)
	return source, resolved, outcomes


def cmd_dump_ast(args: argparse.Namespace) -> int:
	schema = parse(apply_defines(read_source(args.schema),
	                          getattr(args, "define", None)))
	output = unparse(schema) if args.format == "source" else dump(schema)
	sys.stdout.write(output)
	return 0


def cmd_pack(args: argparse.Namespace) -> int:
	"""`situc pack schema.situ -o schema.situ.image` -- 26.33, decision 0026.

	Emits the image; nothing here walks one. The `--coverage` report exists
	because an image is opaque: a packer that quietly failed to encode a size
	expression produces a file that loads and walks and computes the wrong
	length, and the only honest way to ship that is to say what went in.
	"""
	from situc import pack as packer

	source   = apply_defines(read_source(args.schema),
	                          getattr(args, "define", None))
	schema   = parse(source)
	resolved = resolve(schema, solve(schema))
	image, coverage = packer.pack(schema, resolved, metadata=args.metadata)

	if args.coverage:
		print(f"structs      {coverage.structs}")
		print(f"placements   {coverage.placements}")
		print(f"expressions  {coverage.expressions}")
		if coverage.relations:
			print(f"relations    {coverage.relations}")
		print(f"image bytes  {len(image)}")
		for family, count in sorted(coverage.carried.items()):
			state = "dropped" if family in coverage.unencoded else "encoded"
			print(f"  {family:<10} {count:4d}  {state}")
		for path, why in sorted(coverage.unencodable.items()):
			print(f"unencodable  {path}: {why}")
		return 1 if coverage.unencodable or coverage.unencoded else 0

	if args.out is None:
		if sys.stdout.isatty():
			print("situc: the image is binary; use -o or redirect it",
			      file=sys.stderr)
			return 2
		sys.stdout.buffer.write(image)
	else:
		args.out.write_bytes(image)
		print(f"situc: wrote {args.out} ({len(image)} bytes)", file=sys.stderr)
	return 0


def cmd_wire(args: argparse.Namespace) -> int:
	"""`situc wire schema.situ` -- what the bytes mean (section 19.3).

	Committed and checked for the reason the map is: a wire break should be a
	red diff at the moment somebody edits the schema, not something a peer
	discovers in production. Unlike the map, the failure here is not a cost --
	it is a message that no longer parses on a machine nobody can recompile.
	"""
	from situc import wire

	source   = apply_defines(read_source(args.schema),
	                          getattr(args, "define", None))
	schema   = parse(source)
	resolved = resolve(schema, solve(schema))
	_names_hold_in_c(schema, resolved)
	current  = wire.render(schema, resolved, source.path)

	if not args.check:
		sys.stdout.write(current)
		return 0

	committed = args.schema.with_suffix(".situ.wire")
	if not committed.exists():
		print(f"situc: no committed signature at {committed}", file=sys.stderr)
		print(f"situc: create it with `situc wire {args.schema} > {committed}`",
		      file=sys.stderr)
		return 1

	before = read_committed(committed)
	if before == current:
		print(f"situc: {committed} is current", file=sys.stderr)
		return 0

	if wire.plain(before) == wire.plain(current):
		# One contract, its arithmetic grouped as another situc wrote it.
		print(f"situc: {committed} is current", file=sys.stderr)
		return 0

	verdict = wire.compare(before, current)
	sys.stdout.write(wire.render_verdict(verdict))

	if verdict.breaking:
		print(f"situc: the wire contract of {args.schema.name} is not "
		      "backward compatible", file=sys.stderr)
		print("situc: a deployed peer will misread messages from this build",
		      file=sys.stderr)
		return 1

	if not verdict.findings:
		print(f"situc: {committed} states less than this situc does; "
		      "write it again to have the rest checked", file=sys.stderr)
		return 0

	print(f"situc: the wire contract of {args.schema.name} changed compatibly",
	      file=sys.stderr)
	print(f"situc: review the above, then run "
	      f"`situc wire {args.schema} > {committed}`", file=sys.stderr)
	return 1


def _arguments(given: list[str] | None) -> dict[str, int]:
	"""`--arg name=value`, read into what a view constructor wants (0050).

	`--define`'s shape, deliberately: both supply something the schema
	declares and the message does not carry, and a reader who has met one
	should not have to learn a second spelling. What differs is when it
	lands -- a `const` before the layout is solved, an argument when a view
	is acquired.
	"""
	found: dict[str, int] = {}
	for one in given or []:
		name, _, value = one.partition("=")
		if not name or not value:
			raise SystemExit(f"situc: --arg wants NAME=VALUE, not `{one}`")
		try:
			found[name.strip()] = int(value, 0)
		except ValueError:
			raise SystemExit(
				f"situc: --arg {name.strip()} is not a number: `{value}`"
			) from None
	return found


def cmd_identify(args: argparse.Namespace) -> int:
	"""`situc identify -s png.situ -s bmp.situ FILE...` -- each file's
	format and how sure, from the first tier of every schema at once: one
	read of the bytes the most demanding format needs (26.1124)."""
	from situc import identify

	formats: list[identify.Recogniser] = []
	source_of: dict[int, Path] = {}
	for path in args.schema:
		schema = parse(read_source(path))
		for one in identify.recognisers(schema,
		                                resolve(schema, solve(schema))):
			source_of[id(one)] = path
			formats.append(one)
	if args.magic:
		sys.stdout.write(identify.magic(formats))
		return 0
	if args.c:
		sys.stdout.write(identify.c_source(formats))
		return 0
	if args.mime:
		sys.stdout.write(identify.mime_info(formats))
		return 0
	if not formats:
		print("situc: no schema given declares an `identify`",
		      file=sys.stderr)
		return 2
	for path, chosen, level in identify.identify_files(formats, args.files):
		if args.json:
			print(json.dumps({
				"file": str(path), "level": level,
				"format": chosen.name if chosen else None,
				"media": chosen.media if chosen else None,
				"schema": str(source_of[id(chosen)]) if chosen else None,
				"struct": chosen.struct if chosen else None}))
			continue
		print(f"{path}: {chosen.name if chosen else '-'} ({level})"
		      + (f" {chosen.media}" if chosen and chosen.media else ""))
	return 0


def _verify_trace(schema: "ast.Schema", resolved: "ResolvedSchema",
		trace: Path) -> int:
	"""`situc verify schema.situ --trace accesses.txt` (26.1265)."""
	from situc import sequence

	if not any(struct.layout.register is not None
	           for struct in resolved.structs.values()):
		print(f"situc verify: {trace}: the schema declares no register to "
		      "hold it to", file=sys.stderr)
		return 2
	try:
		accesses = sequence.parse_trace(trace.read_text(encoding="ascii"))
	except sequence.TraceError as why:
		print(f"situc verify: {trace}: {why}", file=sys.stderr)
		return 2
	# Every register's access mode, sequences or none (26.1274); then the
	# order, where the schema states one.
	problems, elsewhere = sequence.modes(schema, resolved, accesses)
	completed = 0
	if schema.sequences():
		ordered, completed = sequence.check(schema, resolved, accesses)
		problems += ordered
	for problem in problems:
		print(f"{trace}: {problem}")
	print(f"situc: {len(accesses)} accesses, {elsewhere} to no register the "
	      f"schema places, {completed} sequence(s) completed, "
	      f"{len(problems)} problem(s)", file=sys.stderr)
	return 1 if problems else 0


def cmd_verify(args: argparse.Namespace) -> int:
	"""`situc verify schema.situ corpus.vectors` -- the schema as a
	specification, checked against bytes somebody else's implementation
	produced.

	For a project that cannot take situ's usual bargain. `wire --check` and
	`map --check` hold a schema to its own committed contracts and never look
	at a real byte, so neither notices a schema that disagreed with the
	implementation from the day it was written. This does, and it generates
	nothing into the caller's tree.
	"""
	from situc import verify

	source   = apply_defines(read_source(args.schema),
	                          getattr(args, "define", None))
	schema   = parse(source)
	resolved = resolve(schema, solve(schema))

	trace = getattr(args, "trace", None)
	if trace is not None:
		return _verify_trace(schema, resolved, trace)
	if args.vectors is None:
		print("situc verify: give a vectors file, or --trace", file=sys.stderr)
		return 2

	given = _arguments(getattr(args, "arg", None))

	# Once, before a vector is read, because an argument is per-corpus: it
	# comes from the command line, so a missing one is a usage error rather
	# than a verdict on somebody's bytes. Reported per vector it would have
	# read as "does not conform ... from an implementation that is not this
	# schema", which sends a reader to their bytes for a flag they did not
	# type (0050). Of the structs the corpus names: a parent hands its child
	# an argument out of the message, so a parameter in `publish_body` asks
	# nothing of a corpus of `packet` (26.912).
	from situc import traverse
	from situc.codegen.c.vectors import parse_vectors

	named  = {case.struct for case in parse_vectors(read_source(args.vectors))}
	wanted = {member.name: owner
	          for owner, member in traverse.parameters(schema)
	          if owner in named}
	missing = [name for name in wanted if name not in given]
	if missing:
		for name in missing:
			print(f"situc: `{wanted[name]}` takes an argument `{name}` that "
			      f"the message does not carry; supply it with "
			      f"`--arg {name}=<value>`", file=sys.stderr)
		return 2

	found = verify.check(schema, resolved, args.schema.stem,
	                     read_source(args.vectors), given)
	sys.stdout.write(verify.render(found, str(args.schema), str(args.vectors)))

	return 0 if found and all(one.ok for one in found) else 1


def _names_hold_in_c(schema: ast.Schema, resolved: ResolvedSchema) -> None:
	"""Refuse here what `build --target c` would refuse: names that meet in
	C (26.1093). A contract committed through `map` and `wire` was
	otherwise first refused by whoever generated C from it, which fuzznet
	met in a benchmark. The stem check build makes, and where an enum and a
	member path share a stem, the header generated to see whether a name is
	really defined twice -- only that question: a schema the C backend
	declines for some other reason is build's to report."""
	from situc.codegen.c import generate
	from situc.codegen.c.names import Entity, check_collisions
	from situc.diagnostics import SituError

	deferred: list[tuple[Entity, Entity]] = []
	check_collisions(resolved, "situ", [
		*(("struct", decl.name, decl.span) for decl in schema.structs()),
		*(("enum", decl.name, decl.span) for decl in schema.enums()),
	], deferred)
	if not deferred:
		return
	try:
		generate(schema, resolved, "contract")
	except SituError as why:
		if "generate the same C identifier" in why.diagnostic.message:
			raise


def cmd_map(args: argparse.Namespace) -> int:
	source   = apply_defines(read_source(args.schema),
	                          getattr(args, "define", None))
	schema   = parse(source)
	resolved = resolve(schema, solve(schema))
	_names_hold_in_c(schema, resolved)

	# Requirements are discharged before the map is printed: a schema whose
	# budget is blown should fail rather than emit a map recording the breach.
	outcomes = requirements.discharge(schema, resolved)

	if args.check:
		return _check_map(args, capmap.render(schema, resolved, source.path),
		                  outcomes)

	if args.format == "summary":
		sys.stdout.write(capmap.summary(described(schema, resolved)[1]))
	else:
		sys.stdout.write(capmap.render(schema, resolved, source.path))

	_report(args, requirements.of_the_layout(resolved) + requirements.warnings(outcomes)
	        + requirements.deferrals(outcomes))
	return 0


def _check_map(args: argparse.Namespace, current: str,
		outcomes: list[requirements.Outcome]) -> int:
	"""Compare against the committed map (section 18.1).

	The point of committing the map is that a capability regression arrives as
	a reviewable diff at the moment of editing rather than as a performance
	surprise months later. That only works if something fails when the two
	disagree, so this is the something.
	"""
	committed = args.schema.with_suffix(".situ.map")

	if not committed.exists():
		print(f"situc: no committed map at {committed}", file=sys.stderr)
		print(f"situc: create it with `situc map {args.schema} > {committed}`",
		      file=sys.stderr)
		return 1

	expected = read_committed(committed)
	if expected == current:
		print(f"situc: {committed} is current", file=sys.stderr)
		_report(args, requirements.warnings(outcomes)
		        + requirements.deferrals(outcomes))
		return 0

	difference = difflib.unified_diff(
		expected.splitlines(keepends=True), current.splitlines(keepends=True),
		fromfile=str(committed), tofile="(this build)")
	sys.stdout.writelines(difference)

	print(f"situc: the capability map of {args.schema.name} has changed",
	      file=sys.stderr)
	print("situc: review the diff above, then run "
	      f"`situc map {args.schema} > {committed}`", file=sys.stderr)
	return 1


def cmd_advise(args: argparse.Namespace) -> int:
	"""`situc advise schema.situ` -- the section 18.2 catalog, ranked and costed.

	Exit status stays 0 whatever it finds. A suggestion is advice about a
	design, not a verdict on one: a schema may have excellent reasons for every
	construct the catalog would change, and a build that failed on advice would
	teach people to stop reading it.
	"""
	from situc import advise

	source, resolved, outcomes = analyse(args.schema,
	                                     getattr(args, "define", None))
	suggestions = advise.suggest(described(parse(source), resolved)[1])

	if args.format == "json":
		payload = {"suggestions": [advise.to_dict(item) for item in suggestions]}
		json.dump(payload, sys.stdout, indent=2)
		sys.stdout.write("\n")
	else:
		sys.stdout.write(advise.render(suggestions))

	_report(args, requirements.warnings(outcomes) + requirements.deferrals(outcomes))
	return 0


def cmd_diff(args: argparse.Namespace) -> int:
	"""`situc diff old.situ new.situ` -- what a revision cost (section 18.3).

	Exits non-zero on a regression, and only on a regression: this is meant for
	code review and CI, where the useful signal is "this edit took something
	away" rather than "these files differ".
	"""
	from situc import revision

	old = _resolve_for_diff(args.old)
	new = _resolve_for_diff(args.new)
	changes = revision.compare(old, new)

	if args.format == "json":
		payload = {"changes": [revision.to_dict(change) for change in changes]}
		json.dump(payload, sys.stdout, indent=2)
		sys.stdout.write("\n")
	else:
		sys.stdout.write(revision.render(changes))

	return 1 if any(change.is_regression for change in changes) else 0


def _resolve_for_diff(path: Path) -> ResolvedSchema:
	"""Resolve without discharging requirements.

	A revision whose budget is blown is exactly the one worth diffing, and
	refusing to describe it would withhold the explanation at the moment it is
	wanted.
	"""
	source = read_source(path)
	schema = versions.as_declared(parse(source))
	return resolve(schema, solve(schema))


def _make_path(path: Path) -> str:
	"""One path as a make rule spells it.

	Relative where it is below the working directory and absolute
	otherwise: a depfile is read by make in the directory the build runs
	in, so a path inside the tree reads better relative, and one outside it
	-- situ's own `std`, which `import std` reaches -- has no relative
	spelling worth writing. A consumer that cares only about its own tree
	drops the absolute ones, which is what fmake says it does with
	`/usr/include`.

	Make splits a rule on whitespace and expands `$`, so both are escaped,
	as gcc escapes them. A `#` or a `:` in a path cannot be escaped in a
	make rule at all; it is left alone rather than mangled into something
	that silently names a different file.
	"""
	try:
		text = str(path.relative_to(Path.cwd()))
	except ValueError:
		text = str(path)
	return text.replace("$", "$$").replace(" ", "\\ ")


def _depfile(targets: Sequence[Path], schema: Path, read: set[str]) -> str:
	"""A make-style dependency list, for `--deps` (26.596).

	The schema comes first among the prerequisites and the rest are sorted,
	so that two runs over one tree produce one byte-identical file and a
	build system can compare them.

	**Every prerequisite but the schema also gets an empty rule**, which is
	what `gcc -MP` emits and for the same reason. Without one, deleting an
	imported schema makes `make` stop at *No rule to make target* --
	naming a file the user may never have heard of, from a rule they did
	not write. With one, make runs situc instead, and situc says which
	`import` cannot be read at the line that holds it. The compiler's
	diagnostic is the better one, so the job here is to let it be reached.
	"""
	root  = schema.resolve()
	rest  = sorted(Path(name) for name in read if Path(name) != root)
	lines = [" ".join(_make_path(target) for target in targets) + ": "
	         + " ".join([_make_path(root),
	                     *(_make_path(one) for one in rest)]),
	         ""]
	lines += [f"{_make_path(one)}:" for one in rest]
	return "\n".join(lines) + "\n"


def cmd_build(args: argparse.Namespace) -> int:
	"""`situc build schema.situ [--target=c|cpp]` -- generate accessors.

	Both backends read the same layout and the same capability vectors; what
	differs is how much of them the target language can enforce rather than
	document (section 20.1).

	`--linked FILE=PREFIX` (fuzznet, inbox 20261121T0400Z): the types an
	import brings from FILE are emitted by FILE's own unit, generated with
	PREFIX, so this unit includes that header and calls its functions
	rather than emitting every one again under its own prefix.
	"""
	linked = getattr(args, "linked", None) or []
	if not linked:
		return _cmd_build(args)
	if args.target != "c":
		raise SystemExit(
			f"situc: --linked names another C unit's functions, and --target "
			f"is {args.target}. Python, Rust and C++ import a module, use a "
			f"crate path or include a header; this is C's want, where one "
			f"compilation would otherwise carry another's code again.")
	from situc.codegen.c import generate as generate_c
	from situc.codegen.c import names as c_names

	types: dict[str, str] = {}
	units: list[tuple[str, str]] = []
	for spec in linked:
		where, _, prefix = spec.partition("=")
		if not where or not prefix:
			raise SystemExit(f"situc: --linked takes FILE=PREFIX, not {spec!r}")
		path = Path(where)
		if not path.is_absolute():
			path = (args.schema.parent / path)
		other_source, other, _ = analyse(path, getattr(args, "define", None))
		other_parsed = parse(other_source)
		for name in [*(one.name for one in other_parsed.structs()),
		             *(one.name for one in other_parsed.enums()),
		             *(one.name for one in other_parsed.token_sets()),
		             *(one.name for one in other_parsed.markers())]:
			types[name] = prefix
		units.append((path.stem, generate_c(other_parsed, other, path.stem,
		                                    prefix).header))
	with c_names.linked(args.prefix, types, units):
		return _cmd_build(args)


def _cmd_build(args: argparse.Namespace) -> int:
	from situc.codegen.c import generate
	from situc.codegen.cpp import generate as generate_cpp

	read: set[str] = set()
	source, resolved, outcomes = analyse(args.schema,
	                                     getattr(args, "define", None), read)

	# A recursive type generated for every target since 0054's second half:
	# the extent carries a depth and the run's span passes it on, so the
	# recursion is bounded by the schema rather than by the message's own
	# length. What used to stand here was a refusal, and what it refused was
	# a header that did not compile.

	files: dict[str, str]
	warnings: list[Diagnostic]

	#: Relations the schema declares that reach no generated code, gathered
	#: as each rung reports them. A notice and exit 0 by default -- such a
	#: schema is not wrong, and refusing it would stop one that is otherwise
	#: fine -- but `--refuse-ungenerated` makes it a failure, because a
	#: declaration that is validated, appears in the committed contract and
	#: compiles to nothing is exactly the shape a consumer walked into
	#: twice (suggestion/fuzznet.md).
	#:
	#: Only relations. "No owned form for X" is a fact about a shape the
	#: data decides rather than a declaration that vanished -- the schema
	#: asked for nothing there -- and folding it in would refuse
	#: `example/packet` and `edges`, which are fine.
	ungenerated: list[tuple[str, str]] = []

	if args.single_file and args.target != "python":
		raise SystemExit(
			f"situc: --single-file inlines the Python runtime and --target is "
			f"{args.target}. The C, C++ and Rust outputs already carry their "
			f"runtime as a header or a module the build compiles in.")

	if args.target == "picolisp" and args.layer != "view":
		print(f"situc: --layer {args.layer} is not generated for picolisp:"
		      " its file reads and checks a message (26.1505).",
		      file=sys.stderr)
		return 2
	if args.arena and args.target != "c":
		print(f"situc: --arena is a C construct and --target is"
		      f" {args.target}: the other backends hand back owned values"
		      " already (26.1510).", file=sys.stderr)
		return 2
	if args.owned and args.target != "c":
		raise SystemExit(
			f"situc: --owned is a C construct and --target is {args.target}. "
			f"The other backends already hand back owned values: Rust and "
			f"Python return them by value, and C++ has no view-only accessor "
			f"a caller cannot copy.")

	if args.driver is not None and args.target not in DRIVER_BACKENDS[args.driver]:
		available = " or ".join(DRIVER_BACKENDS[args.driver])
		raise SystemExit(
			f"situc: --driver {args.driver} is available for {available} and "
			f"--target is {args.target}. A driver crosses the backend axis and "
			f"not every cell is meaningful -- {args.driver} on {args.target} "
			f"is not one situ emits (decision 0033).")

	if args.driver is not None and args.layer != "drive":
		# The suffix follows the backend the driver is for: a C driver adds a
		# `.c` beside its header, a C++ one is a header alone, and a Python
		# one is a module.
		suffix = {"c": "c", "cpp": "hpp",
		          "python": "py",
		          "rust": "rs"}[DRIVER_BACKENDS[args.driver][0]]
		raise SystemExit(
			f"situc: --driver {args.driver} pumps the rung-6 state machine, "
			f"which is emitted at --layer drive, and --layer is {args.layer}. "
			f"The driver adds `<name>_{args.driver}.{suffix}` over the drive "
			f"layer rather than pulling it in, so ask for both "
			f"(decision 0033).")

	# The layer boundary, made real. A construct whose output extent cannot be
	# known without transforming it has nowhere to put the result at rung 1,
	# so asking for it there is refused rather than emitted wrong.
	needy = layers.allocating(parse(source))
	if needy and LAYERS.index(args.layer) < LAYERS.index("edit"):
		named = ", ".join(f"`{one}`" for one in sorted(needy))
		raise SystemExit(
			f"situc: --layer {args.layer} cannot emit {named}. Its codec "
			f"expands without a bound, so the output extent is not known "
			f"until the transform has run and rung 1 has nowhere to put it. "
			f"Build it at `--layer edit`, which is what that rung is for "
			f"(0031 case E, decision 0032).")

	# Python's and Rust's rungs past the first are modules importing it by the
	# schema file's name, so that has to be a name there. `my-proto.situ` was
	# a SyntaxError out of the emitter in one and a file that could not
	# compile from the other.
	if args.layer != "view" and args.target in ("python", "rust"):
		from keyword import iskeyword

		from situc.codegen.rust.emit import KEYWORDS

		stem = args.schema.stem
		if not stem.isidentifier() or (
				iskeyword(stem) if args.target == "python"
				else stem in KEYWORDS):
			raise SystemExit(
				f"situc: `{stem}` is no module's name in "
				f"{args.target.capitalize()}, and what --layer {args.layer} "
				f"writes imports the schema's module by it. Rename "
				f"{args.schema.name}, or ask for --layer view, one file you "
				f"can place under any name.")

	if args.layer in FUTURE_LAYERS:
		raise SystemExit(
			f"situc: --layer {args.layer} is decided and not built; phase "
			f"{FUTURE_LAYERS[args.layer]} adds it. Decision 0032 has the rung "
			f"ladder and what each one may assume; `--layer view` is what "
			f"ships and is the default.")

	if args.target == "picolisp":
		from situc.codegen.picolisp import generate as generate_l

		emitted_l = generate_l(parse(source), resolved, args.schema.stem,
		                       args.prefix)
		files    = emitted_l.files()
		warnings = emitted_l.warnings
	elif args.target == "rust":
		from situc.codegen.rust import generate as generate_rs

		emitted_rs = generate_rs(parse(source), resolved, args.schema.stem,
		                         args.prefix,
							 materialize=args.materialize,
							 messages=args.messages,
							 one_pass=args.one_pass)
		files    = emitted_rs.files()
		warnings = emitted_rs.warnings
	elif args.target == "python":
		from situc.codegen.python import generate as generate_py

		emitted_py = generate_py(parse(source), resolved, args.schema.stem,
		                         args.prefix,
							 materialize=args.materialize,
							 messages=args.messages,
							 one_pass=args.one_pass)
		files    = emitted_py.files()
		warnings = emitted_py.warnings

		if args.single_file:
			from situc.codegen.python import single

			name        = f"{args.schema.stem}.py"
			files[name] = single.inline(files[name], args.schema.stem)
	elif args.target == "cpp":
		cpp      = generate_cpp(parse(source), resolved, args.schema.stem,
		                        args.prefix,
							 materialize=args.materialize,
							 messages=args.messages,
							 one_pass=args.one_pass)
		files    = cpp.files()
		warnings = cpp.warnings
	else:
		parsed   = parse(source)
		emitted  = generate(parsed, resolved, args.schema.stem,
		                    args.prefix, materialize=args.materialize,
		                    messages=args.messages, one_pass=args.one_pass)
		files    = emitted.files()
		warnings = emitted.warnings

		if args.owned:
			from situc.codegen.c import owned

			files.update(owned.generate(parsed, resolved, args.schema.stem,
			                            args.prefix))
			# Refusals are printed rather than left as an absence: a caller
			# who asked for this mode and found their struct missing would
			# conclude the generator was broken.
			for name, why in owned.refusals(resolved):
				print(f"situc: no owned form for `{name}`: {why}",
				      file=sys.stderr)

		if args.arena:
			from situc.codegen.c import arena

			held = arena.generate(parsed, resolved, args.schema.stem,
			                      args.prefix)
			files.update(held.files())
			for name, why in held.declined:
				print(f"situc: no arena form for `{name}`: {why}",
				      file=sys.stderr)

	if args.layer in ("edit", "relate", "frame", "converse", "drive"):
		from situc.codegen.c import edit
		from situc.codegen.cpp import edit as edit_cpp
		from situc.codegen.python import edit as edit_py
		from situc.codegen.rust import edit as edit_rs

		parsed = parse(source)
		emit = {"cpp": edit_cpp.generate, "rust": edit_rs.generate,
		        "python": edit_py.generate}.get(args.target)
		files.update(emit(parsed, resolved, args.schema.stem) if emit
		             else edit.generate(parsed, resolved, args.schema.stem,
		                                args.prefix))
		for name, why in edit.refusals(resolved):
			print(f"situc: no owned form for `{name}` at any rung: {why}",
			      file=sys.stderr)

		# The write half of the same rung. An append-only layout gets a
		# builder and anything else is named, because a rung is absent
		# rather than defaulted where the schema states something it cannot
		# hold to (0032, 26.610). C's reaches furthest; the other three
		# serve one class of struct so far and name the rest (26.855,
		# 26.858).
		if args.target != "c":
			from situc.codegen import plain_build
			from situc.codegen.cpp import build as build_cpp
			from situc.codegen.python import build as build_py
			from situc.codegen.rust import build as build_rs

			builder = {"cpp": build_cpp, "python": build_py,
			           "rust": build_rs}[args.target]
			parsed_build, resolved_build = described(parse(source), resolved)
			shape_build = plain_build.shape(parsed_build, resolved_build)
			files.update(builder.generate(parsed_build, resolved_build,
			                              args.schema.stem, shape_build))
			for name, why in builder.declined(resolved_build, shape_build):
				print(f"situc: no builder for `{name}`: {why}",
				      file=sys.stderr)

		if args.target == "c":
			from situc.codegen.c import build

			# The ordinary header is already in `files`, and it is the
			# artifact that says which structs have a `_required` -- which
			# is what lets a nested member be verified rather than trusted.
			ordinary = files.get(f"{args.schema.stem}.h", "")
			files.update(build.generate(parsed, resolved, args.schema.stem,
			                            args.prefix, ordinary))
			_, resolved_build = described(parsed, resolved)
			shape = build.Shape(build.with_linked(ordinary), args.prefix,
			                    resolved_build.structs,
			                    {d.name: d for d in parsed.varints()},
			                    build.derived_codecs(parsed),
			                    {d.name: d for d in parsed.markers()})
			for name, why in build.refusals(resolved_build, shape):
				print(f"situc: no builder for `{name}`: {why}",
				      file=sys.stderr)

	from situc import traverse
	for run, element in traverse.unwalked_runs(resolved.structs):
		print(f"situc: `validate` does not look into `{run}`: one "
		      f"`{element}` cannot be measured, so where the next begins is "
		      "not known. It holds a count to what the frame has room for, "
		      "and the elements' own rules are the caller's to ask.",
		      file=sys.stderr)

	if args.target in ("c", "cpp", "rust"):
		for cycle, levels in traverse.deep_recursions(parse(source),
		                                              resolved.structs):
			named = ", ".join(f"`{one}`" for one in cycle)
			print(f"situc: {named}: followed {levels} levels deep, and the "
			      f"generated reader recurses: up to "
			      f"{levels * traverse.STACK_PER_LEVEL >> 10} KiB of stack, at "
			      f"{traverse.STACK_PER_LEVEL} bytes a level. A smaller "
			      "`[limit]` bounds it, and answers DEPTH past that.",
			      file=sys.stderr)

	if args.layer in ("relate", "frame", "converse", "drive"):
		from situc import relation as relation_module

		files.update(_relate(parse(source), resolved, args))
		# `_relate` has already printed these; this only counts them --
		# and it has to count the SAME ones, so it asks the same module
		# rather than the shared list `_relate` used to use.
		del relation_module
		for name, _why in _backend_module(
				"relate", args.target).refusals(parse(source), resolved):
			ungenerated.append((name, "predicate"))

	if args.layer in ("frame", "converse", "drive"):
		files.update(_frame(parse(source), resolved, args))

	if args.layer in ("converse", "drive"):
		from situc.codegen.c import converse

		parsed = parse(source)
		files.update(_converse(parsed, resolved, args))
		files.update(_replay(parsed, resolved, args, ungenerated))
		files.update(_reassemble(parsed, resolved, args, ungenerated))
		for name, why in _backend_module(
				"converse", args.target).refusals(parsed, resolved):
			print(f"situc: no conversation table for `{name}`: {why}",
			      file=sys.stderr)
			ungenerated.append((name, "conversation table"))

	if args.layer == "drive":
		from situc.codegen.c import drive
		from situc.codegen.cpp import drive as drive_cpp
		from situc.codegen.python import drive as drive_py
		from situc.codegen.rust import drive as drive_rs

		parsed = parse(source)
		emit = {"cpp": drive_cpp.generate, "rust": drive_rs.generate,
		        "python": drive_py.generate}.get(args.target)
		files.update(emit(parsed, resolved, args.schema.stem) if emit
		             else drive.generate(parsed, resolved, args.schema.stem,
		                                 args.prefix))
		# C's, for every target, and deliberately: `drive` is the one of
		# the three layers where only the C backend defines `refusals` at
		# all, and its reason -- "no driver for this relation" -- is true
		# in all four languages. `relate` and `converse` are not like
		# that: all four define their own, so asking C's for a C++ build
		# reports another language's reasons, which is what the helper
		# above exists for.
		#
		# Measured before this comment was written, after widening the
		# helper to `drive` broke two asyncio tests with
		# `module 'situc.codegen.python.drive' has no attribute
		# 'refusals'`. Three layers, four backends, and the shape differs
		# per layer: relate is c=own + three re-exports, converse is four
		# of their own, drive is C alone.
		for name, why in drive.refusals(parsed, resolved):
			print(f"situc: no driver for relation `{name}`: {why}",
			      file=sys.stderr)
			ungenerated.append((name, "driver"))

	if args.driver is not None:
		# A relation that states a policy but carries no fittable key got its
		# refusal from the drive block above -- a driver requires `--layer
		# drive`, so it always ran, and the driver artifact skips exactly the
		# same relations. Re-reporting would be one message twice.
		#
		# Only the selected driver is imported: each is a separate module and
		# a new one is added by writing `situc/codegen/<backend>/<name>.py`,
		# adding it to DRIVER_BACKENDS, and one branch here.
		#
		# The branch is on the *target*, not the driver: the availability
		# refusal above has already established that the two agree, and the
		# target is what decides the calling convention. A C generator takes
		# the symbol prefix; a C++ one does not -- there the prefix is a
		# namespace, which only the accessor emitter consumes.
		parsed = parse(source)
		if args.target == "cpp":
			from situc.codegen.cpp import qt

			files.update({"qt": qt}[args.driver].generate(
				parsed, resolved, args.schema.stem))
		elif args.target == "python":
			from situc.codegen.python import asyncio_driver

			files.update({"asyncio": asyncio_driver}[args.driver].generate(
				parsed, resolved, args.schema.stem))
		elif args.target == "rust":
			from situc.codegen.rust import tokio_driver

			files.update({"tokio": tokio_driver}[args.driver].generate(
				parsed, resolved, args.schema.stem))
		else:
			from situc.codegen.c import (blocking, epoll, io_uring, poll,
			                             ppoll, select)

			driver = {"epoll": epoll, "poll": poll, "select": select,
			          "ppoll": ppoll, "blocking": blocking,
			          "io_uring": io_uring}
			files.update(driver[args.driver].generate(
				parsed, resolved, args.schema.stem, args.prefix))

	if args.refuse_ungenerated and ungenerated:
		listed = "\n".join(f"  {name}: no {what}"
		                   for name, what in ungenerated)
		raise SystemExit(
			f"situc: --refuse-ungenerated, and {len(ungenerated)} "
			f"declaration(s) reach no generated code:\n{listed}\n"
			f"situc: each is a relation this schema declares, validated and "
			f"carried in the committed contract, that compiles to nothing. "
			f"Drop it, or fix what stops it generating -- the reason is "
			f"printed above each.")

	if args.target == "c":
		from situc.codegen.c import typed

		# Last, over every C file this build wrote: a struct's arguments
		# move into its view, and the public names with them (26.1521).
		files = typed.finish(files, resolved, args.schema.stem, args.prefix)

	if args.target == "python":
		from situc.codegen.python.emit import future_apart

		files = future_apart(files)

	args.out.mkdir(parents=True, exist_ok=True)
	for name, text in files.items():
		(args.out / name).write_text(worded(text), encoding="ascii")
		print(f"situc: wrote {args.out / name}", file=sys.stderr)

	if args.deps is not None:
		# AFTER the outputs, never before: a depfile naming a target that
		# was not written would tell make the build had succeeded.
		args.deps.parent.mkdir(parents=True, exist_ok=True)
		args.deps.write_text(
			_depfile([args.out / name for name in sorted(files)],
			         args.schema, read), encoding="utf-8")
		print(f"situc: wrote {args.deps}", file=sys.stderr)

	_report(args, warnings + requirements.of_the_layout(resolved)
	        + requirements.warnings(outcomes)
	        + requirements.deferrals(outcomes))
	return 0


def cmd_gen_tests(args: argparse.Namespace) -> int:
	"""The golden-vector suite, in the language asked for.

	`parse_vectors` comes from the C module whichever target is asked for,
	because the vector FILE is language-independent: a second parser for it
	would be a second answer to one question, and so would a second
	validator, which is why `rust/vectors.py` imports `_check` rather than
	reimplementing it.

	The EMITTER is bound as a function rather than as a module, which is not
	taste: two modules assigned to one name is a type error, and binding
	`generate` states the thing that actually has to match between the two
	backends -- the signature.
	"""
	from situc.codegen.c import vectors

	target_name = getattr(args, "target", "c")
	emit: Callable[[ast.Schema, ResolvedSchema, list[vectors.Case], str, str],
	               str] = vectors.generate
	if target_name == "rust":
		from situc.codegen.rust import vectors as rust_vectors
		emit = rust_vectors.generate
	elif target_name == "python":
		from situc.codegen.python import vectors as python_vectors
		emit = python_vectors.generate
	elif target_name == "cpp":
		from situc.codegen.cpp import vectors as cpp_vectors
		emit = cpp_vectors.generate
	elif target_name == "picolisp":
		from situc.codegen.picolisp import vectors as picolisp_vectors
		emit = picolisp_vectors.generate

	source, resolved, outcomes = analyse(args.schema, getattr(args, "define", None))
	cases = vectors.parse_vectors(read_source(args.vectors))

	name = args.schema.stem
	try:
		text = emit(parse(source), resolved, cases, name, args.prefix)
	except ValueError as exc:
		print(f"situc: {exc}", file=sys.stderr)
		return 1
	if target_name == "c":
		from situc.codegen.c import typed

		text = typed.calls(text, parse(source), resolved, name, args.prefix)

	args.out.mkdir(parents=True, exist_ok=True)
	suffix = {"rust": "rs", "python": "py", "cpp": "cpp",
	          "picolisp": "l"}.get(target_name, "c")
	target = args.out / f"{name}_vectors.{suffix}"
	target.write_text(worded(text), encoding="ascii")
	print(f"situc: wrote {target} ({len(cases)} vectors)", file=sys.stderr)

	_report(args, requirements.warnings(outcomes) + requirements.deferrals(outcomes))
	return 0


def cmd_gen_tamper(args: argparse.Namespace) -> int:
	"""Emit the harness that demonstrates the gate refuses (26.131).

	A gate nobody has watched fail is not evidence. The verifier is the
	caller's; the geometry -- which bytes must matter and which must not --
	is the schema's, and generating the flips from it is what keeps the
	demonstration honest as coverage changes.
	"""
	from situc.codegen.c import tamper

	source   = apply_defines(read_source(args.schema),
	                          getattr(args, "define", None))
	schema   = parse(source)
	resolved = resolve(schema, solve(schema))
	name     = args.schema.stem
	target   = getattr(args, "target", "c")
	if target == "c":
		from situc.codegen.c import typed

		files = {held: typed.calls(text, schema, resolved, name, args.prefix)
		         for held, text in tamper.generate(
			         schema, resolved, name, args.prefix).items()}
	else:
		# The other three read the geometry through their own accessors,
		# so the module is generated to ask which tags reach a `_covered`.
		from situc.codegen import tamper as other
		if target == "python":
			from situc.codegen.python import generate as generate_py
			text = other.generate_python(
				schema, resolved, name,
				generate_py(schema, resolved, name).module)
			files = {f"{name}_tamper.py": text} if text else {}
		elif target == "rust":
			from situc.codegen.rust import generate as generate_rs
			text = other.generate_rust(
				schema, resolved, name,
				generate_rs(schema, resolved, name).module)
			files = {f"{name}_tamper.rs": text} if text else {}
		else:
			from situc.codegen.cpp import generate as generate_cpp
			text = other.generate_cpp(
				schema, resolved, name,
				generate_cpp(schema, resolved, name).header)
			files = {f"{name}_tamper.hpp": text} if text else {}

	if not files:
		print(f"situc: {args.schema} carries no tag; nothing to tamper with",
		      file=sys.stderr)
		return 0

	args.out.mkdir(parents=True, exist_ok=True)
	for filename, text in files.items():
		target = args.out / filename
		target.write_text(worded(text), encoding="ascii")
		print(f"situc: wrote {target}", file=sys.stderr)
	return 0


def cmd_gen_codec_tests(args: argparse.Namespace) -> int:
	"""Emit the tests that would falsify a lying signature (section 13.1).

	The compiler cannot verify an implementation it never sees, but each
	declared property has a cheap falsifying test, and generating them from the
	signature costs the user nothing.
	"""
	from situc.codegen.c import codectests

	source = apply_defines(read_source(args.schema),
	                          getattr(args, "define", None))
	schema = parse(source)
	name   = args.schema.stem
	text   = codectests.generate(schema, name, args.prefix)

	args.out.mkdir(parents=True, exist_ok=True)
	target = args.out / f"{name}_codec_tests.c"
	target.write_text(worded(text), encoding="ascii")

	declared = len(schema.codecs())
	print(f"situc: wrote {target} ({declared} codec signatures)", file=sys.stderr)
	return 0


def cmd_import_proto(args: argparse.Namespace) -> int:
	"""`situc import-proto foo.proto -o foo.situ` (section 19.2).

	The fidelity report is the feature. An importer that silently produced a
	plausible-looking schema would be worse than no importer, because the user
	would trust it -- so anything with no expression in a byte layout is named
	with its location, and the run fails unless the user says otherwise.
	"""
	from situc import proto

	name  = args.proto.name
	# As protoc looks: the directories named, then where the file is, then
	# where protoc keeps the well-known types.
	where = [*args.include, args.proto.parent, Path("/usr/local/include"),
	         Path("/usr/include")]

	def find(wanted: str) -> str | None:
		for directory in where:
			held: Path = directory / wanted
			if held.is_file():
				return held.read_text(encoding = "utf-8", errors = "replace")
		return None

	try:
		imported = proto.read(args.proto.read_text(encoding = "utf-8",
		                                           errors = "replace"),
		                      name, find)
	except proto.ProtoError as exc:
		print(f"situc: {exc}", file=sys.stderr)
		return 1

	said = proto.report(imported, name)
	if said:
		print(said, file=sys.stderr)
	if imported.lossy and not args.accept_lossy:
		print(f"situc: refusing to write {args.out} from a lossy import",
		      file=sys.stderr)
		return 1

	if not imported.messages:
		print(f"situc: {name} declares no messages", file=sys.stderr)
		return 1

	schema = proto.translate(imported, name)
	args.out.write_text(schema, encoding="ascii")

	fields = sum(len(message.fields) for message in imported.messages)
	print(f"situc: wrote {args.out} "
	      f"({len(imported.messages)} message(s), {fields} field(s))",
	      file=sys.stderr)

	# Written, and then read back: an importer that emits a schema its own
	# compiler rejects has produced nothing, and finding that out here is much
	# cheaper than finding it out later.
	try:
		parse(read_source(args.out))
	except SituError as exc:
		print(f"situc: the imported schema does not compile", file=sys.stderr)
		_report(args, [exc.diagnostic])
		return 1

	return 0


def cmd_import_svd(args: argparse.Namespace) -> int:
	"""`situc import-svd device.svd -o device.situ` (26.1266).

	As `import-proto`: what the schema cannot say is named, and the run
	fails unless the caller accepts it; the schema written is read back by
	the compiler before the command says it succeeded."""
	from xml.etree.ElementTree import ParseError

	from situc import svd

	name = args.svd.name
	try:
		device = svd.read(args.svd.read_text(encoding="utf-8",
		                                     errors="replace"))
	except ParseError as why:
		print(f"situc: {name}: not an SVD file: {why}", file=sys.stderr)
		return 1
	if device.lossy:
		print(svd.report(device, name), file=sys.stderr)
		if not args.accept_lossy:
			print(f"situc: refusing to write {args.out} from a lossy import",
			      file=sys.stderr)
			return 1
	if not device.peripherals:
		print(f"situc: {name} describes no register", file=sys.stderr)
		return 1
	args.out.write_text(svd.translate(device, name), encoding="ascii")
	registers = sum(len(one.registers) for one in device.peripherals)
	print(f"situc: wrote {args.out} ({len(device.peripherals)} peripheral(s), "
	      f"{registers} register(s))", file=sys.stderr)
	try:
		schema = parse(read_source(args.out))
		resolve(schema, solve(schema))
	except SituError as exc:
		print("situc: the imported schema does not compile", file=sys.stderr)
		_report(args, [exc.diagnostic])
		return 1
	return 0


def cmd_import_ksy(args: argparse.Namespace) -> int:
	"""`situc import-ksy format.ksy -o format.situ` (26.1320).

	As `import-svd`: what the schema cannot say is named, and the run
	fails unless the caller accepts it; the schema written is read back
	by the compiler before the command says it succeeded."""
	from situc import ksy, wellformed

	name = args.ksy.name

	def find_import(imported: str,
	                base: Path | None) -> tuple[str, Path] | None:
		"""Kaitai's rule: a relative import beside the file importing it,
		an absolute one under an import path -- or, so a checkout of the
		gallery needs no flag, under any directory above this file."""
		if imported.startswith("/"):
			relative = imported.lstrip("/") + ".ksy"
			roots = [*args.import_path, *args.ksy.resolve().parents]
			candidates = [root / relative for root in roots]
		else:
			candidates = [(base or args.ksy.resolve().parent)
			              / (imported + ".ksy")]
		for candidate in candidates:
			if candidate.is_file():
				return (candidate.read_text(encoding="utf-8",
				                            errors="replace"),
				        candidate.parent)
		return None

	try:
		schema_text, lossy = ksy.translate(
			args.ksy.read_text(encoding="utf-8", errors="replace"), name,
			find_import, args.ksy.resolve().parent)
	except ksy.KsyError as why:
		print(f"situc: {name}: {why}", file=sys.stderr)
		return 1
	if lossy:
		print(f"{name}: {len(lossy)} thing(s) the schema cannot say:",
		      file=sys.stderr)
		for one in lossy:
			print(f"  {one}", file=sys.stderr)
		if not args.accept_lossy:
			print(f"situc: refusing to write {args.out} from a lossy import",
			      file=sys.stderr)
			return 1
	args.out.write_text(schema_text, encoding="utf-8")
	print(f"situc: wrote {args.out}", file=sys.stderr)
	try:
		schema = parse(read_source(args.out))
		wellformed.check(schema)
		resolve(schema, solve(schema))
	except SituError as exc:
		print("situc: the imported schema does not compile", file=sys.stderr)
		_report(args, [exc.diagnostic])
		return 1
	return 0


def cmd_gen_derived(args: argparse.Namespace) -> int:
	"""Emit the code a kernel description implies (section 26.12).

	The properties in the capability map and the implementation here come from
	one description, which is the entire difference between the two codec
	tiers: a tier-1 signature is a promise nobody checked, and a tier-2 one is
	computed from the same source as the code.
	"""
	if args.inline and args.target != "c":
		raise SystemExit(
			f"situc: --inline writes a C header and --target is "
			f"{args.target}, whose derived codecs are in the module that "
			f"calls them already.")
	# Rust and Python generate two families -- polynomial and
	# ones_complement -- which is what a `checksum ... is <codec>` binding
	# can name (0053). The other five decline with a note rather than
	# emitting nothing, as C does for a kernel it cannot generate.
	if args.target == "rust":
		from situc.codegen.rust import derived as backend
		suffix = "rs"
	elif args.target == "python":
		from situc.codegen.python import derived as backend  # type: ignore[no-redef]
		suffix = "py"
	else:
		from situc.codegen.c import derived as backend       # type: ignore[no-redef]
		suffix = "c"

	source = apply_defines(read_source(args.schema),
	                          getattr(args, "define", None))
	schema = parse(source)
	name   = args.schema.stem
	if args.inline:
		from situc.codegen.c import derived as in_c

		text, suffix = in_c.inline_header(schema, name, args.prefix), "h"
	else:
		text = backend.generate(schema, name, args.prefix)

	args.out.mkdir(parents=True, exist_ok=True)
	target = args.out / f"{name}_derived.{suffix}"
	target.write_text(worded(text), encoding="ascii")

	count = sum(1 for impl in schema.impls()
	            if impl.kind is ast.ImplKind.DERIVED)
	print(f"situc: wrote {target} ({count} derived binding(s))", file=sys.stderr)
	return 0


def cmd_gen_checks(args: argparse.Namespace) -> int:
	"""Emit the tests that would falsify the compiler's own output.

	`gen-codec-tests` does this for a codec signature, on the grounds that a
	property nobody can check is one nobody should trust. The backend is no
	more trustworthy than anybody else's algorithm, and the capability map is a
	far larger claim than a codec signature.
	"""
	from situc.codegen.c import checks

	target_name = getattr(args, "target", "c")
	emit: Callable[[ast.Schema, ResolvedSchema, str, str], str] = checks.generate
	if target_name == "python":
		from situc.codegen.python import checks as python_checks
		emit = python_checks.generate
	elif target_name == "cpp":
		from situc.codegen.cpp import checks as cpp_checks
		emit = cpp_checks.generate
	elif target_name == "rust":
		from situc.codegen.rust import checks as rust_checks
		emit = rust_checks.generate

	source, resolved, outcomes = analyse(args.schema, getattr(args, "define", None))
	name = args.schema.stem
	text = emit(parse(source), resolved, name, args.prefix)
	if target_name == "c":
		from situc.codegen.c import typed

		text = typed.calls(text, parse(source), resolved, name, args.prefix)

	args.out.mkdir(parents=True, exist_ok=True)
	suffix = {"python": "py", "cpp": "cpp", "rust": "rs"}.get(
		target_name, "c")
	target = args.out / f"{name}_checks.{suffix}"
	target.write_text(worded(text), encoding="ascii")
	print(f"situc: wrote {target}", file=sys.stderr)

	_report(args, requirements.warnings(outcomes) + requirements.deferrals(outcomes))
	return 0


def cmd_doc(args: argparse.Namespace) -> int:
	"""`situc doc schema.situ` -- the layout as documentation (section 20.3).

	A hand-drawn packet diagram is a second description of the layout, and
	second descriptions drift. This one is rendered from the placements the
	accessors are generated from, so it cannot.
	"""
	from situc import doc

	source, resolved, _ = analyse(args.schema, getattr(args, "define", None))
	name = args.schema.stem
	text = doc.render(parse(source), resolved, name, args.format)

	if args.out is None:
		sys.stdout.write(worded(text))
		return 0

	args.out.mkdir(parents=True, exist_ok=True)
	suffix = ".md" if args.format == "markdown" else ".txt"
	target = args.out / f"{name}{suffix}"
	target.write_text(worded(text), encoding="ascii")
	print(f"situc: wrote {target}")
	return 0


def cmd_lsp(args: argparse.Namespace) -> int:
	"""`situc lsp` -- a language server over stdio (section 26.19).

	The capability vector of the field under the cursor and the blame chain for
	a failing requirement are already computed; this is them behind a door an
	editor can open.
	"""
	from situc import lsp

	del args
	return lsp.main()


def cmd_gen_dissector(args: argparse.Namespace) -> int:
	"""`situc gen-dissector schema.situ` -- a Wireshark dissector (section 20.3).

	A hand-written dissector is a third description of the layout, after the
	schema and the accessors, and the one nobody remembers to update. This one
	comes from the placements, so it cannot drift from the parser.
	"""
	from situc import dissector

	source, resolved, _ = analyse(args.schema, getattr(args, "define", None))
	name = args.schema.stem
	text = dissector.generate(parse(source), resolved, name)

	if args.out is None:
		sys.stdout.write(worded(text))
		return 0

	args.out.mkdir(parents=True, exist_ok=True)
	target = args.out / f"{name}.lua"
	target.write_text(worded(text), encoding="ascii")
	print(f"situc: wrote {target}")
	return 0


def cmd_gen_svd(args: argparse.Namespace) -> int:
	"""`situc gen-svd schema.situ` -- the registers as CMSIS-SVD (26.1269).

	What a debugger, an IDE's register view or a Rust PAC generator reads.
	What SVD has no word for is named on stderr rather than dropped
	quietly."""
	from situc import svd

	source, resolved, _ = analyse(args.schema, getattr(args, "define", None))
	name = args.schema.stem
	text, left = svd.export(parse(source), resolved, name)
	for one in left:
		print(f"situc: warning: {one}", file=sys.stderr)
	if "<register>" not in text:
		print(f"situc: {args.schema} has no register with an address",
		      file=sys.stderr)
		return 1
	if args.out is None:
		sys.stdout.write(worded(text))
		return 0
	args.out.mkdir(parents=True, exist_ok=True)
	target = args.out / f"{name}.svd"
	target.write_text(worded(text), encoding="ascii")
	print(f"situc: wrote {target}")
	return 0


def cmd_gen_fuzz(args: argparse.Namespace) -> int:
	from situc.codegen.c import fuzz

	source, resolved, outcomes = analyse(args.schema, getattr(args, "define", None))
	name = args.schema.stem

	if args.target == "rust":
		# The same shape and the same reason as `python` below (26.847).
		from situc.codegen.rust import fuzz as rust_fuzz

		text = rust_fuzz.generate(parse(source), resolved, name,
		                          args.prefix)
		args.out.mkdir(parents=True, exist_ok=True)
		target = args.out / f"{name}_fuzz.rs"
		target.write_text(worded(text), encoding="ascii")
		print(f"situc: wrote {target}", file=sys.stderr)
		_report(args, requirements.warnings(outcomes)
		        + requirements.deferrals(outcomes))
		return 0

	if args.target == "python":
		# **No `skipif` on a fuzzer's absence**, because this target takes
		# no dependency: `one_input` is the entry point and a stdin `main`
		# drives it, which is `--target c`'s `SITU_FUZZ_STANDALONE` split
		# and lets this repository's own gates RUN the harness rather than
		# skip where a fuzzer is not installed (26.846).
		from situc.codegen.python import fuzz as python_fuzz

		text = python_fuzz.generate(parse(source), resolved, name,
		                            args.prefix)
		args.out.mkdir(parents=True, exist_ok=True)
		target = args.out / f"{name}_fuzz.py"
		target.write_text(worded(text), encoding="ascii")
		print(f"situc: wrote {target}", file=sys.stderr)
		_report(args, requirements.warnings(outcomes)
		        + requirements.deferrals(outcomes))
		return 0

	if args.target == "cpp":
		from situc.codegen import differ

		text = differ.generate(parse(source), resolved, "cpp", args.prefix)
		args.out.mkdir(parents=True, exist_ok=True)
		target = args.out / f"{name}_cpp_fuzz.cpp"
		target.write_text(worded(text), encoding="ascii")
		print(f"situc: wrote {target}", file=sys.stderr)
		_report(args, requirements.warnings(outcomes)
		        + requirements.deferrals(outcomes))
		return 0

	from situc.codegen.c import typed

	text = typed.calls(fuzz.generate(parse(source), resolved, name, args.prefix),
	                   parse(source), resolved, name, args.prefix)

	args.out.mkdir(parents=True, exist_ok=True)
	target = args.out / f"{name}_fuzz.c"
	target.write_text(worded(text), encoding="ascii")

	# Counted from the artifact rather than re-derived from the schema, and
	# reported because a harness with none is invisible from outside: it
	# compiles, it runs, and it returns 0 for every input. Two schemas here
	# produce one legitimately -- `std/kernels.situ` declares no struct, and
	# a register is a bus transaction rather than bytes off a wire -- so the
	# number is not a fault to fix but a fact the caller was not told. A fuzz
	# run counting those as harnesses reports more tests than could fail.
	harnesses = text.count("static void fuzz_")
	print(f"situc: wrote {target} ({harnesses} fuzz target(s))", file=sys.stderr)

	_report(args, requirements.warnings(outcomes) + requirements.deferrals(outcomes))
	return 0


class _Refusing(Protocol):
	"""What `cli` needs of a `relate`/`converse`/`drive` module.

	A Protocol rather than `ModuleType`, so mypy checks the call this
	makes rather than waving it through: the four backends' signatures
	agree today and a fifth that did not would be caught here instead of
	at run time in whichever `--target` nobody tried.
	"""

	def refusals(self, schema: ast.Schema,
			resolved: ResolvedSchema) -> list[tuple[str, str]]:
		...


def _backend_module(layer: str, target: str) -> _Refusing:
	"""The `layer` module belonging to `target`.

	Each of `relate`, `converse` and `drive` defines its own `refusals`
	in all four backends -- they are not re-exports of one shared list --
	so asking C's for a C++ build reports reasons that belong to another
	language. `cli` imported C's and printed it whatever `--target` said,
	which was invisible while the four happened to agree and stopped being
	so when the C `relate` and `converse` grew reasons of their own
	(0050): a C++ caller was told there was no predicate for a relation
	whose predicate had just been emitted.

	Picked by name rather than by four inline dicts, because four copies
	of "which module belongs to this target" is four things to be wrong.
	"""
	import importlib

	backend = target if target in ("c", "cpp", "python", "rust") else "c"
	return cast(_Refusing,
	            importlib.import_module(f"situc.codegen.{backend}.{layer}"))


def cmd_explain(args: argparse.Namespace) -> int:
	"""`situc explain Message.recs[].value` -- one field's full vector plus the
	blame chain for every axis not at its strongest value (section 18.2)."""
	from situc.capability import DOMAINS

	source, resolved, _ = analyse(args.schema, getattr(args, "define", None))
	resolved = described(parse(source), resolved)[1]

	entry = resolved.find(args.path)
	if entry is None:
		held = next((one for struct in resolved.structs.values()
		             for one in struct.layout.material
		             if one.path == args.path), None)
		if held is not None:
			print(held.path)
			print(f"  parameter -- {held.size_bytes} bytes the caller holds for a "
			      "codec, not bytes in")
			print("  the message. Nothing reads it, so no view carries it and "
			      "it has no axes.")
			return 0
		struct = resolved.find_struct(args.path)
		if struct is None:
			print(f"situc: unknown path `{args.path}`", file=sys.stderr)
			return 1
		print(f"struct {struct.name}")
		for axis, value in struct.vector.items():
			print(f"  {axis.value:10} {value.render()}")
		return 0

	print(entry.placement.path)
	# A `parameter` is the caller's argument and occupies no bytes (0050),
	# so every axis below is about the ARGUMENT rather than about a span of
	# the message -- `offset` is where the member after it begins, `size`
	# is how wide the value is, and `mutate` describes a setter that does
	# not exist and cannot, since writing there would store over the member
	# the argument sizes.
	#
	# Said rather than suppressed: the vector is real and is what this
	# command exists to print. What was wrong was printing it with nothing
	# to stop a reader taking `offset=0` for a position. `situc map` and
	# `situc wire` solve the same problem by naming the member and placing
	# nothing, which suits a one-line row; this has a whole block and can
	# afford the sentence.
	if entry.placement.parameter:
		print("  parameter -- an argument the caller supplies, not bytes in")
		print("  the message. `offset` below is where the member after it")
		print("  begins, `size` is the argument's own width, and there is no")
		print("  setter.")
	for axis, value in entry.vector.items():
		marker = "" if value.base == DOMAINS[axis][0] else "  <- weakened"
		print(f"  {axis.value:10} {value.render()}{marker}")

	if entry.weakenings:
		print("\nblame:")
		for weakening in entry.weakenings:
			print(f"  {weakening.effect.axis.value} := {weakening.effect.value.render()}")
			print(f"    {weakening.rule.construct}")
			print(f"    {weakening.effect.because}")
			if weakening.rule.remedy:
				print(f"    remedy: {weakening.rule.remedy}")

	return 0


def _frame(schema: ast.Schema, resolved: ResolvedSchema,
		args: argparse.Namespace) -> dict[str, str]:
	"""Rung 4's reader for whichever backend was asked for.

	The four differ in shape here and not only in spelling: Rust answers a
	`Framing` enum rather than an error code, C++ acquires a view through an
	`rt::message` it has to own, and Python imposes no capacity because a
	`bytearray` grows. Each is written against its own runtime rather than
	translated from C.
	"""
	from situc.codegen.c import frame as frame_c
	from situc.codegen.cpp import frame as frame_cpp
	from situc.codegen.python import frame as frame_py
	from situc.codegen.rust import frame as frame_rs

	if args.target == "cpp":
		return frame_cpp.generate(schema, resolved, args.schema.stem)
	if args.target == "rust":
		return frame_rs.generate(schema, resolved, args.schema.stem)
	if args.target == "python":
		return frame_py.generate(schema, resolved, args.schema.stem)
	return frame_c.generate(schema, resolved, args.schema.stem, args.prefix)


def _converse(schema: ast.Schema, resolved: ResolvedSchema,
		args: argparse.Namespace) -> dict[str, str]:
	"""Rung 5's table for whichever backend was asked for.

	`match` is a keyword in Rust, so the taking half is `take` there -- and
	Python's capacity is required rather than optional, unlike its framing
	reader: a buffer's size is about representation and a pending table's
	bound is about refusing somebody who opens exchanges and never answers.
	"""
	from situc.codegen.c import converse as conv_c
	from situc.codegen.cpp import converse as conv_cpp
	from situc.codegen.python import converse as conv_py
	from situc.codegen.rust import converse as conv_rs

	if args.target == "cpp":
		return conv_cpp.generate(schema, resolved, args.schema.stem)
	if args.target == "rust":
		return conv_rs.generate(schema, resolved, args.schema.stem)
	if args.target == "python":
		return conv_py.generate(schema, resolved, args.schema.stem)
	return conv_c.generate(schema, resolved, args.schema.stem, args.prefix)


def _replay(schema: ast.Schema, resolved: ResolvedSchema,
		args: argparse.Namespace,
		ungenerated: list[tuple[str, str]]) -> dict[str, str]:
	"""Rung 5's replay windows (26.1120), for the backends that have them.

	All four backends write them."""
	from situc.codegen.c import replay as replay_c
	from situc.codegen.cpp import replay as replay_cpp
	from situc.codegen.python import replay as replay_py
	from situc.codegen.rust import replay as replay_rs

	for name, why in replay_c.refusals(schema, resolved):
		print(f"situc: no replay window for `{name}`: {why}", file=sys.stderr)
		ungenerated.append((name, "replay window"))
	if args.target == "python":
		return replay_py.generate(schema, resolved, args.schema.stem)
	if args.target == "cpp":
		return replay_cpp.generate(schema, resolved, args.schema.stem)
	if args.target == "rust":
		return replay_rs.generate(schema, resolved, args.schema.stem)
	return replay_c.generate(schema, resolved, args.schema.stem, args.prefix)


def _reassemble(schema: ast.Schema, resolved: ResolvedSchema,
		args: argparse.Namespace,
		ungenerated: list[tuple[str, str]]) -> dict[str, str]:
	"""Reassembly tables (26.1123), in all four backends; one this schema's
	fields cannot reach is named, by the shared refusal."""
	from situc.codegen.c import reassemble as reassemble_c
	from situc.codegen.python import reassemble as reassemble_py
	from situc.codegen.cpp import reassemble as reassemble_cpp
	from situc.codegen.rust import reassemble as reassemble_rs
	for name, why in reassemble_c.refusals(schema, resolved):
		print(f"situc: no reassembly table for `{name}`: {why}",
		      file=sys.stderr)
		ungenerated.append((name, "reassembly"))
	if args.target == "python":
		return reassemble_py.generate(schema, resolved, args.schema.stem)
	if args.target == "rust":
		return reassemble_rs.generate(schema, resolved, args.schema.stem)
	if args.target == "cpp":
		return reassemble_cpp.generate(schema, resolved, args.schema.stem)
	return reassemble_c.generate(schema, resolved, args.schema.stem,
	                             args.prefix)


def _relate(schema: ast.Schema, resolved: ResolvedSchema,
		args: argparse.Namespace) -> dict[str, str]:
	"""Rung 3's output for whichever backend was asked for.

	The four differ only in spelling: `situc.relation` decides which relations
	are expressible, so the refusal list is the same list in every backend and
	is printed once here. Reported rather than left as an absence, for the
	reason `owned` gives -- a caller who asked for the rung and found their
	predicate missing would conclude the generator was broken rather than that
	the comparison has no correct spelling.
	"""
	from situc import relation
	from situc.codegen.c import relate as relate_c
	from situc.codegen.cpp import relate as relate_cpp
	from situc.codegen.python import relate as relate_py
	from situc.codegen.rust import relate as relate_rs

	relate_backend = _backend_module("relate", args.target)
	for name, why in relate_backend.refusals(schema, resolved):
		print(f"situc: no predicate for relation `{name}`: {why}",
		      file=sys.stderr)

	if args.target == "cpp":
		return relate_cpp.generate(schema, resolved, args.schema.stem)
	if args.target == "rust":
		return relate_rs.generate(schema, resolved, args.schema.stem)
	if args.target == "python":
		return relate_py.generate(schema, resolved, args.schema.stem)
	return relate_c.generate(schema, resolved, args.schema.stem, args.prefix)


def _report(args: argparse.Namespace, diagnostics: list[Diagnostic]) -> None:
	if not diagnostics:
		return

	if args.diagnostics == "json":
		payload = {"diagnostics": [d.to_dict() for d in diagnostics]}
		print(json.dumps(payload, indent=2), file=sys.stderr)
	else:
		for diagnostic in diagnostics:
			print(diagnostic.render(), file=sys.stderr)


def _attach_log(level: str) -> None:
	"""`situc: level: subsystem: text` to stderr, once per process."""
	import logging
	logger = logging.getLogger("situc")
	logger.setLevel(level.upper())
	if not any(getattr(one, "situc_cli", False) for one in logger.handlers):
		handler = logging.StreamHandler()
		handler.setFormatter(logging.Formatter(
			"situc: %(levelname)s: %(name)s: %(message)s"))
		handler.situc_cli = True  # type: ignore[attr-defined]
		logger.addHandler(handler)


#: Frames a command may use, which is what the longest rule is bounded by.
EXPRESSION_DEPTH = 6000


def main(argv: list[str] | None = None) -> int:
	args = build_parser().parse_args(argv)
	# The program owns the output; the library only names its loggers.
	_attach_log(args.log_level)

	if args.command in FUTURE_COMMANDS:
		phase = FUTURE_COMMANDS[args.command]
		where = ("section 26.14, \"Beyond\"" if phase == 26
		         else f"phase {phase} (project.md section 26)")
		print(f"situc: `{args.command}` is not yet implemented; "
		      f"planned for {where}", file=sys.stderr)
		return 2

	commands = {
		"dump-ast": cmd_dump_ast,
		"advise":   cmd_advise,
		"diff":     cmd_diff,
		"wire":     cmd_wire,
		"pack":     cmd_pack,
		"map":      cmd_map,
		"verify":   cmd_verify,
		"identify": cmd_identify,
		"build":    cmd_build,
		"gen-fuzz": cmd_gen_fuzz,
		"gen-checks": cmd_gen_checks,
		"gen-derived": cmd_gen_derived,
		"import-proto": cmd_import_proto,
		"import-svd": cmd_import_svd,
		"import-ksy": cmd_import_ksy,
		"gen-svd": cmd_gen_svd,
		"gen-tests": cmd_gen_tests,
		"gen-codec-tests": cmd_gen_codec_tests,
		"gen-tamper": cmd_gen_tamper,
		"explain":  cmd_explain,
		"doc":      cmd_doc,
		"gen-dissector": cmd_gen_dissector,
		"lsp":      cmd_lsp,
	}

	handler = commands.get(args.command)
	if handler is None:
		raise AssertionError(f"unhandled command {args.command}")

	# A rule of some hundred alternatives is a tree as deep as it has terms,
	# and each pass over it follows that (26.2083).
	before = sys.getrecursionlimit()
	sys.setrecursionlimit(max(before, EXPRESSION_DEPTH))
	try:
		return handler(args)
	except RecursionError:
		print("situc: an expression of this schema nests deeper, or has more"
		      " terms, than situc follows", file=sys.stderr)
		return 1
	except SituError as exc:
		_report(args, [exc.diagnostic])
		return 1
	except (FileExistsError, FileNotFoundError, NotADirectoryError,
	        IsADirectoryError, PermissionError) as exc:
		# Where the output goes, mostly: `--out` naming a file, or a place
		# that is not there or not ours. A traceback says it worse.
		if exc.filename is None:
			raise
		print(f"situc: {exc.filename}: {exc.strerror}", file=sys.stderr)
		return 1
	finally:
		sys.setrecursionlimit(before)


if __name__ == "__main__":
	raise SystemExit(main())
