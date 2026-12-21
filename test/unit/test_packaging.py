"""The Debian packaging, checked without building a package.

`make deb` is not in the suite: it wants `dpkg-buildpackage`, and a packaging
step that runs on every commit is a packaging step people stop reading. What
is checked here is the part that rots silently -- the claims `debian/control`
makes about a tree that keeps changing, and the split between the two
packages.

Building and installing them is `make deb-check`, which unpacks both into a
scratch root and compiles a schema through the installed compiler against the
installed runtime. That needs the tools; this does not.

**These read `debian/`, and used to read `packaging/*.control`.** Those were
the hand-rolled dpkg-deb build's inputs; debhelper replaced that build and
0678bf9 removed them as unreferenced. They were referenced -- by this file --
and the eight failures that produced are the reason the search that declares
a file dead has to include the tests. A test is a reader like any other.
"""

from __future__ import annotations

import argparse
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

import situc

ROOT      = Path(__file__).resolve().parents[2]
PACKAGING = ROOT / "packaging"
DEBIAN    = ROOT / "debian"
PACKAGES  = ("situc", "libsitu-dev")

#: What debhelper expands, and what it expands to is not this file's business.
#: `${misc:Depends}` is the one every binary package carries; a test that
#: refused it would be a test against debhelper rather than against the
#: packaging.
SUBSTITUTED = "${misc:Depends}"


def stanzas() -> list[dict[str, str]]:
	"""`debian/control`, as deb822 paragraphs.

	Continuation lines are dropped: every field this file asks about is a
	single line, and a `Description` body is prose rather than a claim.
	"""
	found: list[dict[str, str]] = []
	current: dict[str, str] = {}
	for line in (DEBIAN / "control").read_text(encoding="ascii").splitlines():
		if not line.strip():
			if current:
				found.append(current)
				current = {}
			continue
		if line.startswith((" ", "\t")):
			continue
		key, _, value = line.partition(":")
		current[key] = value.strip()
	if current:
		found.append(current)
	return found


def source() -> dict[str, str]:
	"""The source paragraph: the one that carries `Source`."""
	found = next((one for one in stanzas() if "Source" in one), None)
	assert found is not None, "debian/control has no source paragraph"
	return found


def binary(name: str) -> dict[str, str]:
	found = next((one for one in stanzas() if one.get("Package") == name), None)
	assert found is not None, f"debian/control has no `{name}` paragraph"
	return found


def depends(name: str) -> list[str]:
	"""One package's dependencies, split and stripped."""
	held = binary(name).get("Depends", "")
	return [one.strip() for one in held.split(",") if one.strip()]


def test_the_source_paragraph_has_what_dpkg_requires() -> None:
	fields = source()
	for required in ("Source", "Maintainer", "Build-Depends"):
		assert required in fields, f"debian/control's source has no {required}"


@pytest.mark.parametrize("name", PACKAGES)
def test_each_binary_paragraph_has_what_dpkg_requires(name: str) -> None:
	fields = binary(name)
	for required in ("Package", "Architecture", "Description"):
		assert required in fields, f"`{name}` has no {required}"
	assert fields["Package"] == name


def test_the_version_is_not_written_into_the_packaging_twice() -> None:
	"""One version, in the `VERSION` file, and `debian/changelog` reads it.

	A number typed in two places is two numbers the first time either is
	bumped alone. `make version-check` asks this too and *skips* where
	`dpkg-parsechangelog` is absent, which is a check that reports success
	over nothing on exactly the machines least likely to have the tool. This
	needs no tool, so it does not skip.
	"""
	first  = (DEBIAN / "changelog").read_text(encoding="ascii").splitlines()[0]
	found  = re.match(r"\S+ \(([^)]+)\)", first)
	assert found is not None, f"debian/changelog's first line is {first!r}"
	assert found.group(1) == situc.__version__, (
		f"debian/changelog says {found.group(1)}, "
		f"situc.__version__ says {situc.__version__}")


def test_the_compiler_package_is_architecture_independent() -> None:
	"""It is Python, and the reason the packages are split.

	One package would have to claim the runtime's architecture, which would
	make the schema compiler uninstallable on every machine it was not built
	on -- for a tool whose purpose is generating code for targets other than
	the build host, the wrong way round.
	"""
	assert binary("situc")["Architecture"] == "all"
	assert binary("libsitu-dev")["Architecture"] == "any"


def test_the_compiler_needs_nothing_but_python() -> None:
	"""Section 24: the toolchain has to vendor into a build environment where
	`pip install` is not on the table.

	`${misc:Depends}` is debhelper's and is allowed; anything else named here
	is a second thing that environment would have to be given.
	"""
	held = [one for one in depends("situc") if one != SUBSTITUTED]
	assert len(held) == 1, f"situc depends on more than python3: {held}"
	assert held[0].startswith("python3")


def test_the_runtime_package_depends_on_nothing() -> None:
	"""A header and a static library. Depending on the compiler would make a
	target machine install a schema compiler it has no use for."""
	held = [one for one in depends("libsitu-dev") if one != SUBSTITUTED]
	assert not held, f"libsitu-dev depends on {held}"


def test_every_installed_path_belongs_to_exactly_one_package() -> None:
	"""`debian/*.install` splits what `make install` staged, and anything no
	package claims is a file no package ships. `dh_missing` fails the build
	on a leftover; this says which paths it is meant to know about, so
	adding one to `install` without adding it here is a visible edit rather
	than a silent hole.
	"""
	makefile = (ROOT / "Makefile").read_text(encoding="ascii")
	rule     = makefile[makefile.index("install: runtime"):]
	rule     = rule[:rule.index("\nuninstall:")]

	# Digits and hyphens are in the class because a manual page lives in
	# `man1` and the walker is `situ-walk`. Each was missing once and each
	# silently truncated a path -- `/share/man/man`, then `/bin/situ` -- so
	# the check reported a directory the rule never names rather than
	# failing. A character class is a claim about what a path may contain.
	installed = {found.rstrip("/")
	             for found in re.findall(r"\$\(PREFIX\)(/[a-z0-9_/.-]+)", rule)
	             if found.rstrip("/")}
	# `/lib` bare is the `find situc -exec install` line, whose destination
	# ends in `{}` and so reads as `$(PREFIX)/lib/` to a regex. It puts the
	# package under `/lib/situc`, which is named beside it. `/share/man/man1`
	# bare is the same shape: the loop installing situ-edit, situ-edit-tui
	# and situ-walk's pages names its destination `.../man1/$$page.1`, and
	# the regex stops at the `$`. debian/situc.install claims all four pages.
	assert installed == {
		"/lib", "/lib/situc", "/lib/situc/_runtime/situ_runtime.py",
		"/share/situc/std", "/bin/situc",
		"/share/situc/example", "/share/situc/example/designed.txt",
		"/include/situ.h", "/lib/libsitu.a",
		# C++'s beside it, and every language's where `--print-std-dir`
		# says (26.1411), the last segment being the loop's.
		"/include/situ.hpp", "/share/situc/runtime",
		# The embedded walker (26.1227): a header and library beside the
		# runtime's, in libsitu-dev, and its sources under share/situc for
		# a tree that vendors, which situc's `usr/share/situc` claims.
		"/include/situ_walk.h", "/lib/libsitu-walk.a",
		"/share/situc/walker/c/situ_walk.c",
		"/share/situc/walker/c/situ_walk.h",
		"/share/man/man1", "/share/man/man1/situc.1",
		"/bin/situ-walk",
		"/bin/situ-edit", "/bin/situ-edit-tui",
	}, "install writes somewhere the deb rule has not been told about"


def test_the_manual_page_names_every_subcommand() -> None:
	"""A manual page listing eleven of thirteen commands is worse than none:
	the two it leaves out read as unsupported."""
	from situc.cli import build_parser

	page     = (PACKAGING / "situc.1").read_text(encoding="ascii")
	commands = {name for action in build_parser()._actions
	            if isinstance(action, argparse._SubParsersAction)
	            for name in action.choices}

	missing = {name for name in commands if f"\n.B {name}\n" not in page}
	assert not missing, f"situc.1 does not document {sorted(missing)}"


#: The copyright statement exists twice, and only one copy reaches a user.
#: `debian/copyright` is what `dh_installdocs` puts at
#: `/usr/share/doc/situc/copyright`; `packaging/copyright` predates the move
#: to debhelper -- it was last touched by the commit before it, and sits
#: beside the `packaging/*.control` files nothing references any more.
#:
#: They are byte-identical today and nothing held them so. Every citation in
#: the tree -- `project.md`, the README, `situc/cli.py` -- names the one that
#: ships nowhere, and this test guarded that one too, so an edit to the file
#: dpkg actually reads would have gone unnoticed.
COPYRIGHT_FILES = (PACKAGING / "copyright", ROOT / "debian" / "copyright")


def test_the_copyright_files_carry_the_licence() -> None:
	"""The licence the holder chose on 2026-12-08: GPL-3.0-or-later, with an
	exception for generated code and `runtime/`. LICENSE is the GPL's text
	and LICENSE-EXCEPTION the exception; both copyright files state the
	same, and the walker stays outside the exception.

	Both copies are read. The one that ships is `debian/copyright`, and it was
	once the unguarded one.
	"""
	licence = (ROOT / "LICENSE").read_text(encoding="ascii")
	assert "GNU GENERAL PUBLIC LICENSE" in licence
	assert "Version 3, 29 June 2007" in licence

	exception = (ROOT / "LICENSE-EXCEPTION").read_text(encoding="ascii")
	assert "runtime/" in exception and "walker/" in exception

	for path in COPYRIGHT_FILES:
		text = path.read_text(encoding="ascii")
		where = path.relative_to(ROOT)
		assert "UNDECIDED" not in text, f"{where} still says undecided"
		assert "Files: *\nCopyright: 2026 Nabeel Sowan <nabeel@vibes.se>\n" \
			"License: GPL-3+\n" in text, f"{where} does not state GPL-3+"
		assert "Files: runtime/*" in text and \
			"License: GPL-3+ with situ exception" in text, \
			f"{where} does not state the runtime's exception"


def test_the_two_copyright_files_agree() -> None:
	"""One statement of the licensing position, not two that can drift.

	Nothing copies one to the other and nothing compared them. A tree whose
	shipped copyright and whose documented copyright can disagree is the
	worst place in it for two copies of one fact, because the disagreement
	would be discovered by whoever received the package rather than by
	whoever wrote it.

	This asserts they match rather than choosing between them: which should
	survive is the holder's, and it is not a question this test needs
	answered to be useful.
	"""
	first, second = (path.read_text(encoding="ascii")
	                 for path in COPYRIGHT_FILES)
	assert first == second, (
		f"{COPYRIGHT_FILES[0].relative_to(ROOT)} and "
		f"{COPYRIGHT_FILES[1].relative_to(ROOT)} differ; the second is the "
		f"one `dh_installdocs` ships and the first is the one every document "
		f"here cites")


def test_the_version_is_a_version() -> None:
	# A release, `1.02`, and a later build of it, `1.02-001`. 1.0 is what
	# the first one was tagged and stands until a build is numbered.
	assert re.fullmatch(r"1\.0|\d+\.\d\d(-\d{3,})?", situc.__version__)


def test_a_generated_file_names_the_situc_that_wrote_it(
		tmp_path: Path) -> None:
	"""The whole version, build number included: each number stands for a
	change in the generator (holder, 2026-12-11)."""
	shutil.copytree(ROOT / "situc", tmp_path / "situc",
	                ignore=shutil.ignore_patterns("__pycache__"))
	shutil.copytree(ROOT / "bin", tmp_path / "bin")
	(tmp_path / "VERSION").write_text("1.02-003\n")

	def ran(*asked: str) -> str:
		return subprocess.run(
			[sys.executable, str(tmp_path / "bin/situc"), *asked],
			cwd=tmp_path, check=True, capture_output=True, text=True).stdout

	assert ran("--version").splitlines()[0] == "situc 1.02-003"
	for target in ("c", "cpp", "rust", "python"):
		ran("build", str(ROOT / "example/udp/udp.situ"), "--target", target,
		    "--layer", "edit", "--out", str(tmp_path / target))
	written = [path.read_text() for target in ("c", "cpp", "rust", "python")
	           for path in (tmp_path / target).iterdir()]
	assert len(written) >= 8
	for text in written:
		assert "situc 1.02-003 from" in text


def test_the_package_declares_the_python_floor_the_project_declares() -> None:
	"""Three statements of one number, and a `.deb` is the one that bites.

	A package whose `Depends` floor is lower than the code's real floor
	installs cleanly and then refuses to start -- which is a live bug in a
	sibling project right now, found by an evaluation in `suggestion/`. situ
	has had the underlying version of it too: it claimed 3.11 for six phases
	while a PEP 701 f-string made it 3.12.

	This only holds the declarations to each other.
	`test_every_module_parses_at_the_declared_floor` is what holds the *code*
	to them, and it skips where the interpreter is absent -- so on a machine
	without the floor installed, the `Depends` line is an unverified claim and
	this test does not pretend otherwise.
	"""
	pyproject = (ROOT / "pyproject.toml").read_text(encoding="ascii")
	found     = re.search(r'^python_version\s*=\s*"(\d+\.\d+)"', pyproject, re.M)
	assert found is not None

	held = [one for one in depends("situc") if one != SUBSTITUTED]
	assert held == [f"python3 (>= {found.group(1)})"]

	# And `Build-Depends`, which is the floor the *build* runs at. A source
	# package that builds under an interpreter older than the code's floor
	# fails at the point `situc` is first invoked, which under debhelper is
	# somewhere inside `dh_auto_build` rather than anywhere that names a
	# version. Nothing checked this while the two floors lived in separate
	# files.
	assert f"python3 (>= {found.group(1)})" in source()["Build-Depends"]


#: Each installed program, and the packages it needs on `sys.path`. `situc`
#: is here as the control: it has had the two-candidate resolution all along,
#: and the other three had `parent.parent` and stopped (26.554).
#: `started` is text only reachable AFTER the imports succeed, which is what
#: makes this discriminating. Asserting the absence of a traceback is not
#: enough: the fix adds a diagnostic as well as the resolution, so a script
#: that found nothing and said so politely passed that version of this test.
INSTALLED_PROGRAMS = {
	"situc":         (("situc",), "usage: situc"),
	"situ-walk":     (("walker",), "situ-walk: answer questions about bytes"),
	"situ-edit":     (("editor", "walker"), "usage: situ-edit"),
	"situ-edit-tui": (("editor", "walker"), "usage: situ-edit-tui"),
}


@pytest.mark.parametrize("program", sorted(INSTALLED_PROGRAMS))
def test_an_installed_program_finds_its_modules(program: str,
		tmp_path: Path) -> None:
	"""`make install` shipped four programs and three could not start.

	The layout it creates is `<prefix>/bin/<program>` with the packages under
	`<prefix>/lib/`, and `situ-edit`, `situ-edit-tui` and `situ-walk` put
	`__file__.parent.parent` on `sys.path` -- which is `<prefix>`, where
	`<prefix>/editor` does not exist. So every installed copy was broken by
	construction and nothing said so until it ran: `ModuleNotFoundError: No
	module named 'editor'`, exit 1, before reading anything.

	`raidcfgd` reported it on 2026-10-02 against `/usr/bin/situ-edit`, having
	documented the command in its own README, and was careful to say it was
	not claiming situ installed it there. `make install` does, at line 267,
	and it ships `situ-walk` too -- which that report had no reason to try.

	This builds the installed layout rather than running `make install`: the
	script copied to `<tmp>/bin` and the packages symlinked under `<tmp>/lib`,
	which is the shape the Makefile creates and the one that was broken. A
	test that ran it from the tree would pass against the old code.
	"""
	prefix = tmp_path / "prefix"
	(prefix / "bin").mkdir(parents=True)
	(prefix / "lib").mkdir()
	shutil.copy2(ROOT / "bin" / program, prefix / "bin" / program)
	# `situ-edit` runs `situc` to pack the schema, and finds it beside itself.
	shutil.copy2(ROOT / "bin" / "situc", prefix / "bin" / "situc")
	packages, started = INSTALLED_PROGRAMS[program]
	for package in packages:
		(prefix / "lib" / package).symlink_to(ROOT / package)

	ran = subprocess.run([sys.executable, str(prefix / "bin" / program),
	                      "--help"],
	                     capture_output=True, text=True, timeout=120)
	# Not the exit status: `situ-walk` answers `--help` with its own usage and
	# exit 2, which is its business. What must not happen is failing to find
	# its own modules.
	output = ran.stdout + ran.stderr
	# The positive condition first, because it is the one that discriminates.
	assert started in output, (
		f"{program} did not get past its imports from an installed prefix; "
		f"expected {started!r} in:\n" + output[:400])
	assert "ModuleNotFoundError" not in output, (
		f"{program} cannot import its modules from an installed prefix:\n"
		+ output[:400])
	assert "Traceback" not in output, (
		f"{program} crashed from an installed prefix:\n" + output[:400])


def test_what_the_package_installs_is_compiled_there() -> None:
	"""/usr/lib is root's, so python3 keeps no bytecode of what it runs from
	it: without the postinst each `situc` compiled all of itself again, ten
	times what its own work took. Each directory of modules is named there,
	and the prerm takes what it wrote, which dpkg does not know of."""
	installed = {line.removeprefix("usr/lib/")
	             for line in (DEBIAN / "situc.install").read_text().split()
	             if line.startswith("usr/lib/")}
	script = (DEBIAN / "situc.postinst").read_text(encoding="ascii")
	named  = re.search(r"for dir in ([\w ]+); do", script)
	assert named is not None and set(named[1].split()) == installed
	assert "py3clean -p situc" in \
		(DEBIAN / "situc.prerm").read_text(encoding="ascii")
	for script_name in ("situc.postinst", "situc.prerm"):
		assert "#DEBHELPER#" in (DEBIAN / script_name).read_text()
