"""The situ compiler: a schema language for byte-exact layouts with statically
inferred capability properties.

Package layout follows project.md section 23. Each module has a single
responsibility, stated in its own docstring.
"""

# The version is stated once, in the VERSION file, and read rather than
# restated here. Two locations, because the file sits beside this module once
# installed (/usr/lib/situc/VERSION) and one level up in the source tree.
# Reading only the source-tree path made the installed package fail on
# import, which the build cannot notice: it packages the tree, it does not
# import what it packaged.
from pathlib import Path


def _read_version() -> str:
	here = Path(__file__).resolve().parent
	for candidate in (here / "VERSION", here.parent / "VERSION"):
		if candidate.is_file():
			return candidate.read_text().strip()
	raise RuntimeError("VERSION not found beside situc or at the tree root")


#: `1.02`, or `1.02-001` for a later build of it, as it stands: what
#: `--version` prints, the packages are numbered by and a generated file names
#: (26.1407).
__version__ = _read_version()


# A library never chooses where its log goes: `situc.*` loggers are silent
# until the program that imports them attaches a handler -- `situc`'s own
# command line does, under `--log-level`. Subsystems are the module's
# nouns, `situc.pack`; an entry sits inside `if __debug__:`, so
# `python3 -O` carries none of them, which is the one switch a cost can be
# profiled against.
import logging as _logging

_logging.getLogger("situc").addHandler(_logging.NullHandler())
