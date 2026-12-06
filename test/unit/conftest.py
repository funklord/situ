"""A test that needs a toolchain this machine lacks is skipped, not failed.

The README has said so for a long time, and it held only where each test
asked first: most do, with a `skipif` on `shutil.which`, and the rest ran
the compiler and failed. A fresh clone on stock Debian trixie and Ubuntu
24.04 with gcc and no g++ failed within the first 2% of `make test` on
`FileNotFoundError: 'g++'` (inbox 20261205T2358Z). So the rule is held
here, once, for every test: where a test stops on the operating system
saying one of these programs does not exist, and it does not, the answer
is a skip naming it. Anything else a missing program causes -- a tool
present and failing, a file of the test's own missing -- is still the
failure it was.
"""

from __future__ import annotations

import shutil
from collections.abc import Generator
from pathlib import Path

import pytest

#: The programs the suite drives, which a machine may simply not have. The
#: README's list, and what the gates run.
TOOLS = frozenset({
	"gcc", "g++", "cc", "c++", "clang", "clang++", "rustc", "cargo",
	"clippy-driver", "lua5.4", "luac5.4", "doxygen", "tshark", "tcpdump",
	"qemu-aarch64", "aarch64-linux-gnu-gcc", "aarch64-linux-gnu-g++",
	"cmake", "make", "valgrind", "cppcheck", "clang-tidy", "mypy",
})


def _missing_tool(error: BaseException) -> str | None:
	"""The tool a `FileNotFoundError` says is missing, or None."""
	if not isinstance(error, FileNotFoundError):
		return None
	name = Path(str(error.filename or "")).name
	if name in TOOLS and shutil.which(name) is None:
		return name
	return None


def _skip_if_missing(outcome: pytest.CallInfo[None] | object) -> None:
	excinfo = getattr(outcome, "excinfo", None)
	if not excinfo:
		return
	name = _missing_tool(excinfo[1])
	if name is not None:
		outcome.force_exception(  # type: ignore[union-attr]
			pytest.skip.Exception(f"{name} is not installed"))


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_setup(item: pytest.Item) -> Generator[None, None, None]:
	outcome = yield
	_skip_if_missing(outcome)


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_call(item: pytest.Item) -> Generator[None, None, None]:
	outcome = yield
	_skip_if_missing(outcome)
