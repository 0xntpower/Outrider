"""The buildtools gate: mypy, pyright, ruff and pytest over make.py and tools/make.

The strictness lives in the three configs beside this package (mypy.ini,
pyrightconfig.json, ruff.toml). This module only says what runs, in what
order, and in which phase. Every tool is the build image's pinned copy.
"""

from __future__ import annotations

import json
import sys
from typing import TYPE_CHECKING, NotRequired, TypedDict

from .. import runner
from ..results import TaskResult

if TYPE_CHECKING:
    from pathlib import Path

    from ..runner import RunResult
    from .engine import Phase, Step

PATHS = ("make.py", "tools/make")
CONFIG_DIR = "tools/make"
TESTS = "tools/make/tests"

# Far past a full run. A step still going then is hung, not slow.
_STEP_TIMEOUT_S = 600.0


def steps(root: Path) -> list[tuple[Phase, Step]]:
    """mypy --strict, pyright, ruff check and ruff format --check (lint), then
    pytest (test). Each runs on the repo root with this interpreter."""
    python = sys.executable

    def tool(label: str, argv: list[str]) -> Step:
        def run() -> TaskResult:
            return TaskResult.from_run(runner.run(argv, cwd=root, timeout_s=_STEP_TIMEOUT_S), label)

        return label, run

    def pyright() -> TaskResult:
        # No path arguments: pyright reads its include list from the config.
        argv = ["pyright", "--project", CONFIG_DIR, "--outputjson"]
        return pyright_result(runner.run(argv, cwd=root, timeout_s=_STEP_TIMEOUT_S))

    mypy = [python, "-m", "mypy", "--strict", "--config-file", f"{CONFIG_DIR}/mypy.ini", *PATHS]
    ruff = [python, "-m", "ruff"]
    ruff_config = ["--config", f"{CONFIG_DIR}/ruff.toml"]
    # No cache provider: the gate needs none, and it would write into the checkout.
    pytest = [python, "-m", "pytest", "--no-header", "-p", "no:cacheprovider", TESTS]
    return [
        ("lint", tool("mypy --strict", mypy)),
        ("lint", ("pyright", pyright)),
        ("lint", tool("ruff check", [*ruff, "check", *ruff_config, *PATHS])),
        ("lint", tool("ruff format", [*ruff, "format", "--check", *ruff_config, *PATHS])),
        ("test", tool("pytest", pytest)),
    ]


class _Position(TypedDict):
    line: int
    character: int


class _Range(TypedDict):
    start: _Position


class _Diagnostic(TypedDict):
    file: str
    severity: str
    message: str
    range: NotRequired[_Range]
    rule: NotRequired[str]


class _Summary(TypedDict):
    filesAnalyzed: int
    errorCount: int
    warningCount: int


class _PyrightReport(TypedDict):
    """The part of `pyright --outputjson` the step reads."""

    generalDiagnostics: list[_Diagnostic]
    summary: _Summary


def _diagnostic_line(diagnostic: _Diagnostic) -> str:
    where = diagnostic["file"]
    if "range" in diagnostic:
        start = diagnostic["range"]["start"]
        where += f":{start['line'] + 1}:{start['character'] + 1}"
    rule = f" ({diagnostic['rule']})" if "rule" in diagnostic else ""
    return f"{where} - {diagnostic['severity']}: {diagnostic['message']}{rule}"


def pyright_result(run: RunResult) -> TaskResult:
    """The pyright step's result, read from pyright's JSON report.

    pyright exits 0 with "0 errors" when its include matches no file, which
    would pass while checking nothing, so a run that analysed no files fails
    whatever its exit code. Output that is no report (a pyright that died
    first) fails with what it printed.
    """
    try:
        report: _PyrightReport = json.loads(run.stdout)
        summary = report["summary"]
        files = summary["filesAnalyzed"]
        lines = [_diagnostic_line(d) for d in report["generalDiagnostics"]]
    except (json.JSONDecodeError, KeyError, TypeError):
        return TaskResult(
            ok=False, label="pyright", error_output=run.combined or "pyright wrote no report"
        )
    if files == 0:
        return TaskResult(
            ok=False,
            label="pyright",
            error_output=(
                "pyright analysed no files, so this step would pass while checking nothing. "
                "Its config's include matches no file: pyright resolves include against "
                "the config file's own directory."
            ),
        )
    if run.ok:
        return TaskResult(ok=True, label="pyright")
    lines.append(
        f"{summary['errorCount']} error(s), {summary['warningCount']} warning(s) in {files} files"
    )
    if run.stderr.strip():
        lines.append(run.stderr.strip())
    return TaskResult(ok=False, label="pyright", error_output="\n".join(lines))
