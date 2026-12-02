"""The repo gate: checks that span the whole tree rather than one toolchain."""

from __future__ import annotations

from typing import TYPE_CHECKING

from .. import toolversions
from ..results import TaskResult

if TYPE_CHECKING:
    from pathlib import Path

    from .engine import Phase, Step


def steps(root: Path) -> list[tuple[Phase, Step]]:
    """The pins check. It runs first in the gate, since a drifted pin explains
    failures further down."""
    return [("lint", ("pins", lambda: pins(root)))]


def pins(root: Path) -> TaskResult:
    """Every inline pin against tools/make/tool-versions.env."""
    problems = toolversions.check_versions(root)
    return TaskResult(ok=not problems, label="pins", error_output="\n".join(problems))
