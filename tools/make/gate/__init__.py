"""The gate: which steps each target runs, dispatched on the target's kind.

The kind modules (repo, golang, web, python) declare their steps, each tagged
with its phase. engine runs and renders them. The commands call through here,
so the mapping from a kind to its steps lives in one place.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, assert_never

from ..results import TaskResult
from . import golang, python, repo, web

if TYPE_CHECKING:
    from collections.abc import Sequence
    from pathlib import Path

    from ..targets import Target, TargetKind
    from .engine import Phase, Step, Tag

# The file a target's toolchain reads first. Without it every step would fail
# on its own error, so the target fails once, on a step named for the file.
_MANIFESTS: dict[TargetKind, str] = {"go": "go.mod", "web": "package.json"}


def steps_for(root: Path, target: Target, phase: Phase | None = None) -> list[Step]:
    """target's steps in phase, or every step when phase is None, in gate
    order. A setup step runs in every phase, ahead of that phase's steps.

    A target whose manifest is missing has one step in every phase, which
    fails and names the file.
    """
    manifest = _MANIFESTS.get(target.kind)
    if manifest is not None and not (root / target.path / manifest).is_file():
        return [_missing(f"{target.path}/{manifest}")]
    tagged: Sequence[tuple[Tag, Step]]
    if target.kind == "repo":
        tagged = repo.steps(root)
    elif target.kind == "python":
        tagged = python.steps(root)
    elif target.kind == "go":
        tagged = golang.steps(root / target.path)
    elif target.kind == "web":
        tagged = web.steps(root / target.path)
    else:
        assert_never(target.kind)
    return [step for tag, step in tagged if phase is None or tag in ("setup", phase)]


def _missing(manifest: str) -> Step:
    """A step that fails because manifest, a path from the repo root, is missing."""
    result = TaskResult(ok=False, label=manifest, error_output=f"{manifest} does not exist")
    return manifest, lambda: result
