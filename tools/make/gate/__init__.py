"""The gate: which steps each target runs, dispatched on the target's kind.

The kind modules (repo, golang, web, python) declare their steps, each tagged
with its phase. engine runs and renders them. The commands call through here,
so the mapping from a kind to its steps lives in one place.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, assert_never

from . import golang, python, repo, web

if TYPE_CHECKING:
    from collections.abc import Sequence
    from pathlib import Path

    from ..targets import Target, TargetKind
    from .engine import Phase, Step, Tag

# The file a target's toolchain needs before there is anything to gate. A
# target without it is skipped, and the run says so.
_SOURCE_MARKERS: dict[TargetKind, str] = {"go": "go.mod", "web": "package.json"}


def skip_reason(root: Path, target: Target) -> str | None:
    """Why the gate cannot run target yet, or None when it can."""
    marker = _SOURCE_MARKERS.get(target.kind)
    if marker is None:
        return None
    source = f"{target.path}/{marker}"
    if (root / source).is_file():
        return None
    return f"{source} does not exist yet"


def steps_for(root: Path, target: Target, phase: Phase | None = None) -> list[Step]:
    """target's steps in phase, or every step when phase is None, in gate
    order. A setup step runs in every phase, ahead of that phase's steps."""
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
