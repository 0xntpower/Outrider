"""The gate targets: what `make.py check|lint|test|build <target>` acts on.

Each target is one tree of the repo gated by one toolchain. The gate engine
dispatches its steps on the kind, so a target of a new kind needs its step list
there as well as an entry here.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

TargetKind = Literal["repo", "go", "web", "python"]


@dataclass(frozen=True, slots=True)
class Target:
    """One gate target. path is relative to the repo root, in POSIX form."""

    name: str
    kind: TargetKind
    path: str


# In gate order. `repo` holds the checks that span the tree (pins, workflows,
# Dockerfiles, compose) and runs first, since a drifted pin explains failures
# further down.
TARGETS: tuple[Target, ...] = (
    Target("repo", "repo", "."),
    Target("server", "go", "src/server"),
    Target("web", "web", "src/web"),
    Target("buildtools", "python", "tools/make"),
)

ALL = "all"


def resolve(name: str) -> tuple[Target, ...] | None:
    """The targets a command-line name stands for: every target for "all",
    the one target of that name otherwise, None for a name that is neither."""
    if name == ALL:
        return TARGETS
    for target in TARGETS:
        if target.name == name:
            return (target,)
    return None
