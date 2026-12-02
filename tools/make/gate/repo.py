"""The repo gate: checks that span the whole tree rather than one toolchain.

pins first, since a drifted pin explains failures further down. Then
actionlint on the workflows, hadolint on every Dockerfile under deploy/, and
compose's own validation of compose.yaml as a fresh install reads it, with no
.env. Every tool is the build image's pinned copy.
"""

from __future__ import annotations

import tempfile
from pathlib import Path
from typing import TYPE_CHECKING

from .. import runner, smoke, toolversions
from ..results import TaskResult

if TYPE_CHECKING:
    from .engine import Phase, Step

WORKFLOWS = ".github/workflows"
DEPLOY = "deploy"

# Each is a second or two. A step still going after this is hung.
_STEP_TIMEOUT_S = 120.0

# --failure-threshold style: every finding fails the step, not only those
# hadolint ranks info or above.
_HADOLINT = ["hadolint", "--no-color", "--failure-threshold", "style"]


def steps(root: Path) -> list[tuple[Phase, Step]]:
    """pins, actionlint, hadolint and compose config, all lint. actionlint is
    left out while there is no .github/workflows: it has nothing to check, and
    run without one it fails looking for it."""
    workflows: list[tuple[Phase, Step]] = (
        [("lint", ("actionlint", lambda: actionlint(root)))] if (root / WORKFLOWS).is_dir() else []
    )
    return [
        ("lint", ("pins", lambda: pins(root))),
        *workflows,
        ("lint", ("hadolint", lambda: hadolint(root))),
        ("lint", ("compose config", lambda: compose_config(root))),
    ]


def pins(root: Path) -> TaskResult:
    """Every inline pin against tools/make/tool-versions.env."""
    problems = toolversions.check_versions(root)
    return TaskResult(ok=not problems, label="pins", error_output="\n".join(problems))


def actionlint(root: Path) -> TaskResult:
    """actionlint over every workflow, which it finds from the repo root."""
    run = runner.run(["actionlint"], cwd=root, timeout_s=_STEP_TIMEOUT_S)
    return TaskResult.from_run(run, "actionlint")


def _dockerfiles(root: Path) -> list[str]:
    """Every Dockerfile under deploy/, relative to root in POSIX form, in the
    order pins walks them."""
    return [
        path.relative_to(root).as_posix()
        for path in toolversions.repo_files(root / DEPLOY)
        if toolversions.is_dockerfile(path.name)
    ]


def hadolint(root: Path) -> TaskResult:
    """hadolint over every Dockerfile under deploy/ in one run."""
    run = runner.run([*_HADOLINT, *_dockerfiles(root)], cwd=root, timeout_s=_STEP_TIMEOUT_S)
    return TaskResult.from_run(run, "hadolint")


def compose_config(root: Path) -> TaskResult:
    """`docker compose config -q` on compose.yaml with an empty env file in
    place of .env, so the check is of the defaults a fresh install runs on,
    whatever .env the checkout holds.

    Anything compose writes to stderr fails the step too. compose reports a
    variable with no value and no default only as a warning, blanks it and
    exits 0, and a fresh install would run on that blank.
    """
    with tempfile.TemporaryDirectory(prefix="outrider-compose-") as scratch:
        empty = Path(scratch, "empty.env")
        empty.touch()
        compose = ["docker", "compose", "-f", smoke.COMPOSE_FILE, "--env-file", str(empty)]
        run = runner.run([*compose, "config", "-q"], cwd=root, timeout_s=_STEP_TIMEOUT_S)
    ok = run.ok and not run.stderr.strip()
    return TaskResult(ok=ok, label="compose config", error_output="" if ok else run.combined)
