"""The repo gate: checks that span the whole tree rather than one toolchain.

pins first, since a drifted pin explains failures further down. Then
actionlint on the workflows, hadolint on every Dockerfile under deploy/,
compose's own validation of compose.yaml as a fresh install reads it, with no
.env, and the invariants of its networks, mounts and settings (composecheck)
on the config compose renders from it. Every tool is the build image's pinned
copy.
"""

from __future__ import annotations

import json
import tempfile
from pathlib import Path
from typing import TYPE_CHECKING, TypeGuard

from .. import composecheck, runner, teststack, toolversions
from ..results import TaskResult

if TYPE_CHECKING:
    from collections.abc import Sequence

    from .engine import Phase, Step

DEPLOY = "deploy"

# Each is a second or two. A step still going after this is hung.
_STEP_TIMEOUT_S = 120.0

# --failure-threshold style: every finding fails the step, not only those
# hadolint ranks info or above.
_HADOLINT = ["hadolint", "--no-color", "--failure-threshold", "style"]


def steps(root: Path) -> list[tuple[Phase, Step]]:
    """pins, actionlint, hadolint, compose config and compose invariants, all
    lint."""
    return [
        ("lint", ("pins", lambda: pins(root))),
        ("lint", ("actionlint", lambda: actionlint(root))),
        ("lint", ("hadolint", lambda: hadolint(root))),
        ("lint", ("compose config", lambda: compose_config(root))),
        ("lint", ("compose invariants", lambda: compose_invariants(root))),
    ]


def pins(root: Path) -> TaskResult:
    """Every inline pin against tools/make/tool-versions.env."""
    problems = toolversions.check_versions(root)
    return TaskResult(ok=not problems, label="pins", error_output="\n".join(problems))


def actionlint(root: Path) -> TaskResult:
    """actionlint over every workflow, which it finds from the repo root, with
    the image's shellcheck on their run: scripts."""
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
    """`docker compose config -q` on compose.yaml as a fresh install reads it.

    Anything compose writes to stderr fails the step too. compose reports a
    variable with no value and no default only as a warning, blanks it and
    exits 0, and a fresh install would run on that blank.
    """
    run = _compose(root, ["config", "-q"])
    ok = run.ok and not run.stderr.strip()
    return TaskResult(ok=ok, label="compose config", error_output="" if ok else run.combined)


def compose_invariants(root: Path) -> TaskResult:
    """composecheck's invariants on the config compose renders from
    compose.yaml as a fresh install reads it, each one it breaks a line of
    the step's output."""
    label = "compose invariants"
    run = _compose(root, ["config", "--format", "json"])
    if not run.ok:
        return TaskResult(ok=False, label=label, error_output=run.combined)
    try:
        doc: object = json.loads(run.stdout)
    except json.JSONDecodeError as exc:
        return TaskResult(ok=False, label=label, error_output=f"compose printed no JSON: {exc}")
    if not _is_object(doc):
        return TaskResult(ok=False, label=label, error_output="compose printed no JSON object")
    found = composecheck.problems(doc)
    return TaskResult(ok=not found, label=label, error_output="\n".join(found))


def _compose(root: Path, args: Sequence[str]) -> runner.RunResult:
    """`docker compose <args>` on compose.yaml with an empty env file in place
    of .env, so the check is of the defaults a fresh install runs on, whatever
    .env the checkout holds."""
    with tempfile.TemporaryDirectory(prefix="outrider-compose-") as scratch:
        empty = Path(scratch, "empty.env")
        empty.touch()
        compose = ["docker", "compose", "-f", teststack.COMPOSE_FILE, "--env-file", str(empty)]
        return runner.run([*compose, *args], cwd=root, timeout_s=_STEP_TIMEOUT_S)


def _is_object(value: object) -> TypeGuard[dict[str, object]]:
    """A decoded JSON object. Its keys are always strings."""
    return isinstance(value, dict)
