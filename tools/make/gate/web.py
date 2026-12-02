"""The web gate: npm ci, tsc, biome, vitest and vite build over src/web.

The strictness lives in src/web's own configs (tsconfig.json, biome.json,
vite.config.ts). This module only says what runs, in what order, and in which
phase. Every tool is the version src/web/package-lock.json pins, installed by
npm ci into the node_modules volume the build container mounts.
"""

from __future__ import annotations

import hashlib
from typing import TYPE_CHECKING

from .. import runner
from ..results import TaskResult

if TYPE_CHECKING:
    from pathlib import Path

    from .engine import Step, Tag

# The digest of the package.json and package-lock.json the last successful
# npm ci installed. It lives inside node_modules, so it travels with the volume
# that holds the install, and npm ci, which empties node_modules first,
# removes it.
STAMP = "node_modules/.outrider-install-sha256"

# Both, not the lock alone: npm ci fails when package.json and the lock
# disagree, and a hand edit to package.json must reach that check here as it
# would on a clean volume.
_INSTALL_INPUTS = ("package.json", "package-lock.json")

_NPM_CI = ["npm", "ci", "--no-audit", "--no-fund"]

# Far past a cold npm ci or a full build. A step still going then is hung.
_STEP_TIMEOUT_S = 600.0

# The tools colour their output even into a pipe, and escape codes would fill
# the gate's failure excerpt. vitest and vite read NO_COLOR, tsc and biome
# take a flag.
_NO_COLOR = {"NO_COLOR": "1"}


def steps(web: Path) -> list[tuple[Tag, Step]]:
    """npm ci (setup, so every phase has the tools), tsc --noEmit and biome ci
    (lint), vitest run (test) and vite build (build), each run in web.

    npx runs with --no, so a tool missing from node_modules fails the step
    rather than being fetched from the registry at whatever version is latest,
    and with --, so npm does not read the tool's flags as its own.
    """

    def tool(label: str, argv: list[str]) -> Step:
        def run() -> TaskResult:
            return TaskResult.from_run(
                runner.run(
                    ["npx", "--no", "--", *argv], cwd=web, timeout_s=_STEP_TIMEOUT_S, env=_NO_COLOR
                ),
                label,
            )

        return label, run

    return [
        ("setup", ("npm ci", lambda: npm_ci(web))),
        ("lint", tool("tsc", ["tsc", "--noEmit", "--pretty", "false"])),
        ("lint", tool("biome", ["biome", "ci", "--colors=off", "."])),
        ("test", tool("vitest", ["vitest", "run"])),
        ("build", tool("vite build", ["vite", "build"])),
    ]


def npm_ci(web: Path) -> TaskResult:
    """npm ci in web, skipped when package.json and package-lock.json are the
    ones the last successful install stamped. A failed install writes no
    stamp, so the next run installs again."""
    digest = hashlib.sha256()
    for name in _INSTALL_INPUTS:
        path = web / name
        try:
            data = path.read_bytes()
        except OSError as exc:
            return TaskResult(ok=False, label="npm ci", error_output=f"cannot read {path}: {exc}")
        # Framed by length, so bytes cannot move from one file to the other
        # unnoticed.
        digest.update(len(data).to_bytes(8, "big"))
        digest.update(data)
    stamp = web / STAMP
    if _read_stamp(stamp) == digest.hexdigest():
        return TaskResult(ok=True, label="npm ci")
    result = TaskResult.from_run(runner.run(_NPM_CI, cwd=web, timeout_s=_STEP_TIMEOUT_S), "npm ci")
    if not result.ok:
        return result
    try:
        stamp.write_text(f"{digest.hexdigest()}\n", encoding="utf-8")
    except OSError as exc:
        return TaskResult(
            ok=False,
            label="npm ci",
            error_output=f"npm ci passed, but its stamp {stamp} cannot be written: {exc}",
        )
    return result


def _read_stamp(stamp: Path) -> str | None:
    """The digest a stamp holds, None when there is none to read. A missing
    or unreadable stamp only costs a reinstall."""
    try:
        return stamp.read_text(encoding="utf-8").strip()
    except OSError:
        return None
