"""Gate engine: runs a target's steps in order and renders every result.

The kind modules (repo, golang, web, python) declare steps, this module runs them,
and the whole gate's output format lives here alone. Targets run one after
another.
"""

from __future__ import annotations

import shutil
import time
from collections.abc import Callable
from typing import TYPE_CHECKING, Literal, TypeAlias

from .. import output
from ..results import TaskResult

if TYPE_CHECKING:
    from collections.abc import Sequence

    from ..targets import Target

# What a step is for. `check` runs every phase, `build`, `lint` and `test` one.
Phase = Literal["build", "lint", "test"]

# A step's tag: its phase, or "setup" for a step that every phase needs first,
# such as installing a toolchain's packages. A setup step runs in every phase.
Tag = Literal["setup", "build", "lint", "test"]

# A labelled gate step: runs one task and reports its result.
Step: TypeAlias = tuple[str, Callable[[], TaskResult]]

# A failing step's diagnostic is not reliably at either end of its output. A
# type checker puts its first error at the top, while pytest prints its passes
# first and the failure last. Keep both ends.
_EXCERPT_HEAD = 20
_EXCERPT_TAIL = 40

_LABEL_WIDTH = 20


def run_target(target: Target, steps: Sequence[Step]) -> bool:
    """Run every step in order, print each result, and report whether all
    passed. A failure does not stop the run, so one run shows every problem."""
    print(f"\n  {output.bold(target.name)}")
    if not steps:
        output.detail("no steps for this command")
        return True
    failed: list[str] = []
    for label, step in steps:
        start = time.monotonic()
        result = step()
        _print_step(label, result, time.monotonic() - start)
        if not result.ok:
            failed.append(label)
    tally = output.c(output.Color.GRAY, f"{len(steps) - len(failed)}/{len(steps)}")
    if failed:
        print(
            f"  {output.c(output.Color.RED, '✗')} {target.name}  {tally}  "
            f"{output.c(output.Color.RED, 'FAILED')} at {', '.join(failed)}"
        )
        return False
    print(
        f"  {output.c(output.Color.GREEN, '✓')} {target.name}  {tally}  "
        f"{output.c(output.Color.GREEN, 'passed')}"
    )
    return True


def _print_step(label: str, result: TaskResult, elapsed: float) -> None:
    icon = output.c(output.Color.GREEN, "✓") if result.ok else output.c(output.Color.RED, "✗")
    duration = output.c(output.Color.GRAY, output.format_duration(elapsed))
    print(f"    {icon} {label:<{_LABEL_WIDTH}} {duration}")
    if not result.ok:
        for line in excerpt_failure(result.error_output):
            print(f"        {output.c(output.Color.GRAY, line)}")


def excerpt_failure(error_output: str) -> list[str]:
    """The lines of a failing step worth printing: its head and its tail."""
    lines = error_output.strip().splitlines()
    if len(lines) <= _EXCERPT_HEAD + _EXCERPT_TAIL:
        return lines
    elided = len(lines) - _EXCERPT_HEAD - _EXCERPT_TAIL
    return [*lines[:_EXCERPT_HEAD], f"... {elided} line(s) elided ...", *lines[-_EXCERPT_TAIL:]]


def print_skipped(target: Target, reason: str) -> None:
    """The line for a target the gate did not run, and why."""
    print(f"\n  {output.bold(target.name)}")
    print(
        f"  {output.c(output.Color.YELLOW, '⊘')} {target.name}  "
        f"{output.c(output.Color.YELLOW, 'skipped')}: {reason}"
    )


def verdict(noun: str, failed: Sequence[str], skipped: Sequence[str]) -> str:
    """The run's last line. `ALL <noun> PASSED` only when nothing failed and
    nothing was skipped. Otherwise it names what failed and what was skipped."""
    skips = f"SKIPPED: {', '.join(skipped)}" if skipped else ""
    if failed:
        return ", ".join(part for part in (f"FAILED: {', '.join(failed)}", skips) if part)
    if skipped:
        return f"PASSED, {skips}"
    return f"ALL {noun} PASSED"


def print_summary(noun: str, failed: Sequence[str], skipped: Sequence[str], elapsed: float) -> None:
    """The closing bar with the verdict, coloured by how the run went."""
    color = output.Color.RED if failed else output.Color.YELLOW if skipped else output.Color.GREEN
    width = min(shutil.get_terminal_size().columns, 64)
    bar = output.c(output.Color.GRAY, "─" * width)
    duration = output.c(output.Color.GRAY, output.format_duration(elapsed))
    print(f"\n{bar}")
    print(f"  {output.c(color, verdict(noun, failed, skipped))}  {duration}")
    print(bar)
