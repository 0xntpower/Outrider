"""Task results: the outcome every gate step reports.

The gate engine renders them and the commands turn them into exit codes.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .runner import RunResult


@dataclass(frozen=True, slots=True)
class TaskResult:
    """Result of one task. error_output is what a failure shows, empty on success."""

    ok: bool
    label: str
    error_output: str = ""

    @classmethod
    def from_run(cls, run: RunResult, label: str) -> TaskResult:
        """Result for a subprocess-backed task: combined output on failure,
        empty on success."""
        return cls(ok=run.ok, label=label, error_output="" if run.ok else run.combined)
