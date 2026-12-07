"""Subprocess runner: executes a tool and captures its output."""

from __future__ import annotations

import os
import subprocess
from dataclasses import dataclass
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence
    from pathlib import Path


@dataclass(frozen=True, slots=True)
class RunResult:
    """Immutable result of a subprocess invocation."""

    ok: bool
    stdout: str = ""
    stderr: str = ""
    returncode: int = 0

    @property
    def combined(self) -> str:
        """stdout and stderr, stripped, the error text most callers report.
        Joined with a newline so a stdout without a trailing newline cannot
        glue onto the first stderr line."""
        parts = [part for part in (self.stdout.strip(), self.stderr.strip()) if part]
        return "\n".join(parts)


def run(
    cmd: Sequence[str],
    *,
    cwd: Path,
    timeout_s: float,
    env: Mapping[str, str] | None = None,
    stdin_text: str | None = None,
) -> RunResult:
    """Run cmd to completion in cwd and capture its output as UTF-8.

    env is added to the inherited environment, overriding a variable of the
    same name. stdin_text, when given, is the child's whole stdin, and
    otherwise its stdin is closed. The child runs in a session of its own, so
    a terminal's Ctrl-C does not reach it. Raises nothing: a command that
    cannot start, or runs past timeout_s seconds and is killed, comes back as a
    failed RunResult saying so.
    """
    merged = os.environ.copy()
    if env:
        merged.update(env)
    try:
        result = subprocess.run(
            list(cmd),
            cwd=cwd,
            env=merged,
            # The gate is non-interactive: a child that reads stdin (a prompt,
            # a TUI probe) must see EOF, not a pipe that never closes.
            stdin=subprocess.DEVNULL if stdin_text is None else None,
            input=stdin_text,
            # A session of its own, so a terminal's Ctrl-C, which signals the
            # whole foreground process group, reaches make.py alone. make.py
            # then stops its children itself, and a child that cleans up, a
            # test stack's `down`, is not killed halfway. Every child here is
            # captured and reads no terminal. POSIX only, Windows ignores it.
            start_new_session=True,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_s,
            check=False,
        )
    except OSError as exc:
        # A missing executable and a missing cwd both land here, and the
        # message names which.
        return RunResult(ok=False, stderr=f"cannot run {cmd[0]}: {exc}")
    except subprocess.TimeoutExpired:
        return RunResult(ok=False, stderr=f"timeout after {timeout_s:g}s: {' '.join(cmd)}")
    return RunResult(
        ok=result.returncode == 0,
        stdout=result.stdout,
        stderr=result.stderr,
        returncode=result.returncode,
    )
