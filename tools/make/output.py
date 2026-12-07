"""Terminal output formatting: colors and leveled lines."""

from __future__ import annotations

import shutil
import sys
from enum import Enum


class Color(Enum):
    """ANSI 256-color codes for terminal output."""

    RESET = "\033[0m"
    BOLD = "\033[1m"
    RED = "\033[38;5;203m"
    GREEN = "\033[38;5;114m"
    CYAN = "\033[38;5;116m"
    GRAY = "\033[38;5;245m"
    WHITE = "\033[38;5;252m"


def _detect_color_support() -> bool:
    """Color only on a terminal: piped output (CI, tee, a caller parsing
    stdout) must not carry escape sequences."""
    return sys.stdout.isatty()


_COLOR_ENABLED: bool = _detect_color_support()


def c(color: Color, text: str) -> str:
    """Wrap text in an ANSI color escape sequence."""
    if not _COLOR_ENABLED:
        return text
    return f"{color.value}{text}{Color.RESET.value}"


def bold(text: str) -> str:
    """Wrap text in ANSI bold."""
    if not _COLOR_ENABLED:
        return text
    return f"{Color.BOLD.value}{text}{Color.RESET.value}"


def error(msg: str, detail_text: str = "") -> None:
    """Print an error with a red 'error:' prefix to stderr, and its detail
    indented under it, in one write, so a line another thread prints cannot
    land inside the block."""
    lines = [f"{c(Color.RED, 'error')}: {msg}"]
    lines.extend(f"       {c(Color.GRAY, line)}" for line in detail_text.splitlines())
    sys.stderr.write("\n".join(lines) + "\n")


def detail(msg: str) -> None:
    """Print an indented gray detail line."""
    print(f"       {c(Color.GRAY, msg)}")


_SECONDS_PER_MINUTE = 60.0


def format_duration(seconds: float) -> str:
    """Elapsed seconds as 850ms, 4.2s or 1m 3.0s."""
    if seconds < 1.0:
        return f"{seconds * 1000:.0f}ms"
    if seconds < _SECONDS_PER_MINUTE:
        return f"{seconds:.1f}s"
    minutes = int(seconds // _SECONDS_PER_MINUTE)
    return f"{minutes}m {seconds % _SECONDS_PER_MINUTE:.1f}s"


def header(title: str) -> None:
    """Print a section header between horizontal bars."""
    width = min(shutil.get_terminal_size().columns, 64)
    bar = c(Color.GRAY, "═" * width)
    print(f"\n{bar}")
    print(f"  {bold(title)}")
    print(bar)
