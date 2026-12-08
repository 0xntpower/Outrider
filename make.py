#!/usr/bin/env python3
"""Outrider build CLI. Run ``python make.py -h`` for the commands.

Bootstrap only: everything else lives in tools/make/ (cli.py owns the command
registry). This file makes the package importable, answers help and typos on
the host, and otherwise runs the command in the build container, where
tools.make.cli dispatches it.
"""

import os
import sys
from pathlib import Path
from typing import Protocol, runtime_checkable

REPO_ROOT = Path(__file__).parent.resolve()
sys.path.insert(0, str(REPO_ROOT))

# Never write .pyc caches into the repo: the tree is bind-mounted into the
# build container, so the host and container interpreters share its
# __pycache__, and a killed container run leaves truncated .pyc files that
# break every later invocation with 'marshal data too short'.
sys.dont_write_bytecode = True


@runtime_checkable
class _Reconfigurable(Protocol):
    """A stream whose encoding can be changed once open, as io.TextIOWrapper's
    can. A replaced stream (a test's capture, say) may not offer it."""

    def reconfigure(self, *, encoding: str, line_buffering: bool) -> None: ...


# Emit UTF-8 regardless of the host locale: piped output on Windows defaults to
# the legacy code page, which cannot encode the CLI's box-drawing glyphs, and
# `python make.py -h | more` would crash before reaching the container.
# Line buffering: inside the container stdout is always a pipe, which Python
# buffers by the block. The gate's step lines would then appear only when the
# run ends (and never, if CI cancels it), and after the stderr lines written
# beside them.
for _stream in (sys.stdout, sys.stderr):
    if isinstance(_stream, _Reconfigurable):
        _stream.reconfigure(encoding="utf-8", line_buffering=True)


if __name__ == "__main__":
    # tools/make is written for 3.11. An older host stops here in one sentence
    # rather than in a traceback from inside an import.
    if sys.version_info < (3, 11):  # noqa: UP036 - the host, older than the target, is what is checked
        found = ".".join(str(part) for part in sys.version_info[:3])
        sys.exit(f"make.py needs Python 3.11 or later on the host, and this is Python {found}")

    # The tools.make package resolves through the sys.path bootstrap above, so
    # these imports cannot precede it.
    from tools.make import cli, container

    try:
        if not sys.argv[1:] or sys.argv[1] in ("-h", "--help"):
            cli.print_help()
            sys.exit(0)

        if not sys.argv[1].startswith("-") and sys.argv[1] not in cli.COMMAND_NAMES:
            cli.suggest_command(sys.argv[1])

        if container.should_use_container() and sys.argv[1] not in cli.HOST_COMMANDS:
            docker = sys.argv[1] in cli.DOCKER_COMMANDS
            sys.exit(container.exec_in_container(REPO_ROOT, docker=docker))
        if not container.should_use_container():
            # docker stop and a closed terminal end the run as Ctrl-C does,
            # below, so every test stack comes down first.
            container.stop_on_signals()
        sys.exit(cli.main(REPO_ROOT))
    except KeyboardInterrupt:
        print("\nCancelled", file=sys.stderr)
        sys.exit(130)
    except BrokenPipeError:
        # The reader went away (`make.py -h | head`). Point stdout at devnull
        # so the interpreter's last flush cannot raise again, as the Python
        # docs on SIGPIPE advise, and stop.
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        sys.exit(1)
