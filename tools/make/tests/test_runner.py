import os
import sys
from pathlib import Path

from tools.make import runner


def test_run_starts_its_child_in_a_session_of_its_own(tmp_path: Path) -> None:
    # A terminal's Ctrl-C signals its whole foreground process group. A child
    # in make.py's group would die with it, a `docker compose down` that is
    # taking a finished scanner's stack down among them. In a session of its
    # own the child never gets that signal, and make.py stops its children
    # itself.
    shown = runner.run(
        [sys.executable, "-c", "import os\nprint(os.getsid(0), os.getpgid(0), os.getpid())"],
        cwd=tmp_path,
        timeout_s=30,
    )
    assert shown.ok, shown.combined
    session, group, child = (int(field) for field in shown.stdout.split())
    assert session == group == child
    assert session != os.getsid(0)
