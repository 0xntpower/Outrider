from collections.abc import Mapping, Sequence
from pathlib import Path

import pytest

from tools.make import runner
from tools.make.gate import repo
from tools.make.runner import RunResult

UNSET_WARNING = (
    'level=warning msg="The \\"OUTRIDER_REVIEW_UNSET_VAR\\" variable is not set. '
    'Defaulting to a blank string."'
)


class FakeCompose:
    """Stands in for runner.run: records each command and answers with result."""

    def __init__(self, result: RunResult) -> None:
        self.result = result
        self.calls: list[list[str]] = []

    def __call__(
        self,
        cmd: Sequence[str],
        *,
        cwd: Path,
        timeout_s: float,
        env: Mapping[str, str] | None = None,
    ) -> RunResult:
        del cwd, timeout_s, env
        self.calls.append(list(cmd))
        return self.result


def test_compose_config_passes_a_clean_run(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    compose = FakeCompose(RunResult(ok=True))
    monkeypatch.setattr(runner, "run", compose)
    assert repo.compose_config(tmp_path).ok
    [argv] = compose.calls
    assert argv[:4] == ["docker", "compose", "-f", "compose.yaml"]
    assert argv[4] == "--env-file"
    assert argv[-2:] == ["config", "-q"]


def test_compose_config_fails_on_a_warning_compose_exits_0_for(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(runner, "run", FakeCompose(RunResult(ok=True, stderr=UNSET_WARNING)))
    result = repo.compose_config(tmp_path)
    assert not result.ok
    assert "OUTRIDER_REVIEW_UNSET_VAR" in result.error_output


def test_compose_config_fails_when_compose_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    failed = RunResult(ok=False, stderr="services.outrider.bogus additional property", returncode=1)
    monkeypatch.setattr(runner, "run", FakeCompose(failed))
    result = repo.compose_config(tmp_path)
    assert not result.ok
    assert "bogus" in result.error_output
