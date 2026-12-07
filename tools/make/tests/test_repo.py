import json
from collections.abc import Mapping, Sequence
from pathlib import Path

import pytest

from tools.make import composecheck, runner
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


class FakeComposeConfig:
    """Stands in for runner.run on `docker compose config`: records each
    command and the env file it was given, and prints stdout."""

    def __init__(self, stdout: str) -> None:
        self.stdout = stdout
        self.calls: list[list[str]] = []
        self.env_files: list[str] = []

    def __call__(
        self,
        cmd: Sequence[str],
        *,
        cwd: Path,
        timeout_s: float,
        env: Mapping[str, str] | None = None,
    ) -> RunResult:
        del cwd, timeout_s, env
        argv = list(cmd)
        self.calls.append(argv)
        self.env_files.append(Path(argv[argv.index("--env-file") + 1]).read_text(encoding="utf-8"))
        return RunResult(ok=True, stdout=self.stdout)


def test_compose_invariants_step_reads_compose_config_as_json(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    config = {"name": "outrider", "services": {"outrider": {"image": "outrider"}}}
    compose = FakeComposeConfig(json.dumps(config))
    checked: list[object] = []

    def problems(doc: Mapping[str, object]) -> list[str]:
        checked.append(doc)
        return []

    monkeypatch.setattr(runner, "run", compose)
    monkeypatch.setattr(composecheck, "problems", problems)
    result = repo.compose_invariants(tmp_path)
    assert result.ok
    assert checked == [config]
    [argv] = compose.calls
    assert argv[:4] == ["docker", "compose", "-f", "compose.yaml"]
    assert argv[4] == "--env-file"
    assert argv[-3:] == ["config", "--format", "json"]
    assert compose.env_files == [""]


def test_compose_invariants_step_fails_with_every_problem(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def problems(doc: Mapping[str, object]) -> list[str]:
        del doc
        return ["first", "second"]

    monkeypatch.setattr(runner, "run", FakeComposeConfig("{}"))
    monkeypatch.setattr(composecheck, "problems", problems)
    result = repo.compose_invariants(tmp_path)
    assert not result.ok
    assert result.error_output.splitlines() == ["first", "second"]


@pytest.mark.parametrize("stdout", ["not json", "[]"])
def test_compose_invariants_step_fails_on_output_that_is_not_a_config(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, stdout: str
) -> None:
    monkeypatch.setattr(runner, "run", FakeComposeConfig(stdout))
    assert not repo.compose_invariants(tmp_path).ok


def test_compose_invariants_step_fails_when_compose_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    failed = RunResult(
        ok=False, stderr="service outrider refers to undefined volume x", returncode=1
    )
    monkeypatch.setattr(runner, "run", FakeCompose(failed))
    result = repo.compose_invariants(tmp_path)
    assert not result.ok
    assert "undefined volume" in result.error_output
