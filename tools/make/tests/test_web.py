from collections.abc import Mapping, Sequence
from pathlib import Path

import pytest

from tools.make import runner
from tools.make.gate import web
from tools.make.runner import RunResult

NPM_CI = ["npm", "ci", "--no-audit", "--no-fund"]


class FakeNpm:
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


@pytest.fixture
def project(tmp_path: Path) -> Path:
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "package.json").write_text('{"name": "web"}\n', encoding="utf-8")
    (tmp_path / "package-lock.json").write_text('{"lockfileVersion": 3}\n', encoding="utf-8")
    return tmp_path


def test_npm_ci_installs_and_stamps_the_lock(
    project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    npm = FakeNpm(RunResult(ok=True))
    monkeypatch.setattr(runner, "run", npm)
    assert web.npm_ci(project).ok
    assert npm.calls == [NPM_CI]
    assert (project / web.STAMP).is_file()


def test_npm_ci_skips_an_unchanged_lock(project: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    npm = FakeNpm(RunResult(ok=True))
    monkeypatch.setattr(runner, "run", npm)
    assert web.npm_ci(project).ok
    assert web.npm_ci(project).ok
    assert npm.calls == [NPM_CI]


def test_npm_ci_installs_again_when_the_lock_changes(
    project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    npm = FakeNpm(RunResult(ok=True))
    monkeypatch.setattr(runner, "run", npm)
    assert web.npm_ci(project).ok
    (project / "package-lock.json").write_text('{"lockfileVersion": 3, "x": 1}\n', "utf-8")
    assert web.npm_ci(project).ok
    assert npm.calls == [NPM_CI, NPM_CI]


def test_npm_ci_installs_again_when_only_package_json_changes(
    project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    npm = FakeNpm(RunResult(ok=True))
    monkeypatch.setattr(runner, "run", npm)
    assert web.npm_ci(project).ok
    (project / "package.json").write_text('{"name": "web", "private": true}\n', "utf-8")
    assert web.npm_ci(project).ok
    assert npm.calls == [NPM_CI, NPM_CI]


def test_a_failed_npm_ci_leaves_no_stamp(project: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    npm = FakeNpm(RunResult(ok=False, stderr="ERESOLVE"))
    monkeypatch.setattr(runner, "run", npm)
    result = web.npm_ci(project)
    assert not result.ok
    assert "ERESOLVE" in result.error_output
    assert not (project / web.STAMP).exists()
    assert not web.npm_ci(project).ok
    assert npm.calls == [NPM_CI, NPM_CI]


def test_npm_ci_without_a_lock_fails_and_says_so(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "package.json").write_text('{"name": "web"}\n', encoding="utf-8")
    npm = FakeNpm(RunResult(ok=True))
    monkeypatch.setattr(runner, "run", npm)
    result = web.npm_ci(tmp_path)
    assert not result.ok
    assert "package-lock.json" in result.error_output
    assert npm.calls == []
