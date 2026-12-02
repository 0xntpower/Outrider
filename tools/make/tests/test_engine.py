from collections.abc import Callable
from pathlib import Path

from tools.make import gate, targets
from tools.make.gate import engine
from tools.make.results import TaskResult

SOME_TARGET = targets.Target("some", "python", "some")
BUILDTOOLS = targets.Target("buildtools", "python", "tools/make")
REPO = targets.Target("repo", "repo", ".")
SERVER = targets.Target("server", "go", "src/server")
WEB = targets.Target("web", "web", "src/web")


def fail_and_record(ran: list[str], label: str) -> Callable[[], TaskResult]:
    def step() -> TaskResult:
        ran.append(label)
        return TaskResult(ok=False, label=label, error_output="boom")

    return step


def pass_and_record(ran: list[str], label: str) -> Callable[[], TaskResult]:
    def step() -> TaskResult:
        ran.append(label)
        return TaskResult(ok=True, label=label)

    return step


def test_run_target_runs_every_step_after_a_failure() -> None:
    ran: list[str] = []
    steps = [("a", fail_and_record(ran, "a")), ("b", pass_and_record(ran, "b"))]
    assert engine.run_target(SOME_TARGET, steps) is False
    assert ran == ["a", "b"]


def test_run_target_passes_when_every_step_passes() -> None:
    ran: list[str] = []
    steps = [("a", pass_and_record(ran, "a")), ("b", pass_and_record(ran, "b"))]
    assert engine.run_target(SOME_TARGET, steps) is True
    assert ran == ["a", "b"]


def test_verdict_all_passed_only_without_failures_or_skips() -> None:
    assert engine.verdict("CHECKS", [], []) == "ALL CHECKS PASSED"


def test_verdict_names_the_skips_and_never_says_all_passed() -> None:
    line = engine.verdict("CHECKS", [], ["server (src/server/go.mod does not exist yet)"])
    assert "ALL CHECKS PASSED" not in line
    assert "server (src/server/go.mod does not exist yet)" in line


def test_verdict_names_the_failures() -> None:
    line = engine.verdict("CHECKS", ["buildtools"], ["web (no package.json)"])
    assert line.startswith("FAILED")
    assert "buildtools" in line
    assert "web (no package.json)" in line


def labels(steps: list[engine.Step]) -> list[str]:
    return [label for label, _ in steps]


def test_steps_for_buildtools_by_phase() -> None:
    root = Path()
    assert labels(gate.steps_for(root, BUILDTOOLS, "test")) == ["pytest"]
    assert labels(gate.steps_for(root, BUILDTOOLS, "lint")) == [
        "mypy --strict",
        "pyright",
        "ruff check",
        "ruff format",
    ]
    assert gate.steps_for(root, BUILDTOOLS, "build") == []
    assert labels(gate.steps_for(root, BUILDTOOLS)) == [
        "mypy --strict",
        "pyright",
        "ruff check",
        "ruff format",
        "pytest",
    ]


def test_steps_for_repo_runs_pins_first_then_the_tree_checks(tmp_path: Path) -> None:
    assert labels(gate.steps_for(tmp_path, REPO)) == ["pins", "hadolint", "compose config"]
    (tmp_path / ".github" / "workflows").mkdir(parents=True)
    assert labels(gate.steps_for(tmp_path, REPO)) == [
        "pins",
        "actionlint",
        "hadolint",
        "compose config",
    ]
    assert gate.steps_for(tmp_path, REPO, "test") == []


def test_steps_for_server_by_phase() -> None:
    root = Path()
    assert labels(gate.steps_for(root, SERVER, "build")) == ["go build"]
    assert labels(gate.steps_for(root, SERVER, "test")) == ["go test -race"]
    assert labels(gate.steps_for(root, SERVER, "lint")) == [
        "go vet",
        "golangci-lint",
        "govulncheck",
        "nilaway",
    ]
    assert labels(gate.steps_for(root, SERVER)) == [
        "go vet",
        "go build",
        "golangci-lint",
        "go test -race",
        "govulncheck",
        "nilaway",
    ]


def test_steps_for_web_runs_npm_ci_before_every_phase() -> None:
    root = Path()
    assert labels(gate.steps_for(root, WEB, "lint")) == ["npm ci", "tsc", "biome"]
    assert labels(gate.steps_for(root, WEB, "test")) == ["npm ci", "vitest"]
    assert labels(gate.steps_for(root, WEB, "build")) == ["npm ci", "vite build"]
    assert labels(gate.steps_for(root, WEB)) == ["npm ci", "tsc", "biome", "vitest", "vite build"]


def test_skip_reason_names_the_missing_source(tmp_path: Path) -> None:
    reason = gate.skip_reason(tmp_path, SERVER)
    assert reason is not None
    assert "src/server/go.mod" in reason
    (tmp_path / "src/server").mkdir(parents=True)
    (tmp_path / "src/server/go.mod").write_text("module outrider\n", encoding="utf-8")
    assert gate.skip_reason(tmp_path, SERVER) is None
    assert gate.skip_reason(tmp_path, BUILDTOOLS) is None
