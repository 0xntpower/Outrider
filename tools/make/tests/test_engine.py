from collections.abc import Callable
from pathlib import Path

import pytest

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


def test_verdict_all_passed_without_failures() -> None:
    assert engine.verdict("CHECKS", []) == "ALL CHECKS PASSED"


def test_verdict_names_the_failures() -> None:
    assert engine.verdict("CHECKS", ["server", "buildtools"]) == "FAILED: server, buildtools"


def labels(steps: list[engine.Step]) -> list[str]:
    return [label for label, _ in steps]


def tree(root: Path) -> Path:
    """root holding the manifests the go and web targets need."""
    for manifest in ("src/server/go.mod", "src/web/package.json"):
        (root / manifest).parent.mkdir(parents=True, exist_ok=True)
        (root / manifest).write_text("{}\n", encoding="utf-8")
    return root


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
    # actionlint runs with or without .github/workflows: a tree that lost its
    # workflows fails the gate rather than dropping the step.
    assert labels(gate.steps_for(tmp_path, REPO)) == [
        "pins",
        "actionlint",
        "hadolint",
        "compose config",
        "compose invariants",
    ]
    assert gate.steps_for(tmp_path, REPO, "test") == []


def test_steps_for_server_by_phase(tmp_path: Path) -> None:
    root = tree(tmp_path)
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


def test_steps_for_web_runs_npm_ci_before_every_phase(tmp_path: Path) -> None:
    root = tree(tmp_path)
    assert labels(gate.steps_for(root, WEB, "lint")) == ["npm ci", "tsc", "biome"]
    assert labels(gate.steps_for(root, WEB, "test")) == ["npm ci", "vitest"]
    assert labels(gate.steps_for(root, WEB, "build")) == ["npm ci", "vite build"]
    assert labels(gate.steps_for(root, WEB)) == ["npm ci", "tsc", "biome", "vitest", "vite build"]


@pytest.mark.parametrize(
    ("target", "manifest"), [(SERVER, "src/server/go.mod"), (WEB, "src/web/package.json")]
)
@pytest.mark.parametrize("phase", [None, "build", "lint", "test"])
def test_steps_for_fails_a_target_whose_manifest_is_missing(
    tmp_path: Path, target: targets.Target, manifest: str, phase: engine.Phase | None
) -> None:
    steps = gate.steps_for(tmp_path, target, phase)
    assert labels(steps) == [manifest]
    result = steps[0][1]()
    assert not result.ok
    assert f"{manifest} does not exist" in result.error_output
    assert engine.run_target(target, steps) is False
