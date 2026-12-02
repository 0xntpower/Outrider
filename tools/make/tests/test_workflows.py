"""The workflows against the code they call.

The release pushes by hand on the runner, since make.py's container cannot see
the runner's registry login, and both workflows untag the version they built
by hand, so nothing but these tests ties those lines to images.IMAGES. The
run's cleanup finds nothing and passes when its label drifts from the one
make.py gives containers, so these tests tie that too.
"""

from pathlib import Path

import pytest

from tools.make import container, images

WORKFLOWS = Path(__file__).resolve().parents[3] / ".github" / "workflows"

# The shell variable the registry and untag steps read VERSION into.
VERSION_VAR = "$version"
LABEL = f'--filter "label={container.CI_RUN_LABEL}=${container.CI_RUN_VAR}"'
# A step a run must take whenever its images step started, whatever came of it.
IMAGES_RAN = (
    'if: always() && contains(fromJSON(\'["success", "failure", "cancelled"]\'), '
    "steps.images.outcome)"
)
DOCKER_CONFIG = "DOCKER_CONFIG: ${{ runner.temp }}/docker-config"
CLEANUP = "Remove the run's containers, networks and volumes"
UNTAG = "Untag the version the run built"


def _steps(workflow: str) -> dict[str, list[str]]:
    """Each step's lines by its name, in file order: stripped, comments left
    out, and a line ending in a backslash joined to the next, so a match is a
    whole command."""
    steps: dict[str, list[str]] = {}
    current: list[str] | None = None
    pending = ""
    for raw in (WORKFLOWS / workflow).read_text(encoding="utf-8").splitlines():
        line = f"{pending} {raw.strip()}".strip() if pending else raw.strip()
        if line.endswith("\\"):
            pending = line.removesuffix("\\").strip()
            continue
        pending = ""
        if line.startswith("- name: "):
            current = steps.setdefault(line.removeprefix("- name: "), [])
        elif current is not None and line and not line.startswith("#"):
            current.append(line)
    return steps


def _commands(workflow: str) -> list[str]:
    return [line for lines in _steps(workflow).values() for line in lines]


def test_release_pushes_the_version_and_points_latest_at_it_after_smoke() -> None:
    steps = _steps("release.yml")
    names = list(steps)
    assert names.index("make.py smoke") < names.index("Push the version")
    assert names.index("Push the version") < names.index("Point latest at the version")
    for spec in images.IMAGES:
        built = images.build_tag(spec, VERSION_VAR)
        assert f'docker push "{built}"' in steps["Push the version"], built
        for tag in images.image_tags(spec, VERSION_VAR):
            if tag != built:
                create = (
                    f'docker buildx imagetools create --prefer-index=false --tag "{tag}" "{built}"'
                )
                assert create in steps["Point latest at the version"], tag


def test_release_never_tags_latest_on_the_daemon() -> None:
    # The live install on the runner's daemon follows latest, so latest moves
    # in the registry alone and the install changes only when it pulls.
    commands = _commands("release.yml")
    assert not [line for line in commands if line.startswith("docker tag ")]
    latest = [line for line in commands if ':latest"' in line]
    assert latest
    assert all(line.startswith("docker buildx imagetools create ") for line in latest)


def test_release_keeps_its_registry_login_in_a_docker_config_of_its_own() -> None:
    registry = ("docker login ", "docker push ", "docker buildx imagetools ", "docker logout ")
    steps = {
        name: lines
        for name, lines in _steps("release.yml").items()
        if any(registry_call in line for line in lines for registry_call in registry)
    }
    assert "Log in to GHCR" in steps
    for name, lines in steps.items():
        assert DOCKER_CONFIG in lines, name


def test_ci_builds_and_smokes_the_pull_requests_head_after_the_checks() -> None:
    steps = _steps("ci.yml")
    names = list(steps)
    order = ["make.py check all", "make.py release-check", "make.py images", "make.py smoke"]
    assert [name for name in names if name in order] == order
    head = "${{ github.event.pull_request.head.sha }}"
    assert f"ref: {head}" in steps["Checkout"]
    assert f"HEAD_SHA: {head}" in steps["make.py images"]
    assert (
        'run: python3 make.py images --version "$(cat VERSION)" --commit "$HEAD_SHA"'
        in steps["make.py images"]
    )
    # A workflow_dispatch run may check a branch whose VERSION is released,
    # and building that version would overwrite the live install's local tag.
    for name in ("make.py images", "make.py smoke"):
        assert "if: github.event_name == 'pull_request'" in steps[name], name


@pytest.mark.parametrize("workflow", ["ci.yml", "release.yml"])
def test_workflow_smokes_the_version_its_images_step_built(workflow: str) -> None:
    steps = _steps(workflow)
    names = list(steps)
    assert names.index("make.py images") < names.index("make.py smoke")
    assert "id: images" in steps["make.py images"]
    assert any(
        line.startswith('run: python3 make.py images --version "$(cat VERSION)" --commit ')
        for line in steps["make.py images"]
    )
    assert 'run: python3 make.py smoke --version "$(cat VERSION)"' in steps["make.py smoke"]


@pytest.mark.parametrize("workflow", ["ci.yml", "release.yml"])
def test_workflow_names_its_run_and_removes_what_it_left(workflow: str) -> None:
    text = (WORKFLOWS / workflow).read_text(encoding="utf-8")
    for var in (container.CI_RUN_VAR, container.CGROUP_PARENT_VAR):
        assert any(line.strip().startswith(f"{var}: ") for line in text.splitlines()), var
    cleanup = _steps(workflow)[CLEANUP]
    assert "if: always()" in cleanup
    for listing, removal in (
        ("docker ps --all --quiet", "docker rm --force"),
        ("docker network ls --quiet", "docker network rm"),
        ("docker volume ls --quiet", "docker volume rm"),
    ):
        assert f"{listing} {LABEL} | xargs --no-run-if-empty {removal}" in cleanup, listing


@pytest.mark.parametrize("workflow", ["ci.yml", "release.yml"])
def test_workflow_untags_the_version_only_when_it_built_it(workflow: str) -> None:
    # A version tag this run did not build may be one the live install on the
    # daemon pulled, so the untag waits on the images step having started.
    steps = _steps(workflow)
    names = list(steps)
    assert names.index(CLEANUP) < names.index(UNTAG)
    untag = steps[UNTAG]
    assert IMAGES_RAN in untag
    for spec in images.IMAGES:
        assert f'untag "{images.build_tag(spec, VERSION_VAR)}"' in untag, spec.name
