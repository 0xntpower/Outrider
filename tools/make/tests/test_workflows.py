"""The workflows against the code they call.

The release pushes by hand on the runner, since make.py's container cannot see
the runner's registry login, so nothing but these tests ties its push lines to
images.IMAGES. The run's cleanup finds nothing and passes when its label drifts
from the one make.py gives containers, so these tests tie that too.
"""

from pathlib import Path

import pytest

from tools.make import container, images

WORKFLOWS = Path(__file__).resolve().parents[3] / ".github" / "workflows"

# The shell variable release.yml's push step reads VERSION into.
VERSION_VAR = "$version"


def _lines(name: str) -> set[str]:
    """The workflow's lines stripped, so a match is a whole line and never a comment."""
    text = (WORKFLOWS / name).read_text(encoding="utf-8")
    return {line.strip() for line in text.splitlines()}


def test_release_pushes_every_image_in_its_publish_set() -> None:
    lines = _lines("release.yml")
    for spec in images.IMAGES:
        built = images.build_tag(spec, VERSION_VAR)
        for tag in images.image_tags(spec, VERSION_VAR):
            if tag != built:
                assert f'docker tag "{built}" "{tag}"' in lines, tag
            assert f'docker push "{tag}"' in lines, tag


@pytest.mark.parametrize("workflow", ["ci.yml", "release.yml"])
def test_workflow_names_its_run_and_removes_its_containers(workflow: str) -> None:
    lines = _lines(workflow)
    for var in (container.CI_RUN_VAR, container.CGROUP_PARENT_VAR):
        assert any(line.startswith(f"{var}: ") for line in lines), var
    label = f'--filter "label={container.CI_RUN_LABEL}=${container.CI_RUN_VAR}"'
    assert any(label in line and not line.startswith("#") for line in lines), label
