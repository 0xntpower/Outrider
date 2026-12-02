from pathlib import Path

from tools.make import images


def test_image_tags_are_version_and_latest() -> None:
    spec = images.IMAGES[0]
    assert images.image_tags(spec, "0.1.0") == [
        "ghcr.io/0xntpower/outrider:0.1.0",
        "ghcr.io/0xntpower/outrider:latest",
    ]


def test_build_tag_is_the_version_alone() -> None:
    assert images.build_tag(images.IMAGES[0], "0.1.0") == "ghcr.io/0xntpower/outrider:0.1.0"


def test_build_argv_stamps_the_build() -> None:
    stamp = images.Stamp(version="0.1.0", commit="abc123", build_time="2026-12-02T10:00:00+00:00")
    argv = images.build_argv(Path("/workspace"), images.IMAGES[0], stamp, cgroup="")
    assert argv[:2] == ["docker", "build"]
    assert argv[-1] == "/workspace"
    for pair in (
        ["-f", "/workspace/deploy/outrider/Dockerfile"],
        ["--platform", "linux/amd64"],
        ["--build-arg", "OUTRIDER_VERSION=0.1.0"],
        ["--build-arg", "OUTRIDER_COMMIT=abc123"],
        ["--build-arg", "OUTRIDER_BUILD_TIME=2026-12-02T10:00:00+00:00"],
    ):
        assert any(argv[i : i + 2] == pair for i in range(len(argv) - 1)), pair
    assert "--provenance=false" in argv
    assert "--sbom=false" in argv
    assert not any(arg.startswith("--cgroup-parent") for arg in argv)


def test_build_argv_tags_the_version_and_never_latest() -> None:
    # latest moves only when the release publishes, after smoke passed on the
    # version tag. A live install following latest on the same daemon must
    # never be recreated onto a build that has not passed smoke.
    stamp = images.Stamp(version="0.1.0", commit="abc123", build_time="2026-12-02T10:00:00+00:00")
    argv = images.build_argv(Path("/workspace"), images.IMAGES[0], stamp, cgroup="")
    tags = [argv[i + 1] for i, arg in enumerate(argv) if arg == "-t"]
    assert tags == ["ghcr.io/0xntpower/outrider:0.1.0"]
    assert not any(arg.endswith(":latest") for arg in argv)


def test_build_argv_runs_under_the_cgroup_when_set() -> None:
    stamp = images.Stamp(version="0.1.0", commit="abc123", build_time="2026-12-02T10:00:00+00:00")
    argv = images.build_argv(Path("/workspace"), images.IMAGES[0], stamp, cgroup="/ci")
    assert "--cgroup-parent=/ci" in argv
