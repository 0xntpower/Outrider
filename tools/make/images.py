"""make.py images: build every image this repo ships into the local daemon.

Each image is tagged <repository>:<version> and <repository>:latest and
stamped with the version, the commit and that commit's own time, so two builds
of one commit label alike. Nothing is pushed: the release workflow pushes the
tags once `make.py smoke` has passed on them.

Imported on the host through cli.py, so it stays on the standard library and
Python 3.11.
"""

from __future__ import annotations

import os
import subprocess
from dataclasses import dataclass
from typing import TYPE_CHECKING

from . import container, output, runner

if TYPE_CHECKING:
    from pathlib import Path


@dataclass(frozen=True, slots=True)
class ImageSpec:
    """One image this repo builds. dockerfile is relative to the repo root,
    which is every build's context."""

    name: str
    dockerfile: str
    repository: str


@dataclass(frozen=True, slots=True)
class Stamp:
    """What a build stamps into the binary and the image's labels. commit is a
    full SHA and build_time the commit's committer time as RFC 3339."""

    version: str
    commit: str
    build_time: str


# Scanner images join as outrider-<scanner> when the first scanner lands.
IMAGES: tuple[ImageSpec, ...] = (
    ImageSpec("outrider", "deploy/outrider/Dockerfile", "ghcr.io/0xntpower/outrider"),
)

# amd64 only for now. The base images are pinned by index digest, so arm64
# later is one more platform here.
PLATFORM = "linux/amd64"

_GIT_TIMEOUT_S = 60.0
# A cold build runs npm ci and compiles the server. A build still running
# after an hour is hung, not slow.
_BUILD_TIMEOUT_S = 3600.0


def image_tags(spec: ImageSpec, version: str) -> list[str]:
    """The two tags a build of spec at version gets: the version and latest."""
    return [f"{spec.repository}:{version}", f"{spec.repository}:latest"]


def build_argv(root: Path, spec: ImageSpec, stamp: Stamp, *, cgroup: str) -> list[str]:
    """The `docker build` command line for spec, with the repo at root as its
    context. cgroup, when not empty, is the parent cgroup the build's RUN steps
    go under, as every container make.py starts does."""
    return [
        "docker",
        "build",
        "-f",
        str(root / spec.dockerfile),
        "--platform",
        PLATFORM,
        *([f"--cgroup-parent={cgroup}"] if cgroup else []),
        "--build-arg",
        f"OUTRIDER_VERSION={stamp.version}",
        "--build-arg",
        f"OUTRIDER_COMMIT={stamp.commit}",
        "--build-arg",
        f"OUTRIDER_BUILD_TIME={stamp.build_time}",
        *(arg for tag in image_tags(spec, stamp.version) for arg in ("-t", tag)),
        str(root),
    ]


def resolve_stamp(root: Path, version: str, commit: str) -> Stamp | None:
    """The stamp for version at commit, any revision git can name. None, having
    said why, when git cannot resolve it: a build time is never guessed."""
    found = runner.run(
        ["git", "log", "-1", "--format=%H%n%cI", "--end-of-options", commit, "--"],
        cwd=root,
        timeout_s=_GIT_TIMEOUT_S,
    )
    sha, _, build_time = found.stdout.strip().partition("\n")
    if not found.ok or not sha or not build_time:
        output.error(f"cannot resolve commit {commit}", found.combined)
        return None
    return Stamp(version=version, commit=sha, build_time=build_time)


def build_images(root: Path, version: str, commit: str) -> bool:
    """Build every image in IMAGES from the working tree into the local
    daemon, tagged version and latest and stamped as commit. commit names
    what the tree is, it checks nothing out. docker's progress streams
    through as it builds. Reports whether every build passed, and stops at
    the first that fails."""
    stamp = resolve_stamp(root, version, commit)
    if stamp is None:
        return False
    output.detail(f"version {stamp.version}, commit {stamp.commit}, built {stamp.build_time}")
    cgroup = os.environ.get(container.CGROUP_PARENT_VAR, "").strip()
    for spec in IMAGES:
        try:
            built = subprocess.run(
                build_argv(root, spec, stamp, cgroup=cgroup),
                cwd=root,
                timeout=_BUILD_TIMEOUT_S,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            output.error(f"cannot build {spec.name}", str(exc))
            return False
        if built.returncode != 0:
            output.error(f"building {spec.name} failed, docker's output is above")
            return False
        output.detail(f"built {', '.join(image_tags(spec, stamp.version))}")
    return True
