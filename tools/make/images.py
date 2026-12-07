"""make.py images: build every image this repo ships into the local daemon.

Each image is built as <repository>:<version> alone (build_tag) and stamped
with the version, the commit and that commit's own time, so two builds of one
commit label alike. latest is never built here, nor tagged on any daemon. It
belongs to the publish set (image_tags): the release workflow pushes the
version once `make.py smoke` has passed on it, then points the registry's
latest at that. The release shares a daemon with a live install that may
follow latest, which so changes only when it pulls. Nothing is pushed from
here.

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


# Each scanner image is outrider-<scanner>, built from deploy/scanners/<scanner>.
IMAGES: tuple[ImageSpec, ...] = (
    ImageSpec("outrider", "deploy/outrider/Dockerfile", "ghcr.io/0xntpower/outrider"),
    ImageSpec("outrider-egress", "deploy/egress/Dockerfile", "ghcr.io/0xntpower/outrider-egress"),
    ImageSpec("outrider-tor", "deploy/tor/Dockerfile", "ghcr.io/0xntpower/outrider-tor"),
    ImageSpec(
        "outrider-nuclei",
        "deploy/scanners/nuclei/Dockerfile",
        "ghcr.io/0xntpower/outrider-nuclei",
    ),
    ImageSpec(
        "outrider-testssl",
        "deploy/scanners/testssl/Dockerfile",
        "ghcr.io/0xntpower/outrider-testssl",
    ),
    ImageSpec(
        "outrider-zap",
        "deploy/scanners/zap/Dockerfile",
        "ghcr.io/0xntpower/outrider-zap",
    ),
    ImageSpec(
        "outrider-feroxbuster",
        "deploy/scanners/feroxbuster/Dockerfile",
        "ghcr.io/0xntpower/outrider-feroxbuster",
    ),
)

# amd64 only for now. The base images are pinned by index digest, so arm64
# later is one more platform here.
PLATFORM = "linux/amd64"

_GIT_TIMEOUT_S = 60.0
# A cold build runs npm ci and compiles the server. A build still running
# after an hour is hung, not slow.
_BUILD_TIMEOUT_S = 3600.0


def build_tag(spec: ImageSpec, version: str) -> str:
    """The one tag `make.py images` gives a build of spec at version."""
    return f"{spec.repository}:{version}"


def image_tags(spec: ImageSpec, version: str) -> list[str]:
    """The publish set of spec at version: the version and latest. Only the
    release publishes these: it pushes build_tag once smoke has passed on it,
    then points latest at it in the registry."""
    return [build_tag(spec, version), f"{spec.repository}:latest"]


def build_argv(root: Path, spec: ImageSpec, stamp: Stamp, *, cgroup: str) -> list[str]:
    """The `docker build` command line for spec, with the repo at root as its
    context, tagged build_tag alone. cgroup, when not empty, is the parent
    cgroup the build's RUN steps go under, as every container make.py starts
    does."""
    return [
        "docker",
        "build",
        "-f",
        str(root / spec.dockerfile),
        "--platform",
        PLATFORM,
        # No attestations: Docker Desktop's builder adds them and a plain
        # engine does not, so the pushed image is one amd64 manifest whichever
        # builder made it.
        "--provenance=false",
        "--sbom=false",
        *([f"--cgroup-parent={cgroup}"] if cgroup else []),
        "--build-arg",
        f"OUTRIDER_VERSION={stamp.version}",
        "--build-arg",
        f"OUTRIDER_COMMIT={stamp.commit}",
        "--build-arg",
        f"OUTRIDER_BUILD_TIME={stamp.build_time}",
        "-t",
        build_tag(spec, stamp.version),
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
    daemon, tagged version alone and stamped as commit. commit names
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
        output.detail(f"built {build_tag(spec, stamp.version)}")
    return True
