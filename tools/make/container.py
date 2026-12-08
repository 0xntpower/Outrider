"""Build container support: every make.py command re-executes in the pinned
outrider-build:local image, on every OS.

The image is the only build environment: the same toolchain and gate steps run
on a workstation and in CI. Host prerequisites are Docker and Python 3.11 or
later, which runs this module and nothing else. The repo is bind-mounted at
/workspace, and the Go, golangci-lint and npm caches and src/web/node_modules
live in named volumes.

The host's Docker socket is mounted only for a command that needs the daemon
(images, smoke, pin-images, flagged in cli.py's registry). The socket is root
on the host to whoever holds it, and the gate runs third-party npm code, so
every other command runs without it.

Everything here runs on the host's Python, so it stays on the standard library
and Python 3.11.
"""

from __future__ import annotations

import hashlib
import os
import signal
import subprocess
import sys
from dataclasses import dataclass
from typing import TYPE_CHECKING

from . import output

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence
    from pathlib import Path, PurePath

BUILD_IMAGE = "outrider-build:local"
# The image carries a hash of its build inputs as this label. A different hash
# means the Dockerfile or the manifest changed since it was built, and a stale
# toolchain would otherwise keep running unnoticed.
BUILD_INPUTS_LABEL = "outrider.build-inputs"
DOCKERFILE = "deploy/build/Dockerfile"
TOOL_VERSIONS = "tools/make/tool-versions.env"

# Set by the image (and again by docker_run_args): a make.py that sees it runs
# the command itself instead of starting another container.
IN_CONTAINER_VAR = "OUTRIDER_IN_CONTAINER"

# The cgroup a host wants every container make.py starts placed under. Beast's
# CI runners name one so that all their jobs share one memory cap. The gate's
# containers are siblings started over the Docker socket, so without this they
# would sit outside the cap that exists to bound them. Unset everywhere else.
CGROUP_PARENT_VAR = "OUTRIDER_BUILD_CGROUP_PARENT"

# CI names its run here so every container the run starts carries a label the
# job's last step removes them by. A cancelled job ends the runner's process,
# never the containers make.py started over the Docker socket. Unset outside CI.
CI_RUN_VAR = "OUTRIDER_CI_RUN"
CI_RUN_LABEL = "outrider-ci-run"

WORKSPACE = "/workspace"
DOCKER_SOCKET = "/var/run/docker.sock"
GIT_COMMON_MOUNT = "/gitcommon"

# The cache volumes every run mounts, as (base name, container path), shared
# by every checkout of one user. The paths are the image's GOMODCACHE, GOCACHE,
# GOLANGCI_LINT_CACHE and npm_config_cache (deploy/build/Dockerfile), and must
# stay equal to them. One list, read by exec_in_container and by `make.py
# clean`. Each volume is named per uid by volume_name.
CACHE_VOLUMES: tuple[tuple[str, str], ...] = (
    ("outrider-go-mod", "/cache/go-mod"),
    ("outrider-go-build", "/cache/go-build"),
    # golangci-lint skips packages whose content it has seen. Without the
    # volume every lint run is a cold one.
    ("outrider-golangci-lint", "/cache/golangci-lint"),
    ("outrider-npm", "/cache/npm"),
)

# src/web/node_modules lives in a volume too, never in a host install: npm
# resolves platform-specific packages (biome's native binary among them), so a
# tree installed on Windows breaks the Linux gate, and the volume takes npm ci
# off the slow bind mount. Unlike the caches it is one volume per checkout,
# named by node_modules_volume: npm ci empties the tree before it installs, so
# a shared one would vanish under another worktree's running gate.
NODE_MODULES_VOLUME = "outrider-web-node-modules"
NODE_MODULES_PATH = f"{WORKSPACE}/src/web/node_modules"
_CHECKOUT_ID_HEX = 12

# The proxy variables the fetching steps read, in both cases because the tools
# disagree on which they honour. The container inherits no environment, so on a
# host whose only route out is a proxy every fetch would fail while the host is
# plainly online.
_PROXY_VARS = ("HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "no_proxy")

# Forwarded into the container as the host has them: CI for tools that behave
# differently in CI, and the run and cgroup so the gate's own containers (smoke
# stacks, image builds) carry them too.
_FORWARDED_VARS = ("CI", CI_RUN_VAR, CGROUP_PARENT_VAR, *_PROXY_VARS)

_PROBE_TIMEOUT_S = 60.0
# How long docker stop lets the build container end before it kills it. On a
# stop make.py takes every test stack down (stop_on_signals), which took 7 to
# 8 s for the four contract stacks of `scanners test all` stopped mid-job,
# where docker stop's own grace, 4 to 5 s on Docker Desktop 29.7.2 and 10 s
# by Docker's documentation, killed make.py halfway and left their networks
# and volumes. 120 s is what teststack gives one stack's `down` before it
# calls it failed. A run that ends sooner frees docker stop sooner.
_STOP_TIMEOUT_S = 120
# A cold build fetches every toolchain and compiles the Go tools. An hour is far
# past that, and a build still running then is hung, not slow.
_BUILD_TIMEOUT_S = 3600.0


@dataclass(frozen=True, slots=True)
class HostUser:
    """The Linux host identity a build container runs as.

    socket_gid is the group owning the host's Docker socket, None when the
    socket is not there.
    """

    uid: int
    gid: int
    socket_gid: int | None


def should_use_container() -> bool:
    """Report whether to re-execute in the build container: everywhere except
    inside it. There is no native path to fall back to."""
    return os.environ.get(IN_CONTAINER_VAR) != "1"


def stop_on_signals() -> None:
    """Make SIGTERM and SIGHUP stop make.py as Ctrl-C's SIGINT does, as a
    KeyboardInterrupt in the main thread, which unwinds through every test
    stack's teardown before make.py exits. Their default ends the process at
    once and leaves the stacks running. `docker stop` sends the build
    container SIGTERM, which tini hands to make.py, and docker run without a
    terminal hands on the SIGHUP it gets when the terminal it runs from
    closes. Call it inside the container, from the main thread, as
    signal.signal requires: Windows, where make.py also runs, has no SIGHUP.
    """
    for signum in (signal.SIGTERM, signal.SIGHUP):
        signal.signal(signum, signal.default_int_handler)


def host_user() -> HostUser | None:
    """The identity a build container runs as on this host, None to leave it root.

    Only a Linux host needs one. There the bind mount keeps host ownership, so
    a run as root would leave root-owned files in the checkout. Docker Desktop
    (Windows, macOS) maps ownership itself and runs as root.
    """
    if sys.platform != "linux":
        return None
    try:
        socket_gid: int | None = os.stat(DOCKER_SOCKET).st_gid
    except OSError:
        # No socket at the default path: the run gets no group for it, and a
        # command that needs the daemon fails on docker's own error.
        socket_gid = None
    return HostUser(uid=os.getuid(), gid=os.getgid(), socket_gid=socket_gid)


def user_args(user: HostUser | None) -> list[str]:
    """`docker run` options that run as user, none for root or no user."""
    if user is None or user.uid == 0:
        return []
    return [f"--user={user.uid}:{user.gid}"]


def daemon_args(user: HostUser | None) -> list[str]:
    """`docker run` options that hand a command run as user the host's daemon:
    the socket, and for a uid other than root the socket's group, or every
    docker call it makes is refused the socket."""
    args = ["-v", f"{DOCKER_SOCKET}:{DOCKER_SOCKET}"]
    if user is not None and user.uid != 0 and user.socket_gid is not None:
        args.append(f"--group-add={user.socket_gid}")
    return args


def volume_name(base: str, user: HostUser | None) -> str:
    """The cache volume a run as user mounts: base for root, base-<uid> otherwise.

    Go creates its build cache directories 0755 and its module cache read-only,
    so a volume one uid filled is unusable by another. Root (Docker Desktop, a
    CI runner) keeps the bare name.
    """
    if user is None or user.uid == 0:
        return base
    return f"{base}-{user.uid}"


def node_modules_volume(user: HostUser | None, repo_root: PurePath) -> str:
    """The node_modules volume of the checkout at repo_root, run as user:
    volume_name's name with the first hex digits of a sha256 of repo_root as
    the host spells it. A linked worktree has its own root, so its own volume.
    """
    checkout = hashlib.sha256(str(repo_root).encode()).hexdigest()[:_CHECKOUT_ID_HEX]
    return f"{volume_name(NODE_MODULES_VOLUME, user)}-{checkout}"


def is_node_modules_volume(name: str, user: HostUser | None) -> bool:
    """Whether name is a node_modules volume of user's, for any checkout, or
    the single shared one runs mounted before there was one per checkout."""
    shared = volume_name(NODE_MODULES_VOLUME, user)
    if name == shared:
        return True
    checkout = name.removeprefix(f"{shared}-")
    return (
        checkout != name
        and len(checkout) == _CHECKOUT_ID_HEX
        and all(c in "0123456789abcdef" for c in checkout)
    )


def volume_args(user: HostUser | None, repo_root: PurePath) -> list[str]:
    """The -v pairs for every cache volume, named for user, and for the
    node_modules volume of the checkout at repo_root."""
    mounts = [(volume_name(base, user), path) for base, path in CACHE_VOLUMES]
    mounts.append((node_modules_volume(user, repo_root), NODE_MODULES_PATH))
    return [arg for name, path in mounts for arg in ("-v", f"{name}:{path}")]


def git_mount_args(common: PurePath, private: PurePath) -> list[str]:
    """`docker run` options that make git work in the container from a linked worktree.

    common and private are git's --git-common-dir and --git-dir as host
    paths. In a main checkout they are the same directory, inside the repo
    mount, and nothing is needed. In a linked worktree `.git` is a file naming
    the private directory by an absolute host path that does not exist in the
    container. So the shared directory is mounted at a fixed path and git is
    pointed at the private one under it, read-write because `git diff`
    refreshes the index. Its config goes on top read-only: GIT_DIR outranks
    `git -C`, so a test that runs `git config` in a scratch repo without
    unsetting it would otherwise write the real repository's config.
    """
    if common == private:
        return []
    try:
        relative = private.relative_to(common)
    except ValueError:
        # Not nested, a layout git does not make. No mount, and git inside the
        # container reports its own error rather than reading the wrong place.
        return []
    return [
        "-v",
        f"{common}:{GIT_COMMON_MOUNT}",
        "-v",
        f"{common / 'config'}:{GIT_COMMON_MOUNT}/config:ro",
        "-e",
        f"GIT_DIR={GIT_COMMON_MOUNT}/{relative.as_posix()}",
        "-e",
        f"GIT_WORK_TREE={WORKSPACE}",
    ]


def docker_run_args(
    repo_root: PurePath,
    argv: Sequence[str],
    env: Mapping[str, str],
    *,
    user: HostUser | None = None,
    options: Sequence[str] = (),
) -> list[str]:
    """The `docker run` command line that runs `make.py <argv>` in the build container.

    Pure: everything it reads comes in as an argument. env is the host
    environment the CI and proxy variables are taken from. user is host_user()'s
    answer. options are further `docker run` options, placed before the mounts.
    No socket is mounted unless options carry daemon_args.

    The repo path goes in as the host spells it. The command reaches docker
    through subprocess with no shell, so Git Bash's MSYS path conversion never
    sees it, and Docker Desktop takes a Windows drive path as a mount source.
    """
    cgroup_parent = env.get(CGROUP_PARENT_VAR, "").strip()
    ci_run = env.get(CI_RUN_VAR, "").strip()
    return [
        "docker",
        "run",
        "--rm",
        # tini as PID 1 hands SIGTERM on to make.py, which as PID 1 itself would
        # ignore it, and reaps what the gate's tools leave behind.
        "--init",
        f"--stop-timeout={_STOP_TIMEOUT_S}",
        *user_args(user),
        *([f"--cgroup-parent={cgroup_parent}"] if cgroup_parent else []),
        *([f"--label={CI_RUN_LABEL}={ci_run}"] if ci_run else []),
        *options,
        "-v",
        f"{repo_root}:{WORKSPACE}",
        *volume_args(user, repo_root),
        "-e",
        f"{IN_CONTAINER_VAR}=1",
        # No .pyc files on the bind mount: a killed run leaves truncated ones
        # that break every later import, on the host as well.
        "-e",
        "PYTHONDONTWRITEBYTECODE=1",
        # VCS stamping would run git on every Go build, which is slow on a
        # Windows bind mount. Release builds stamp their version by ldflags.
        "-e",
        "GOFLAGS=-buildvcs=false",
        *_forwarded_env_args(env),
        "-w",
        WORKSPACE,
        BUILD_IMAGE,
        "python3",
        "make.py",
        *argv,
    ]


def _forwarded_env_args(env: Mapping[str, str]) -> list[str]:
    """`-e NAME=value` for each forwarded variable the host has set, and only those."""
    out: list[str] = []
    for name in _FORWARDED_VARS:
        value = env.get(name, "").strip()
        if value:
            out += ["-e", f"{name}={value}"]
    return out


def build_inputs_hash(repo_root: Path) -> str:
    """sha256 over the Dockerfile and the manifest, each framed by its length so
    bytes can never move from one to the other unnoticed.

    Raises:
        OSError: an input cannot be read. No hash is guessed for it.
    """
    digest = hashlib.sha256()
    for relpath in (DOCKERFILE, TOOL_VERSIONS):
        data = (repo_root / relpath).read_bytes()
        digest.update(len(data).to_bytes(8, "big"))
        digest.update(data)
    return digest.hexdigest()


def build_image_argv(repo_root: PurePath, inputs_hash: str, *, cgroup: str) -> list[str]:
    """The `docker build` command line for outrider-build:local, labelled with
    inputs_hash. cgroup, when not empty, is the parent cgroup the build's RUN
    steps go under, as every container make.py starts does."""
    return [
        "docker",
        "build",
        "-f",
        str(repo_root / DOCKERFILE),
        *([f"--cgroup-parent={cgroup}"] if cgroup else []),
        "--label",
        f"{BUILD_INPUTS_LABEL}={inputs_hash}",
        "-t",
        BUILD_IMAGE,
        str(repo_root),
    ]


def ensure_build_image(repo_root: Path) -> bool:
    """Build outrider-build:local unless the image there was built from these inputs.

    Build progress goes to stderr, since stdout is the command's own output
    and may be parsed. Returns False, having said why, when the image is not
    usable.
    """
    try:
        want = build_inputs_hash(repo_root)
    except OSError as exc:
        output.error(f"cannot read the build image's inputs: {exc}")
        return False
    label_format = '{{index .Config.Labels "' + BUILD_INPUTS_LABEL + '"}}'
    try:
        found = subprocess.run(
            ["docker", "image", "inspect", "--format", label_format, BUILD_IMAGE],
            capture_output=True,
            text=True,
            timeout=_PROBE_TIMEOUT_S,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        output.error(f"cannot run docker, which make.py needs on the host: {exc}")
        return False
    if found.returncode == 0 and found.stdout.strip() == want:
        return True

    reason = "built from other inputs" if found.returncode == 0 else "not found"
    print(f"Building {BUILD_IMAGE} ({reason})...", file=sys.stderr, flush=True)
    cgroup = os.environ.get(CGROUP_PARENT_VAR, "").strip()
    try:
        built = subprocess.run(
            build_image_argv(repo_root, want, cgroup=cgroup),
            stdout=sys.stderr,
            timeout=_BUILD_TIMEOUT_S,
            check=False,
        )
    except subprocess.TimeoutExpired:
        output.error(f"building {BUILD_IMAGE} took over {_BUILD_TIMEOUT_S:g}s")
        return False
    if built.returncode != 0:
        output.error(f"building {BUILD_IMAGE} failed, docker's output is above")
        return False
    return True


def _open_workspace_volumes(user: HostUser | None, repo_root: PurePath) -> bool:
    """Make a new node_modules volume writable by a non-root run.

    A fresh named volume takes the mode of the image directory it covers,
    which is how the caches get 1777. The image has nothing under the bind
    mount, so node_modules, the one volume there, starts as root's 0755 and
    npm, running as the host's uid, cannot write it. Root opens it once, when
    it is created.
    """
    if user is None or user.uid == 0:
        return True
    name = node_modules_volume(user, repo_root)
    try:
        if _volume_exists(name):
            return True
        opened = subprocess.run(
            [
                "docker",
                "run",
                "--rm",
                "--user=0",
                "-v",
                f"{name}:/volume",
                BUILD_IMAGE,
                "chmod",
                "1777",
                "/volume",
            ],
            capture_output=True,
            text=True,
            timeout=_PROBE_TIMEOUT_S,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        output.error(f"cannot create volume {name}: {exc}")
        return False
    if opened.returncode != 0:
        output.error(
            f"cannot open volume {name} to uid {user.uid}",
            f"{opened.stderr.strip()}\nremove it with `docker volume rm {name}` and run again",
        )
        return False
    return True


def _volume_exists(name: str) -> bool:
    """Whether docker has a volume called name.

    Raises:
        OSError, subprocess.TimeoutExpired: docker could not be asked.
    """
    return (
        subprocess.run(
            ["docker", "volume", "inspect", name],
            capture_output=True,
            timeout=_PROBE_TIMEOUT_S,
            check=False,
        ).returncode
        == 0
    )


def _git_path(repo_root: Path, flag: str) -> Path | None:
    """One of git's directory pointers as an absolute host path, None when git
    cannot answer (no git on the host, which is no prerequisite, or no repo).
    A main checkout needs no mount, and a worktree then fails on git's own
    error inside the container rather than on a wrong path."""
    try:
        result = subprocess.run(
            ["git", "rev-parse", flag],
            cwd=repo_root,
            capture_output=True,
            text=True,
            timeout=_PROBE_TIMEOUT_S,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    raw = result.stdout.strip()
    if result.returncode != 0 or not raw:
        return None
    # git prints a relative path in a main checkout.
    return (repo_root / raw).resolve()


def _git_args(repo_root: Path) -> list[str]:
    """git_mount_args for this checkout, none when git cannot say where it lives."""
    common = _git_path(repo_root, "--git-common-dir")
    private = _git_path(repo_root, "--git-dir")
    if common is None or private is None:
        return []
    return git_mount_args(common, private)


def _run_to_exit(args: Sequence[str]) -> int:
    """Run the container and return its exit code.

    No timeout here: inside, the gate bounds every step with its own. An
    interrupt reaches docker run too, which hands it to the container, so the
    first one waits for the container to stop rather than leave a cancelled
    gate running unseen. A second one stops waiting.
    """
    with subprocess.Popen(args) as proc:
        try:
            return proc.wait()
        except KeyboardInterrupt:
            return proc.wait()


def exec_in_container(repo_root: Path, *, docker: bool) -> int:
    """Run this make.py invocation (sys.argv) in the build container and return
    its exit code. docker says whether the command needs the host's daemon.

    The single owner of the invocation contract: CI and every workflow call
    make.py and inherit it, never a hand-rolled docker run.
    """
    if not ensure_build_image(repo_root):
        return 1
    user = host_user()
    if not _open_workspace_volumes(user, repo_root):
        return 1
    # -it only when the whole stdio pair is a terminal: docker refuses -t on a
    # piped stdin, and a piped stdout (CI, tee, Git Bash's mintty) must not
    # receive terminal control sequences.
    tty = ["-it"] if sys.stdin.isatty() and sys.stdout.isatty() else []
    daemon = daemon_args(user) if docker else []
    args = docker_run_args(
        repo_root,
        sys.argv[1:],
        os.environ,
        user=user,
        options=[*tty, *daemon, *_git_args(repo_root)],
    )
    sys.stdout.flush()
    sys.stderr.flush()
    return _run_to_exit(args)
