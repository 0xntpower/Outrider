import os
import re
import runpy
import signal
import sys
import time
from collections.abc import Iterator
from pathlib import Path, PurePosixPath, PureWindowsPath

import pytest

from tools.make import cli, container

REPO = Path(__file__).resolve().parents[3]
# make.py's exit status after Ctrl-C, 128 and SIGINT's number, as a shell's.
CANCELLED = 130
# How long a signal may take to stop make.py, against the 5 s the command
# would otherwise sleep.
STOPPED_WITHIN_S = 2.0

LINUX_USER = container.HostUser(uid=1000, gid=1000, socket_gid=998)


def test_docker_run_args_mounts_windows_repo_path() -> None:
    args = container.docker_run_args(PureWindowsPath("C:/Users/x/Outrider"), ["check", "all"], {})
    assert "C:/Users/x/Outrider:/workspace" in " ".join(args).replace("\\", "/")
    assert args[-3:] == ["make.py", "check", "all"]


def test_docker_run_args_give_the_teardown_time_to_finish() -> None:
    # docker stop's grace, 4 to 5 s on Docker Desktop 29.7.2, killed make.py
    # in the middle of taking four contract stacks down, which took 7 to 8 s.
    args = container.docker_run_args(Path("/w"), ["scanners", "test", "all"], {})
    assert "--stop-timeout=120" in args
    assert args.index("--stop-timeout=120") < args.index(container.BUILD_IMAGE)


def test_docker_run_args_carries_cgroup_parent_and_ci_label() -> None:
    env = {"OUTRIDER_BUILD_CGROUP_PARENT": "/ci", "OUTRIDER_CI_RUN": "42-1"}
    args = container.docker_run_args(Path("/w"), ["list"], env)
    assert "--cgroup-parent=/ci" in args
    assert "--label=outrider-ci-run=42-1" in args


def test_docker_run_args_passes_ci_and_the_run_into_the_container() -> None:
    env = {"CI": "true", "OUTRIDER_CI_RUN": "42-1", "OUTRIDER_BUILD_CGROUP_PARENT": "/ci"}
    args = container.docker_run_args(Path("/w"), ["list"], env)
    assert "CI=true" in args
    assert "OUTRIDER_CI_RUN=42-1" in args
    assert "OUTRIDER_BUILD_CGROUP_PARENT=/ci" in args


def test_docker_run_args_without_a_user_runs_as_root_on_shared_volumes() -> None:
    args = container.docker_run_args(Path("/w"), ["list"], {})
    assert not [a for a in args if a.startswith(("--user", "--group-add"))]
    assert "outrider-go-mod:/cache/go-mod" in args
    assert args[args.index("-w") + 1] == "/workspace"


def test_docker_run_args_linux_user_gets_its_own_volumes() -> None:
    args = container.docker_run_args(Path("/w"), ["list"], {}, user=LINUX_USER)
    assert "--user=1000:1000" in args
    assert "outrider-go-mod-1000:/cache/go-mod" in args
    assert "outrider-npm-1000:/cache/npm" in args
    node_modules = container.node_modules_volume(LINUX_USER, Path("/w"))
    assert f"{node_modules}:/workspace/src/web/node_modules" in args


def _socket_and_group(args: list[str]) -> tuple[bool, bool]:
    return "/var/run/docker.sock:/var/run/docker.sock" in args, "--group-add=998" in args


@pytest.mark.parametrize(("command", "docker"), [("check", False), ("images", True)])
def test_exec_in_container_hands_the_socket_only_to_a_docker_command(
    monkeypatch: pytest.MonkeyPatch, command: str, docker: bool
) -> None:
    # The gate runs third-party npm code. The socket is root on the host to
    # whoever holds it, so a command that does not need the daemon never gets it.
    ran: list[list[str]] = []

    def ready(*_args: object) -> bool:
        return True

    def no_git_mounts(_root: Path) -> list[str]:
        return []

    def run_to_exit(args: list[str]) -> int:
        ran.append(args)
        return 0

    monkeypatch.setattr(container, "ensure_build_image", ready)
    monkeypatch.setattr(container, "host_user", lambda: LINUX_USER)
    monkeypatch.setattr(container, "_open_workspace_volumes", ready)
    monkeypatch.setattr(container, "_git_args", no_git_mounts)
    monkeypatch.setattr(container, "_run_to_exit", run_to_exit)
    monkeypatch.setattr("sys.argv", ["make.py", command])
    assert container.exec_in_container(Path("/w"), docker=docker) == 0
    assert _socket_and_group(ran[0]) == (docker, docker)
    assert "--user=1000:1000" in ran[0]


def test_only_the_daemon_commands_get_the_socket() -> None:
    assert frozenset({"images", "smoke", "scanners", "pin-images"}) == cli.DOCKER_COMMANDS


def test_daemon_args_mount_the_socket_and_add_its_group() -> None:
    assert container.daemon_args(LINUX_USER) == [
        "-v",
        "/var/run/docker.sock:/var/run/docker.sock",
        "--group-add=998",
    ]


def test_daemon_args_need_no_group_as_root_or_without_a_socket() -> None:
    socket_only = ["-v", "/var/run/docker.sock:/var/run/docker.sock"]
    assert container.daemon_args(None) == socket_only
    assert container.daemon_args(container.HostUser(uid=0, gid=0, socket_gid=998)) == socket_only
    no_socket = container.HostUser(uid=1000, gid=1000, socket_gid=None)
    assert container.daemon_args(no_socket) == socket_only


def test_node_modules_volume_is_per_checkout_and_stable() -> None:
    main = PureWindowsPath("C:/Users/x/Outrider")
    worktree = PureWindowsPath("C:/Users/x/Outrider/.claude/worktrees/feature")
    first = container.node_modules_volume(None, main)
    assert first == container.node_modules_volume(None, main)
    assert first != container.node_modules_volume(None, worktree)
    assert re.fullmatch(r"outrider-web-node-modules-[0-9a-f]{12}", first)
    as_user = container.node_modules_volume(LINUX_USER, PurePosixPath("/home/x/Outrider"))
    assert re.fullmatch(r"outrider-web-node-modules-1000-[0-9a-f]{12}", as_user)


def test_is_node_modules_volume_matches_only_this_users_trees() -> None:
    root = PurePosixPath("/home/x/Outrider")
    assert container.is_node_modules_volume(container.node_modules_volume(None, root), None)
    mine = container.node_modules_volume(LINUX_USER, root)
    assert container.is_node_modules_volume(mine, LINUX_USER)
    # The one shared volume runs mounted before there was one per checkout.
    assert container.is_node_modules_volume("outrider-web-node-modules-1000", LINUX_USER)
    assert not container.is_node_modules_volume(mine, None)
    other = container.HostUser(uid=1001, gid=1001, socket_gid=None)
    assert not container.is_node_modules_volume(mine, other)
    assert not container.is_node_modules_volume("outrider-npm-1000", LINUX_USER)
    assert not container.is_node_modules_volume("outrider-web-node-modules-1000-xyz", LINUX_USER)


def test_user_args_root_needs_no_user() -> None:
    assert container.user_args(None) == []
    assert container.user_args(container.HostUser(uid=0, gid=0, socket_gid=998)) == []


def test_user_args_run_as_the_uid_and_never_add_the_socket_group() -> None:
    assert container.user_args(LINUX_USER) == ["--user=1000:1000"]


def test_volume_name_is_per_uid_except_for_root() -> None:
    assert container.volume_name("outrider-go-mod", None) == "outrider-go-mod"
    root = container.HostUser(uid=0, gid=0, socket_gid=None)
    assert container.volume_name("outrider-go-mod", root) == "outrider-go-mod"
    assert container.volume_name("outrider-go-mod", LINUX_USER) == "outrider-go-mod-1000"


def test_git_mount_args_point_git_at_a_linked_worktree() -> None:
    common = PurePosixPath("/r/.git")
    args = container.git_mount_args(common, common / "worktrees" / "wt")
    assert "GIT_DIR=/gitcommon/worktrees/wt" in args
    assert "GIT_WORK_TREE=/workspace" in args


def test_git_mount_args_main_checkout_needs_none() -> None:
    common = PurePosixPath("/r/.git")
    assert container.git_mount_args(common, common) == []


def test_build_inputs_hash_follows_dockerfile_and_manifest(tmp_path: Path) -> None:
    dockerfile = tmp_path / "deploy/build/Dockerfile"
    manifest = tmp_path / "tools/make/tool-versions.env"
    dockerfile.parent.mkdir(parents=True)
    manifest.parent.mkdir(parents=True)
    dockerfile.write_text("FROM a\n", encoding="utf-8")
    manifest.write_text("GO_VERSION=1\n", encoding="utf-8")
    hashes = [container.build_inputs_hash(tmp_path)]
    manifest.write_text("GO_VERSION=2\n", encoding="utf-8")
    hashes.append(container.build_inputs_hash(tmp_path))
    dockerfile.write_text("FROM b\n", encoding="utf-8")
    hashes.append(container.build_inputs_hash(tmp_path))
    assert len(set(hashes)) == len(hashes)


def test_build_image_argv_runs_under_the_cgroup_when_set() -> None:
    argv = container.build_image_argv(Path("/w"), "abc", cgroup="/ci")
    assert argv[:2] == ["docker", "build"]
    assert "--cgroup-parent=/ci" in argv
    assert f"{container.BUILD_INPUTS_LABEL}=abc" in argv
    assert argv[argv.index("-t") + 1] == container.BUILD_IMAGE


def test_build_image_argv_without_a_cgroup_names_none() -> None:
    argv = container.build_image_argv(Path("/w"), "abc", cgroup="")
    assert not any(arg.startswith("--cgroup-parent") for arg in argv)


def test_should_use_container_false_inside(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("OUTRIDER_IN_CONTAINER", "1")
    assert container.should_use_container() is False


def test_should_use_container_true_on_the_host(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("OUTRIDER_IN_CONTAINER", raising=False)
    assert container.should_use_container() is True


@pytest.fixture
def restore_signals() -> Iterator[None]:
    """Give the test's process back the handlers it had, since make.py's
    stay set once it ran."""
    kept = {signum: signal.getsignal(signum) for signum in (signal.SIGTERM, signal.SIGHUP)}
    yield
    for signum, handler in kept.items():
        signal.signal(signum, handler)


@pytest.mark.usefixtures("restore_signals")
@pytest.mark.parametrize("signum", [signal.SIGTERM, signal.SIGHUP])
def test_make_py_in_the_container_stops_on_sigterm_and_sighup_as_on_ctrl_c(
    monkeypatch: pytest.MonkeyPatch, signum: signal.Signals
) -> None:
    # docker stop sends the build container SIGTERM, which tini hands to
    # make.py, and a terminal that closes sends SIGHUP. Their default ends
    # make.py at once, before any test stack comes down. Inside the container
    # make.py takes each as Ctrl-C: the command in hand unwinds through its
    # finally blocks, a stack's teardown among them, and make.py says it was
    # cancelled.
    monkeypatch.setenv(container.IN_CONTAINER_VAR, "1")
    monkeypatch.setattr(sys, "argv", ["make.py", "list"])
    monkeypatch.setattr(sys, "path", list(sys.path))
    unwound: list[str] = []

    def command(_root: Path) -> int:
        handler = signal.getsignal(signum)
        assert handler is signal.default_int_handler, f"make.py leaves {signum.name} at {handler}"
        try:
            os.kill(os.getpid(), signum)
            time.sleep(5)
        finally:
            unwound.append("teardown")
        return 0

    monkeypatch.setattr(cli, "main", command)
    started = time.monotonic()
    with pytest.raises(SystemExit) as exited:
        runpy.run_path(str(REPO / "make.py"), run_name="__main__")
    assert exited.value.code == CANCELLED
    assert unwound == ["teardown"]
    assert time.monotonic() - started < STOPPED_WITHIN_S


def test_make_py_on_the_host_leaves_the_signals_alone(monkeypatch: pytest.MonkeyPatch) -> None:
    # On the host make.py only waits for docker run, which hands each signal
    # to the container, and Windows has no SIGHUP.
    monkeypatch.delenv(container.IN_CONTAINER_VAR, raising=False)
    monkeypatch.setattr(sys, "argv", ["make.py", "clean"])
    monkeypatch.setattr(sys, "path", list(sys.path))
    before = signal.getsignal(signal.SIGTERM)

    def command(_root: Path) -> int:
        return 0

    monkeypatch.setattr(cli, "main", command)
    with pytest.raises(SystemExit) as exited:
        runpy.run_path(str(REPO / "make.py"), run_name="__main__")
    assert exited.value.code == 0
    assert signal.getsignal(signal.SIGTERM) is before
