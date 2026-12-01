from pathlib import Path, PurePosixPath, PureWindowsPath

import pytest

from tools.make import container

LINUX_USER = container.HostUser(uid=1000, gid=1000, socket_gid=998)


def test_docker_run_args_mounts_windows_repo_path() -> None:
    args = container.docker_run_args(PureWindowsPath("C:/Users/x/Outrider"), ["check", "all"], {})
    assert "C:/Users/x/Outrider:/workspace" in " ".join(args).replace("\\", "/")
    assert args[-3:] == ["make.py", "check", "all"]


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
    assert "/var/run/docker.sock:/var/run/docker.sock" in args
    assert args[args.index("-w") + 1] == "/workspace"


def test_docker_run_args_linux_user_gets_its_own_volumes_and_the_socket_group() -> None:
    args = container.docker_run_args(Path("/w"), ["list"], {}, user=LINUX_USER)
    assert "--user=1000:1000" in args
    assert "--group-add=998" in args
    assert "outrider-go-mod-1000:/cache/go-mod" in args
    assert "outrider-web-node-modules-1000:/workspace/src/web/node_modules" in args


def test_user_args_root_needs_no_user() -> None:
    assert container.user_args(None) == []
    assert container.user_args(container.HostUser(uid=0, gid=0, socket_gid=998)) == []


def test_user_args_adds_the_socket_group() -> None:
    assert container.user_args(LINUX_USER) == ["--user=1000:1000", "--group-add=998"]


def test_user_args_without_a_socket_adds_no_group() -> None:
    user = container.HostUser(uid=1000, gid=1000, socket_gid=None)
    assert container.user_args(user) == ["--user=1000:1000"]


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


def test_should_use_container_false_inside(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("OUTRIDER_IN_CONTAINER", "1")
    assert container.should_use_container() is False


def test_should_use_container_true_on_the_host(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("OUTRIDER_IN_CONTAINER", raising=False)
    assert container.should_use_container() is True
