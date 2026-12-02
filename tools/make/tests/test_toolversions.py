from pathlib import Path

import pytest

from tools.make import toolversions

GO_IMAGE = "golang:1.99.1-bookworm@sha256:aaa"
NODE_IMAGE = "node:26.14.0-bookworm-slim@sha256:aaa"
MANIFEST = "tools/make/tool-versions.env"


def write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def test_check_versions_flags_go_mod_drift(tmp_path: Path) -> None:
    write(tmp_path / "tools/make/tool-versions.env", "GO_VERSION=1.99.1\n")
    write(tmp_path / "src/server/go.mod", "module outrider\n\ngo 1.98.0\n\ntoolchain go1.98.0\n")
    problems = toolversions.check_versions(tmp_path)
    assert any("go.mod" in p and "1.99.1" in p for p in problems)


def test_check_versions_flags_dockerfile_from_drift(tmp_path: Path) -> None:
    write(tmp_path / "tools/make/tool-versions.env", "NGINX_IMAGE=nginx:stable-alpine@sha256:aaa\n")
    write(tmp_path / "deploy/x/Dockerfile", "FROM nginx:stable-alpine@sha256:bbb\n")
    assert toolversions.check_versions(tmp_path)


def test_check_versions_clean_tree_has_no_problems(tmp_path: Path) -> None:
    write(tmp_path / "tools/make/tool-versions.env", "GO_VERSION=1.99.1\n")
    write(tmp_path / "src/server/go.mod", "module outrider\n\ngo 1.99.1\n\ntoolchain go1.99.1\n")
    assert toolversions.check_versions(tmp_path) == []


def test_check_versions_go_mod_without_toolchain_line_is_clean(tmp_path: Path) -> None:
    write(tmp_path / "tools/make/tool-versions.env", "GO_VERSION=1.99.1\n")
    write(tmp_path / "src/server/go.mod", "module outrider\n\ngo 1.99.1\n")
    assert toolversions.check_versions(tmp_path) == []


def test_check_versions_flags_arg_image_default_drift(tmp_path: Path) -> None:
    write(tmp_path / "tools/make/tool-versions.env", f"GO_IMAGE={GO_IMAGE}\n")
    write(
        tmp_path / "deploy/x/Dockerfile",
        "ARG GO_IMAGE=golang:1.99.1-bookworm@sha256:bbb\nFROM ${GO_IMAGE}\n",
    )
    problems = toolversions.check_versions(tmp_path)
    assert len(problems) == 1
    assert "deploy/x/Dockerfile:1" in problems[0]
    assert "GO_IMAGE" in problems[0]


def test_check_versions_variable_and_stage_froms_are_not_drift(tmp_path: Path) -> None:
    write(tmp_path / "tools/make/tool-versions.env", f"GO_IMAGE={GO_IMAGE}\n")
    write(
        tmp_path / "deploy/x/Dockerfile",
        f"ARG GO_IMAGE={GO_IMAGE}\n"
        "FROM ${GO_IMAGE} AS build\n"
        "FROM --platform=linux/amd64 build AS again\n"
        "FROM scratch\n",
    )
    assert toolversions.check_versions(tmp_path) == []


def test_check_versions_flags_a_literal_from_the_manifest_does_not_pin(tmp_path: Path) -> None:
    write(tmp_path / "tools/make/tool-versions.env", f"GO_IMAGE={GO_IMAGE}\n")
    write(tmp_path / "deploy/x/Dockerfile", "FROM alpine:3.20\n")
    assert toolversions.check_versions(tmp_path)


def test_check_versions_flags_biome_drift(tmp_path: Path) -> None:
    write(tmp_path / "tools/make/tool-versions.env", "BIOME_VERSION=2.0.0\n")
    write(
        tmp_path / "src/web/package.json",
        '{"devDependencies": {"@biomejs/biome": "^2.0.0"}}\n',
    )
    write(
        tmp_path / "src/web/biome.json",
        '{"$schema": "https://biomejs.dev/schemas/1.9.4/schema.json"}\n',
    )
    problems = toolversions.check_versions(tmp_path)
    assert any("package.json" in p for p in problems)
    assert any("biome.json" in p for p in problems)


def test_check_versions_matching_biome_is_clean(tmp_path: Path) -> None:
    write(tmp_path / "tools/make/tool-versions.env", "BIOME_VERSION=2.0.0\n")
    write(
        tmp_path / "src/web/package.json",
        '{"devDependencies": {"@biomejs/biome": "2.0.0"}}\n',
    )
    write(
        tmp_path / "src/web/biome.json",
        '{"$schema": "https://biomejs.dev/schemas/2.0.0/schema.json"}\n',
    )
    assert toolversions.check_versions(tmp_path) == []


def test_check_versions_skips_a_nested_checkout(tmp_path: Path) -> None:
    write(tmp_path / "tools/make/tool-versions.env", "GO_VERSION=1.99.1\n")
    worktree = tmp_path / ".claude/worktrees/old"
    write(worktree / ".git", "gitdir: /elsewhere\n")
    write(worktree / "src/server/go.mod", "module outrider\n\ngo 1.98.0\n")
    assert toolversions.check_versions(tmp_path) == []


def test_check_versions_image_tags_on_their_versions_are_clean(tmp_path: Path) -> None:
    write(
        tmp_path / MANIFEST,
        f"GO_VERSION=1.99.1\nGO_IMAGE={GO_IMAGE}\nNODE_VERSION=26.14.0\nNODE_IMAGE={NODE_IMAGE}\n",
    )
    assert toolversions.check_versions(tmp_path) == []


@pytest.mark.parametrize(
    ("manifest", "image", "version"),
    [
        (f"GO_VERSION=1.99.2\nGO_IMAGE={GO_IMAGE}\n", GO_IMAGE, "GO_VERSION=1.99.2"),
        # A version that is only a prefix of the tag's is still drift.
        (f"GO_VERSION=1.99\nGO_IMAGE={GO_IMAGE}\n", GO_IMAGE, "GO_VERSION=1.99"),
        (f"NODE_VERSION=26.15.0\nNODE_IMAGE={NODE_IMAGE}\n", NODE_IMAGE, "NODE_VERSION=26.15.0"),
        (f"NODE_VERSION=26.1\nNODE_IMAGE={NODE_IMAGE}\n", NODE_IMAGE, "NODE_VERSION=26.1"),
    ],
    ids=["go-behind", "go-prefix", "node-behind", "node-prefix"],
)
def test_check_versions_flags_an_image_tag_off_its_version(
    tmp_path: Path, manifest: str, image: str, version: str
) -> None:
    write(tmp_path / MANIFEST, manifest)
    problems = toolversions.check_versions(tmp_path)
    assert len(problems) == 1
    assert image in problems[0]
    assert version in problems[0]


def test_check_versions_missing_manifest_is_a_problem(tmp_path: Path) -> None:
    assert toolversions.check_versions(tmp_path)


def test_load_tool_versions_skips_comments_and_blank_lines(tmp_path: Path) -> None:
    write(tmp_path / "tools/make/tool-versions.env", "# a comment\n\nGO_VERSION=1.99.1\n")
    assert toolversions.load_tool_versions(tmp_path) == {"GO_VERSION": "1.99.1"}
