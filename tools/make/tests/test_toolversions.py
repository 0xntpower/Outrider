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


SCANNERS_TOML = "deploy/scanners/scanners.toml"
NUCLEI_DOCKERFILE = "deploy/scanners/nuclei/Dockerfile"
# A SHA-256 of each letter, as scanners.toml writes one: 64 lowercase hex digits.
SHA_A, SHA_C, SHA_D, SHA_E, SHA_F = (letter * 64 for letter in "acdef")
NUCLEI_REF = f"projectdiscovery/nuclei:v9.9.9@sha256:{SHA_A}"
NUCLEI_ENTRY = f"""
[[scanner]]
name = "nuclei"
image = "projectdiscovery/nuclei:v9.9.9"
releases = "github:projectdiscovery/nuclei"
channel = "stable"
version = "9.9.9"
digest = "sha256:{SHA_A}"
templates_version = "v1.2.3"
templates_sha256 = "{SHA_C}"
"""


def nuclei_dockerfile(ref: str = NUCLEI_REF, version: str = "v1.2.3", sha: str = SHA_C) -> str:
    return (
        f"ARG GO_IMAGE={GO_IMAGE}\n"
        f"ARG SCANNER_IMAGE={ref}\n"
        f"ARG TEMPLATES_VERSION={version}\n"
        f"ARG TEMPLATES_SHA256={sha}\n"
        "FROM ${GO_IMAGE} AS runner\n"
        "FROM ${SCANNER_IMAGE}\n"
        # A stage brings a global ARG into scope by naming it without a
        # default, which pins nothing.
        "ARG TEMPLATES_VERSION\n"
    )


def write_scanner_tree(root: Path, entries: str, dockerfiles: dict[str, str]) -> None:
    write(root / MANIFEST, f"GO_IMAGE={GO_IMAGE}\n")
    write(root / SCANNERS_TOML, f"# No scanner is bundled yet.\n{entries}")
    for rel, text in dockerfiles.items():
        write(root / rel, text)


def test_scanner_image_arg_needs_no_manifest_key(tmp_path: Path) -> None:
    write_scanner_tree(tmp_path, NUCLEI_ENTRY, {NUCLEI_DOCKERFILE: nuclei_dockerfile()})
    assert toolversions.check_versions(tmp_path) == []


def test_scanner_image_arg_elsewhere_needs_a_manifest_key(tmp_path: Path) -> None:
    write_scanner_tree(tmp_path, "", {"deploy/x/Dockerfile": nuclei_dockerfile()})
    problems = toolversions.check_versions(tmp_path)
    assert any("deploy/x/Dockerfile:2" in p and "SCANNER_IMAGE" in p for p in problems)


def test_scanner_dockerfile_must_match_its_entry(tmp_path: Path) -> None:
    stale = "projectdiscovery/nuclei:v9.9.8@sha256:bbb"
    write_scanner_tree(tmp_path, NUCLEI_ENTRY, {NUCLEI_DOCKERFILE: nuclei_dockerfile(ref=stale)})
    [problem] = toolversions.check_versions(tmp_path)
    assert f"{NUCLEI_DOCKERFILE}:2" in problem
    assert stale in problem
    assert NUCLEI_REF in problem


@pytest.mark.parametrize(
    ("dockerfile", "where", "key"),
    [
        (nuclei_dockerfile(version="v1.2.2"), ":3", "TEMPLATES_VERSION"),
        (nuclei_dockerfile(sha="ddd"), ":4", "TEMPLATES_SHA256"),
        (
            nuclei_dockerfile().replace(f"ARG TEMPLATES_SHA256={SHA_C}\n", ""),
            "",
            "TEMPLATES_SHA256",
        ),
    ],
    ids=["version", "sha256", "missing"],
)
def test_scanner_templates_args_must_match(
    tmp_path: Path, dockerfile: str, where: str, key: str
) -> None:
    write_scanner_tree(tmp_path, NUCLEI_ENTRY, {NUCLEI_DOCKERFILE: dockerfile})
    [problem] = toolversions.check_versions(tmp_path)
    assert f"{NUCLEI_DOCKERFILE}{where}" in problem
    assert key in problem


def test_scanner_templates_arg_without_an_entry_field_fails(tmp_path: Path) -> None:
    entry = NUCLEI_ENTRY.replace('templates_version = "v1.2.3"\n', "").replace(
        f'templates_sha256 = "{SHA_C}"\n', ""
    )
    write_scanner_tree(tmp_path, entry, {NUCLEI_DOCKERFILE: nuclei_dockerfile()})
    version, sha256 = toolversions.check_versions(tmp_path)
    assert "nuclei has no templates_version" in version
    assert "nuclei has no templates_sha256" in sha256


def test_scanner_dockerfile_without_entry_fails(tmp_path: Path) -> None:
    write_scanner_tree(tmp_path, "", {NUCLEI_DOCKERFILE: nuclei_dockerfile()})
    [problem] = toolversions.check_versions(tmp_path)
    assert NUCLEI_DOCKERFILE in problem
    assert "nuclei" in problem


def test_scanner_entry_without_dockerfile_fails(tmp_path: Path) -> None:
    write_scanner_tree(tmp_path, NUCLEI_ENTRY, {})
    [problem] = toolversions.check_versions(tmp_path)
    assert NUCLEI_DOCKERFILE in problem
    assert SCANNERS_TOML in problem


def test_unreadable_scanners_manifest_is_a_problem(tmp_path: Path) -> None:
    write_scanner_tree(tmp_path, "[[scanner]]\nname = 'nuclei'\n", {})
    [problem] = toolversions.check_versions(tmp_path)
    assert SCANNERS_TOML in problem


FEROXBUSTER_DOCKERFILE = "deploy/scanners/feroxbuster/Dockerfile"
FEROXBUSTER_ENTRY = f"""
[[scanner]]
name = "feroxbuster"
releases = "github:epi052/feroxbuster"
channel = "stable"
version = "9.9.9"
release_file = "x86_64-linux-feroxbuster.tar.gz"
release_file_sha256 = "{SHA_D}"
wordlists_version = "2099.1"
wordlist_safe_sha256 = "{SHA_E}"
wordlist_attack_sha256 = "{SHA_F}"
"""
FEROXBUSTER_ARGS = {
    "SCANNER_VERSION": "9.9.9",
    "RELEASE_FILE": "x86_64-linux-feroxbuster.tar.gz",
    "RELEASE_FILE_SHA256": SHA_D,
    "WORDLISTS_VERSION": "2099.1",
    "WORDLIST_SAFE_SHA256": SHA_E,
    "WORDLIST_ATTACK_SHA256": SHA_F,
}


def feroxbuster_dockerfile(**changes: str | None) -> str:
    """feroxbuster's Dockerfile with FEROXBUSTER_ARGS, each changed or, when
    None, left out."""
    args = {**FEROXBUSTER_ARGS, **changes}
    lines = [f"ARG GO_IMAGE={GO_IMAGE}"]
    lines.extend(f"ARG {key}={value}" for key, value in args.items() if value is not None)
    lines.extend(["FROM ${GO_IMAGE} AS runner", "ARG SCANNER_VERSION", ""])
    return "\n".join(lines)


def test_scanner_release_file_dockerfile_matching_its_entry_is_clean(tmp_path: Path) -> None:
    write_scanner_tree(
        tmp_path, FEROXBUSTER_ENTRY, {FEROXBUSTER_DOCKERFILE: feroxbuster_dockerfile()}
    )
    assert toolversions.check_versions(tmp_path) == []


@pytest.mark.parametrize(
    ("changes", "key", "says"),
    [
        ({"SCANNER_VERSION": "9.9.8"}, "SCANNER_VERSION", "version"),
        ({"RELEASE_FILE": "x86-linux-feroxbuster.zip"}, "RELEASE_FILE", "release_file"),
        ({"RELEASE_FILE_SHA256": "ccc"}, "RELEASE_FILE_SHA256", "release_file_sha256"),
        ({"RELEASE_FILE_SHA256": None}, "RELEASE_FILE_SHA256", "release_file_sha256"),
        ({"SCANNER_IMAGE": NUCLEI_REF}, "SCANNER_IMAGE", "feroxbuster has no image@digest"),
    ],
    ids=["version", "file", "sha256", "missing", "an-image-as-well"],
)
def test_scanner_release_file_args_must_match(
    tmp_path: Path, changes: dict[str, str | None], key: str, says: str
) -> None:
    write_scanner_tree(
        tmp_path, FEROXBUSTER_ENTRY, {FEROXBUSTER_DOCKERFILE: feroxbuster_dockerfile(**changes)}
    )
    [problem] = toolversions.check_versions(tmp_path)
    assert FEROXBUSTER_DOCKERFILE in problem
    assert f"ARG {key}" in problem
    assert says in problem


@pytest.mark.parametrize(
    "key", ["WORDLISTS_VERSION", "WORDLIST_SAFE_SHA256", "WORDLIST_ATTACK_SHA256"]
)
def test_scanner_wordlist_args_must_match(tmp_path: Path, key: str) -> None:
    write_scanner_tree(
        tmp_path,
        FEROXBUSTER_ENTRY,
        {FEROXBUSTER_DOCKERFILE: feroxbuster_dockerfile(**{key: "stale"})},
    )
    [problem] = toolversions.check_versions(tmp_path)
    assert f"ARG {key}=stale" in problem
    assert key.lower() in problem


def test_scanner_image_dockerfile_must_not_take_a_release_file(tmp_path: Path) -> None:
    write_scanner_tree(
        tmp_path,
        NUCLEI_ENTRY,
        {NUCLEI_DOCKERFILE: nuclei_dockerfile() + "ARG RELEASE_FILE_SHA256=ddd\n"},
    )
    [problem] = toolversions.check_versions(tmp_path)
    assert "ARG RELEASE_FILE_SHA256=ddd" in problem
    assert "nuclei has no release_file_sha256" in problem


KATANA_TOOL = f"""
[[scanner.tool]]
name = "katana"
releases = "github:projectdiscovery/katana"
channel = "stable"
version = "8.8.8"
source_tag = "v8.8.8"
source_sha256 = "{SHA_D}"
"""


def nuclei_dockerfile_with_katana(tag: str | None = "v8.8.8", sha256: str | None = SHA_D) -> str:
    """nuclei's Dockerfile taking katana's source as ARG KATANA_SOURCE_TAG=tag
    and ARG KATANA_SOURCE_SHA256=sha256, each left out when None, and
    building it in a stage of the Go image."""
    args = "" if tag is None else f"ARG KATANA_SOURCE_TAG={tag}\n"
    args += "" if sha256 is None else f"ARG KATANA_SOURCE_SHA256={sha256}\n"
    return args + nuclei_dockerfile() + "FROM ${GO_IMAGE} AS katana\n"


def test_scanner_tool_args_need_no_manifest_key(tmp_path: Path) -> None:
    # tool-versions.env has no key for katana's source: the scanner's entry
    # pins it, as it pins SCANNER_IMAGE.
    write_scanner_tree(
        tmp_path, NUCLEI_ENTRY + KATANA_TOOL, {NUCLEI_DOCKERFILE: nuclei_dockerfile_with_katana()}
    )
    assert toolversions.check_versions(tmp_path) == []


TAG_SAYS = f"nuclei's tool katana's source_tag in {SCANNERS_TOML} is v8.8.8"
SHA256_SAYS = f"nuclei's tool katana's source_sha256 in {SCANNERS_TOML} is {SHA_D}"


@pytest.mark.parametrize(
    ("tag", "sha256", "want"),
    [
        ("v8.8.7", SHA_D, f"{NUCLEI_DOCKERFILE}:1: ARG KATANA_SOURCE_TAG=v8.8.7, but {TAG_SAYS}"),
        (None, SHA_D, f"{NUCLEI_DOCKERFILE} has no ARG KATANA_SOURCE_TAG, but {TAG_SAYS}"),
        (
            "v8.8.8",
            SHA_E,
            f"{NUCLEI_DOCKERFILE}:2: ARG KATANA_SOURCE_SHA256={SHA_E}, but {SHA256_SAYS}",
        ),
        ("v8.8.8", None, f"{NUCLEI_DOCKERFILE} has no ARG KATANA_SOURCE_SHA256, but {SHA256_SAYS}"),
    ],
    ids=["stale-tag", "missing-tag", "stale-sha256", "missing-sha256"],
)
def test_scanner_tool_args_must_match_their_entry(
    tmp_path: Path, tag: str | None, sha256: str | None, want: str
) -> None:
    write_scanner_tree(
        tmp_path,
        NUCLEI_ENTRY + KATANA_TOOL,
        {NUCLEI_DOCKERFILE: nuclei_dockerfile_with_katana(tag, sha256)},
    )
    assert toolversions.check_versions(tmp_path) == [want]


def test_scanner_tool_args_without_a_tool_entry_fail(tmp_path: Path) -> None:
    # A source ARG that no tool of the entry pins is left over from one that
    # moved out, and would go stale unseen.
    write_scanner_tree(tmp_path, NUCLEI_ENTRY, {NUCLEI_DOCKERFILE: nuclei_dockerfile_with_katana()})
    no_tool = f"but nuclei has no tool katana in {SCANNERS_TOML}"
    assert toolversions.check_versions(tmp_path) == [
        f"{NUCLEI_DOCKERFILE}:1: ARG KATANA_SOURCE_TAG=v8.8.8, {no_tool}",
        f"{NUCLEI_DOCKERFILE}:2: ARG KATANA_SOURCE_SHA256={SHA_D}, {no_tool}",
    ]


def test_scanner_tool_image_arg_left_over_fails(tmp_path: Path) -> None:
    # The ARG katana's image came in as, before the image built it from
    # source, is an image ARG like any other now, and tool-versions.env has no
    # key to pin it.
    dockerfile = (
        f"ARG KATANA_IMAGE=projectdiscovery/katana:v8.8.8@sha256:{SHA_D}\n"
        + nuclei_dockerfile_with_katana()
    )
    write_scanner_tree(tmp_path, NUCLEI_ENTRY + KATANA_TOOL, {NUCLEI_DOCKERFILE: dockerfile})
    [problem] = toolversions.check_versions(tmp_path)
    assert f"{NUCLEI_DOCKERFILE}:1: ARG KATANA_IMAGE has no KATANA_IMAGE entry" in problem


TOR_DOCKERFILE = "deploy/tor/Dockerfile"
DEBIAN_IMAGE = "debian:forky-slim@sha256:aaa"
TOR_PACKAGE = "0.9.9.9-1~d99.forky+1"
TOR_TABLE = f"""
[tor]
releases = "deb:http://deb.torproject.org/torproject.org"
channel = "stable"
version = "0.9.9.9"
package = "{TOR_PACKAGE}"
keyring_sha256 = "{SHA_E}"
"""


def tor_dockerfile(package: str | None = TOR_PACKAGE, keyring: str | None = SHA_E) -> str:
    """The Tor image's Dockerfile taking the package as ARG TOR_PACKAGE and
    the key's SHA-256 as ARG TOR_KEYRING_SHA256, each left out when None."""
    lines = [f"ARG DEBIAN_IMAGE={DEBIAN_IMAGE}"]
    lines.extend(
        f"ARG {key}={value}"
        for key, value in (("TOR_PACKAGE", package), ("TOR_KEYRING_SHA256", keyring))
        if value is not None
    )
    lines.extend(["FROM ${DEBIAN_IMAGE}", "ARG TOR_PACKAGE", "ARG TOR_KEYRING_SHA256", ""])
    return "\n".join(lines)


def write_tor_tree(root: Path, table: str, dockerfile: str) -> None:
    write(root / MANIFEST, f"DEBIAN_IMAGE={DEBIAN_IMAGE}\n")
    write(root / SCANNERS_TOML, f"# No scanner is bundled yet.\n{table}")
    write(root / TOR_DOCKERFILE, dockerfile)


def test_tor_dockerfile_matching_its_entry_is_clean(tmp_path: Path) -> None:
    write_tor_tree(tmp_path, TOR_TABLE, tor_dockerfile())
    assert toolversions.check_versions(tmp_path) == []


PACKAGE_SAYS = f"[tor]'s package in {SCANNERS_TOML} is {TOR_PACKAGE}"
KEYRING_SAYS = f"[tor]'s keyring_sha256 in {SCANNERS_TOML} is {SHA_E}"


@pytest.mark.parametrize(
    ("package", "keyring", "want"),
    [
        (
            "0.9.9.8-1~d99.forky+1",
            SHA_E,
            f"{TOR_DOCKERFILE}:2: ARG TOR_PACKAGE=0.9.9.8-1~d99.forky+1, but {PACKAGE_SAYS}",
        ),
        (None, SHA_E, f"{TOR_DOCKERFILE} has no ARG TOR_PACKAGE, but {PACKAGE_SAYS}"),
        (
            TOR_PACKAGE,
            SHA_F,
            f"{TOR_DOCKERFILE}:3: ARG TOR_KEYRING_SHA256={SHA_F}, but {KEYRING_SAYS}",
        ),
        (TOR_PACKAGE, None, f"{TOR_DOCKERFILE} has no ARG TOR_KEYRING_SHA256, but {KEYRING_SAYS}"),
    ],
    ids=["stale-package", "missing-package", "stale-keyring", "missing-keyring"],
)
def test_tor_dockerfile_must_match_its_entry(
    tmp_path: Path, package: str | None, keyring: str | None, want: str
) -> None:
    write_tor_tree(tmp_path, TOR_TABLE, tor_dockerfile(package, keyring))
    assert toolversions.check_versions(tmp_path) == [want]


def test_tor_dockerfile_base_image_is_held_to_the_manifest(tmp_path: Path) -> None:
    write_tor_tree(
        tmp_path, TOR_TABLE, tor_dockerfile().replace(DEBIAN_IMAGE, "debian:forky-slim@sha256:bbb")
    )
    [problem] = toolversions.check_versions(tmp_path)
    assert f"{TOR_DOCKERFILE}:1: ARG DEBIAN_IMAGE=" in problem
    assert f"DEBIAN_IMAGE={DEBIAN_IMAGE}" in problem


def test_tor_dockerfile_without_a_tor_table_fails(tmp_path: Path) -> None:
    write_tor_tree(tmp_path, "", tor_dockerfile())
    [problem] = toolversions.check_versions(tmp_path)
    assert f"{SCANNERS_TOML} has no [tor] table" in problem
