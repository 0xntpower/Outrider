"""make.py release-check and release-notes: whether VERSION can be released,
and what CHANGELOG.md says about it.

A merge from dev into main is a release. The release workflow runs
release-check as its guard and publishes release-notes as the GitHub
Release's body, so release-notes writes the notes alone to stdout.

VERSION holds plain SemVer X.Y.Z with no pre-release part. Its tag is
v<VERSION>. CHANGELOG.md gives each release a `## X.Y.Z` section.

Imported on the host through cli.py, so it stays on the standard library and
Python 3.11.
"""

from __future__ import annotations

import re
from typing import TYPE_CHECKING

from . import output, runner

if TYPE_CHECKING:
    from collections.abc import Iterable
    from pathlib import Path

VERSION_FILE = "VERSION"
CHANGELOG_FILE = "CHANGELOG.md"
TAG_PREFIX = "v"

# SemVer's core: no leading zeros, ASCII digits only (a bare \d also takes
# other scripts' digits), and nothing after the patch number.
_SEMVER = re.compile(r"v?(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)")
_SECTION = "## "
_GIT_TIMEOUT_S = 60.0


def parse_semver(text: str) -> tuple[int, int, int] | None:
    """text as (major, minor, patch) when it is exactly X.Y.Z or vX.Y.Z, and
    None for anything else: a pre-release or build suffix, a leading zero, or
    surrounding whitespace."""
    match = _SEMVER.fullmatch(text)
    if match is None:
        return None
    major, minor, patch = (int(part) for part in match.groups())
    return major, minor, patch


def newest_tag(tags: Iterable[str]) -> tuple[int, int, int] | None:
    """The highest version among tags, or None when no tag is a release
    version. Tags parse_semver rejects are ignored."""
    versions = [v for v in (parse_semver(tag) for tag in tags) if v is not None]
    return max(versions, default=None)


def notes_for(version: str, changelog: str) -> str | None:
    """The text of changelog's `## <version>` section, stripped, or None when
    there is no such section or it is empty.

    The heading must match exactly once stripped, so 0.1.0 never matches
    `## 0.1.01` or `## 0.1.0-rc1`. The section runs to the next line starting
    with `## `, so its `### ` subsections stay in it. The first matching
    heading wins.
    """
    heading = f"{_SECTION}{version}"
    lines = changelog.splitlines()
    starts = (i for i, line in enumerate(lines) if line.strip() == heading)
    start = next(starts, None)
    if start is None:
        return None
    body: list[str] = []
    for line in lines[start + 1 :]:
        if line.startswith(_SECTION):
            break
        body.append(line)
    return "\n".join(body).strip() or None


def release_problems(version: str, tags: Iterable[str], changelog: str) -> list[str]:
    """Everything that stops version, as VERSION holds it, from being released,
    given the repo's tags and CHANGELOG.md. Empty when it can be released.

    The problems: version is not plain X.Y.Z, version is not above the newest
    tag (a re-run of a published version among them), and changelog has no
    notes for it. Each message names version.
    """
    problems: list[str] = []
    # parse_semver takes vX.Y.Z for tags, but VERSION holds the bare form:
    # v0.1.0 there would be tagged vv0.1.0.
    parsed = None if version.startswith(TAG_PREFIX) else parse_semver(version)
    if parsed is None:
        problems.append(f"{VERSION_FILE} holds {version!r}, which is not plain SemVer X.Y.Z")
    newest = newest_tag(tags)
    if parsed is not None and newest is not None and parsed <= newest:
        tag = TAG_PREFIX + ".".join(str(part) for part in newest)
        if parsed == newest:
            problems.append(
                f"{version} is already released as {tag}, bump {VERSION_FILE} to release again"
            )
        else:
            problems.append(f"{version} is below the newest release {tag}, bump {VERSION_FILE}")
    if notes_for(version, changelog) is None:
        problems.append(_no_notes(version))
    return problems


def _no_notes(version: str) -> str:
    return f"{CHANGELOG_FILE} has no notes for {version} under a `{_SECTION}{version}` heading"


def check(root: Path) -> bool:
    """Read VERSION, the v* tags and CHANGELOG.md at root, report every
    problem with releasing VERSION, and say whether there were none."""
    version = _read(root, VERSION_FILE)
    changelog = _read(root, CHANGELOG_FILE)
    tags = _tags(root)
    if version is None or changelog is None or tags is None:
        return False
    version = version.strip()
    problems = release_problems(version, tags, changelog)
    for problem in problems:
        output.error(problem)
    if not problems:
        output.detail(f"{version} is releasable as {TAG_PREFIX}{version}")
    return not problems


def print_notes(root: Path, version: str | None) -> bool:
    """Print the CHANGELOG.md notes for version, VERSION's when None, to
    stdout and nothing else. With no notes to print, say so on stderr and
    report failure: a release never gets an empty body."""
    if version is None:
        version = _read(root, VERSION_FILE)
        if version is None:
            return False
        version = version.strip()
    changelog = _read(root, CHANGELOG_FILE)
    if changelog is None:
        return False
    notes = notes_for(version, changelog)
    if notes is None:
        output.error(_no_notes(version))
        return False
    print(notes)
    return True


def _read(root: Path, name: str) -> str | None:
    """The text of the file name at root, or None having said why not."""
    try:
        return (root / name).read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        output.error(f"cannot read {name}", str(exc))
        return None


def _tags(root: Path) -> list[str] | None:
    """The repo's v* tags, or None having said why git could not list them."""
    listed = runner.run(
        ["git", "tag", "--list", f"{TAG_PREFIX}*"], cwd=root, timeout_s=_GIT_TIMEOUT_S
    )
    if not listed.ok:
        output.error("cannot list the git tags", listed.combined)
        return None
    return listed.stdout.split()
