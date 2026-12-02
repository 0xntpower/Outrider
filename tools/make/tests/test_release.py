import pytest

from tools.make import release

# The real CHANGELOG.md's format: a title, then one `## X.Y.Z` section per
# release.
CHANGELOG_010 = """\
# Changelog

## 0.1.0

First build: the repository, its gate, CI and release pipeline, and a placeholder page.
"""


@pytest.mark.parametrize(
    ("text", "want"),
    [("0.1.0", (0, 1, 0)), ("v0.1.0", (0, 1, 0)), ("v10.20.300", (10, 20, 300))],
)
def test_parse_semver_accepts_plain_and_v_prefixed(text: str, want: tuple[int, int, int]) -> None:
    assert release.parse_semver(text) == want


@pytest.mark.parametrize(
    "text",
    [
        "",
        "v",
        "0.1",
        "1.2.3.4",
        "0.1.0-rc1",
        "0.1.0+build.5",
        "01.1.0",
        "0.01.0",
        "V0.1.0",
        "vv0.1.0",
        " 0.1.0",
        "0.1.0\n",
        "latest",
        "\u0661.\u0662.\u0663",
    ],
)
def test_parse_semver_rejects_anything_else(text: str) -> None:
    assert release.parse_semver(text) is None


def test_newest_tag_ignores_prereleases_and_junk() -> None:
    assert release.newest_tag(["v0.1.0", "v0.2.0-rc1", "latest", "v0.1.10"]) == (0, 1, 10)


def test_newest_tag_is_none_without_a_release_tag() -> None:
    assert release.newest_tag([]) is None
    assert release.newest_tag(["latest", "v0.2.0-rc1"]) is None


def test_notes_for_returns_the_section() -> None:
    notes = release.notes_for("0.1.0", CHANGELOG_010)
    assert notes is not None
    assert notes.startswith("First build")


def test_notes_for_stops_at_the_next_section_and_keeps_subsections() -> None:
    changelog = (
        "# Changelog\n\n## 0.2.0\n\nSecond.\n\n### Fixed\n\n- A bug.\n\n## 0.1.0\n\nFirst.\n"
    )
    assert release.notes_for("0.2.0", changelog) == "Second.\n\n### Fixed\n\n- A bug."
    assert release.notes_for("0.1.0", changelog) == "First."


@pytest.mark.parametrize("heading", ["## 0.1.01", "## 0.1.0-rc1", "### 0.1.0", "## v0.1.0"])
def test_notes_for_matches_the_heading_exactly(heading: str) -> None:
    assert release.notes_for("0.1.0", f"# Changelog\n\n{heading}\n\nNot this one.\n") is None


def test_notes_for_reads_crlf_and_a_padded_heading() -> None:
    assert release.notes_for("0.1.0", "# Changelog\r\n\r\n  ## 0.1.0  \r\n\r\nFirst.\r\n") == (
        "First."
    )


@pytest.mark.parametrize("body", ["", "\n\n   \n"])
def test_notes_for_an_empty_section_is_none(body: str) -> None:
    assert release.notes_for("0.2.0", f"## 0.2.0\n{body}## 0.1.0\n\nFirst.\n") is None


def test_version_must_be_above_newest_tag() -> None:
    assert release.release_problems("0.1.0", ["v0.1.0"], CHANGELOG_010)


def test_rerun_of_published_version_refuses() -> None:
    problems = release.release_problems("0.1.0", ["v0.1.0", "v0.0.9"], CHANGELOG_010)
    assert any("0.1.0" in p and "already released" in p for p in problems)


def test_version_below_newest_tag_is_a_problem() -> None:
    changelog = "# Changelog\n\n## 0.0.9\n\nOld.\n"
    problems = release.release_problems("0.0.9", ["v0.1.0"], changelog)
    assert len(problems) == 1
    assert "0.0.9" in problems[0]
    assert "v0.1.0" in problems[0]


def test_first_release_with_no_tags_passes() -> None:
    assert release.release_problems("0.1.0", [], CHANGELOG_010) == []


def test_next_version_with_notes_passes() -> None:
    changelog = "# Changelog\n\n## 0.1.1\n\nA fix.\n\n" + CHANGELOG_010.split("\n", 2)[2]
    assert release.release_problems("0.1.1", ["v0.1.0", "v0.2.0-rc1"], changelog) == []


def test_missing_changelog_section_is_a_problem() -> None:
    problems = release.release_problems("0.2.0", ["v0.1.0"], CHANGELOG_010)
    assert len(problems) == 1
    assert "0.2.0" in problems[0]


def test_invalid_version_file_is_a_problem() -> None:
    assert release.release_problems("0.1", [], CHANGELOG_010)


def test_v_prefixed_version_file_is_a_problem() -> None:
    changelog = "# Changelog\n\n## v0.1.0\n\nFirst.\n"
    problems = release.release_problems("v0.1.0", [], changelog)
    assert len(problems) == 1
    assert "v0.1.0" in problems[0]


def test_every_problem_is_reported_and_names_the_version() -> None:
    bad_version, no_notes = release.release_problems("0.1", ["v0.1.0"], CHANGELOG_010)
    assert "VERSION holds '0.1'" in bad_version
    assert "notes for 0.1 " in no_notes
