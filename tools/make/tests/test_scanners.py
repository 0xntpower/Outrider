from pathlib import Path

import pytest

from tools.make import scanners

HEADER = "# The scanners Outrider bundles.\n"
NUCLEI = """
[[scanner]]
name = "nuclei"
image = "projectdiscovery/nuclei:v9.9.9"
releases = "github:projectdiscovery/nuclei"
channel = "stable"
version = "9.9.9"
digest = "sha256:aaa"
templates_version = "v1.2.3"
templates_sha256 = "bbb"
"""
TESTSSL = """
[[scanner]]
name = "testssl"
image = "drwetter/testssl.sh:9.9"
releases = "registry"
channel = "stable"
version = "9.9"
digest = "sha256:ccc"
"""


def write_manifest(root: Path, text: str) -> None:
    path = root / scanners.MANIFEST
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def test_load_reads_every_field(tmp_path: Path) -> None:
    write_manifest(tmp_path, HEADER + NUCLEI + TESTSSL)
    nuclei, testssl = scanners.load(tmp_path)
    assert nuclei == scanners.ScannerPin(
        name="nuclei",
        image="projectdiscovery/nuclei:v9.9.9",
        releases="github:projectdiscovery/nuclei",
        channel="stable",
        version="9.9.9",
        digest="sha256:aaa",
        templates_version="v1.2.3",
        templates_sha256="bbb",
    )
    assert nuclei.ref() == "projectdiscovery/nuclei:v9.9.9@sha256:aaa"
    assert testssl.name == "testssl"
    assert testssl.templates_version == ""
    assert testssl.templates_sha256 == ""


def test_load_of_a_manifest_without_entries_is_empty(tmp_path: Path) -> None:
    write_manifest(tmp_path, HEADER)
    assert scanners.load(tmp_path) == []


def test_load_rejects_missing_field_and_duplicate_name(tmp_path: Path) -> None:
    write_manifest(tmp_path, NUCLEI + TESTSSL.replace('digest = "sha256:ccc"\n', ""))
    with pytest.raises(ValueError, match=r"scanner 2 \(testssl\) has no digest"):
        scanners.load(tmp_path)

    write_manifest(tmp_path, TESTSSL + NUCLEI + TESTSSL)
    with pytest.raises(ValueError, match=r"scanner 3 repeats the name testssl"):
        scanners.load(tmp_path)


@pytest.mark.parametrize(
    ("change", "reason"),
    [
        (('version = "9.9"', "version = 9.9"), r"version must be a non-empty string"),
        (
            ('channel = "stable"', 'channel = "stable"\ntemplate_version = "v1"'),
            r"does not define: template_version",
        ),
        (('name = "testssl"', 'name = "Test SSL"'), r"name 'Test SSL' must be"),
    ],
    ids=["not-a-string", "unknown-field", "bad-name"],
)
def test_load_rejects_a_malformed_entry(
    tmp_path: Path, change: tuple[str, str], reason: str
) -> None:
    write_manifest(tmp_path, TESTSSL.replace(*change))
    with pytest.raises(ValueError, match=reason):
        scanners.load(tmp_path)
