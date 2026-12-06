from pathlib import Path

import pytest

from tools.make import scanners

# A SHA-256 of each letter, as the manifest writes one: 64 lowercase hex digits.
SHA_A, SHA_B, SHA_C, SHA_D, SHA_E, SHA_F = (letter * 64 for letter in "abcdef")

HEADER = "# The scanners Outrider bundles.\n"
NUCLEI = f"""
[[scanner]]
name = "nuclei"
image = "projectdiscovery/nuclei:v9.9.9"
releases = "github:projectdiscovery/nuclei"
channel = "stable"
version = "9.9.9"
digest = "sha256:{SHA_A}"
templates_version = "v1.2.3"
templates_sha256 = "{SHA_B}"
"""
TESTSSL = f"""
[[scanner]]
name = "testssl"
image = "drwetter/testssl.sh:9.9"
releases = "registry"
channel = "stable"
version = "9.9"
digest = "sha256:{SHA_C}"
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
        digest=f"sha256:{SHA_A}",
        templates_version="v1.2.3",
        templates_sha256=SHA_B,
    )
    assert nuclei.ref() == f"projectdiscovery/nuclei:v9.9.9@sha256:{SHA_A}"
    assert testssl.name == "testssl"
    assert testssl.templates_version == ""
    assert testssl.templates_sha256 == ""


def test_load_of_a_manifest_without_entries_is_empty(tmp_path: Path) -> None:
    write_manifest(tmp_path, HEADER)
    assert scanners.load(tmp_path) == []


def test_load_rejects_missing_field_and_duplicate_name(tmp_path: Path) -> None:
    write_manifest(tmp_path, NUCLEI + TESTSSL.replace(f'digest = "sha256:{SHA_C}"\n', ""))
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


FEROXBUSTER = f"""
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


def test_load_reads_a_release_file_entry(tmp_path: Path) -> None:
    write_manifest(tmp_path, FEROXBUSTER)
    [feroxbuster] = scanners.load(tmp_path)
    assert feroxbuster.release_file == "x86_64-linux-feroxbuster.tar.gz"
    assert feroxbuster.release_file_sha256 == SHA_D
    assert feroxbuster.image == ""
    assert feroxbuster.digest == ""
    assert feroxbuster.ref() == ""


def test_load_reads_the_wordlist_fields(tmp_path: Path) -> None:
    write_manifest(tmp_path, FEROXBUSTER + TESTSSL)
    feroxbuster, testssl = scanners.load(tmp_path)
    assert feroxbuster.wordlists_version == "2099.1"
    assert feroxbuster.wordlist_safe_sha256 == SHA_E
    assert feroxbuster.wordlist_attack_sha256 == SHA_F
    assert testssl.wordlists_version == ""
    assert testssl.wordlist_safe_sha256 == ""
    assert testssl.wordlist_attack_sha256 == ""
    assert testssl.release_file == ""


@pytest.mark.parametrize(
    ("entry", "reason"),
    [
        (
            FEROXBUSTER.replace('release_file = "x86_64-linux-feroxbuster.tar.gz"\n', "").replace(
                f'release_file_sha256 = "{SHA_D}"\n', ""
            ),
            r"scanner 1 \(feroxbuster\) has neither image and digest nor release_file",
        ),
        (
            FEROXBUSTER + f'image = "epi052/feroxbuster:latest"\ndigest = "sha256:{SHA_A}"\n',
            r"scanner 1 \(feroxbuster\) sets both image and release_file",
        ),
        (
            FEROXBUSTER.replace(f'release_file_sha256 = "{SHA_D}"\n', ""),
            r"scanner 1 \(feroxbuster\) has no release_file_sha256",
        ),
        (
            TESTSSL.replace('image = "drwetter/testssl.sh:9.9"\n', ""),
            r"scanner 1 \(testssl\) has no image",
        ),
    ],
    ids=["neither", "both", "release-file-without-sha256", "digest-without-image"],
)
def test_load_takes_exactly_one_form_of_upstream_build(
    tmp_path: Path, entry: str, reason: str
) -> None:
    write_manifest(tmp_path, entry)
    with pytest.raises(ValueError, match=reason):
        scanners.load(tmp_path)


@pytest.mark.parametrize(
    ("entry", "old", "new", "field"),
    [
        ("nuclei", f"sha256:{SHA_A}", SHA_A, "digest"),
        ("nuclei", f"sha256:{SHA_A}", f"sha256:{SHA_A.upper()}", "digest"),
        ("nuclei", f"sha256:{SHA_A}", f"sha256:{SHA_A[:-1]}", "digest"),
        ("nuclei", SHA_B, f"sha256:{SHA_B}", "templates_sha256"),
        ("feroxbuster", SHA_D, f"sha256:{SHA_D}", "release_file_sha256"),
        ("feroxbuster", SHA_E, SHA_E[:-1], "wordlist_safe_sha256"),
        ("feroxbuster", SHA_F, "g" * 64, "wordlist_attack_sha256"),
    ],
    ids=[
        "digest-without-prefix",
        "digest-in-uppercase",
        "digest-short",
        "templates-with-prefix",
        "release-file-with-prefix",
        "wordlist-short",
        "wordlist-not-hex",
    ],
)
def test_load_rejects_a_malformed_hash(
    tmp_path: Path, entry: str, old: str, new: str, field: str
) -> None:
    # A hash pasted in the wrong shape fails make.py pins, never the image
    # build, which checks the file against it.
    text = {"nuclei": NUCLEI, "feroxbuster": FEROXBUSTER}[entry]
    write_manifest(tmp_path, text.replace(f'"{old}"', f'"{new}"'))
    with pytest.raises(ValueError, match=rf"scanner 1 \({entry}\): {field} must be"):
        scanners.load(tmp_path)
