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


KATANA = f"""
[[scanner.tool]]
name = "katana"
releases = "github:projectdiscovery/katana"
channel = "stable"
version = "8.8.8"
source_tag = "v8.8.8"
source_sha256 = "{SHA_C}"
"""


def test_load_reads_a_scanners_tools(tmp_path: Path) -> None:
    write_manifest(tmp_path, NUCLEI + KATANA + TESTSSL)
    nuclei, testssl = scanners.load(tmp_path)
    [katana] = nuclei.tools
    assert katana == scanners.ToolPin(
        name="katana",
        releases="github:projectdiscovery/katana",
        channel="stable",
        version="8.8.8",
        source_tag="v8.8.8",
        source_sha256=SHA_C,
    )
    # The ARGs the scanner's Dockerfile takes the tool's source as.
    assert katana.args() == (
        ("KATANA_SOURCE_TAG", "source_tag", "v8.8.8"),
        ("KATANA_SOURCE_SHA256", "source_sha256", SHA_C),
    )
    assert testssl.tools == ()


@pytest.mark.parametrize(
    ("tools", "reason"),
    [
        (
            KATANA.replace(f'source_sha256 = "{SHA_C}"\n', ""),
            r"tool 1 \(katana\) has no source_sha256",
        ),
        (KATANA.replace('version = "8.8.8"', "version = 8"), r"version must be a non-empty string"),
        (KATANA.replace('name = "katana"', 'name = "Katana"'), r"name 'Katana' must be"),
        # The name becomes ARGs, <NAME>_SOURCE_TAG and <NAME>_SOURCE_SHA256,
        # which take no hyphen.
        (KATANA.replace('name = "katana"', 'name = "ka-tana"'), r"name 'ka-tana' must be"),
        (
            KATANA.replace('channel = "stable"', 'channel = "stable"\nsha256 = "x"'),
            r"tool 1 \(katana\) has fields the format does not define: sha256",
        ),
        # The image a tool was once copied out of is no field now.
        (
            KATANA.replace(
                'channel = "stable"', 'channel = "stable"\nimage = "projectdiscovery/katana:v8.8.8"'
            ),
            r"tool 1 \(katana\) has fields the format does not define: image",
        ),
        (
            KATANA.replace(f'"{SHA_C}"', f'"sha256:{SHA_C}"'),
            r"tool 1 \(katana\): source_sha256 must be 64 lowercase hex digits",
        ),
        (KATANA + KATANA, r"tool 2 repeats the name katana"),
        # A bump that moves version and not source_tag would build the old
        # release under the new one's name.
        (
            KATANA.replace('source_tag = "v8.8.8"', 'source_tag = "v8.8.7"'),
            r"tool 1 \(katana\): source_tag 'v8.8.7' must be its version, 8.8.8 or v8.8.8",
        ),
        (
            KATANA.replace('source_tag = "v8.8.8"', 'source_tag = "release-8.8.8"'),
            r"source_tag 'release-8.8.8' must be its version",
        ),
    ],
    ids=[
        "missing-field",
        "not-a-string",
        "uppercase-name",
        "hyphenated-name",
        "unknown-field",
        "image-field",
        "hash-with-prefix",
        "repeated-name",
        "tag-off-version",
        "tag-with-other-prefix",
    ],
)
def test_load_rejects_a_tool_without_a_field_or_with_a_bad_name(
    tmp_path: Path, tools: str, reason: str
) -> None:
    write_manifest(tmp_path, NUCLEI + tools)
    with pytest.raises(ValueError, match=rf"scanner 1 \(nuclei\).*{reason}"):
        scanners.load(tmp_path)


def test_load_takes_a_source_tag_without_a_v(tmp_path: Path) -> None:
    write_manifest(
        tmp_path, NUCLEI + KATANA.replace('source_tag = "v8.8.8"', 'source_tag = "8.8.8"')
    )
    [nuclei] = scanners.load(tmp_path)
    assert nuclei.tools[0].source_tag == "8.8.8"


def test_load_rejects_tools_that_are_not_tables(tmp_path: Path) -> None:
    write_manifest(
        tmp_path, NUCLEI.replace('version = "9.9.9"', 'version = "9.9.9"\ntool = "katana"')
    )
    with pytest.raises(ValueError, match=r"scanner 1 \(nuclei\): tool must be an array of tables"):
        scanners.load(tmp_path)


TOR = f"""
[tor]
releases = "deb:http://deb.torproject.org/torproject.org"
channel = "stable"
version = "0.9.9.9"
package = "0.9.9.9-1~d99.forky+1"
keyring_sha256 = "{SHA_E}"
"""


def test_load_tor_reads_every_field(tmp_path: Path) -> None:
    write_manifest(tmp_path, HEADER + NUCLEI + TOR)
    assert scanners.load_tor(tmp_path) == scanners.TorPin(
        releases="deb:http://deb.torproject.org/torproject.org",
        channel="stable",
        version="0.9.9.9",
        package="0.9.9.9-1~d99.forky+1",
        keyring_sha256=SHA_E,
    )


@pytest.mark.parametrize("field", ["releases", "channel", "version", "package", "keyring_sha256"])
def test_load_tor_rejects_a_missing_or_empty_field(tmp_path: Path, field: str) -> None:
    lines = TOR.splitlines(keepends=True)
    [line] = [line for line in lines if line.startswith(f"{field} = ")]
    write_manifest(tmp_path, "".join(lines).replace(line, ""))
    with pytest.raises(ValueError, match=rf"\[tor\] has no {field}"):
        scanners.load_tor(tmp_path)

    write_manifest(tmp_path, "".join(lines).replace(line, f'{field} = ""\n'))
    with pytest.raises(ValueError, match=rf"\[tor\]: {field} must be a non-empty string"):
        scanners.load_tor(tmp_path)


@pytest.mark.parametrize(
    ("text", "reason"),
    [
        (NUCLEI, r"has no \[tor\] table"),
        # A key before the first table header is a top-level one.
        ('tor = "0.9.9.9"\n' + NUCLEI, r"tor must be a table, written \[tor\]"),
        (
            TOR.replace('channel = "stable"', 'channel = "stable"\nimage = "debian:forky"'),
            r"\[tor\] has fields the format does not define: image",
        ),
        (
            TOR.replace(f'"{SHA_E}"', f'"sha256:{SHA_E}"'),
            r"\[tor\]: keyring_sha256 must be 64 lowercase hex digits",
        ),
    ],
    ids=["no-table", "not-a-table", "unknown-field", "hash-with-prefix"],
)
def test_load_tor_rejects_a_malformed_table(tmp_path: Path, text: str, reason: str) -> None:
    write_manifest(tmp_path, text)
    with pytest.raises(ValueError, match=reason):
        scanners.load_tor(tmp_path)


@pytest.mark.parametrize(
    "package",
    ["0.9.9.8-1~d99.forky+1", "0.9.9.9", "0.9.9.90-1", "1:0.9.9.9-1"],
    ids=["another-version", "no-revision", "longer-version", "epoch"],
)
def test_tor_package_must_carry_its_version(tmp_path: Path, package: str) -> None:
    write_manifest(tmp_path, TOR.replace('"0.9.9.9-1~d99.forky+1"', f'"{package}"'))
    with pytest.raises(ValueError, match=r"\[tor\]: package .* must start with 0\.9\.9\.9-"):
        scanners.load_tor(tmp_path)


def test_load_lists_no_tor(tmp_path: Path) -> None:
    # Tor is pinned beside the scanners and is none of them: nothing that
    # walks the scanner list (contract tests, smoke, the pins rule for
    # deploy/scanners/<name>/Dockerfile) may meet it.
    write_manifest(tmp_path, HEADER + NUCLEI + TESTSSL)
    without = scanners.load(tmp_path)
    write_manifest(tmp_path, HEADER + NUCLEI + TESTSSL + TOR)
    assert scanners.load(tmp_path) == without
