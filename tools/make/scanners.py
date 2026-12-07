"""deploy/scanners/scanners.toml: the upstream scanners Outrider bundles,
each pinned by an image's digest or a release file's SHA-256, the tools
baked into a scanner's image, each built from its release's source archive,
pinned by its SHA-256, and in its [tor] table the Tor client of the
outrider-tor image, which is no scanner.

The file's header defines each field. `make.py pins` holds every scanner's
Dockerfile to its entry, and deploy/tor/Dockerfile to [tor], and
`make.py scanners test` runs the contract tests of the scanners listed here.

Imported on the host through cli.py, so it stays on the standard library and
Python 3.11.
"""

from __future__ import annotations

import re
import tomllib
from dataclasses import dataclass, fields
from typing import TYPE_CHECKING, TypeGuard

if TYPE_CHECKING:
    from pathlib import Path

DIR = "deploy/scanners"
MANIFEST = f"{DIR}/scanners.toml"

# A scanner's name becomes its image, container, compose service and directory
# names, so it is held to what all of them accept.
_NAME_RE = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*")
# A tool's name becomes the ARGs its scanner's Dockerfile takes its source
# as, <NAME>_SOURCE_TAG and <NAME>_SOURCE_SHA256, which take no hyphen.
_TOOL_NAME_RE = re.compile(r"[a-z][a-z0-9]*")
# A SHA-256 as the manifest writes it, and an image's index digest.
_SHA256_RE = re.compile(r"[0-9a-f]{64}")
_DIGEST_RE = re.compile(r"sha256:[0-9a-f]{64}")


@dataclass(frozen=True, slots=True)
class ToolPin:
    """One [[scanner.tool]] table: a tool baked into a scanner's image, whose
    Dockerfile builds it from the source archive of the release tag
    source_tag names, checked against source_sha256."""

    name: str
    releases: str
    channel: str
    version: str
    source_tag: str
    source_sha256: str

    def args(self) -> tuple[tuple[str, str, str], ...]:
        """The ARGs the scanner's Dockerfile takes the source as, each with
        the field that pins it and its value."""
        prefix = self.name.upper()
        return (
            (f"{prefix}_SOURCE_TAG", "source_tag", self.source_tag),
            (f"{prefix}_SOURCE_SHA256", "source_sha256", self.source_sha256),
        )


@dataclass(frozen=True, slots=True)
class ScannerPin:
    """One [[scanner]] table. It holds exactly one form of the upstream build:
    image and digest, or release_file and release_file_sha256, and the other
    form's two fields are empty. templates_version and templates_sha256 are
    empty for a scanner that bakes in no templates, which is all but nuclei,
    and the three wordlist fields for one that bakes in no wordlists, which is
    all but feroxbuster. tools are the entry's [[scanner.tool]] tables, in
    file order."""

    name: str
    releases: str
    channel: str
    version: str
    image: str = ""
    digest: str = ""
    release_file: str = ""
    release_file_sha256: str = ""
    templates_version: str = ""
    templates_sha256: str = ""
    wordlists_version: str = ""
    wordlist_safe_sha256: str = ""
    wordlist_attack_sha256: str = ""
    tools: tuple[ToolPin, ...] = ()

    def ref(self) -> str:
        """The upstream image as its Dockerfile's ARG SCANNER_IMAGE names it,
        or empty for a scanner built from a release file."""
        return f"{self.image}@{self.digest}" if self.image else ""


@dataclass(frozen=True, slots=True)
class TorPin:
    """The [tor] table: Tor's Debian package from the Tor Project's
    repository, and the SHA-256 of the key apt checks that repository with.
    package always starts with version and a hyphen."""

    releases: str
    channel: str
    version: str
    package: str
    keyring_sha256: str

    def args(self) -> tuple[tuple[str, str, str], ...]:
        """The ARGs deploy/tor/Dockerfile takes the pin as, each with the
        field that pins it and its value."""
        return (
            ("TOR_PACKAGE", "package", self.package),
            ("TOR_KEYRING_SHA256", "keyring_sha256", self.keyring_sha256),
        )


# An entry's string fields. Its tools come from its tool key, an array of
# tables.
_FIELDS = tuple(field.name for field in fields(ScannerPin) if field.name != "tools")
_TOOLS_KEY = "tool"
_REQUIRED = frozenset({"name", "releases", "channel", "version"})
_TOOL_FIELDS = tuple(field.name for field in fields(ToolPin))
_TOR_KEY = "tor"
_TOR_FIELDS = tuple(field.name for field in fields(TorPin))
# The two forms of the upstream build an entry pins, each a pair of fields.
_IMAGE_FORM = ("image", "digest")
_RELEASE_FILE_FORM = ("release_file", "release_file_sha256")
# The fields that hold a file's SHA-256, which an image build checks the
# file against.
_SHA256_FIELDS = (
    "release_file_sha256",
    "templates_sha256",
    "wordlist_safe_sha256",
    "wordlist_attack_sha256",
    "source_sha256",
    "keyring_sha256",
)


def load(root: Path) -> list[ScannerPin]:
    """The entries of root's scanners.toml, in file order. A file without any
    is no scanner bundled, an empty list.

    Raises:
        OSError: the file cannot be read.
        ValueError: it is not TOML, or an entry or one of its tools is not a
            table, lacks a field, holds a field that is not a non-empty string
            or that the format does not define, has a malformed name, or
            repeats an earlier name, or a tool's source_tag is not its
            version or v and its version. The message names the entry, and the
            tool, by position and, when it has one, name.
    """
    entries = _read(root).get("scanner", [])
    if not _is_list(entries):
        msg = f"{MANIFEST}: scanner must be an array of tables, written [[scanner]]"
        raise ValueError(msg)
    pins: list[ScannerPin] = []
    seen: set[str] = set()
    for number, entry in enumerate(entries, start=1):
        pin = _pin(number, entry)
        if pin.name in seen:
            msg = f"{MANIFEST}: scanner {number} repeats the name {pin.name}"
            raise ValueError(msg)
        seen.add(pin.name)
        pins.append(pin)
    return pins


def load_tor(root: Path) -> TorPin:
    """The [tor] table of root's scanners.toml.

    Raises:
        OSError: the file cannot be read.
        ValueError: it is not TOML, has no [tor] table, or the table lacks a
            field, holds a field that is not a non-empty string or that the
            format does not define, a keyring_sha256 that is not 64 lowercase
            hex digits, or a package that does not start with version and a
            hyphen. The message names the field.
    """
    table = _read(root).get(_TOR_KEY)
    if table is None:
        msg = f"{MANIFEST} has no [{_TOR_KEY}] table"
        raise ValueError(msg)
    if not _is_table(table):
        msg = f"{MANIFEST}: {_TOR_KEY} must be a table, written [{_TOR_KEY}]"
        raise ValueError(msg)
    where = f"{MANIFEST}: [{_TOR_KEY}]"
    unknown = sorted(set(table) - set(_TOR_FIELDS))
    if unknown:
        msg = f"{where} has fields the format does not define: {', '.join(unknown)}"
        raise ValueError(msg)
    values = _strings(where, table, _TOR_FIELDS, frozenset(_TOR_FIELDS))
    _check_hashes(where, values)
    # A Debian version is the upstream version, a hyphen and the packaging
    # revision, so this holds version to the tor the image installs.
    if not values["package"].startswith(f"{values['version']}-"):
        msg = (
            f"{where}: package {values['package']!r} must start with {values['version']}-, "
            "the version and a hyphen"
        )
        raise ValueError(msg)
    return TorPin(**values)


def _read(root: Path) -> dict[str, object]:
    """root's scanners.toml, decoded. Raises OSError when it cannot be read
    and ValueError when it is not TOML."""
    try:
        return tomllib.loads((root / MANIFEST).read_text(encoding="utf-8"))
    except tomllib.TOMLDecodeError as exc:
        msg = f"{MANIFEST} is not valid TOML: {exc}"
        raise ValueError(msg) from exc


def _pin(number: int, entry: object) -> ScannerPin:
    """Entry number of the manifest, checked field by field."""
    where = f"{MANIFEST}: scanner {number}"
    if not _is_table(entry):
        msg = f"{where} is not a table"
        raise ValueError(msg)
    name = entry.get("name")
    if isinstance(name, str) and name:
        where += f" ({name})"
    unknown = sorted(set(entry) - {*_FIELDS, _TOOLS_KEY})
    if unknown:
        msg = f"{where} has fields the format does not define: {', '.join(unknown)}"
        raise ValueError(msg)
    values = _strings(where, entry, _FIELDS, _REQUIRED)
    if not _NAME_RE.fullmatch(values["name"]):
        msg = (
            f"{where}: name {values['name']!r} must be lowercase letters and digits, "
            "joined by single hyphens"
        )
        raise ValueError(msg)
    _check_form(where, values)
    _check_hashes(where, values)
    return ScannerPin(**values, tools=_tools(where, entry.get(_TOOLS_KEY, [])))


def _tools(where: str, tables: object) -> tuple[ToolPin, ...]:
    """The [[scanner.tool]] tables of the entry where names, each checked
    field by field."""
    if not _is_list(tables):
        msg = f"{where}: {_TOOLS_KEY} must be an array of tables, written [[scanner.tool]]"
        raise ValueError(msg)
    tools: list[ToolPin] = []
    for number, table in enumerate(tables, start=1):
        at = f"{where}, tool {number}"
        if not _is_table(table):
            msg = f"{at} is not a table"
            raise ValueError(msg)
        name = table.get("name")
        if isinstance(name, str) and name:
            at += f" ({name})"
        unknown = sorted(set(table) - set(_TOOL_FIELDS))
        if unknown:
            msg = f"{at} has fields the format does not define: {', '.join(unknown)}"
            raise ValueError(msg)
        values = _strings(at, table, _TOOL_FIELDS, frozenset(_TOOL_FIELDS))
        if not _TOOL_NAME_RE.fullmatch(values["name"]):
            msg = (
                f"{at}: name {values['name']!r} must be lowercase letters and digits, "
                "starting with a letter"
            )
            raise ValueError(msg)
        if any(tool.name == values["name"] for tool in tools):
            msg = f"{where}, tool {number} repeats the name {values['name']}"
            raise ValueError(msg)
        _check_hashes(at, values)
        _check_tag(at, values)
        tools.append(ToolPin(**values))
    return tuple(tools)


def _strings(
    where: str, table: dict[str, object], keys: tuple[str, ...], required: frozenset[str]
) -> dict[str, str]:
    """table's keys that it sets, each a non-empty string, and each of
    required set."""
    values: dict[str, str] = {}
    for key in keys:
        value = table.get(key)
        if value is None:
            if key not in required:
                continue
            msg = f"{where} has no {key}"
            raise ValueError(msg)
        if not isinstance(value, str) or not value:
            msg = f"{where}: {key} must be a non-empty string"
            raise ValueError(msg)
        values[key] = value
    return values


def _check_form(where: str, values: dict[str, str]) -> None:
    """values must hold both fields of exactly one of the two forms."""
    image = any(key in values for key in _IMAGE_FORM)
    release_file = any(key in values for key in _RELEASE_FILE_FORM)
    if image and release_file:
        msg = f"{where} sets both image and release_file, and pins one of the two"
        raise ValueError(msg)
    if not image and not release_file:
        msg = f"{where} has neither image and digest nor release_file and release_file_sha256"
        raise ValueError(msg)
    for key in _IMAGE_FORM if image else _RELEASE_FILE_FORM:
        if key not in values:
            msg = f"{where} has no {key}"
            raise ValueError(msg)


def _check_hashes(where: str, values: dict[str, str]) -> None:
    """Each hash in values must have its shape: a SHA-256 as 64 lowercase hex
    digits, and digest as sha256: and those, as the image build and docker
    take them. A hash pasted in another shape, such as GitHub's sha256:<hex>
    for a release file, fails here and not in the image build."""
    digest = values.get("digest")
    if digest is not None and not _DIGEST_RE.fullmatch(digest):
        msg = f"{where}: digest must be sha256: and 64 lowercase hex digits, not {digest!r}"
        raise ValueError(msg)
    for key in _SHA256_FIELDS:
        value = values.get(key)
        if value is not None and not _SHA256_RE.fullmatch(value):
            msg = f"{where}: {key} must be 64 lowercase hex digits, with no sha256:, not {value!r}"
            raise ValueError(msg)


def _check_tag(where: str, values: dict[str, str]) -> None:
    """A tool's source_tag must name the release its version does, as the
    version or v and the version, so a bump that moves one moves both."""
    version, tag = values["version"], values["source_tag"]
    if tag not in {version, f"v{version}"}:
        msg = f"{where}: source_tag {tag!r} must be its version, {version} or v{version}"
        raise ValueError(msg)


def _is_table(value: object) -> TypeGuard[dict[str, object]]:
    """A decoded TOML table. Its keys are always strings."""
    return isinstance(value, dict)


def _is_list(value: object) -> TypeGuard[list[object]]:
    """A decoded TOML array."""
    return isinstance(value, list)
