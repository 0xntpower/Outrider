"""Pin enforcement: every consumer of tools/make/tool-versions.env must match it.

Tools that cannot read an env file carry their pins inline: a Dockerfile's
`ARG <KEY>_IMAGE=` defaults and literal FROM images, go.mod's go and toolchain
lines, src/web's @biomejs/biome devDependency and biome.json's $schema URL.
check_versions holds each to the manifest, and holds the manifest's GO_IMAGE
and NODE_IMAGE tags to GO_VERSION and NODE_VERSION. It only reads files, so it costs
well under a second wherever the gate runs. A consumer that does not exist yet
is skipped: there is nothing to drift.

A scanner's upstream build is pinned in deploy/scanners/scanners.toml instead,
which only /scanner-upgrade moves. Each deploy/scanners/<name>/Dockerfile takes
an upstream image as ARG SCANNER_IMAGE, or a release file as ARG
SCANNER_VERSION, RELEASE_FILE and RELEASE_FILE_SHA256. nuclei's takes its
templates release as ARG TEMPLATES_VERSION and TEMPLATES_SHA256, and
feroxbuster's its wordlists as ARG WORDLISTS_VERSION, WORDLIST_SAFE_SHA256 and
WORDLIST_ATTACK_SHA256. A tool baked into a scanner's image, a [[scanner.tool]]
of its entry, is built from its release's source archive, which comes in as
ARG <NAME>_SOURCE_TAG and <NAME>_SOURCE_SHA256, as nuclei's katana comes in as
KATANA_SOURCE_TAG and KATANA_SOURCE_SHA256. check_versions holds each to the
scanner's entry, and every entry to having a Dockerfile. deploy/tor/Dockerfile
takes the Tor client's package as ARG TOR_PACKAGE and its signing key's SHA-256
as ARG TOR_KEYRING_SHA256, which check_versions holds to scanners.toml's [tor]
table, and its base image as ARG DEBIAN_IMAGE, held to the manifest.

Imported on the host through cli.py, so it stays on the standard library and
Python 3.11.
"""

from __future__ import annotations

import json
import os
import re
from functools import partial
from pathlib import Path, PurePosixPath
from typing import TYPE_CHECKING, TypeGuard

from . import scanners

if TYPE_CHECKING:
    from collections.abc import Callable, Collection, Mapping

    # (path relative to the root, the file's text, the manifest) -> problems
    Checker = Callable[[str, str, Mapping[str, str]], list[str]]

MANIFEST = "tools/make/tool-versions.env"
WEB_DIR = "src/web"

# Never ours to pin: git internals, installed packages and build output.
_PRUNED_DIRS = frozenset({".git", "node_modules", "_dist"})

_GO_RE = re.compile(r"^go\s+(\S+)\s*$", re.MULTILINE)
_TOOLCHAIN_RE = re.compile(r"^toolchain\s+(\S+)\s*$", re.MULTILINE)
_SCHEMA_RE = re.compile(r'"\$schema"\s*:\s*"([^"]+)"')
_IMAGE_SUFFIX = "_IMAGE"
# The ARGs a scanner's Dockerfile takes a tool's source as, with the tool's
# name in capitals.
_TOOL_SOURCE_ARG_RE = re.compile(r"([A-Z][A-Z0-9]*)_SOURCE_(?:TAG|SHA256)")
_FROM_ALIAS_WORDS = 3

# (image key, version key, image repository): the image whose tag must start
# with <repository>:<version>-, so a version bump cannot leave the image behind.
_VERSIONED_IMAGES = (("GO_IMAGE", "GO_VERSION", "golang"), ("NODE_IMAGE", "NODE_VERSION", "node"))

# deploy/scanners/<name>/Dockerfile, as path parts relative to the root.
_SCANNER_DIR_PARTS = PurePosixPath(scanners.DIR).parts
_SCANNER_DOCKERFILE = "Dockerfile"
# The ARG a scanner's Dockerfile takes its upstream image as. It is pinned by
# the scanner's entry, never by the manifest.
_SCANNER_IMAGE_ARG = "SCANNER_IMAGE"
# The Tor client image's Dockerfile, held to scanners.toml's [tor] table.
_TOR_DOCKERFILE = "deploy/tor/Dockerfile"


def load_tool_versions(root: Path) -> dict[str, str]:
    """The manifest's KEY=VALUE pairs. Blank lines and # comments are skipped.
    A missing or unreadable manifest gives an empty dict, which check_versions
    reports."""
    try:
        raw = (root / MANIFEST).read_text(encoding="utf-8")
    except OSError:
        return {}
    versions: dict[str, str] = {}
    for raw_line in raw.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        versions[key.strip()] = value.strip()
    return versions


def check_versions(root: Path) -> list[str]:
    """Every pin in the tree that differs from the manifest, one sentence each
    naming the file, what it says and what the manifest says. Empty when every
    pin matches."""
    manifest = load_tool_versions(root)
    if not manifest:
        return [f"{MANIFEST} is missing or empty, and every pin is checked against it"]
    problems = _check_image_versions(manifest)
    try:
        pins = _scanner_pins(root)
    except OSError as exc:
        problems.append(f"{scanners.MANIFEST} cannot be read: {exc}")
        pins = None
    except ValueError as exc:
        problems.append(str(exc))
        pins = None
    tor: scanners.TorPin | None = None
    if pins is not None and (root / _TOR_DOCKERFILE).is_file():
        try:
            tor = scanners.load_tor(root)
        except OSError as exc:
            problems.append(f"{scanners.MANIFEST} cannot be read: {exc}")
        except ValueError as exc:
            problems.append(str(exc))
    if pins is not None:
        problems.extend(_check_scanner_entries(root, pins))
    for path, checker in _consumers(root, pins, tor):
        rel = path.relative_to(root).as_posix()
        try:
            text = path.read_text(encoding="utf-8")
        except OSError as exc:
            problems.append(f"{rel} cannot be read: {exc}")
            continue
        problems.extend(checker(rel, text, manifest))
    return problems


def _check_image_versions(manifest: Mapping[str, str]) -> list[str]:
    """Each _VERSIONED_IMAGES image's tag must start with <repository>:<version>-.
    A pair with either key missing is left to the checks that need that key."""
    problems: list[str] = []
    for image_key, version_key, repository in _VERSIONED_IMAGES:
        image = manifest.get(image_key)
        version = manifest.get(version_key)
        if image is None or version is None:
            continue
        want = f"{repository}:{version}-"
        if not image.startswith(want):
            problems.append(
                f"{MANIFEST}: {image_key}={image}, but {version_key}={version} needs a {want} tag"
            )
    return problems


def repo_files(root: Path) -> list[Path]:
    """Every file in the tree a pin can sit in, directory by directory, each
    sorted by name.

    .git, node_modules and _dist are pruned. A directory holding its own .git
    is a nested checkout (a worktree under .claude/worktrees, say), pinned by
    its own branch, and is not entered.
    """
    found: list[Path] = []
    top = os.fspath(root)
    for dirpath, dirnames, filenames in os.walk(top):
        if dirpath != top and (".git" in dirnames or ".git" in filenames):
            dirnames.clear()
            continue
        dirnames[:] = sorted(d for d in dirnames if d not in _PRUNED_DIRS)
        found.extend(Path(dirpath, name) for name in sorted(filenames))
    return found


def is_dockerfile(name: str) -> bool:
    """A file name docker build reads as a Dockerfile."""
    return name == "Dockerfile" or name.endswith(".Dockerfile")


def _scanner_pins(root: Path) -> dict[str, scanners.ScannerPin]:
    """scanners.toml's entries by name, and none when the file does not exist.
    Raises what scanners.load raises."""
    if not (root / scanners.MANIFEST).is_file():
        return {}
    return {pin.name: pin for pin in scanners.load(root)}


def _check_scanner_entries(root: Path, pins: Mapping[str, scanners.ScannerPin]) -> list[str]:
    """Every scanners.toml entry must have the Dockerfile that builds it."""
    problems: list[str] = []
    for name in pins:
        rel = PurePosixPath(scanners.DIR, name, _SCANNER_DOCKERFILE).as_posix()
        if not (root / rel).is_file():
            problems.append(
                f"{scanners.MANIFEST} has an entry for {name}, but {rel} does not exist"
            )
    return problems


def _scanner_name(root: Path, path: Path) -> str | None:
    """The scanner path builds when it is deploy/scanners/<name>/Dockerfile,
    or None for any other file."""
    parts = path.relative_to(root).parts
    prefix = len(_SCANNER_DIR_PARTS)
    if (
        len(parts) == prefix + 2
        and parts[:prefix] == _SCANNER_DIR_PARTS
        and parts[-1] == _SCANNER_DOCKERFILE
    ):
        return parts[prefix]
    return None


def _consumers(
    root: Path, pins: Mapping[str, scanners.ScannerPin] | None, tor: scanners.TorPin | None
) -> list[tuple[Path, Checker]]:
    """Every pin consumer that exists, with the check that applies to it.
    go.mod files and Dockerfiles are found wherever repo_files finds them.
    pins is None when scanners.toml cannot be read, and tor None when its
    [tor] table cannot, both of which check_versions has reported, so a
    scanner's or the Tor image's Dockerfile is then held to the manifest
    alone."""
    found: list[tuple[Path, Checker]] = []
    for path in repo_files(root):
        if path.name == "go.mod":
            found.append((path, _check_go_mod))
        elif is_dockerfile(path.name):
            name = _scanner_name(root, path)
            if name is not None:
                found.append((path, partial(_check_scanner_dockerfile, name, pins)))
            elif path == root / _TOR_DOCKERFILE:
                found.append((path, partial(_check_tor_dockerfile, tor)))
            else:
                found.append((path, _check_dockerfile))
    web: tuple[tuple[str, Checker], ...] = (
        ("package.json", _check_package_json),
        ("biome.json", _check_biome_schema),
    )
    for name, checker in web:
        path = root / WEB_DIR / name
        if path.is_file():
            found.append((path, checker))
    return found


def _check_go_mod(rel: str, text: str, manifest: Mapping[str, str]) -> list[str]:
    """The go line must name GO_VERSION. A toolchain line is not required: one
    equal to the go line is redundant, and Go 1.27 refuses to build until go
    mod tidy removes it. One that is present must still name GO_VERSION, so it
    cannot carry a stale version."""
    want = manifest.get("GO_VERSION")
    if not want:
        return [f"{rel}: {MANIFEST} has no GO_VERSION to check it against"]
    problems: list[str] = []
    go = _GO_RE.search(text)
    if go is None:
        problems.append(f"{rel} has no go line, expected go {want} (GO_VERSION)")
    elif go.group(1) != want:
        problems.append(f"{rel} says go {go.group(1)}, expected go {want} (GO_VERSION)")
    toolchain = _TOOLCHAIN_RE.search(text)
    if toolchain is not None and toolchain.group(1) != f"go{want}":
        problems.append(
            f"{rel} says toolchain {toolchain.group(1)}, expected toolchain go{want} (GO_VERSION)"
        )
    return problems


def _check_dockerfile(
    rel: str, text: str, manifest: Mapping[str, str], *, exempt: Collection[str] = ()
) -> list[str]:
    """Each `ARG <KEY>_IMAGE=<default>` must equal the manifest's KEY, and each
    literal FROM image must equal the manifest entry with the same repo:tag.
    FROM ${VAR}, FROM <earlier stage> and FROM scratch name no image here. An
    ARG named in exempt is pinned elsewhere and left alone."""
    by_ref = {
        value.partition("@")[0]: (key, value)
        for key, value in manifest.items()
        if key.endswith(_IMAGE_SUFFIX)
    }
    stages: set[str] = set()
    problems: list[str] = []
    for number, line in enumerate(text.splitlines(), start=1):
        words = line.split()
        if not words:
            continue
        where = f"{rel}:{number}"
        instruction = words[0].upper()
        if instruction == "ARG" and len(words) > 1:
            key, sep, value = words[1].partition("=")
            if sep and key.endswith(_IMAGE_SUFFIX) and key not in exempt:
                problems.extend(_check_arg_image(where, key, value, manifest))
        elif instruction == "FROM":
            args = [word for word in words[1:] if not word.startswith("--")]
            if not args:
                continue
            image = args[0]
            if "$" not in image and image.lower() not in stages | {"scratch"}:
                problems.extend(_check_from_image(where, image, by_ref))
            if len(args) >= _FROM_ALIAS_WORDS and args[1].upper() == "AS":
                stages.add(args[2].lower())
    return problems


def _check_scanner_dockerfile(
    name: str,
    pins: Mapping[str, scanners.ScannerPin] | None,
    rel: str,
    text: str,
    manifest: Mapping[str, str],
) -> list[str]:
    """A scanner's Dockerfile: its base images as every Dockerfile's, except
    ARG SCANNER_IMAGE, which with the release file, templates and wordlist
    ARGs and each tool's source ARGs must equal the scanner's entry in
    scanners.toml. An ARG for a field the entry leaves out must not be
    there, nor a source ARG of a tool it has none of. SCANNER_VERSION is held
    only for a release file, which the version
    names. Only an ARG with a default pins anything: a bare `ARG KEY` in a
    stage brings the global into scope."""
    pin = pins.get(name) if pins is not None else None
    problems = _check_dockerfile(rel, text, manifest, exempt=(_SCANNER_IMAGE_ARG,))
    if pins is None:
        return problems
    if pin is None:
        problems.append(
            f"{rel} builds the scanner {name}, which has no entry in {scanners.MANIFEST}"
        )
        return problems
    pinned = [
        (_SCANNER_IMAGE_ARG, "image@digest", pin.ref()),
        ("RELEASE_FILE", "release_file", pin.release_file),
        ("RELEASE_FILE_SHA256", "release_file_sha256", pin.release_file_sha256),
        ("TEMPLATES_VERSION", "templates_version", pin.templates_version),
        ("TEMPLATES_SHA256", "templates_sha256", pin.templates_sha256),
        ("WORDLISTS_VERSION", "wordlists_version", pin.wordlists_version),
        ("WORDLIST_SAFE_SHA256", "wordlist_safe_sha256", pin.wordlist_safe_sha256),
        ("WORDLIST_ATTACK_SHA256", "wordlist_attack_sha256", pin.wordlist_attack_sha256),
    ]
    if pin.release_file:
        pinned.append(("SCANNER_VERSION", "version", pin.version))
    pinned.extend(
        (arg, f"tool {tool.name}'s {field}", value)
        for tool in pin.tools
        for arg, field, value in tool.args()
    )
    defaults = _arg_defaults(text)
    for key, field, want in pinned:
        entry_says = (
            f"{name}'s {field} in {scanners.MANIFEST} is {want}"
            if want
            else f"{name} has no {field} in {scanners.MANIFEST}"
        )
        problems.extend(_check_arg(rel, defaults, key, want, entry_says))
    # A source ARG no tool of the entry pins is left from a tool that went.
    keys = {key for key, _, _ in pinned}
    problems.extend(
        f"{rel}:{number}: ARG {arg}={value}, but {name} has no tool "
        f"{match.group(1).lower()} in {scanners.MANIFEST}"
        for number, arg, value in defaults
        if arg not in keys and (match := _TOOL_SOURCE_ARG_RE.fullmatch(arg))
    )
    return problems


def _check_tor_dockerfile(
    tor: scanners.TorPin | None, rel: str, text: str, manifest: Mapping[str, str]
) -> list[str]:
    """The Tor image's Dockerfile: its base image as every Dockerfile's, and
    ARG TOR_PACKAGE and ARG TOR_KEYRING_SHA256 equal to scanners.toml's [tor]
    table. tor is None when the table cannot be read."""
    problems = _check_dockerfile(rel, text, manifest)
    if tor is None:
        return problems
    defaults = _arg_defaults(text)
    for key, field, want in tor.args():
        entry_says = f"[tor]'s {field} in {scanners.MANIFEST} is {want}"
        problems.extend(_check_arg(rel, defaults, key, want, entry_says))
    return problems


def _check_arg(
    rel: str, defaults: list[tuple[int, str, str]], key: str, want: str, entry_says: str
) -> list[str]:
    """Each default of ARG key in defaults must equal want, and one must be
    there when want is not empty. entry_says is what the pin says, for the
    message."""
    found = [(number, value) for number, arg, value in defaults if arg == key]
    problems = [f"{rel} has no ARG {key}, but {entry_says}"] if not found and want else []
    problems.extend(
        f"{rel}:{number}: ARG {key}={value}, but {entry_says}"
        for number, value in found
        if value != want
    )
    return problems


def _arg_defaults(text: str) -> list[tuple[int, str, str]]:
    """Each `ARG KEY=default` of a Dockerfile as (line number, KEY, default).
    A bare `ARG KEY` sets no default and is left out."""
    found: list[tuple[int, str, str]] = []
    for number, line in enumerate(text.splitlines(), start=1):
        words = line.split()
        if len(words) > 1 and words[0].upper() == "ARG":
            key, sep, value = words[1].partition("=")
            if sep:
                found.append((number, key, value))
    return found


def _check_arg_image(where: str, key: str, value: str, manifest: Mapping[str, str]) -> list[str]:
    want = manifest.get(key)
    if want is None:
        return [f"{where}: ARG {key} has no {key} entry in {MANIFEST} to pin it"]
    if value != want:
        return [f"{where}: ARG {key}={value}, but {MANIFEST} has {key}={want}"]
    return []


def _check_from_image(where: str, image: str, by_ref: Mapping[str, tuple[str, str]]) -> list[str]:
    entry = by_ref.get(image.partition("@")[0])
    if entry is None:
        return [f"{where}: FROM {image} has no {_IMAGE_SUFFIX} entry in {MANIFEST} to pin it"]
    key, want = entry
    if image != want:
        return [f"{where}: FROM {image}, but {MANIFEST} has {key}={want}"]
    return []


def _is_object(value: object) -> TypeGuard[dict[str, object]]:
    """A decoded JSON object. Its keys are always strings."""
    return isinstance(value, dict)


def _check_package_json(rel: str, text: str, manifest: Mapping[str, str]) -> list[str]:
    """devDependencies pins @biomejs/biome to exactly BIOME_VERSION."""
    want = manifest.get("BIOME_VERSION")
    if not want:
        return [f"{rel}: {MANIFEST} has no BIOME_VERSION to check @biomejs/biome against"]
    try:
        data: object = json.loads(text)
    except json.JSONDecodeError as exc:
        return [f"{rel} is not valid JSON: {exc}"]
    deps = data.get("devDependencies") if _is_object(data) else None
    found = deps.get("@biomejs/biome") if _is_object(deps) else None
    if found is None:
        return [f"{rel}: devDependencies has no @biomejs/biome, expected {want} (BIOME_VERSION)"]
    if found != want:
        return [f"{rel}: @biomejs/biome is {found}, expected exactly {want} (BIOME_VERSION)"]
    return []


def _check_biome_schema(rel: str, text: str, manifest: Mapping[str, str]) -> list[str]:
    """The $schema URL names BIOME_VERSION as a path segment."""
    want = manifest.get("BIOME_VERSION")
    if not want:
        return [f"{rel}: {MANIFEST} has no BIOME_VERSION to check $schema against"]
    match = _SCHEMA_RE.search(text)
    if match is None:
        return [f"{rel} has no $schema URL, expected one naming /{want}/ (BIOME_VERSION)"]
    if f"/{want}/" not in match.group(1):
        return [f"{rel}: $schema is {match.group(1)}, expected one naming /{want}/ (BIOME_VERSION)"]
    return []
