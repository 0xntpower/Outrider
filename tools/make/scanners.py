"""deploy/scanners/scanners.toml: the upstream scanners Outrider bundles,
each pinned by digest.

The file's header defines each field. `make.py pins` holds every scanner's
Dockerfile to its entry, and `make.py scanners test` runs the contract tests
of the scanners listed here.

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


@dataclass(frozen=True, slots=True)
class ScannerPin:
    """One [[scanner]] table. templates_version and templates_sha256 are empty
    for a scanner that bakes in no templates, which is all but nuclei."""

    name: str
    image: str
    releases: str
    channel: str
    version: str
    digest: str
    templates_version: str = ""
    templates_sha256: str = ""

    def ref(self) -> str:
        """The upstream image as its Dockerfile's ARG SCANNER_IMAGE names it."""
        return f"{self.image}@{self.digest}"


_FIELDS = tuple(field.name for field in fields(ScannerPin))
_OPTIONAL = frozenset({"templates_version", "templates_sha256"})


def load(root: Path) -> list[ScannerPin]:
    """The entries of root's scanners.toml, in file order. A file without any
    is no scanner bundled, an empty list.

    Raises:
        OSError: the file cannot be read.
        ValueError: it is not TOML, or an entry is not a table, lacks a field,
            holds a field that is not a non-empty string or that the format
            does not define, has a malformed name, or repeats an earlier
            entry's name. The message names the entry by its position and,
            when it has one, its name.
    """
    try:
        doc: dict[str, object] = tomllib.loads((root / MANIFEST).read_text(encoding="utf-8"))
    except tomllib.TOMLDecodeError as exc:
        msg = f"{MANIFEST} is not valid TOML: {exc}"
        raise ValueError(msg) from exc
    entries = doc.get("scanner", [])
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


def _pin(number: int, entry: object) -> ScannerPin:
    """Entry number of the manifest, checked field by field."""
    where = f"{MANIFEST}: scanner {number}"
    if not _is_table(entry):
        msg = f"{where} is not a table"
        raise ValueError(msg)
    name = entry.get("name")
    if isinstance(name, str) and name:
        where += f" ({name})"
    unknown = sorted(set(entry) - set(_FIELDS))
    if unknown:
        msg = f"{where} has fields the format does not define: {', '.join(unknown)}"
        raise ValueError(msg)
    values: dict[str, str] = {}
    for key in _FIELDS:
        value = entry.get(key)
        if value is None:
            if key in _OPTIONAL:
                continue
            msg = f"{where} has no {key}"
            raise ValueError(msg)
        if not isinstance(value, str) or not value:
            msg = f"{where}: {key} must be a non-empty string"
            raise ValueError(msg)
        values[key] = value
    if not _NAME_RE.fullmatch(values["name"]):
        msg = (
            f"{where}: name {values['name']!r} must be lowercase letters and digits, "
            "joined by single hyphens"
        )
        raise ValueError(msg)
    return ScannerPin(**values)


def _is_table(value: object) -> TypeGuard[dict[str, object]]:
    """A decoded TOML table. Its keys are always strings."""
    return isinstance(value, dict)


def _is_list(value: object) -> TypeGuard[list[object]]:
    """A decoded TOML array."""
    return isinstance(value, list)
