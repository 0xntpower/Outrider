"""make.py pin-images: move each base image's digest to the one its tag names now.

tools/make/tool-versions.env holds every base image once, as a `<KEY>_IMAGE`
key whose value is `repo:tag@sha256:<index digest>`, and the files image_files
lists carry the same text (make.py pins holds them equal). pin_images resolves
each key's repo:tag to the digest its registry names today and, for each key
that moved, rewrites every whole occurrence of the old reference in the
manifest and those files, leaving every other byte as it was.

Imported on the host through cli.py, so it stays on the standard library and
Python 3.11.
"""

from __future__ import annotations

import json
import re
from typing import TYPE_CHECKING, TypeGuard

from . import runner, toolversions

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping, Sequence
    from pathlib import Path

_IMAGE_SUFFIX = "_IMAGE"
_DIGEST_RE = re.compile(r"sha256:[0-9a-f]{64}")
# Anything that can continue an image reference. A reference is replaced only
# where it stands whole, so nginx:1@sha256:ab never matches inside
# nginx:1@sha256:abc, nor alpine:3.20 inside alpine:3.20.1.
_REF_CHAR = r"[A-Za-z0-9._/:@-]"
_INSPECT_TIMEOUT_S = 60.0


class ImageDigestError(Exception):
    """A tag whose current digest cannot be resolved."""


class PinImagesError(Exception):
    """pin_images could not pin every key it was asked to.

    The message says why, one line a key. changed names the keys pinned
    anyway, their references already rewritten.
    """

    def __init__(self, failures: Sequence[str], changed: Sequence[str]) -> None:
        super().__init__("\n".join(failures))
        self.changed = tuple(changed)


def image_keys(manifest: Mapping[str, str]) -> list[str]:
    """Every manifest key that pins an image, in the manifest's order."""
    return [key for key in manifest if key.endswith(_IMAGE_SUFFIX)]


def image_files(root: Path) -> list[Path]:
    """Every file besides the manifest that names a pinned image, and so every
    file pin_images rewrites: the Dockerfiles make.py pins checks."""
    return [path for path in toolversions.repo_files(root) if toolversions.is_dockerfile(path.name)]


def pin_images(root: Path, keys: Sequence[str] | None, resolve: Callable[[str], str]) -> list[str]:
    """Move each key in keys (every _IMAGE key when None) to the digest resolve
    gives for its repo:tag, and answer the keys that moved, in the order given.

    resolve takes a repo:tag and answers sha256:<hex>, raising
    ImageDigestError when it cannot. Raises PinImagesError for a key the
    manifest does not pin, before anything is resolved, and for a tag that
    cannot be resolved, after every other key is written.
    """
    manifest = toolversions.load_tool_versions(root)
    known = image_keys(manifest)
    selected = known if keys is None else list(dict.fromkeys(keys))
    if not known:
        raise PinImagesError([f"{toolversions.MANIFEST} is missing or names no image key"], [])
    unknown = [
        f"{key} is not an image key in {toolversions.MANIFEST}"
        for key in selected
        if key not in known
    ]
    if unknown:
        raise PinImagesError([*unknown, f"image keys: {', '.join(known)}"], [])
    moves: dict[str, str] = {}
    moved: list[str] = []
    failures: list[str] = []
    for key in selected:
        old = manifest[key]
        name_tag = old.partition("@")[0]
        try:
            new = f"{name_tag}@{resolve(name_tag)}"
        except ImageDigestError as exc:
            failures.append(f"{key}: {exc}")
            continue
        if new != old:
            moves[old] = new
            moved.append(key)
    if moves:
        _rewrite(root, moves)
    if failures:
        raise PinImagesError(failures, moved)
    return moved


def _rewrite(root: Path, moves: Mapping[str, str]) -> None:
    """Replace each old reference in moves with its new one wherever it stands
    whole, in the manifest and every image file. Files are read and written as
    bytes, so line endings and every other byte stay."""
    alternatives = "|".join(re.escape(old) for old in moves)
    pattern = re.compile(f"(?<!{_REF_CHAR})(?:{alternatives})(?!{_REF_CHAR})")
    for path in (root / toolversions.MANIFEST, *image_files(root)):
        text = path.read_bytes().decode("utf-8")
        rewritten = pattern.sub(lambda match: moves[match.group(0)], text)
        if rewritten != text:
            path.write_bytes(rewritten.encode("utf-8"))


def docker_digest(root: Path, ref: str) -> str:
    """The digest ref's registry names for it now: the index's for a
    multi-platform tag, as `docker buildx imagetools inspect` reports it.
    Raises ImageDigestError, with docker's own words, when it cannot."""
    cmd = ["docker", "buildx", "imagetools", "inspect", ref, "--format", "{{json .Manifest}}"]
    result = runner.run(cmd, cwd=root, timeout_s=_INSPECT_TIMEOUT_S)
    if not result.ok:
        msg = f"cannot resolve {ref}: {result.combined}"
        raise ImageDigestError(msg)
    return parse_digest(ref, result.stdout)


def parse_digest(ref: str, text: str) -> str:
    """The sha256 digest of the descriptor imagetools printed for ref."""
    try:
        descriptor: object = json.loads(text)
    except json.JSONDecodeError as exc:
        msg = f"docker printed no JSON descriptor for {ref}: {exc}"
        raise ImageDigestError(msg) from exc
    digest = descriptor.get("digest") if _is_object(descriptor) else None
    if not isinstance(digest, str) or _DIGEST_RE.fullmatch(digest) is None:
        msg = f"docker printed no sha256 digest for {ref}: {text.strip()}"
        raise ImageDigestError(msg)
    return digest


def _is_object(value: object) -> TypeGuard[dict[str, object]]:
    """A decoded JSON object. Its keys are always strings."""
    return isinstance(value, dict)
