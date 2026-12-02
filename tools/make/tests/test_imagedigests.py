import json
from pathlib import Path

import pytest

from tools.make import imagedigests

MANIFEST = "tools/make/tool-versions.env"
DOCKERFILE = "deploy/gate/Dockerfile"


def write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(text.encode("utf-8"))


def read(path: Path) -> str:
    return path.read_bytes().decode("utf-8")


def test_pin_images_rewrites_manifest_and_dockerfiles(tmp_path: Path) -> None:
    write(tmp_path / MANIFEST, "NGINX_IMAGE=nginx:stable-alpine@sha256:old\n")
    write(tmp_path / DOCKERFILE, "FROM nginx:stable-alpine@sha256:old\n")
    changed = imagedigests.pin_images(tmp_path, None, lambda _ref: "sha256:new")
    assert changed == ["NGINX_IMAGE"]
    assert "sha256:new" in read(tmp_path / DOCKERFILE)
    assert "NGINX_IMAGE=nginx:stable-alpine@sha256:new" in read(tmp_path / MANIFEST)


def test_pin_images_unchanged_digest_reports_nothing(tmp_path: Path) -> None:
    write(tmp_path / MANIFEST, "NGINX_IMAGE=nginx:stable-alpine@sha256:same\n")
    assert imagedigests.pin_images(tmp_path, None, lambda _ref: "sha256:same") == []


def test_pin_images_moves_only_the_named_key_and_keeps_every_other_byte(tmp_path: Path) -> None:
    write(tmp_path / MANIFEST, "GO_IMAGE=golang:1@sha256:old\r\nNGINX_IMAGE=nginx:1@sha256:old\r\n")
    write(
        tmp_path / DOCKERFILE,
        "ARG GO_IMAGE=golang:1@sha256:old\r\nFROM ${GO_IMAGE}\r\nFROM golang:1@sha256:older\r\n",
    )
    changed = imagedigests.pin_images(
        tmp_path, ["GO_IMAGE"], {"golang:1": "sha256:new"}.__getitem__
    )
    assert changed == ["GO_IMAGE"]
    assert read(tmp_path / MANIFEST) == (
        "GO_IMAGE=golang:1@sha256:new\r\nNGINX_IMAGE=nginx:1@sha256:old\r\n"
    )
    assert read(tmp_path / DOCKERFILE) == (
        "ARG GO_IMAGE=golang:1@sha256:new\r\nFROM ${GO_IMAGE}\r\nFROM golang:1@sha256:older\r\n"
    )


def test_pin_images_pins_the_rest_when_a_tag_cannot_be_resolved(tmp_path: Path) -> None:
    write(tmp_path / MANIFEST, "GO_IMAGE=golang:1@sha256:old\nNGINX_IMAGE=nginx:gone@sha256:old\n")

    def resolve(ref: str) -> str:
        if ref == "nginx:gone":
            msg = "manifest unknown"
            raise imagedigests.ImageDigestError(msg)
        return "sha256:new"

    with pytest.raises(imagedigests.PinImagesError) as caught:
        imagedigests.pin_images(tmp_path, None, resolve)
    assert caught.value.changed == ("GO_IMAGE",)
    assert "NGINX_IMAGE" in str(caught.value)
    assert "manifest unknown" in str(caught.value)
    assert read(tmp_path / MANIFEST) == (
        "GO_IMAGE=golang:1@sha256:new\nNGINX_IMAGE=nginx:gone@sha256:old\n"
    )


def test_pin_images_unknown_key_resolves_and_writes_nothing(tmp_path: Path) -> None:
    write(tmp_path / MANIFEST, "GO_IMAGE=golang:1@sha256:old\nGO_VERSION=1\n")
    with pytest.raises(imagedigests.PinImagesError, match="GO_VERSION"):
        imagedigests.pin_images(tmp_path, ["GO_IMAGE", "GO_VERSION"], lambda _ref: "sha256:new")
    assert read(tmp_path / MANIFEST) == "GO_IMAGE=golang:1@sha256:old\nGO_VERSION=1\n"


def test_parse_digest_reads_the_descriptor_digest() -> None:
    digest = "sha256:" + "a" * 64
    descriptor = {"mediaType": "application/vnd.oci.image.index.v1+json", "digest": digest}
    assert imagedigests.parse_digest("nginx:1", json.dumps(descriptor)) == digest


@pytest.mark.parametrize(
    "text", ["not json", "[]", '{"digest": 1}', '{"digest": "sha256:short"}', "{}"]
)
def test_parse_digest_rejects_anything_but_a_sha256_descriptor(text: str) -> None:
    with pytest.raises(imagedigests.ImageDigestError, match="nginx:1"):
        imagedigests.parse_digest("nginx:1", text)
