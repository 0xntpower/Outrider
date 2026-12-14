# The egress image: the proxy that is the scanners' only way out, on
# distroless.
#
# `make.py images` builds it with the repo root as the context and passes the
# version, the commit and that commit's time. By hand:
#
#   docker build -f deploy/egress/Dockerfile --platform linux/amd64 \
#     --build-arg OUTRIDER_VERSION=0.1.0 -t ghcr.io/0xntpower/outrider-egress:0.1.0 .
#
# The base images are the ARG defaults below, the same repo:tag@sha256 text as
# tools/make/tool-versions.env, which `make.py pins` holds equal. amd64 only.

ARG GO_IMAGE=golang:1.27.5-bookworm@sha256:d4287285014a0f2664e06158c254c19ac707abbdc2120e66cf6a5b6b6d29ed8f
ARG DISTROLESS_IMAGE=gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab

# What the build stamps into the binary and the labels. The defaults match an
# unstamped `go build`.
ARG OUTRIDER_VERSION=dev
ARG OUTRIDER_COMMIT=
ARG OUTRIDER_BUILD_TIME=

# The proxy, static. The stage also makes the volume mount points, since
# distroless has no shell to make them in.
FROM ${GO_IMAGE} AS server
ARG OUTRIDER_VERSION
ARG OUTRIDER_COMMIT
ARG OUTRIDER_BUILD_TIME
WORKDIR /build/src/server
COPY src/server/ ./
RUN CGO_ENABLED=0 GOAMD64=v1 go build -trimpath \
      -ldflags "-s -w \
        -X outrider/internal/platform/buildinfo.Version=${OUTRIDER_VERSION} \
        -X outrider/internal/platform/buildinfo.Commit=${OUTRIDER_COMMIT} \
        -X outrider/internal/platform/buildinfo.BuildTime=${OUTRIDER_BUILD_TIME}" \
      -o /out/outrider-egress ./cmd/outrider-egress \
 && mkdir -p /out/mounts/scope /out/mounts/log

# No shell and no package manager: `outrider-egress healthcheck` is the
# image's health probe.
FROM ${DISTROLESS_IMAGE}
ARG OUTRIDER_VERSION
ARG OUTRIDER_COMMIT
LABEL org.opencontainers.image.title="Outrider egress" \
      org.opencontainers.image.description="The forward proxy that holds Outrider's scanners to the scan's scope" \
      org.opencontainers.image.source="https://github.com/0xntpower/Outrider" \
      org.opencontainers.image.url="https://github.com/0xntpower/Outrider" \
      org.opencontainers.image.version="${OUTRIDER_VERSION}" \
      org.opencontainers.image.revision="${OUTRIDER_COMMIT}" \
      org.opencontainers.image.licenses="Apache-2.0"
COPY --from=server /out/outrider-egress /outrider-egress
# The scope and refusal log volumes mount here. Docker gives an empty named
# volume the ownership of the first image that mounts it, so the mount points
# belong to the user egress runs as.
COPY --from=server --chown=65532:65532 /out/mounts/ /
# distroless's nonroot user, by number: a name is resolved from the image's
# passwd, which a host checking runAsNonRoot cannot read (hadolint DL3066).
USER 65532:65532
EXPOSE 3128
ENTRYPOINT ["/outrider-egress"]
