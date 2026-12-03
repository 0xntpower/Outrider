# The testssl.sh scanner image: upstream testssl.sh with Outrider's runner,
# which idles until the server drops a job into /job and runs testssl.sh for
# it.
#
# `make.py images` builds it with the repo root as the context and passes the
# version, the commit and that commit's time. By hand:
#
#   docker build -f deploy/scanners/testssl/Dockerfile --platform linux/amd64 \
#     --build-arg OUTRIDER_VERSION=0.1.0 -t ghcr.io/0xntpower/outrider-testssl:0.1.0 .
#
# GO_IMAGE is the same repo:tag@sha256 text as tools/make/tool-versions.env,
# and SCANNER_IMAGE the same as testssl's entry in deploy/scanners/scanners.toml.
# `make.py pins` holds both equal. amd64 only.

ARG GO_IMAGE=golang:1.27.4-bookworm@sha256:ce59b41415e2524ae99926fe1f37ce48ba8c194dcbd2a56a65436cdcefa2bd34
ARG SCANNER_IMAGE=ghcr.io/testssl/testssl.sh:3.2@sha256:3016ddbe55c426d25a68364be6a19f7cb91cde335cb7b094df70ec67d6214ce4

# What the build stamps into the binary and the labels. The defaults match an
# unstamped `go build`.
ARG OUTRIDER_VERSION=dev
ARG OUTRIDER_COMMIT=
ARG OUTRIDER_BUILD_TIME=

# The runner, static. The stage also makes the job volume's mount point.
FROM ${GO_IMAGE} AS runner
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
      -o /out/outrider-runner ./cmd/outrider-runner \
 && mkdir -p /out/mounts/job

FROM ${SCANNER_IMAGE}
ARG OUTRIDER_VERSION
ARG OUTRIDER_COMMIT
ARG OUTRIDER_BUILD_TIME
# Every label upstream sets is replaced, so none of its values describes this
# image. licenses covers what the image ships: the runner under Apache-2.0,
# and testssl.sh under GPLv2, which its header grants without "or later".
LABEL org.opencontainers.image.title="Outrider testssl.sh" \
      org.opencontainers.image.description="testssl.sh with Outrider's runner, which runs it for the scans Outrider hands it" \
      org.opencontainers.image.source="https://github.com/0xntpower/Outrider" \
      org.opencontainers.image.url="https://github.com/0xntpower/Outrider" \
      org.opencontainers.image.version="${OUTRIDER_VERSION}" \
      org.opencontainers.image.revision="${OUTRIDER_COMMIT}" \
      org.opencontainers.image.created="${OUTRIDER_BUILD_TIME}" \
      org.opencontainers.image.licenses="Apache-2.0 AND GPL-2.0-only"
COPY --from=runner /out/outrider-runner /outrider-runner
# The job volume mounts here. Docker gives an empty named volume the ownership
# of the first image that mounts it, so the mount point belongs to the user
# the runner runs as.
COPY --from=runner --chown=65532:65532 /out/mounts/ /
ENV OUTRIDER_SCANNER=testssl
# Outrider's user, not the image's own testssl (1000). testssl.sh and its
# files are world-readable, and it writes only to its temporary directory
# under /tmp and to the job's work directory.
USER 65532:65532
ENTRYPOINT ["/outrider-runner"]
