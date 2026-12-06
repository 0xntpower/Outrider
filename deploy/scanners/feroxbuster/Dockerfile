# The feroxbuster scanner image: the static x86_64 Linux binary of one pinned
# feroxbuster release and two SecLists wordlists of one pinned SecLists
# release, on distroless static, with Outrider's runner, which idles until the
# server drops a job into /job and runs feroxbuster for it. feroxbuster never
# fetches a wordlist or checks for updates at run time.
#
# It is built from the release file and not from upstream's image, since
# upstream's Docker Hub image tags no release but an old one and lags the
# releases.
#
# `make.py images` builds it with the repo root as the context and passes the
# version, the commit and that commit's time. By hand:
#
#   docker build -f deploy/scanners/feroxbuster/Dockerfile --platform linux/amd64 \
#     --build-arg OUTRIDER_VERSION=0.1.0 -t ghcr.io/0xntpower/outrider-feroxbuster:0.1.0 .
#
# GO_IMAGE and DISTROLESS_IMAGE are the same repo:tag@sha256 text as
# tools/make/tool-versions.env, and SCANNER_VERSION, RELEASE_FILE,
# RELEASE_FILE_SHA256, WORDLISTS_VERSION, WORDLIST_SAFE_SHA256 and
# WORDLIST_ATTACK_SHA256 the same as feroxbuster's entry in
# deploy/scanners/scanners.toml. `make.py pins` holds them equal. amd64 only.

ARG GO_IMAGE=golang:1.27.4-bookworm@sha256:ce59b41415e2524ae99926fe1f37ce48ba8c194dcbd2a56a65436cdcefa2bd34
ARG DISTROLESS_IMAGE=gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
ARG SCANNER_VERSION=2.14.0
ARG RELEASE_FILE=x86_64-linux-feroxbuster.tar.gz
ARG RELEASE_FILE_SHA256=3ab2cefdb03af090bcf11c4b82bd85a7e8a2b4439237ac06993568eade28ee96
ARG WORDLISTS_VERSION=2026.2
ARG WORDLIST_SAFE_SHA256=47fb86ca6fb3f97e5491161581900d6d99851fb16764eacddf16aa85617c956a
ARG WORDLIST_ATTACK_SHA256=1aadf7dafde5ca68f5e5160c9206f7be6f6fc701775cdea30ba01bbb6d8db8ad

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

# feroxbuster, from the release file, which the build checks against
# RELEASE_FILE_SHA256 before it unpacks anything. Upstream builds it for
# x86_64-unknown-linux-musl, statically linked, so it needs nothing of the
# base image.
FROM ${GO_IMAGE} AS feroxbuster
ARG SCANNER_VERSION
ARG RELEASE_FILE
ARG RELEASE_FILE_SHA256
ADD --checksum=sha256:${RELEASE_FILE_SHA256} \
    https://github.com/epi052/feroxbuster/releases/download/v${SCANNER_VERSION}/${RELEASE_FILE} \
    /feroxbuster.tar.gz
RUN mkdir /out \
 && tar -xzf /feroxbuster.tar.gz -C /out --no-same-owner feroxbuster \
 && chmod 0755 /out/feroxbuster

# The wordlists, each checked against its SHA-256. ADD gives a file it fetched
# mode 600, so each is made readable to the runner's user here, and stays
# root's.
FROM ${GO_IMAGE} AS wordlists
ARG WORDLISTS_VERSION
ARG WORDLIST_SAFE_SHA256
ARG WORDLIST_ATTACK_SHA256
ADD --checksum=sha256:${WORDLIST_SAFE_SHA256} \
    https://raw.githubusercontent.com/danielmiessler/SecLists/${WORDLISTS_VERSION}/Discovery/Web-Content/common.txt \
    /wordlists/common.txt
ADD --checksum=sha256:${WORDLIST_ATTACK_SHA256} \
    https://raw.githubusercontent.com/danielmiessler/SecLists/${WORDLISTS_VERSION}/Discovery/Web-Content/raft-small-words.txt \
    /wordlists/raft-small-words.txt
RUN chmod 0755 /wordlists \
 && chmod 0644 /wordlists/common.txt /wordlists/raft-small-words.txt

FROM ${DISTROLESS_IMAGE}
ARG OUTRIDER_VERSION
ARG OUTRIDER_COMMIT
ARG OUTRIDER_BUILD_TIME
# Every label the base image sets is replaced, so none of its values describes
# this image. licenses covers what the image ships: the runner under
# Apache-2.0, and feroxbuster and the SecLists wordlists, both under MIT.
LABEL org.opencontainers.image.title="Outrider feroxbuster" \
      org.opencontainers.image.description="feroxbuster and its wordlists with Outrider's runner, which runs it for the scans Outrider hands it" \
      org.opencontainers.image.source="https://github.com/0xntpower/Outrider" \
      org.opencontainers.image.url="https://github.com/0xntpower/Outrider" \
      org.opencontainers.image.version="${OUTRIDER_VERSION}" \
      org.opencontainers.image.revision="${OUTRIDER_COMMIT}" \
      org.opencontainers.image.created="${OUTRIDER_BUILD_TIME}" \
      org.opencontainers.image.licenses="Apache-2.0 AND MIT"
COPY --from=runner /out/outrider-runner /outrider-runner
# The job volume mounts here. Docker gives an empty named volume the ownership
# of the first image that mounts it, so the mount point belongs to the user
# the runner runs as.
COPY --from=runner --chown=65532:65532 /out/mounts/ /
COPY --from=feroxbuster /out/feroxbuster /usr/local/bin/feroxbuster
COPY --from=wordlists /wordlists /wordlists
# HOME is /tmp, which compose mounts as a tmpfs, so whatever feroxbuster reads
# or writes under HOME, such as its config file, starts empty in every
# container.
ENV OUTRIDER_SCANNER=feroxbuster \
    HOME=/tmp
USER 65532:65532
ENTRYPOINT ["/outrider-runner"]
