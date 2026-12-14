# The Outrider image: the server, with the dashboard embedded, on distroless.
#
# `make.py images` builds it with the repo root as the context and passes the
# version, the commit and that commit's time. By hand:
#
#   docker build -f deploy/outrider/Dockerfile --platform linux/amd64 \
#     --build-arg OUTRIDER_VERSION=0.1.0 -t ghcr.io/0xntpower/outrider:0.1.0 .
#
# The base images are the ARG defaults below, the same repo:tag@sha256 text as
# tools/make/tool-versions.env, which `make.py pins` holds equal. amd64 only.

ARG GO_IMAGE=golang:1.27.5-bookworm@sha256:d4287285014a0f2664e06158c254c19ac707abbdc2120e66cf6a5b6b6d29ed8f
ARG NODE_IMAGE=node:26.14.0-bookworm-slim@sha256:c54438ba7af5c051f986abcbd084d07111a0c442343f3c27941806a4dddcb57c
ARG DISTROLESS_IMAGE=gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab

# What the build stamps into the binary and the labels. The defaults match an
# unstamped `go build`.
ARG OUTRIDER_VERSION=dev
ARG OUTRIDER_COMMIT=
ARG OUTRIDER_BUILD_TIME=

# The dashboard, built from the lock by this stage's own npm ci. The app
# imports the icon from ../../assets, so assets/ sits beside src/ as in the
# repo, and vite writes the build to src/server/internal/webui/dist.
FROM ${NODE_IMAGE} AS web
WORKDIR /build/src/web
COPY src/web/package.json src/web/package-lock.json src/web/.npmrc ./
RUN npm ci --no-audit --no-fund
COPY assets/ /build/assets/
COPY src/web/ ./
RUN npx --no -- vite build

# The server, static, embedding the dist the web stage just built. The
# context carries no dist of its own (.dockerignore keeps a local build out).
# The stage also makes the mount points of the data, job, scope and egress log
# volumes of both routes, and of Tor's control socket, since distroless has no
# shell to make them in.
FROM ${GO_IMAGE} AS server
ARG OUTRIDER_VERSION
ARG OUTRIDER_COMMIT
ARG OUTRIDER_BUILD_TIME
WORKDIR /build/src/server
COPY src/server/ ./
COPY --from=web /build/src/server/internal/webui/dist/ ./internal/webui/dist/
RUN CGO_ENABLED=0 GOAMD64=v1 go build -trimpath \
      -ldflags "-s -w \
        -X outrider/internal/platform/buildinfo.Version=${OUTRIDER_VERSION} \
        -X outrider/internal/platform/buildinfo.Commit=${OUTRIDER_COMMIT} \
        -X outrider/internal/platform/buildinfo.BuildTime=${OUTRIDER_BUILD_TIME}" \
      -o /out/outrider ./cmd/outrider \
 && mkdir -p /out/mounts/data /out/mounts/jobs/feroxbuster /out/mounts/jobs/nuclei /out/mounts/jobs/testssl \
      /out/mounts/jobs/zap /out/mounts/scope /out/mounts/scope-tor /out/mounts/egress-log \
      /out/mounts/egress-tor-log \
 && install -d -m 0750 /out/run/tor-control

# No shell and no package manager: `outrider healthcheck` is the image's
# health probe.
FROM ${DISTROLESS_IMAGE}
ARG OUTRIDER_VERSION
ARG OUTRIDER_COMMIT
LABEL org.opencontainers.image.title="Outrider" \
      org.opencontainers.image.description="Self-hosted web security scanning orchestrator" \
      org.opencontainers.image.source="https://github.com/0xntpower/Outrider" \
      org.opencontainers.image.url="https://github.com/0xntpower/Outrider" \
      org.opencontainers.image.version="${OUTRIDER_VERSION}" \
      org.opencontainers.image.revision="${OUTRIDER_COMMIT}" \
      org.opencontainers.image.licenses="Apache-2.0"
COPY --from=server /out/outrider /outrider
# The data volume, which holds the database, mounts at /data, each scanner's
# job volume at /jobs/<scanner>, the scope volumes at /scope and /scope-tor and
# the egresses' refusal logs at /egress-log and /egress-tor-log. Docker gives
# an empty named volume the ownership of the first image that mounts it, so
# the mount points belong to the user the server runs as. A bind-mounted
# OUTRIDER_DATA keeps its host ownership instead (.env.example).
COPY --from=server --chown=65532:65532 /out/mounts/ /
# The tor-control volume, which outrider-tor mounts too, takes the owner and
# mode Tor's image gives it: Tor's uid, the group the server shares with it,
# and no access for others. Copying the directory into /run keeps its mode,
# and leaves /run itself as the base image made it.
COPY --from=server --chown=65533:65532 /out/run/ /run/
# distroless's nonroot user, by number: a name is resolved from the image's
# passwd, which a host checking runAsNonRoot cannot read (hadolint DL3066).
USER 65532:65532
EXPOSE 8730
ENTRYPOINT ["/outrider"]
