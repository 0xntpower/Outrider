# Outrider build container: every tool the make.py gate runs.
#
# make.py builds it and re-executes inside it on every OS, with the repo
# bind-mounted at /workspace. Only the commands that need the host's daemon
# (images, smoke, scanners, pin-images) also get its Docker socket. By hand:
#
#   docker build -f deploy/build/Dockerfile -t outrider-build:local .
#
# Every version comes from tools/make/tool-versions.env. The base images are
# the ARG defaults below, the same repo:tag@sha256 text as the manifest, which
# `make.py pins` holds equal. The tool versions are read from the manifest
# itself, copied in and sourced. amd64 only.

ARG GO_IMAGE=golang:1.27.5-bookworm@sha256:d4287285014a0f2664e06158c254c19ac707abbdc2120e66cf6a5b6b6d29ed8f
ARG NODE_IMAGE=node:26.14.0-bookworm-slim@sha256:c54438ba7af5c051f986abcbd084d07111a0c442343f3c27941806a4dddcb57c
ARG PYTHON_IMAGE=python:3.15-slim-bookworm@sha256:498829c717b1e59fc42f0e7865eafe4e04ca0f70a3769d4ae70ba218df54507c
ARG DOCKER_CLI_IMAGE=docker:29.10.1-cli@sha256:4e60c31615e83523afbb59773b25d055c0da9edcd5f80a4c6a6eebad49de1a25

# COPY --from takes no build argument, so each image the toolchains are copied
# out of is a stage of its own.
FROM ${NODE_IMAGE} AS node-dist
FROM ${PYTHON_IMAGE} AS python-dist
FROM ${DOCKER_CLI_IMAGE} AS docker-cli

# The Go image already carries gcc (for go test -race), git and curl, and sets
# GOTOOLCHAIN=local, so nothing comes from apt.
FROM ${GO_IMAGE}

SHELL ["/bin/bash", "-o", "pipefail", "-c"]

# Node and Python come from their official images rather than apt, which would
# float to whatever the distro ships. Both are bookworm like the Go image, so
# their shared libraries line up.
COPY --from=node-dist /usr/local /usr/local
COPY --from=python-dist /usr/local /usr/local

# The Docker client and its buildx and compose plugins, talking to the host's
# daemon through the mounted socket. Without buildx, docker build falls back to
# the legacy builder.
COPY --from=docker-cli /usr/local/bin/docker /usr/local/bin/docker
COPY --from=docker-cli /usr/local/libexec/docker/cli-plugins /usr/local/libexec/docker/cli-plugins

# Trust the bind-mounted repo whoever owns it. A CI checkout belongs to the
# runner, and git refuses a repository of "dubious ownership" otherwise.
RUN git config --system --add safe.directory /workspace

COPY --chmod=0644 tools/make/tool-versions.env /tmp/tool-versions.env

# The gate mounts its own Go caches, so the ones go install fills are dropped.
RUN . /tmp/tool-versions.env \
 && go install "github.com/golangci/golangci-lint/v2/cmd/golangci-lint@${GOLANGCI_LINT_VERSION}" \
 && go install "golang.org/x/vuln/cmd/govulncheck@${GOVULNCHECK_VERSION}" \
 && go install "go.uber.org/nilaway/cmd/nilaway@${NILAWAY_VERSION}" \
 && go install "github.com/rhysd/actionlint/cmd/actionlint@${ACTIONLINT_VERSION}" \
 && go clean -cache -modcache

RUN . /tmp/tool-versions.env \
 && curl -fsSL -o /usr/local/bin/hadolint \
      "https://github.com/hadolint/hadolint/releases/download/${HADOLINT_VERSION}/hadolint-linux-x86_64" \
 && echo "${HADOLINT_SHA256}  /usr/local/bin/hadolint" | sha256sum -c - \
 && chmod 0755 /usr/local/bin/hadolint

# actionlint finds shellcheck on PATH and runs it on every run: script. When it
# is missing actionlint says nothing and skips that check, so the version call
# fails the build on a binary that cannot run here.
RUN . /tmp/tool-versions.env \
 && curl -fsSL -o /tmp/shellcheck.tar.gz \
      "https://github.com/koalaman/shellcheck/releases/download/${SHELLCHECK_VERSION}/shellcheck-${SHELLCHECK_VERSION}.linux.x86_64.tar.gz" \
 && echo "${SHELLCHECK_SHA256}  /tmp/shellcheck.tar.gz" | sha256sum -c - \
 && tar -xzf /tmp/shellcheck.tar.gz -C /usr/local/bin --strip-components=1 \
      "shellcheck-${SHELLCHECK_VERSION}/shellcheck" \
 && rm /tmp/shellcheck.tar.gz \
 && shellcheck --version

# ldconfig registers the copied libpython. The import check fails the build
# when a base image bump drops a shared library the copied interpreter needs.
# pyright comes from npm, since the PyPI wrapper downloads Node at first run.
# The copied Python carries no PEP 668 marker, so pip installs plainly.
RUN . /tmp/tool-versions.env \
 && ldconfig \
 && python3 -c "import bz2, ctypes, lzma, readline, sqlite3, ssl, uuid, zlib" \
 && npm install -g "pyright@${PYRIGHT_VERSION}" \
 && npm cache clean --force \
 && pip install --no-cache-dir --root-user-action=ignore \
      "mypy==${MYPY_VERSION}" \
      "ruff==${RUFF_VERSION}" \
      "pytest==${PYTEST_VERSION}" \
      "hypothesis==${HYPOTHESIS_VERSION}"

# The gate runs as the host's uid on Linux, which has no home and no passwd
# entry. HOME and every cache move to fixed paths, world-writable and sticky,
# that make.py mounts its named volumes on. A fresh named volume takes its mode
# from the image directory it covers, so each must exist here with that mode.
ENV HOME=/home/gate \
    GOCACHE=/cache/go-build \
    GOMODCACHE=/cache/go-mod \
    GOLANGCI_LINT_CACHE=/cache/golangci-lint \
    npm_config_cache=/cache/npm \
    DOCKER_CONFIG=/home/gate/.docker
RUN install -d -m 1777 "$HOME" "$GOCACHE" "$GOMODCACHE" "$GOLANGCI_LINT_CACHE" \
      "$npm_config_cache" "$DOCKER_CONFIG"

ENV OUTRIDER_IN_CONTAINER=1
WORKDIR /workspace
