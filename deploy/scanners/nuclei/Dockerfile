# The nuclei scanner image: upstream nuclei with the templates of one pinned
# nuclei-templates release baked in, katana, built from its release's source
# with katana.patch, which crawls the site in the image's Chromium before
# nuclei runs in an Attack scan, and Outrider's runner,
# which idles until the server drops a job into /job and runs nuclei for it,
# after katana at Attack.
# Neither fetches templates or checks for updates at run time.
#
# `make.py images` builds it with the repo root as the context and passes the
# version, the commit and that commit's time. By hand:
#
#   docker build -f deploy/scanners/nuclei/Dockerfile --platform linux/amd64 \
#     --build-arg OUTRIDER_VERSION=0.1.0 -t ghcr.io/0xntpower/outrider-nuclei:0.1.0 .
#
# GO_IMAGE is the same repo:tag@sha256 text as tools/make/tool-versions.env,
# SCANNER_IMAGE, TEMPLATES_VERSION and TEMPLATES_SHA256 the same as nuclei's
# entry in deploy/scanners/scanners.toml, and KATANA_SOURCE_TAG and
# KATANA_SOURCE_SHA256 the same as that entry's katana tool. `make.py pins`
# holds them equal. amd64 only.

ARG GO_IMAGE=golang:1.27.5-bookworm@sha256:d4287285014a0f2664e06158c254c19ac707abbdc2120e66cf6a5b6b6d29ed8f
ARG SCANNER_IMAGE=projectdiscovery/nuclei:v3.11.1@sha256:582d5546902e67052097cb2d07296c642d50a1afc5e44623cb038845df9a32eb
ARG TEMPLATES_VERSION=v10.5.3
ARG TEMPLATES_SHA256=6a4b0670b52c5186391ed41bbe26de5f14a682aa7dc37aa9bec6e896accf2be5
ARG KATANA_SOURCE_TAG=v1.9.0
ARG KATANA_SOURCE_SHA256=d5b3d4f6facb1f6c0e888f031d46ac0d383d42906e1bcdbeb3305fca1695a405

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

# The templates, from the release's source archive, which the build checks
# against TEMPLATES_SHA256 before it unpacks anything. Unpacked as root with
# the default umask, so every file is root's and read-only to the runner.
FROM ${GO_IMAGE} AS templates
ARG TEMPLATES_VERSION
ARG TEMPLATES_SHA256
ADD --checksum=sha256:${TEMPLATES_SHA256} \
    https://github.com/projectdiscovery/nuclei-templates/archive/refs/tags/${TEMPLATES_VERSION}.tar.gz \
    /templates.tar.gz
RUN mkdir /templates \
 && tar -xzf /templates.tar.gz -C /templates --strip-components=1 --no-same-owner --no-same-permissions
# nuclei's config directory, read-only in the image like the templates. It
# holds the release's own .nuclei-ignore, which leaves out the templates
# upstream marks as prone to false positives, and the two files nuclei would
# otherwise write there on every start and fail to: the templates config,
# naming /templates and the release, and an empty reporting config, which
# nuclei reads only with -rc.
RUN mkdir /config \
 && cp /templates/.nuclei-ignore /config/ \
 && printf '{"nuclei-templates-directory":"/templates","nuclei-templates-version":"%s"}\n' "${TEMPLATES_VERSION}" \
      > /config/.templates-config.json \
 && touch /config/reporting-config.yaml

# katana, from its release's source archive, which the build checks against
# KATANA_SOURCE_SHA256 before it unpacks anything, with katana.patch applied,
# which bounds four waits the release leaves without a deadline (the patch's
# header names them). git apply fails the build when the patch does not
# apply. Static and stripped, as upstream's release builds it.
FROM ${GO_IMAGE} AS katana
ARG KATANA_SOURCE_TAG
ARG KATANA_SOURCE_SHA256
ADD --checksum=sha256:${KATANA_SOURCE_SHA256} \
    https://github.com/projectdiscovery/katana/archive/refs/tags/${KATANA_SOURCE_TAG}.tar.gz \
    /katana.tar.gz
COPY deploy/scanners/nuclei/katana.patch /katana.patch
WORKDIR /build/katana
RUN tar -xzf /katana.tar.gz --strip-components=1 --no-same-owner \
 && git apply --verbose /katana.patch \
 && CGO_ENABLED=0 GOAMD64=v1 go build -trimpath -ldflags "-s -w" -o /out/katana ./cmd/katana

FROM ${SCANNER_IMAGE}
ARG OUTRIDER_VERSION
ARG OUTRIDER_COMMIT
ARG OUTRIDER_BUILD_TIME
# Every label upstream sets is replaced, so none of its values describes this
# image. licenses covers what the image ships: the runner under Apache-2.0,
# and nuclei, nuclei-templates and katana, all under MIT. ref.name is the tag the
# image is built as, and authors is cleared, since upstream's names
# ProjectDiscovery.
LABEL org.opencontainers.image.title="Outrider nuclei" \
      org.opencontainers.image.description="nuclei, its templates and katana with Outrider's runner, which runs them for the scans Outrider hands it" \
      org.opencontainers.image.source="https://github.com/0xntpower/Outrider" \
      org.opencontainers.image.url="https://github.com/0xntpower/Outrider" \
      org.opencontainers.image.version="${OUTRIDER_VERSION}" \
      org.opencontainers.image.revision="${OUTRIDER_COMMIT}" \
      org.opencontainers.image.created="${OUTRIDER_BUILD_TIME}" \
      org.opencontainers.image.ref.name="${OUTRIDER_VERSION}" \
      org.opencontainers.image.authors="" \
      org.opencontainers.image.licenses="Apache-2.0 AND MIT"
COPY --from=runner /out/outrider-runner /outrider-runner
# The job volume mounts here. Docker gives an empty named volume the ownership
# of the first image that mounts it, so the mount point belongs to the user
# the runner runs as.
COPY --from=runner --chown=65532:65532 /out/mounts/ /
COPY --from=templates /templates /templates
COPY --from=templates /config /etc/nuclei
COPY --from=katana /out/katana /usr/local/bin/katana
# katana's Chromium gets one hardened configuration for every scan, direct or
# through Tor: this managed policy, beside the switches the adapter passes
# (chromiumArgs in src/server/internal/scanner/nuclei/crawl.go), keeps WebRTC
# to UDP a proxy carries and turns off DNS over HTTPS, metrics reporting,
# Safe Browsing and background mode. Checked in this image's Chromium 150:
# chrome://policy, read over the DevTools protocol, listed the five with the
# status OK. The policy is WebRtcIPHandling, and the preference's name,
# WebRtcIPHandlingPolicy, is an unknown policy there.
COPY deploy/scanners/nuclei/chromium-policy.json /etc/chromium/policies/managed/outrider.json
# NUCLEI_CONFIG_DIR is the baked config. nuclei still writes its flag config,
# cache and cloud directory under HOME on every start, so HOME is /tmp, which
# compose mounts as a tmpfs. NUCLEI_TEMPLATES_DIR makes /templates nuclei's
# own templates directory, which its include directives are confined to.
# Chromium's pages see TZ's zone, and Etc/Unknown without it, since the image
# has no /etc/localtime.
ENV OUTRIDER_SCANNER=nuclei \
    HOME=/tmp \
    NUCLEI_CONFIG_DIR=/etc/nuclei \
    NUCLEI_TEMPLATES_DIR=/templates \
    TZ=UTC
# Outrider's user, not the image's root. nuclei, katana and the templates are
# world-readable, and nuclei writes only under HOME and to the job's work
# directory. katana and its Chromium write only to the job's work directory,
# which the runner gives them as HOME and TMPDIR.
USER 65532:65532
ENTRYPOINT ["/outrider-runner"]
