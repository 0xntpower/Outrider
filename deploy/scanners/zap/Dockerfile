# The ZAP scanner image: upstream ZAP with the add-ons of its release, and
# Outrider's runner, which idles until the server drops a job into /job and
# runs a ZAP Automation Framework plan for it. ZAP never installs or updates an
# add-on, or calls home, at run time.
#
# `make.py images` builds it with the repo root as the context and passes the
# version, the commit and that commit's time. By hand:
#
#   docker build -f deploy/scanners/zap/Dockerfile --platform linux/amd64 \
#     --build-arg OUTRIDER_VERSION=0.1.0 -t ghcr.io/0xntpower/outrider-zap:0.1.0 .
#
# GO_IMAGE is the same repo:tag@sha256 text as tools/make/tool-versions.env,
# and SCANNER_IMAGE the same as zap's entry in deploy/scanners/scanners.toml.
# `make.py pins` holds both equal. amd64 only.

ARG GO_IMAGE=golang:1.27.5-bookworm@sha256:d4287285014a0f2664e06158c254c19ac707abbdc2120e66cf6a5b6b6d29ed8f
ARG SCANNER_IMAGE=ghcr.io/zaproxy/zaproxy:2.17.1@sha256:d0fa70b1d435b883ed66ab97f8b50a5406dc75e9fbaeef80a8884293c8f9437c

# What the build stamps into the binary and the labels. The defaults match an
# unstamped `go build`.
ARG OUTRIDER_VERSION=dev
ARG OUTRIDER_COMMIT=
ARG OUTRIDER_BUILD_TIME=

# The runner, static. The stage also makes the job volume's mount point, and
# the JVM options zap.sh reads (see the final stage).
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
 && mkdir -p /out/mounts/job /out/jvm \
 && echo '-XX:MaxRAMPercentage=50 -XX:+ExitOnOutOfMemoryError' > /out/jvm/.ZAP_JVM.properties

FROM ${SCANNER_IMAGE}
ARG OUTRIDER_VERSION
ARG OUTRIDER_COMMIT
ARG OUTRIDER_BUILD_TIME
# Every label upstream sets is replaced, so none of its values describes this
# image. Upstream sets maintainer and its build provenance, which are cleared.
# licenses covers what the image ships: the runner and ZAP, both under
# Apache-2.0.
LABEL org.opencontainers.image.title="Outrider ZAP" \
      org.opencontainers.image.description="ZAP with Outrider's runner, which runs it for the scans Outrider hands it" \
      org.opencontainers.image.source="https://github.com/0xntpower/Outrider" \
      org.opencontainers.image.url="https://github.com/0xntpower/Outrider" \
      org.opencontainers.image.version="${OUTRIDER_VERSION}" \
      org.opencontainers.image.revision="${OUTRIDER_COMMIT}" \
      org.opencontainers.image.created="${OUTRIDER_BUILD_TIME}" \
      org.opencontainers.image.licenses="Apache-2.0" \
      maintainer="" \
      run.crashoverride.author="" \
      run.crashoverride.branch="" \
      run.crashoverride.commit-id="" \
      run.crashoverride.committer="" \
      run.crashoverride.date-authored="" \
      run.crashoverride.date-committed="" \
      run.crashoverride.origin-uri=""
COPY --from=runner /out/outrider-runner /outrider-runner
# The job volume mounts here. Docker gives an empty named volume the ownership
# of the first image that mounts it, so the mount point belongs to the user
# the runner runs as.
COPY --from=runner --chown=65532:65532 /out/mounts/ /
# zap.sh gives the JVM a quarter of the host's memory whenever it finds no
# cgroup v1 limit, which on a cgroup v2 host is more than the container may
# use. It takes its JVM options from $HOME/.ZAP/.ZAP_JVM.properties instead
# when that file exists, so the heap is half of the container's limit, which
# the JVM reads under either cgroup version, and running out of it ends ZAP
# rather than leaving it to limp on. The file is root's and read-only.
COPY --from=runner /out/jvm/ /home/zap/.ZAP/
# Firefox, which the Client Spider and the DOM XSS rule drive, gets one
# hardened configuration for every scan, direct or through Tor: policies.json
# in the install's distribution directory (/usr/lib/firefox-esr/distribution
# links to this one), which turns off telemetry, studies, updates, the
# captive portal check and DNS over HTTPS and locks four preferences, and
# firefox-prefs.js, which locks the two the Preferences policy refuses,
# resistFingerprinting and English, in /etc/firefox-esr, which Debian's
# Firefox reads as default preferences. Checked in this image's Firefox
# 153.8.0esr under geckodriver, in its chrome context: Services.policies
# reported its status active with those six policies and no policy error, and
# each preference held its value, locked, against a profile that set
# resistFingerprinting off. A page on a host in Europe/Amsterdam then saw
# Atlantic/Reykjavik, en-US first and no RTCPeerConnection.
COPY deploy/scanners/zap/policies.json /usr/share/firefox-esr/distribution/policies.json
COPY deploy/scanners/zap/firefox-prefs.js /etc/firefox-esr/outrider.js
# ZAP's own home (-dir) is made for each job in the job's work directory, and
# goes with it, and so do its browsers' profiles and caches, whose TMPDIR and
# XDG_CACHE_HOME the adapter sets there for each job. Selenium Manager sends
# no usage statistics and fetches no driver, and the JVM and every browser
# run in UTC.
ENV OUTRIDER_SCANNER=zap \
    HOME=/home/zap \
    SE_AVOID_STATS=true \
    SE_OFFLINE=true \
    TZ=UTC
# Upstream's check fetches port 8080, where ZAP's main proxy listens on
# loopback in a command-line run too and serves its API, which takes only the
# job's key. ZAP runs only while a job does, so that check would fail an idle
# container.
HEALTHCHECK CMD ["/outrider-runner", "healthcheck"]
# Outrider's user, not the image's own zap (1000). ZAP and its add-ons are
# world-readable, and ZAP writes only to the job's work directory and to /tmp.
# The files above are root's and read-only to it.
USER 65532:65532
ENTRYPOINT ["/outrider-runner"]
