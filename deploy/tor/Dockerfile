# The Tor client image: tor from the Tor Project's Debian repository, client
# only, the way out of every Tor scan. The Tor egress reaches its SOCKS port
# over tor-link, and outrider its control socket on the tor-control volume. It
# runs as uid 65533, apart from every other container's 65532, in the group
# 65532 they share, so outrider can use the control socket and read its cookie.
#
# `make.py images` builds it with the repo root as the context and passes the
# version, the commit and that commit's time. By hand:
#
#   docker build -f deploy/tor/Dockerfile --platform linux/amd64 \
#     --build-arg OUTRIDER_VERSION=0.1.0 -t ghcr.io/0xntpower/outrider-tor:0.1.0 .
#
# DEBIAN_IMAGE is the same repo:tag@sha256 text as tools/make/tool-versions.env,
# and TOR_PACKAGE and TOR_KEYRING_SHA256 the same as the [tor] table in
# deploy/scanners/scanners.toml. `make.py pins` holds them equal. amd64 only.

ARG DEBIAN_IMAGE=debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0
ARG TOR_PACKAGE=0.4.9.18-1~d13.trixie+1
ARG TOR_KEYRING_SHA256=3a17ae045c544aecc065cf401a4ed96dfc99b6081c8b8989716772773c4f2d1d

# What the build stamps into the labels.
ARG OUTRIDER_VERSION=dev
ARG OUTRIDER_COMMIT=
ARG OUTRIDER_BUILD_TIME=

FROM ${DEBIAN_IMAGE}
ARG TOR_PACKAGE
ARG TOR_KEYRING_SHA256
ARG OUTRIDER_VERSION
ARG OUTRIDER_COMMIT
ARG OUTRIDER_BUILD_TIME
# Every label the base image sets is replaced, so none of its values describes
# this image. licenses covers what the image ships of its own: the entrypoint
# and the configuration under Apache-2.0, and tor under the 3-clause BSD
# license.
LABEL org.opencontainers.image.title="Outrider Tor" \
      org.opencontainers.image.description="The Tor client that Outrider's Tor scans leave through" \
      org.opencontainers.image.source="https://github.com/0xntpower/Outrider" \
      org.opencontainers.image.url="https://github.com/0xntpower/Outrider" \
      org.opencontainers.image.version="${OUTRIDER_VERSION}" \
      org.opencontainers.image.revision="${OUTRIDER_COMMIT}" \
      org.opencontainers.image.created="${OUTRIDER_BUILD_TIME}" \
      org.opencontainers.image.licenses="Apache-2.0 AND BSD-3-Clause"
# The repository's signing key, checked against TOR_KEYRING_SHA256 before apt
# trusts it.
ADD --checksum=sha256:${TOR_KEYRING_SHA256} \
    https://deb.torproject.org/torproject.org/A3C4F0F979CAA22CDBA8F512EE8CBC9E886DDD89.asc \
    /etc/apt/keyrings/deb.torproject.org.asc
# apt checks every index it reads against the key, so the repository is read
# over plain HTTP and the image needs no CA bundle. The suite is the base
# image's codename, which TOR_PACKAGE is built for, so a base image of another
# Debian release fails here rather than installing another build. The package's
# own data directory is replaced by one owned by Tor's uid, and both volume
# mount points are made with the owner and mode every image that mounts them
# uses, since Docker gives an empty named volume the first mounter's.
RUN chmod 0644 /etc/apt/keyrings/deb.torproject.org.asc \
 && codename="$(sed -n 's/^VERSION_CODENAME=//p' /etc/os-release)" \
 && printf '%s\n' \
      'Types: deb' \
      'URIs: http://deb.torproject.org/torproject.org' \
      "Suites: ${codename}" \
      'Components: main' \
      'Signed-By: /etc/apt/keyrings/deb.torproject.org.asc' \
      >/etc/apt/sources.list.d/tor.sources \
 && apt-get update \
 && apt-get install -y --no-install-recommends "tor=${TOR_PACKAGE}" \
 && rm -rf /var/lib/apt/lists/* /var/lib/tor \
 && install -d -o 65533 -g 65532 -m 0700 /var/lib/tor \
 && install -d -o 65533 -g 65532 -m 0750 /run/tor-control
COPY deploy/tor/torrc /etc/tor/torrc
COPY --chmod=0755 deploy/tor/entrypoint.sh /entrypoint.sh
# By number, as every image here: a name is resolved from the image's passwd,
# which a host checking runAsNonRoot cannot read (hadolint DL3066).
USER 65533:65532
EXPOSE 9050
ENTRYPOINT ["/entrypoint.sh"]
