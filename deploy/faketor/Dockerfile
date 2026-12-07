# The fake Tor: tools/make/faketor.py, which the test stacks run in place of
# outrider-tor, since they cannot use the real Tor network. It answers the Tor
# egress's SOCKS requests and the server's control commands, and records them
# in its log. It is never shipped.
#
# `make.py smoke` builds it as outrider-faketor:local, with the repo root as
# the context. By hand:
#
#   docker build -f deploy/faketor/Dockerfile --platform linux/amd64 \
#     -t outrider-faketor:local .
#
# The base image is the ARG default below, the same repo:tag@sha256 text as
# tools/make/tool-versions.env, which `make.py pins` holds equal. amd64 only.

ARG PYTHON_IMAGE=python:3.15-slim-bookworm@sha256:498829c717b1e59fc42f0e7865eafe4e04ca0f70a3769d4ae70ba218df54507c

FROM ${PYTHON_IMAGE}
LABEL org.opencontainers.image.title="Outrider fake Tor" \
      org.opencontainers.image.description="A recording stand-in for Outrider's Tor client in its test stacks, never shipped" \
      org.opencontainers.image.source="https://github.com/0xntpower/Outrider" \
      org.opencontainers.image.url="https://github.com/0xntpower/Outrider" \
      org.opencontainers.image.licenses="Apache-2.0"
COPY tools/make/faketor.py /faketor.py
# The tor-data and tor-control mount points, with the owner and mode the Tor
# image gives them, since the fake stands in for it and Docker gives an empty
# named volume the first mounter's.
RUN install -d -o 65533 -g 65532 -m 0700 /var/lib/tor \
 && install -d -o 65533 -g 65532 -m 0750 /run/tor-control
# outrider-tor's uid, in the group the server shares, by number (hadolint
# DL3066).
USER 65533:65532
ENTRYPOINT ["python3", "/faketor.py"]
