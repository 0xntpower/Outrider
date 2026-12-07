# The test target: a small, deliberately vulnerable site on nginx that the
# scanner contract tests and the smoke run scan. It is never shipped. Its
# weaknesses are fixed (nginx.conf names each), so what a scanner should find
# in it stays stable.
#
# `make.py smoke` and `make.py scanners test` build it as
# outrider-testtarget:local, with this directory as the context. By hand:
#
#   docker build --platform linux/amd64 -t outrider-testtarget:local deploy/testtarget
#
# The base images are the ARG defaults below, the same repo:tag@sha256 text as
# tools/make/tool-versions.env, which `make.py pins` holds equal. amd64 only.

ARG GO_IMAGE=golang:1.27.4-bookworm@sha256:ce59b41415e2524ae99926fe1f37ce48ba8c194dcbd2a56a65436cdcefa2bd34
ARG NGINX_IMAGE=nginx:stable-alpine@sha256:8eb04fe3b385090e9aa02961f77398ad09b6bf33ab07f6669a5bb7acce22c0d3

# A self-signed certificate for testtarget, the name the test stack gives the
# target, from the generator in Go's own source tree. Ten years, so a build
# cached for a while never serves an expired one.
FROM ${GO_IMAGE} AS cert
WORKDIR /out
RUN go run /usr/local/go/src/crypto/tls/generate_cert.go \
      --host testtarget --rsa-bits 2048 --duration 87600h

FROM ${NGINX_IMAGE}
LABEL org.opencontainers.image.title="Outrider test target" \
      org.opencontainers.image.description="A deliberately vulnerable site for Outrider's scanner tests, never shipped" \
      org.opencontainers.image.source="https://github.com/0xntpower/Outrider" \
      org.opencontainers.image.url="https://github.com/0xntpower/Outrider" \
      org.opencontainers.image.licenses="Apache-2.0"
COPY nginx.conf /etc/nginx/nginx.conf
COPY search.js /etc/nginx/search.js
COPY site/ /srv/site/
# git refuses to track a path with a .git directory in it, so the exposed
# repository config lives in the repo as git-config.
COPY git-config /srv/site/.git/config
COPY --from=cert --chown=65532:65532 /out/cert.pem /out/key.pem /etc/nginx/tls/
# The bundle's planted key, made up, is written as two adjacent quoted halves,
# so the whole key appears nowhere in the repo and GitHub's push protection
# never refuses a push that holds it. grep fails the build when sed found no
# placeholder to replace.
RUN sed -i 's/PLANTED_KEY/sk_live_Outrider''TestTargetFakeKey0001/' /srv/site/static/app.js \
 && grep -q sk_live_ /srv/site/static/app.js
# The user every Outrider container runs as. Docker lets an unprivileged
# process bind 80 and 443 inside a container.
USER 65532:65532
EXPOSE 80 443
