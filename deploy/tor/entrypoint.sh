#!/bin/bash
# outrider-tor's entrypoint. It starts Tor with its SOCKS port on
# OUTRIDER_TOR_SOCKS_ADDRESS and a SOCKS policy that admits
# OUTRIDER_TOR_CLIENT_ADDRESS, the Tor egress, and nothing else. It refuses to
# start unless both are IPv4 addresses, since Tor resolves a host name given in
# their place. Arguments go to tor after the configuration, so
# `--verify-config` checks the configuration Tor would run.
#
# `entrypoint.sh healthcheck` is the image's health probe: it exits 0 when the
# SOCKS port accepts a connection.
#
# The SocksPort flags are exact. The Tor egress authenticates with a user name
# and password, which Tor takes only while the port has no PreferSOCKSNoAuth.
set -euo pipefail

readonly socks_port=9050
# A dotted quad, each part 0 to 255 without a leading zero.
readonly octet='(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])'
readonly ipv4="^${octet}(\.${octet}){3}\$"

for name in OUTRIDER_TOR_SOCKS_ADDRESS OUTRIDER_TOR_CLIENT_ADDRESS
do
  if [[ ! ${!name:-} =~ $ipv4 ]]
  then
    echo "outrider-tor: ${name} must be an IPv4 address, not \"${!name:-}\"" >&2
    exit 1
  fi
done

if [[ ${1:-} == healthcheck ]]
then
  # The connection opening is the whole check. Tor then closes it, since its
  # SOCKS policy admits only the Tor egress, not this container's own address.
  if : >"/dev/tcp/${OUTRIDER_TOR_SOCKS_ADDRESS}/${socks_port}"
  then
    exit 0
  fi
  exit 1
fi

exec tor -f /etc/tor/torrc \
  --SocksPort "${OUTRIDER_TOR_SOCKS_ADDRESS}:${socks_port} IsolateSOCKSAuth KeepAliveIsolateSOCKSAuth ExtendedErrors" \
  --SocksPolicy "accept ${OUTRIDER_TOR_CLIENT_ADDRESS}/32,reject *" \
  "$@"
