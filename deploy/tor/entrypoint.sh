#!/bin/bash
# outrider-tor's entrypoint. It starts Tor with its SOCKS port on
# OUTRIDER_TOR_SOCKS_ADDRESS and a SOCKS policy that admits
# OUTRIDER_TOR_CLIENT_ADDRESS, the Tor egress, and nothing else. It refuses to
# start unless both are IPv4 addresses, since Tor resolves a host name given in
# their place. Arguments go to tor after the configuration, so
# `--verify-config` checks the configuration Tor would run.
#
# `entrypoint.sh healthcheck` is the image's health probe: it exits 0 when Tor
# listens on the SOCKS address and port. It reads the kernel's socket table
# (/proc/net/tcp, or the file given after it) and opens no connection, which
# Tor would log as denied, since its SOCKS policy admits only the Tor egress.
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
  # The table writes a local address as its four bytes in amd64's
  # little-endian order and the port, both in upper-case hex, and a listening
  # socket's state as 0A.
  [[ $OUTRIDER_TOR_SOCKS_ADDRESS =~ ^([0-9]+)\.([0-9]+)\.([0-9]+)\.([0-9]+)$ ]]
  printf -v listener '%02X%02X%02X%02X:%04X' \
    "${BASH_REMATCH[4]}" "${BASH_REMATCH[3]}" "${BASH_REMATCH[2]}" "${BASH_REMATCH[1]}" "$socks_port"
  while read -r _ local _ state _
  do
    if [[ $local == "$listener" && $state == 0A ]]
    then
      exit 0
    fi
  done <"${2:-/proc/net/tcp}"
  exit 1
fi

exec tor -f /etc/tor/torrc \
  --SocksPort "${OUTRIDER_TOR_SOCKS_ADDRESS}:${socks_port} IsolateSOCKSAuth KeepAliveIsolateSOCKSAuth ExtendedErrors" \
  --SocksPolicy "accept ${OUTRIDER_TOR_CLIENT_ADDRESS}/32,reject *" \
  "$@"
