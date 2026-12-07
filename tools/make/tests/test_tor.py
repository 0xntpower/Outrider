"""deploy/tor/entrypoint.sh and torrc: the command line Tor starts with.

The Tor egress authenticates to Tor's SOCKS port with a user name and
password, and Tor takes them only while the port has no PreferSOCKSNoAuth, so
these tests pin the port's flags exactly. They run the entrypoint under bash
with a stand-in tor on PATH that records its arguments.
"""

import os
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[3]
ENTRYPOINT = REPO / "deploy/tor/entrypoint.sh"
TORRC = REPO / "deploy/tor/torrc"

SOCKS = "10.234.0.2"
CLIENT = "10.234.0.3"
ADDRESSES = {"OUTRIDER_TOR_SOCKS_ADDRESS": SOCKS, "OUTRIDER_TOR_CLIENT_ADDRESS": CLIENT}
TOR_ARGV = [
    "-f",
    "/etc/tor/torrc",
    "--SocksPort",
    f"{SOCKS}:9050 IsolateSOCKSAuth KeepAliveIsolateSOCKSAuth ExtendedErrors",
    "--SocksPolicy",
    f"accept {CLIENT}/32,reject *",
]
_TIMEOUT_S = 30.0


def start(
    tmp_path: Path, env: dict[str, str], *args: str
) -> tuple[subprocess.CompletedProcess[str], list[str] | None]:
    """Run the entrypoint with env and args, and answer how it ended and the
    arguments it started tor with, or None when it never started tor."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(parents=True)
    record = tmp_path / "argv"
    tor = bin_dir / "tor"
    tor.write_text('#!/bin/sh\nprintf \'%s\\n\' "$@" >"$TOR_ARGV"\n', encoding="utf-8")
    tor.chmod(0o755)
    done = subprocess.run(
        ["bash", str(ENTRYPOINT), *args],
        env={"PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}", "TOR_ARGV": str(record), **env},
        capture_output=True,
        text=True,
        timeout=_TIMEOUT_S,
        check=False,
    )
    argv = record.read_text(encoding="utf-8").splitlines() if record.exists() else None
    return done, argv


def test_entrypoint_starts_tor_on_the_socks_address_for_the_client_alone(tmp_path: Path) -> None:
    done, argv = start(tmp_path, ADDRESSES)
    assert done.returncode == 0, done.stderr
    assert argv == TOR_ARGV


def test_entrypoint_passes_its_arguments_to_tor_after_the_configuration(tmp_path: Path) -> None:
    done, argv = start(tmp_path, ADDRESSES, "--verify-config")
    assert done.returncode == 0, done.stderr
    assert argv == [*TOR_ARGV, "--verify-config"]


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("OUTRIDER_TOR_SOCKS_ADDRESS", None),
        ("OUTRIDER_TOR_CLIENT_ADDRESS", None),
        ("OUTRIDER_TOR_SOCKS_ADDRESS", ""),
        ("OUTRIDER_TOR_CLIENT_ADDRESS", "outrider-egress-tor"),
        ("OUTRIDER_TOR_SOCKS_ADDRESS", "10.234.0.256"),
        ("OUTRIDER_TOR_SOCKS_ADDRESS", "10.234.0.02"),
        ("OUTRIDER_TOR_CLIENT_ADDRESS", "10.234.0"),
        ("OUTRIDER_TOR_CLIENT_ADDRESS", "10.234.0.3/29"),
        ("OUTRIDER_TOR_SOCKS_ADDRESS", f"{SOCKS} "),
        ("OUTRIDER_TOR_SOCKS_ADDRESS", "fd00::2"),
    ],
    ids=[
        "socks-unset",
        "client-unset",
        "socks-empty",
        "client-host-name",
        "socks-octet-too-big",
        "socks-leading-zero",
        "client-three-parts",
        "client-cidr",
        "socks-trailing-space",
        "socks-ipv6",
    ],
)
def test_entrypoint_refuses_an_address_that_is_not_ipv4(
    tmp_path: Path, name: str, value: str | None
) -> None:
    # Tor resolves a host name given as an address, from the one container on
    # the Tor path with a way out.
    env = {key: val for key, val in ADDRESSES.items() if key != name}
    if value is not None:
        env[name] = value
    done, argv = start(tmp_path, env)
    assert done.returncode != 0
    assert argv is None
    assert f"{name} must be an IPv4 address" in done.stderr


# /proc/net/tcp as Linux writes it: a header, then one socket a line, with
# the local and remote address as little-endian hex bytes and a port, and the
# state, 0A for a listening socket.
TABLE_HEADER = (
    "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt"
    "   uid  timeout inode"
)


def socket_row(number: int, local: str, remote: str, state: str) -> str:
    return (
        f"   {number}: {local} {remote} {state} 00000000:00000000 00:00000000 00000000"
        " 65533        0 384915 1 0000000000000000 100 0 0 10 0"
    )


DNS_LISTENER = socket_row(0, "0B00007F:9E57", "00000000:0000", "0A")


@pytest.mark.parametrize(
    ("socks", "rows", "healthy"),
    [
        (SOCKS, [socket_row(0, "0200EA0A:235A", "00000000:0000", "0A")], True),
        (SOCKS, [DNS_LISTENER, socket_row(1, "0200EA0A:235A", "00000000:0000", "0A")], True),
        # The listener a live outrider-tor container on 10.239.4.2 showed.
        ("10.239.4.2", [socket_row(0, "0204EF0A:235A", "00000000:0000", "0A"), DNS_LISTENER], True),
        (SOCKS, [], False),
        (SOCKS, [DNS_LISTENER], False),
        (SOCKS, [socket_row(0, "0200EA0A:235A", "0300EA0A:C350", "01")], False),
        (SOCKS, [socket_row(0, "00000000:235A", "00000000:0000", "0A")], False),
        (SOCKS, [socket_row(0, "0AEA0002:235A", "00000000:0000", "0A")], False),
        (SOCKS, [socket_row(0, "0200EA0A:235B", "00000000:0000", "0A")], False),
    ],
    ids=[
        "listening",
        "listening-after-another-socket",
        "live-line",
        "no-sockets",
        "another-listener",
        "connection-not-listener",
        "any-address",
        "bytes-not-reversed",
        "another-port",
    ],
)
def test_healthcheck_passes_only_while_tor_listens_on_the_socks_address(
    tmp_path: Path, socks: str, rows: list[str], healthy: bool
) -> None:
    table = tmp_path / "tcp"
    table.write_text("\n".join([TABLE_HEADER, *rows, ""]), encoding="utf-8")
    env = {**ADDRESSES, "OUTRIDER_TOR_SOCKS_ADDRESS": socks}
    done, argv = start(tmp_path, env, "healthcheck", str(table))
    assert (done.returncode == 0) is healthy, done.stderr
    assert argv is None


def test_healthcheck_without_a_socket_table_fails(tmp_path: Path) -> None:
    done, argv = start(tmp_path, ADDRESSES, "healthcheck", str(tmp_path / "missing"))
    assert done.returncode != 0
    assert argv is None


def test_torrc_holds_exactly_these_lines() -> None:
    # The SOCKS port and policy come from the entrypoint alone: a SocksPort
    # line here would open a second port with flags the tests above never
    # see. Any other port, such as ControlPort 9051 or DNSPort 53, would be a
    # way in that the design leaves out.
    lines = [
        line.strip()
        for line in TORRC.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]
    assert lines == [
        "ClientOnly 1",
        "SafeSocks 1",
        "DNSPort 0",
        "TransPort 0",
        "ControlPort 0",
        "ControlSocket /run/tor-control/control.sock GroupWritable RelaxDirModeCheck",
        "ControlSocketsGroupWritable 1",
        "CookieAuthentication 1",
        "CookieAuthFile /run/tor-control/control.authcookie",
        "CookieAuthFileGroupReadable 1",
        "DataDirectory /var/lib/tor",
        "MaxMemInQueues 128 MB",
        "SafeLogging 1",
        "Log notice stdout",
    ]
