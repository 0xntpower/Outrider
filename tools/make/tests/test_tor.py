"""deploy/tor/entrypoint.sh and torrc: the command line Tor starts with.

The Tor egress authenticates to Tor's SOCKS port with a user name and
password, and Tor takes them only while the port has no PreferSOCKSNoAuth, so
these tests pin the port's flags exactly. They run the entrypoint under bash
with a stand-in tor on PATH that records its arguments.
"""

import os
import socket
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


def test_healthcheck_passes_while_the_socks_port_accepts_connections(tmp_path: Path) -> None:
    # The gate's container has a network namespace of its own, so nothing
    # else holds the port there.
    env = {**ADDRESSES, "OUTRIDER_TOR_SOCKS_ADDRESS": "127.0.0.1"}
    with socket.create_server(("127.0.0.1", 9050)):
        done, argv = start(tmp_path / "open", env, "healthcheck")
    assert done.returncode == 0, done.stderr
    assert argv is None

    done, argv = start(tmp_path / "closed", env, "healthcheck")
    assert done.returncode != 0
    assert argv is None


def test_torrc_leaves_the_socks_port_and_policy_to_the_entrypoint() -> None:
    # A SocksPort line here would open a second port, with flags the tests
    # above never see, and a SocksPolicy line would widen the policy.
    keywords = {
        line.split()[0].lower()
        for line in TORRC.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    }
    assert keywords.isdisjoint({"socksport", "sockspolicy", "prefersocksnoauth"})
    assert {"clientonly", "safesocks", "controlport", "controlsocket"} <= keywords
