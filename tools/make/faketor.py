"""A fake of outrider-tor for the test stacks: Tor's SOCKS port and control
socket as the Tor egress and the server use them, with no Tor network behind
them, since tests cannot use the real one.

The SOCKS server listens on OUTRIDER_TOR_SOCKS_ADDRESS port 9050 and refuses
every client but OUTRIDER_TOR_CLIENT_ADDRESS, closing the connection unanswered
as Tor's SocksPolicy does. It demands a user and password and prints each
CONNECT as one JSON line on stdout. A CONNECT that names a host it connects to
by name and pipes to. One that names an address it refuses, as Tor does under
torrc's SafeSocks 1, and connects nowhere. The control socket takes the cookie
it writes at each start, as Tor does, and answers what the server's Tor
control client sends: the bootstrap phase (always done), the network's
liveness (always up), the circuit status (one BUILT circuit per SOCKS user
whose CONNECT it took, each leaving through one made-up exit), that exit's
router status, and SIGNAL NEWNYM, which it prints as a JSON line too. A test
reads those lines from the container's log with read_log, and the fake's own
notices go to stderr.

`faketor.py healthcheck` is the image's health probe. It reads the cookie as
its owner and asks the control socket for the bootstrap phase, since a
connection to the SOCKS port from inside the container comes from an address
the fake refuses.

It runs as a script in the fake Tor image (deploy/faketor/Dockerfile), so it
stays on the standard library and imports nothing from tools.make.
"""

from __future__ import annotations

import asyncio
import base64
import dataclasses
import hmac
import ipaddress
import json
import os
import secrets
import signal
import socket
import sys
from functools import partial
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Sequence

SOCKS_PORT = 9050
SOCKS_ADDRESS_VAR = "OUTRIDER_TOR_SOCKS_ADDRESS"
CLIENT_ADDRESS_VAR = "OUTRIDER_TOR_CLIENT_ADDRESS"
# Where torrc puts the control socket and its cookie, on the tor-control
# volume the server mounts too.
CONTROL_SOCKET = Path("/run/tor-control/control.sock")
COOKIE_FILE = Path("/run/tor-control/control.authcookie")
_COOKIE_BYTES = 32

# The made-up relay every circuit leaves through: $ and 40 A's, named
# fakeexit, at an address of TEST-NET-1 (RFC 5737).
EXIT_FINGERPRINT = "A" * 40
EXIT_NICKNAME = "fakeexit"
EXIT_ADDRESS = "192.0.2.1"
# A circuit's path, guard to exit, as LongNames.
_PATH = f"${'B' * 40}~fakeguard,${'C' * 40}~fakemiddle,${EXIT_FINGERPRINT}~{EXIT_NICKNAME}"


def _identity(fingerprint: str) -> str:
    """A router status's identity: the fingerprint's bytes in base64,
    without padding."""
    return base64.b64encode(bytes.fromhex(fingerprint)).decode().rstrip("=")


# The exit's router status, an r line by the dir-spec ("r" nickname identity
# digest publication-date publication-time IP ORPort DirPort) and its flags.
_ROUTER_STATUS = (
    f"r {EXIT_NICKNAME} {_identity(EXIT_FINGERPRINT)} {_identity('D' * 40)} "
    f"2026-12-01 00:00:00 {EXIT_ADDRESS} 9001 0\n"
    "s Exit Fast Running Stable Valid"
)
_BOOTSTRAP_DONE = 'NOTICE BOOTSTRAP PROGRESS=100 TAG=done SUMMARY="Done"'
_OK = "250 OK\r\n"
# What Tor answers a command before AUTHENTICATE, and a wrong cookie, before
# it closes the connection.
_AUTH_REQUIRED = "514 Authentication required.\r\n"
_AUTH_FAILED = "515 Authentication failed: Authentication cookie did not match expected value.\r\n"

# SOCKS5 (RFC 1928) and its user and password method (RFC 1929).
_SOCKS_VERSION = 5
_AUTH_VERSION = 1
_USER_PASSWORD = 2
_NO_ACCEPTABLE_METHOD = 0xFF
_CONNECT = 1
_IPV4 = 1
_NAME = 3
_IPV6 = 4
# The length of each address type that has a fixed one.
_ADDRESS_BYTES = {_IPV4: 4, _IPV6: 16}
_PORT_BYTES = 2
# VER and ULEN of a credentials request, and VER, CMD, RSV and ATYP of a
# CONNECT.
_AUTH_HEAD = 2
_CONNECT_HEAD = 4
_SUCCEEDED = 0
_FAILED = 1
# Tor's answer to a CONNECT that names an address under SafeSocks.
_NOT_ALLOWED = 2
# How long a client has for the whole handshake, the fake's connection to the
# host included. A client that sends nothing never holds a task for good.
_HANDSHAKE_TIMEOUT_S = 30.0
_HEALTHCHECK_TIMEOUT_S = 5.0
_CHUNK = 64 * 1024
# What starts each of the fake's notices on stderr, which read_log skips.
_NOTICE_PREFIX = "faketor: "


@dataclasses.dataclass(frozen=True, slots=True)
class SocksRequest:
    """One CONNECT the fake took: its address type (1 IPv4, 3 a name, 4 IPv6),
    host and port, the credentials it came with, and the client's address."""

    atyp: int
    host: str
    port: int
    user: str
    password: str
    client: str


def parse_auth(data: bytes) -> tuple[str, str]:
    """The user and password of an RFC 1929 request.

    Raises:
        ValueError: data is not one whole request, or a field is not UTF-8.
    """
    if len(data) < _AUTH_HEAD or data[0] != _AUTH_VERSION:
        msg = f"not an RFC 1929 request: {data!r}"
        raise ValueError(msg)
    user_end = _AUTH_HEAD + data[1]
    if len(data) <= user_end or len(data) != user_end + 1 + data[user_end]:
        msg = f"an RFC 1929 request of the wrong length: {data!r}"
        raise ValueError(msg)
    return data[_AUTH_HEAD:user_end].decode(), data[user_end + 1 :].decode()


def parse_connect(data: bytes) -> tuple[int, str, int]:
    """The address type, host and port of a SOCKS5 CONNECT.

    Raises:
        ValueError: data is not one whole CONNECT.
    """
    if len(data) < _CONNECT_HEAD or data[:3] != bytes([_SOCKS_VERSION, _CONNECT, 0]):
        msg = f"not a SOCKS5 CONNECT: {data!r}"
        raise ValueError(msg)
    atyp, address = data[3], data[_CONNECT_HEAD:-_PORT_BYTES]
    if atyp == _NAME and address and len(address) == 1 + address[0]:
        host = address[1:].decode("ascii")
    elif len(address) == _ADDRESS_BYTES.get(atyp):
        host = str(ipaddress.ip_address(address))
    else:
        msg = f"a SOCKS5 CONNECT with a malformed address: {data!r}"
        raise ValueError(msg)
    return atyp, host, int.from_bytes(data[-_PORT_BYTES:], "big")


def control_answer(line: str, users: Sequence[str]) -> str:
    """Tor's reply to line, one command of its control protocol on a
    connection that has authenticated (serve_control checks the cookie), CRLFs
    included. users are the SOCKS users whose CONNECT the fake took, one BUILT
    circuit each. SIGNAL NEWNYM prints its JSON line too."""
    verb, _, argument = line.partition(" ")
    verb = verb.upper()
    if verb == "AUTHENTICATE":
        return _OK
    if verb == "GETINFO":
        return _getinfo(argument, users)
    if verb == "SIGNAL" and argument == "NEWNYM":
        _event({"event": "newnym"})
        return _OK
    return f'510 Unrecognized command "{verb}"\r\n'


def _getinfo(key: str, users: Sequence[str]) -> str:
    """The reply to GETINFO key."""
    if key == "status/bootstrap-phase":
        return _value(key, _BOOTSTRAP_DONE)
    if key == "network-liveness":
        return _value(key, "up")
    if key == "circuit-status":
        circuits = (
            f'{number} BUILT {_PATH} PURPOSE=GENERAL SOCKS_USERNAME="{_quoted(user)}"'
            for number, user in enumerate(users, start=1)
        )
        return _value(key, "\n".join(circuits))
    if key == f"ns/id/{EXIT_FINGERPRINT}":
        return _value(key, _ROUTER_STATUS)
    return f'552 Unrecognized key "{key}"\r\n'


def _value(key: str, value: str) -> str:
    """A GETINFO reply of value, as Tor writes it: on the key's line when it
    is one line, else as a data block."""
    if "\n" not in value:
        return f"250-{key}={value}\r\n{_OK}"
    return f"250+{key}=\r\n" + value.replace("\n", "\r\n") + f"\r\n.\r\n{_OK}"


def _quoted(text: str) -> str:
    """text as the inside of a control-spec quoted string."""
    return text.replace("\\", "\\\\").replace('"', '\\"')


async def serve_socks(
    reader: asyncio.StreamReader, writer: asyncio.StreamWriter, *, client: str, users: list[str]
) -> None:
    """Serve one SOCKS connection: refuse it unless it comes from client,
    else take its CONNECT, add its user to users, and pipe it to the host it
    names until either side closes."""
    try:
        upstream = await asyncio.wait_for(
            _open(reader, writer, client, users), _HANDSHAKE_TIMEOUT_S
        )
        if upstream is not None:
            await _pipe_both(reader, writer, *upstream)
    except (OSError, EOFError) as exc:
        _notice(f"a SOCKS connection ended: {exc!r}")
    finally:
        writer.close()


async def _open(
    reader: asyncio.StreamReader, writer: asyncio.StreamWriter, client: str, users: list[str]
) -> tuple[asyncio.StreamReader, asyncio.StreamWriter] | None:
    """The handshake, then the connection to the host the CONNECT names,
    printed before it is made. The host's reader and writer, or None once the
    client has been refused or answered with a failure."""
    request = await _handshake(reader, writer, client)
    if request is None:
        return None
    _event({"event": "connect", **dataclasses.asdict(request)})
    if request.atyp != _NAME:
        _notice(f"refused a CONNECT to the address {request.host}, as SafeSocks does")
        writer.write(_reply(_NOT_ALLOWED))
        return None
    if request.user not in users:
        users.append(request.user)
    try:
        upstream = await asyncio.open_connection(request.host, request.port)
    except OSError as exc:
        _notice(f"cannot connect to {request.host} port {request.port}: {exc!r}")
        writer.write(_reply(_FAILED))
        return None
    writer.write(_reply(_SUCCEEDED))
    return upstream


async def _handshake(
    reader: asyncio.StreamReader, writer: asyncio.StreamWriter, client: str
) -> SocksRequest | None:
    """The client's address, then its method, credentials and CONNECT. None
    once the client has been refused or answered with a failure."""
    address = _peer_address(writer)
    if address != client:
        _notice(f"refused a SOCKS client at {address or 'an unknown address'}")
        return None
    head = await reader.readexactly(2)  # VER NMETHODS
    methods = await reader.readexactly(head[1])
    if head[0] != _SOCKS_VERSION or _USER_PASSWORD not in methods:
        writer.write(bytes([_SOCKS_VERSION, _NO_ACCEPTABLE_METHOD]))
        return None
    writer.write(bytes([_SOCKS_VERSION, _USER_PASSWORD]))
    try:
        user, password = parse_auth(await _read_auth(reader))
    except ValueError as exc:
        _notice(f"refused SOCKS credentials: {exc}")
        writer.write(bytes([_AUTH_VERSION, _FAILED]))
        return None
    writer.write(bytes([_AUTH_VERSION, _SUCCEEDED]))
    try:
        atyp, host, port = parse_connect(await _read_connect(reader))
    except ValueError as exc:
        _notice(f"refused a SOCKS request: {exc}")
        writer.write(_reply(_FAILED))
        return None
    return SocksRequest(
        atyp=atyp, host=host, port=port, user=user, password=password, client=client
    )


def _peer_address(writer: asyncio.StreamWriter) -> str:
    """The address the connection comes from, empty when the transport names
    none."""
    match writer.get_extra_info("peername"):
        case (str() as address, *_):
            return address
        case _:
            return ""


async def _read_auth(reader: asyncio.StreamReader) -> bytes:
    """An RFC 1929 request, read by its length fields."""
    head = await reader.readexactly(_AUTH_HEAD)
    user = await reader.readexactly(head[1] + 1)  # UNAME and PLEN
    return head + user + await reader.readexactly(user[-1])


async def _read_connect(reader: asyncio.StreamReader) -> bytes:
    """A SOCKS5 request, read by its address type. One of a type it does not
    know ends at its header, which parse_connect refuses."""
    head = await reader.readexactly(_CONNECT_HEAD)
    if head[3] == _NAME:
        size = await reader.readexactly(1)
        return head + size + await reader.readexactly(size[0] + _PORT_BYTES)
    length = _ADDRESS_BYTES.get(head[3])
    if length is None:
        return head
    return head + await reader.readexactly(length + _PORT_BYTES)


def _reply(status: int) -> bytes:
    """A SOCKS5 reply of status, with the address 0.0.0.0 port 0 bound."""
    return bytes([_SOCKS_VERSION, status, 0, _IPV4, 0, 0, 0, 0, 0, 0])


async def _pipe_both(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    up_reader: asyncio.StreamReader,
    up_writer: asyncio.StreamWriter,
) -> None:
    """Pipe the client and the host to each other until both directions end."""
    try:
        await asyncio.gather(_pipe(reader, up_writer), _pipe(up_reader, writer))
    finally:
        up_writer.close()


async def _pipe(source: asyncio.StreamReader, sink: asyncio.StreamWriter) -> None:
    """Copy source to sink until source ends, then end sink's side. A failure
    closes sink, which ends the other direction too."""
    try:
        while chunk := await source.read(_CHUNK):
            sink.write(chunk)
            await sink.drain()
        if sink.can_write_eof():
            sink.write_eof()
    except OSError:
        sink.close()


async def serve_control(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    *,
    users: Sequence[str],
    cookie: str,
) -> None:
    """Serve one control connection until the client closes. Its first line
    must be AUTHENTICATE with cookie, the hex of the cookie file, and every
    line after it is answered as control_answer does. As Tor does, any other
    first command gets 514 and a wrong cookie 515, and either closes the
    connection."""
    authenticated = False
    try:
        while line := await reader.readline():
            text = line.decode("utf-8", "replace").rstrip("\r\n")
            if authenticated:
                answer = control_answer(text, users)
            else:
                answer = _authenticate(text, cookie)
                authenticated = answer == _OK
            writer.write(answer.encode())
            await writer.drain()
            if not authenticated:
                return
    except (OSError, ValueError) as exc:
        _notice(f"a control connection ended: {exc!r}")
    finally:
        writer.close()


def _authenticate(line: str, cookie: str) -> str:
    """The answer to line, the first of a control connection, which must be
    AUTHENTICATE with cookie in hex, in either case."""
    verb, _, argument = line.partition(" ")
    if verb.upper() != "AUTHENTICATE":
        return _AUTH_REQUIRED
    if not hmac.compare_digest(argument.lower().encode(), cookie.encode()):
        return _AUTH_FAILED
    return _OK


def healthcheck(control_socket: Path, cookie_file: Path) -> int:
    """0 when control_socket takes the cookie in cookie_file and answers
    GETINFO status/bootstrap-phase, else 1."""
    try:
        login = f"AUTHENTICATE {cookie_file.read_bytes().hex()}\r\n"
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
            conn.settimeout(_HEALTHCHECK_TIMEOUT_S)
            conn.connect(str(control_socket))
            conn.sendall(f"{login}GETINFO status/bootstrap-phase\r\n".encode())
            with conn.makefile("rb") as replies:
                answers = [replies.readline(), replies.readline()]
    except OSError as exc:
        _notice(f"the control socket does not answer: {exc}")
        return 1
    return 0 if all(answer.startswith(b"250") for answer in answers) else 1


def _control_listener(cookie: bytes) -> socket.socket:
    """Write cookie, new at each start as Tor's is, and listen on the
    control socket, which only the group may use besides the owner. A socket
    a previous run left is replaced."""
    COOKIE_FILE.write_bytes(cookie)
    COOKIE_FILE.chmod(0o640)
    CONTROL_SOCKET.unlink(missing_ok=True)
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    listener.bind(str(CONTROL_SOCKET))
    CONTROL_SOCKET.chmod(0o660)
    listener.listen()
    return listener


async def _serve(
    socks_address: str, client: str, control_listener: socket.socket, cookie: str
) -> None:
    """Serve the SOCKS port and the control socket, and return once SIGTERM
    or SIGINT arrives, which as PID 1 nothing else handles, having closed
    every client's connection."""
    users: list[str] = []
    socks = await asyncio.start_server(
        partial(serve_socks, client=client, users=users), socks_address, SOCKS_PORT
    )
    control = await asyncio.start_unix_server(
        partial(serve_control, users=users, cookie=cookie), sock=control_listener
    )
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for signum in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(signum, stop.set)
    _notice(f"SOCKS on {socks_address}:{SOCKS_PORT} for {client}, control on {CONTROL_SOCKET}")
    async with socks, control:
        await stop.wait()
        # Leaving waits for every client's connection to close, and the Tor
        # egress keeps its connections open for reuse. close_clients arrived in
        # Python 3.13: the image runs 3.15, the gate type-checks tools/make at
        # the host floor, 3.11.
        if sys.version_info >= (3, 13):
            socks.close_clients()
            control.close_clients()


def main(argv: Sequence[str]) -> int:
    """Serve until stopped, or with the one argument healthcheck, probe the
    control socket. 0 when it served or the probe passed, 1 when it cannot
    serve or the probe failed, 2 for any other arguments."""
    if list(argv) == ["healthcheck"]:
        return healthcheck(CONTROL_SOCKET, COOKIE_FILE)
    if argv:
        _notice(f"usage: faketor.py [healthcheck], not {' '.join(argv)}")
        return 2
    try:
        socks_address, client = (
            str(ipaddress.IPv4Address(os.environ.get(name, "")))
            for name in (SOCKS_ADDRESS_VAR, CLIENT_ADDRESS_VAR)
        )
    except ValueError as exc:
        _notice(f"{SOCKS_ADDRESS_VAR} and {CLIENT_ADDRESS_VAR} must be IPv4 addresses: {exc}")
        return 1
    cookie = secrets.token_bytes(_COOKIE_BYTES)
    try:
        asyncio.run(_serve(socks_address, client, _control_listener(cookie), cookie.hex()))
    except OSError as exc:
        _notice(f"cannot serve: {exc}")
        return 1
    return 0


def read_log(text: str) -> list[SocksRequest]:
    """The CONNECTs the fake printed in text, its container's log, in order.
    Its notices, the NEWNYM lines and empty lines are skipped.

    Raises:
        ValueError: a line is none of those and no CONNECT with every field
            of SocksRequest. The message quotes it.
    """
    requests: list[SocksRequest] = []
    for line in text.splitlines():
        if not line or line.startswith(_NOTICE_PREFIX):
            continue
        try:
            doc: object = json.loads(line)
        except json.JSONDecodeError as exc:
            msg = f"a line of the fake Tor's log is not JSON: {line!r}"
            raise ValueError(msg) from exc
        match doc:
            case {"event": "newnym"}:
                continue
            case {
                "event": "connect",
                "atyp": int() as atyp,
                "host": str() as host,
                "port": int() as port,
                "user": str() as user,
                "password": str() as password,
                "client": str() as client,
            } if not isinstance(atyp, bool) and not isinstance(port, bool):
                requests.append(
                    SocksRequest(
                        atyp=atyp, host=host, port=port, user=user, password=password, client=client
                    )
                )
            case _:
                msg = f"a line of the fake Tor's log is no event it prints: {line}"
                raise ValueError(msg)
    return requests


def _event(doc: dict[str, str | int]) -> None:
    """Print doc as one JSON line on stdout, at once, for a test to read from
    the container's log."""
    print(json.dumps(doc), flush=True)


def _notice(text: str) -> None:
    print(f"{_NOTICE_PREFIX}{text}", file=sys.stderr, flush=True)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
