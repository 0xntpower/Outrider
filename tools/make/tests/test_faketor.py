"""tools/make/faketor.py, the fake Tor of the test stacks: what its SOCKS
server reads and answers, and what its control socket answers, in the
formats the Tor egress (golang.org/x/net/proxy) and the server's Tor control
client read."""

import asyncio
import json
from collections.abc import Awaitable, Callable
from functools import partial
from pathlib import Path

import pytest

from tools.make import faketor

NONCE = "0123456789abcdef0123456789abcdef"
EGRESS_TOR = "10.236.13.3"
LOOPBACK = "127.0.0.1"
# The control socket's cookie in hex, as serve_control takes it.
COOKIE = "ab" * 32
FAKE_EXIT = "$" + "A" * 40 + "~fakeexit"
# A router status's r line: "r" nickname identity digest publication-date
# publication-time IP ORPort DirPort, which the server's control client reads
# the address from.
R_LINE_FIELDS = 9
# The longest a socket test may take before it fails rather than hang.
_SOCKET_TEST_S = 10.0


def auth_request(user: str, password: str) -> bytes:
    """An RFC 1929 request, as x/net's SOCKS client sends it."""
    return bytes([1, len(user)]) + user.encode() + bytes([len(password)]) + password.encode()


def connect_request(command: int, atyp: int, address: bytes, port: int) -> bytes:
    """A SOCKS5 request, as x/net's SOCKS client sends it."""
    return bytes([5, command, 0, atyp]) + address + port.to_bytes(2, "big")


def test_parse_connect_reads_a_domain_request() -> None:
    # The Tor egress sends a host name as a name, for the exit to resolve.
    request = connect_request(1, 3, bytes([10]) + b"testtarget", 443)
    assert faketor.parse_connect(request) == (3, "testtarget", 443)


def test_parse_connect_reads_an_ipv4_request() -> None:
    request = connect_request(1, 1, bytes([192, 0, 2, 7]), 80)
    assert faketor.parse_connect(request) == (1, "192.0.2.7", 80)


def test_parse_connect_rejects_a_bind_command() -> None:
    request = connect_request(2, 3, bytes([10]) + b"testtarget", 443)
    with pytest.raises(ValueError, match="CONNECT"):
        faketor.parse_connect(request)


def test_parse_auth_reads_user_and_password() -> None:
    assert faketor.parse_auth(auth_request(NONCE, EGRESS_TOR)) == (NONCE, EGRESS_TOR)


def test_control_answers_bootstrap_done() -> None:
    assert faketor.control_answer("AUTHENTICATE " + "ab" * 32, []) == "250 OK\r\n"
    assert faketor.control_answer("GETINFO status/bootstrap-phase", []) == (
        '250-status/bootstrap-phase=NOTICE BOOTSTRAP PROGRESS=100 TAG=done SUMMARY="Done"\r\n'
        "250 OK\r\n"
    )


def test_control_answers_the_network_live() -> None:
    # The server's Ready asks for Tor's own view of its network beside the
    # bootstrap phase, and the fake's network is always up.
    assert faketor.control_answer("GETINFO network-liveness", []) == (
        "250-network-liveness=up\r\n250 OK\r\n"
    )


def test_control_lists_one_circuit_per_user() -> None:
    users = [NONCE, "f" * 32]
    answer = faketor.control_answer("GETINFO circuit-status", users)
    head, tail = "250+circuit-status=\r\n", "\r\n.\r\n250 OK\r\n"
    assert answer.startswith(head)
    assert answer.endswith(tail)
    lines = answer.removeprefix(head).removesuffix(tail).split("\r\n")
    assert len(lines) == len(users)
    for line, user in zip(lines, users, strict=True):
        fields = line.split(" ")
        assert fields[1] == "BUILT"
        assert fields[2].rsplit(",", 1)[-1] == FAKE_EXIT
        assert f'SOCKS_USERNAME="{user}"' in fields[3:]
    # Before any CONNECT, Tor has no circuit to list.
    assert faketor.control_answer("GETINFO circuit-status", []) == (
        "250-circuit-status=\r\n250 OK\r\n"
    )


def test_control_names_the_fake_exit() -> None:
    answer = faketor.control_answer("GETINFO ns/id/" + "A" * 40, [])
    assert answer.startswith("250+ns/id/" + "A" * 40 + "=\r\n")
    [router] = [line.split(" ") for line in answer.split("\r\n") if line.startswith("r ")]
    assert len(router) == R_LINE_FIELDS
    assert (router[1], router[6]) == ("fakeexit", "192.0.2.1")
    assert faketor.control_answer("GETINFO ns/id/" + "B" * 40, []).startswith("552 ")


def test_control_prints_newnym(capsys: pytest.CaptureFixture[str]) -> None:
    assert faketor.control_answer("SIGNAL NEWNYM", []) == "250 OK\r\n"
    assert capsys.readouterr().out == '{"event": "newnym"}\n'


def test_control_refuses_an_unknown_command() -> None:
    assert faketor.control_answer("SETCONF SocksPort=0", []).startswith("510 ")


Talk = Callable[[asyncio.StreamReader, asyncio.StreamWriter, int], Awaitable[list[bytes]]]


def stop(*servers: asyncio.Server) -> None:
    """Stop servers listening without waiting for their connections, as
    leaving `async with server` would: a test that timed out mid-talk leaves
    them open, and the wait would hang it. asyncio.run cancels their handlers
    once the test's coroutine ends."""
    for server in servers:
        server.close()


def socks_session(
    talk: Talk, users: list[str], *, client: str = LOOPBACK
) -> tuple[list[bytes], int, bool]:
    """Run talk as a client of the fake's SOCKS server, which admits client,
    beside an echo server on the loopback address that answers five bytes.
    talk gets the echo server's port and answers what it read. Answers that,
    the port, and whether anything connected to the echo server."""
    reached = asyncio.Event()

    async def echo(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        reached.set()
        writer.write(await reader.readexactly(5))
        await writer.drain()
        writer.close()

    async def scenario() -> tuple[list[bytes], int, bool]:
        target = await asyncio.start_server(echo, LOOPBACK, 0)
        serve = partial(faketor.serve_socks, client=client, users=users)
        socks = await asyncio.start_server(serve, LOOPBACK, 0)
        port: int = target.sockets[0].getsockname()[1]
        socks_port: int = socks.sockets[0].getsockname()[1]
        try:
            async with asyncio.timeout(_SOCKET_TEST_S):
                reader, writer = await asyncio.open_connection(LOOPBACK, socks_port)
                answers = await talk(reader, writer, port)
                writer.close()
                await writer.wait_closed()
        finally:
            stop(target, socks)
        return answers, port, reached.is_set()

    return asyncio.run(scenario())


async def login(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> list[bytes]:
    """The methods and the credentials as x/net's client sends them, and the
    fake's two answers. The client offers no authentication, and user and
    password."""
    writer.write(bytes([5, 2, 0, 2]))
    answers = [await reader.readexactly(2)]
    writer.write(auth_request(NONCE, EGRESS_TOR))
    answers.append(await reader.readexactly(2))
    return answers


def reply(status: int) -> bytes:
    """A SOCKS5 reply of status, bound to 0.0.0.0 port 0."""
    return bytes([5, status, 0, 1, 0, 0, 0, 0, 0, 0])


def test_socks_server_records_a_name_request_and_pipes_to_the_host(
    capsys: pytest.CaptureFixture[str],
) -> None:
    # The Tor egress always names the host, so this is the path a Tor scan
    # takes.
    users: list[str] = []

    async def talk(
        reader: asyncio.StreamReader, writer: asyncio.StreamWriter, port: int
    ) -> list[bytes]:
        answers = await login(reader, writer)
        writer.write(connect_request(1, 3, bytes([9]) + b"localhost", port))
        answers.append(await reader.readexactly(10))
        writer.write(b"hello")
        answers.append(await reader.readexactly(5))
        return answers

    answers, port, reached = socks_session(talk, users)
    assert answers == [bytes([5, 2]), bytes([1, 0]), reply(0), b"hello"]
    assert reached
    out = capsys.readouterr().out
    assert json.loads(out) == {
        "event": "connect",
        "atyp": 3,
        "host": "localhost",
        "port": port,
        "user": NONCE,
        "password": EGRESS_TOR,
        "client": LOOPBACK,
    }
    # read_log, which smoke reads the fake's log with, reads what it printed.
    assert faketor.read_log(out) == [
        faketor.SocksRequest(
            atyp=3, host="localhost", port=port, user=NONCE, password=EGRESS_TOR, client=LOOPBACK
        )
    ]
    assert users == [NONCE]


@pytest.mark.parametrize(
    ("atyp", "address", "host"),
    [(1, bytes([127, 0, 0, 1]), "127.0.0.1"), (4, bytes(15) + bytes([1]), "::1")],
    ids=["ipv4", "ipv6"],
)
def test_socks_server_refuses_an_address_as_safesocks_does(
    capsys: pytest.CaptureFixture[str], atyp: int, address: bytes, host: str
) -> None:
    # torrc sets SafeSocks 1, so Tor answers a CONNECT that names an address
    # with reply 2 and opens no stream. The fake records it first, so a test
    # sees what was sent.
    users: list[str] = []

    async def talk(
        reader: asyncio.StreamReader, writer: asyncio.StreamWriter, port: int
    ) -> list[bytes]:
        answers = await login(reader, writer)
        writer.write(connect_request(1, atyp, address, port))
        # The reply, then the close.
        answers.append(await reader.read())
        return answers

    answers, port, reached = socks_session(talk, users)
    assert answers == [bytes([5, 2]), bytes([1, 0]), reply(2)]
    assert not reached
    event = json.loads(capsys.readouterr().out)
    assert (event["atyp"], event["host"], event["port"]) == (atyp, host, port)
    # No stream, so no circuit for the control socket to list.
    assert users == []


def test_socks_server_refuses_a_greeting_without_user_and_password(
    capsys: pytest.CaptureFixture[str],
) -> None:
    users: list[str] = []

    async def talk(
        reader: asyncio.StreamReader, writer: asyncio.StreamWriter, _port: int
    ) -> list[bytes]:
        writer.write(bytes([5, 1, 0]))
        return [await reader.read()]

    answers, _, reached = socks_session(talk, users)
    assert answers == [bytes([5, 0xFF])]
    assert not reached
    assert capsys.readouterr().out == ""
    assert users == []


def test_socks_server_refuses_any_other_client(capsys: pytest.CaptureFixture[str]) -> None:
    users: list[str] = []

    async def talk(
        reader: asyncio.StreamReader, _writer: asyncio.StreamWriter, _port: int
    ) -> list[bytes]:
        # Nothing is sent, so the close is a clean end of stream and not the
        # reset a close with unread data gives.
        return [await reader.read()]

    # As Tor's SocksPolicy does: closed, with no answer.
    answers, _, reached = socks_session(talk, users, client=EGRESS_TOR)
    assert answers == [b""]
    assert not reached
    captured = capsys.readouterr()
    assert captured.out == ""
    assert LOOPBACK in captured.err
    assert users == []


def control_session(path: Path, lines: list[str], *, finish: bool) -> bytes:
    """Send lines to the fake's control server on the Unix socket path, which
    takes COOKIE and lists NONCE's circuit, and answer what it sent until it
    closed. finish ends the client's side once the lines are sent. Without
    it, only the server can end the read."""

    async def scenario() -> bytes:
        serve = partial(faketor.serve_control, users=[NONCE], cookie=COOKIE)
        server = await asyncio.start_unix_server(serve, path)
        try:
            async with asyncio.timeout(_SOCKET_TEST_S):
                reader, writer = await asyncio.open_unix_connection(path)
                writer.write("".join(f"{line}\r\n" for line in lines).encode())
                if finish:
                    writer.write_eof()
                answer = await reader.read()
                writer.close()
                await writer.wait_closed()
        finally:
            stop(server)
        return answer

    return asyncio.run(scenario())


def test_control_takes_the_cookie_in_hex_in_either_case(tmp_path: Path) -> None:
    lines = ["AUTHENTICATE " + COOKIE.upper(), "GETINFO circuit-status"]
    answer = control_session(tmp_path / "control.sock", lines, finish=True)
    assert answer.startswith(b"250 OK\r\n250-circuit-status=1 BUILT ")


@pytest.mark.parametrize(
    ("first", "code"),
    [
        ("GETINFO status/bootstrap-phase", b"514 "),
        ("AUTHENTICATE " + "cd" * 32, b"515 "),
        ("AUTHENTICATE", b"515 "),
    ],
    ids=["command-first", "wrong-cookie", "no-cookie"],
)
def test_control_refuses_and_closes_without_the_cookie(
    tmp_path: Path, first: str, code: bytes
) -> None:
    # As Tor does: one answer, then the close, which alone ends the read.
    answer = control_session(tmp_path / "control.sock", [first], finish=False)
    assert answer.startswith(code)
    assert answer.count(b"\r\n") == 1


def test_healthcheck_logs_in_with_the_cookie(tmp_path: Path) -> None:
    path = tmp_path / "control.sock"
    cookie_file = tmp_path / "control.authcookie"
    cookie_file.write_bytes(bytes.fromhex(COOKIE))
    assert faketor.healthcheck(path, cookie_file) == 1

    async def scenario(cookie: str) -> int:
        serve = partial(faketor.serve_control, users=[], cookie=cookie)
        server = await asyncio.start_unix_server(serve, path)
        try:
            async with asyncio.timeout(_SOCKET_TEST_S):
                return await asyncio.to_thread(faketor.healthcheck, path, cookie_file)
        finally:
            stop(server)

    assert asyncio.run(scenario(COOKIE)) == 0
    # A socket that does not take the file's cookie fails the probe.
    assert asyncio.run(scenario("cd" * 32)) == 1


def test_read_log_reads_each_connect_and_skips_notices_and_newnym() -> None:
    connect = {"atyp": 3, "host": "testtarget", "port": 443, "user": NONCE, "password": EGRESS_TOR}
    text = "\n".join(
        [
            "faketor: SOCKS on 10.236.13.2:9050 for 10.236.13.3, control on /run/tor-control",
            json.dumps({"event": "connect", **connect, "client": EGRESS_TOR}),
            json.dumps({"event": "newnym"}),
            "",
        ]
    )
    assert faketor.read_log(text) == [
        faketor.SocksRequest(
            atyp=3, host="testtarget", port=443, user=NONCE, password=EGRESS_TOR, client=EGRESS_TOR
        )
    ]


@pytest.mark.parametrize(
    "line",
    [
        "Traceback (most recent call last):",
        "[]",
        '{"event": "connect", "atyp": "3", "host": "testtarget"}',
        (
            '{"event": "connect", "atyp": true, "host": "t", "port": 1, "user": "u",'
            ' "password": "p", "client": "c"}'
        ),
        '{"event": "stream"}',
    ],
)
def test_read_log_rejects_a_line_it_cannot_read(line: str) -> None:
    with pytest.raises(ValueError, match="fake Tor"):
        faketor.read_log(line)
