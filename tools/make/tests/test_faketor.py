"""tools/make/faketor.py, the fake Tor of the test stacks: what its SOCKS
server reads and answers, and what its control socket answers, in the
formats the Tor egress (golang.org/x/net/proxy) and the server's Tor control
client read."""

import asyncio
import json
from functools import partial
from pathlib import Path

import pytest

from tools.make import faketor

NONCE = "0123456789abcdef0123456789abcdef"
EGRESS_TOR = "10.236.13.3"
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


def test_socks_server_records_the_connect_and_pipes_to_the_host(
    capsys: pytest.CaptureFixture[str],
) -> None:
    users: list[str] = []

    async def echo(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        writer.write(await reader.readexactly(5))
        await writer.drain()
        writer.close()

    async def scenario() -> tuple[int, list[bytes]]:
        async with asyncio.timeout(_SOCKET_TEST_S):
            target = await asyncio.start_server(echo, "127.0.0.1", 0)
            serve = partial(faketor.serve_socks, client="127.0.0.1", users=users)
            socks = await asyncio.start_server(serve, "127.0.0.1", 0)
            port: int = target.sockets[0].getsockname()[1]
            socks_port: int = socks.sockets[0].getsockname()[1]
            async with target, socks:
                reader, writer = await asyncio.open_connection("127.0.0.1", socks_port)
                # The methods x/net's client offers with credentials: none, and
                # user and password.
                writer.write(bytes([5, 2, 0, 2]))
                answers = [await reader.readexactly(2)]
                writer.write(auth_request(NONCE, EGRESS_TOR))
                answers.append(await reader.readexactly(2))
                writer.write(connect_request(1, 1, bytes([127, 0, 0, 1]), port))
                answers.append(await reader.readexactly(10))
                writer.write(b"hello")
                answers.append(await reader.readexactly(5))
                writer.close()
                await writer.wait_closed()
            return port, answers

    port, answers = asyncio.run(scenario())
    assert answers == [
        bytes([5, 2]),
        bytes([1, 0]),
        bytes([5, 0, 0, 1, 0, 0, 0, 0, 0, 0]),
        b"hello",
    ]
    assert json.loads(capsys.readouterr().out) == {
        "event": "connect",
        "atyp": 1,
        "host": "127.0.0.1",
        "port": port,
        "user": NONCE,
        "password": EGRESS_TOR,
        "client": "127.0.0.1",
    }
    assert users == [NONCE]


def test_socks_server_refuses_any_other_client(capsys: pytest.CaptureFixture[str]) -> None:
    users: list[str] = []

    async def scenario() -> bytes:
        async with asyncio.timeout(_SOCKET_TEST_S):
            serve = partial(faketor.serve_socks, client=EGRESS_TOR, users=users)
            socks = await asyncio.start_server(serve, "127.0.0.1", 0)
            socks_port: int = socks.sockets[0].getsockname()[1]
            async with socks:
                reader, writer = await asyncio.open_connection("127.0.0.1", socks_port)
                # Nothing is sent, so the close is a clean end of stream and
                # not the reset a close with unread data gives.
                answer = await reader.read()
                writer.close()
                await writer.wait_closed()
            return answer

    # As Tor's SocksPolicy does: closed, with no answer.
    assert asyncio.run(scenario()) == b""
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "127.0.0.1" in captured.err
    assert users == []


def test_healthcheck_asks_the_control_socket(tmp_path: Path) -> None:
    path = tmp_path / "control.sock"
    assert faketor.healthcheck(path) == 1

    async def scenario() -> int:
        async with asyncio.timeout(_SOCKET_TEST_S):
            server = await asyncio.start_unix_server(partial(faketor.serve_control, users=[]), path)
            async with server:
                return await asyncio.to_thread(faketor.healthcheck, path)

    assert asyncio.run(scenario()) == 0
