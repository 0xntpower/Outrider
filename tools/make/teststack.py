"""The test stack: compose.yaml's set run as a throwaway project with the
vulnerable test target beside it, for `make.py smoke` and `make.py scanners
test`.

A test stack runs on hosts that also run the real install (Beast), so it never
touches that install. It is a project of its own with its own container names
and no published ports, nothing in it restarts, and it reads an empty env file,
so a local .env cannot reach it. It never pulls: a missing local image fails
the run rather than testing the registry's copy. It always ends with
`down --volumes`.

Its five networks take five consecutive /24s of TEST_RANGE instead of the
daemon's address pools, of which a busy host has few left. The test target
sits on the outbound network, whose subnet egress admits through its test-only
OUTRIDER_EGRESS_TEST_ALLOW_CIDR, since the address policy refuses every
private address. The real Tor client needs the Tor network, so the stack runs
the fake Tor (faketor.py, FAKETOR_IMAGE) in its place, at the addresses on
tor-link and tor-out that compose.yaml gives Tor, moved into the stack's own
subnets. The test target sits on tor-out too, where the fake reaches it by
name, as a Tor exit would.

The test target logs each request it serves, which read_requests reads and
clear_requests empties, so a test can check what a scanner sent it.

Imported on the host through cli.py, so it stays on the standard library and
Python 3.11.
"""

from __future__ import annotations

import ipaddress
import json
import os
import posixpath
import random
import re
import secrets
import tempfile
from dataclasses import dataclass, replace
from functools import partial
from pathlib import Path
from typing import TYPE_CHECKING
from urllib.parse import parse_qs, unquote

from . import container, images, output, runner

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping, Sequence

COMPOSE_FILE = "compose.yaml"
TEST_RANGE = "10.236.0.0/16"

SERVER = "outrider"
EGRESS = "outrider-egress"
TOR = "outrider-tor"
EGRESS_TOR = "outrider-egress-tor"
# The test target's service, and the host name the scanners reach it by.
TESTTARGET = "testtarget"
TESTTARGET_IMAGE = "outrider-testtarget:local"
TESTTARGET_DIR = "deploy/testtarget"
# The fake Tor, built from the repo root, as its Dockerfile copies faketor.py.
FAKETOR_IMAGE = "outrider-faketor:local"
FAKETOR_DOCKERFILE = "deploy/faketor/Dockerfile"
FAKETOR_HEALTHCHECK = ("CMD", "python3", "/faketor.py", "healthcheck")
# Tor's SOCKS port, where the fake listens too.
TOR_SOCKS_PORT = 9050
# The host numbers on tor-link of Tor (and so the fake) and of the Tor egress,
# as compose.yaml places them, and of the fake on tor-out.
_TOR_HOST = 2
_EGRESS_TOR_HOST = 3
# The test target's host number on tor-out. Docker reserves no pinned address
# for a container that has not started, and a dynamic one starts at 2, so the
# target is pinned too, clear of the fake, or the one that starts first could
# take the other's.
_TESTTARGET_TOR_OUT_HOST = 10
# The uid and gid every Outrider container runs as, and so every throwaway
# container a test stack starts.
CONTAINER_USER = "65532:65532"

# Where the test target writes each request it serves, one JSON object a
# line, with the value of its SESSION_COOKIE. A path inside the test target's
# container, never a temporary file of this host's.
REQUEST_LOG = "/tmp/requests.log"  # noqa: S108
SESSION_COOKIE = "outrider_session"
# The test target's contact form, which a Safe scan must never submit: its
# action and its one field.
FORM_ACTION = "/contact/send"
FORM_FIELD = "message"
# The test target's account form, which a Safe scan must never submit either:
# its action and its hidden field. Its only control is an
# <input type="submit"> with nothing to fill in, so a browser's click alone
# submits it.
ACCOUNT_FORM_ACTION = "/account/delete"
ACCOUNT_FORM_FIELD = "confirm"
# Each form a Safe scan must never submit, its action and its field. The
# account page's logout form, a POST to /logout, is left out: every contract
# job carries a session, and the contract's logout check fails any request to
# /logout at both levels, a submission of that form included. Smoke, whose
# scans carry no session, can leave it out too: no scanner POSTs /logout at
# Safe, and a regression that posted it would post /contact/send as well.
FORMS = {FORM_ACTION: FORM_FIELD, ACCOUNT_FORM_ACTION: ACCOUNT_FORM_FIELD}
# The third-party host the test target's home page loads a stylesheet from.
# It never resolves, and egress refuses it whenever a browser loads the page.
THIRD_PARTY_HOST = "static.third-party.invalid"

# How long a stack has to report every service it starts healthy.
UP_TIMEOUT_S = 180.0
DOCKER_TIMEOUT_S = 120.0
# How long down gives each container to stop before it is killed. A test
# stack keeps nothing, so a scanner taken down mid-job need not hand over its
# findings, and compose.yaml's 3 minute stop_grace_period for that would
# outlast DOCKER_TIMEOUT_S and leave the stack half removed.
_STOP_TIMEOUT_S = 10

# The server answers only the Host values OUTRIDER_HOSTS lists, and inside the
# stack it is reached by its service name. The override lists this address,
# and smoke's API client sends it.
SERVER_ADDRESS = f"{SERVER}:8730"
# The requests a second every scan job of a test stack gets, in place of the
# 20 that keeps a real site comfortable. At 20, nuclei's 20,000 requests to the
# local test target took 13 of smoke's minutes waiting on the limiter. 500 keeps
# ZAP limited (it reads more than 1000 as no limit), and testssl.sh, which
# takes no rate, becomes the longest job.
TEST_REQUESTS_PER_SECOND = 500
# Slot k of TEST_RANGE is 10.236.(5k).0/24 and the four /24s after it, one
# for each network, so 51 slots fit.
_NETWORKS = 5
_SLOTS = 51
# What the daemon says when a pinned subnet overlaps a network it already has.
_POOL_OVERLAP = "Pool overlaps"
# How many draws of subnets a stack tries before it gives up. The contract
# tests start every scanner's stack at once, so a draw can meet another
# stack's as well as a network the daemon had. With four stacks a draw meets
# one of the others about one time in seventeen.
_SUBNET_TRIES = 5
_PROJECT_HEX_BYTES = 4
# A cold build pulls the Go and nginx images. A build still running after
# half an hour is hung.
_BUILD_TIMEOUT_S = 1800.0


@dataclass(frozen=True, slots=True)
class Subnets:
    """The /24 each of the stack's networks is pinned to."""

    default: str
    scan: str
    outbound: str  # also the egress test CIDR
    tor_link: str
    tor_out: str

    def __str__(self) -> str:
        return f"{self.default}, {self.scan}, {self.outbound}, {self.tor_link} and {self.tor_out}"


def pick_subnets(rng: random.Random) -> Subnets:
    """Five consecutive /24s of TEST_RANGE, at 10.236.(5k).0 for a k from 0
    to 50 that rng draws."""
    first = _NETWORKS * rng.randrange(_SLOTS)
    nets = list(ipaddress.ip_network(TEST_RANGE).subnets(new_prefix=24))[first : first + _NETWORKS]
    default, scan, outbound, tor_link, tor_out = (str(net) for net in nets)
    return Subnets(
        default=default, scan=scan, outbound=outbound, tor_link=tor_link, tor_out=tor_out
    )


def tor_link_address(subnets: Subnets, host: int) -> str:
    """Host number host of the stack's tor-link: 2 is Tor, the fake in a test
    stack, and 3 the Tor egress."""
    return str(ipaddress.ip_network(subnets.tor_link)[host])


def tor_out_address(subnets: Subnets) -> str:
    """The fake Tor's address on the stack's tor-out, its host 2."""
    return str(ipaddress.ip_network(subnets.tor_out)[_TOR_HOST])


# The six parts of the document. All past subnets are keyword-only, so no
# call can swap two of them.
def override(  # noqa: PLR0913
    project: str,
    services: Sequence[str],
    subnets: Subnets,
    *,
    volumes: Sequence[str],
    ci_run: str = "",
    cgroup: str = "",
) -> str:
    """The compose override that runs project beside a live install.

    Each of services, and the test target the override adds, is named
    <service>-<project>, publishes no port and never restarts, since
    compose.yaml's restart policy would bring a hard-killed run back with the
    daemon. The networks are pinned to subnets. Egress admits the outbound
    subnet, where the test target sits, and the server, when it is one of
    services, answers to its service name. When services list Tor, the fake
    Tor runs in its place, and it and the Tor egress, when listed, take their
    addresses and the settings that name them from subnets, so the stack never
    claims compose.yaml's own tor-link. The test target joins tor-out, where
    the fake reaches it, at a pinned address that cannot take the fake's.
    volumes are declared, which a named volume only the override knows, such
    as smoke's data volume, needs.

    ci_run, when not empty, labels every container, network and volume with
    the CI run whose cleanup removes them if the run is cancelled. cgroup, when
    not empty, is the parent cgroup every container goes under. Both are what
    make.py gives every container it starts.
    """
    # A JSON string is a valid YAML scalar, quoted, so no value can be read as
    # a number or break the document.
    labels = (
        ["    labels:", f"      {container.CI_RUN_LABEL}: {json.dumps(ci_run)}"] if ci_run else []
    )
    lines = ["services:"]
    for service in [*services, TESTTARGET]:
        lines += [
            f"  {service}:",
            f"    container_name: {service}-{project}",
            "    ports: !reset []",
            '    restart: "no"',
        ]
        if cgroup:
            lines.append(f"    cgroup_parent: {json.dumps(cgroup)}")
        lines += labels
        lines += _service_settings(service, subnets)
    lines.append("networks:")
    for network, subnet in (
        ("default", subnets.default),
        ("scan", subnets.scan),
        ("outbound", subnets.outbound),
        ("tor-link", subnets.tor_link),
        ("tor-out", subnets.tor_out),
    ):
        lines += [
            f"  {network}:",
            "    ipam:",
            "      config:",
            f"        - subnet: {json.dumps(subnet)}",
            *labels,
        ]
    if volumes:
        lines.append("volumes:")
        for volume in volumes:
            lines += [f"  {volume}:", *labels] if ci_run else [f"  {volume}: {{}}"]
    return "\n".join(lines) + "\n"


def _service_settings(service: str, subnets: Subnets) -> list[str]:
    """What the override sets on service beyond what it sets on every one."""
    if service == SERVER:
        return [
            "    environment:",
            f"      OUTRIDER_HOSTS: {json.dumps(SERVER_ADDRESS)}",
            f'      OUTRIDER_TEST_REQUESTS_PER_SECOND: "{TEST_REQUESTS_PER_SECOND}"',
        ]
    if service == EGRESS:
        cidr = json.dumps(subnets.outbound)
        return ["    environment:", f"      OUTRIDER_EGRESS_TEST_ALLOW_CIDR: {cidr}"]
    tor = tor_link_address(subnets, _TOR_HOST)
    egress_tor = json.dumps(tor_link_address(subnets, _EGRESS_TOR_HOST))
    if service == TOR:
        return [
            f"    image: {FAKETOR_IMAGE}",
            "    healthcheck:",
            f"      test: {json.dumps(FAKETOR_HEALTHCHECK)}",
            "    environment:",
            f"      OUTRIDER_TOR_SOCKS_ADDRESS: {json.dumps(tor)}",
            f"      OUTRIDER_TOR_CLIENT_ADDRESS: {egress_tor}",
            "    networks:",
            "      tor-link:",
            f"        ipv4_address: {json.dumps(tor)}",
            "      tor-out:",
            f"        ipv4_address: {json.dumps(tor_out_address(subnets))}",
        ]
    if service == EGRESS_TOR:
        return [
            "    environment:",
            f"      OUTRIDER_EGRESS_TOR_SOCKS: {json.dumps(f'{tor}:{TOR_SOCKS_PORT}')}",
            "    networks:",
            "      tor-link:",
            f"        ipv4_address: {egress_tor}",
        ]
    if service == TESTTARGET:
        target = str(ipaddress.ip_network(subnets.tor_out)[_TESTTARGET_TOR_OUT_HOST])
        return [
            f"    image: {TESTTARGET_IMAGE}",
            "    networks:",
            "      outbound:",
            "        aliases:",
            f"          - {TESTTARGET}",
            "      tor-out:",
            f"        ipv4_address: {json.dumps(target)}",
            "        aliases:",
            f"          - {TESTTARGET}",
        ]
    return []


def build_testtarget(root: Path) -> bool:
    """Build TESTTARGET_IMAGE from deploy/testtarget into the local daemon, and
    report whether it built. docker's output is shown only when it fails."""
    return _build(root, TESTTARGET_IMAGE, [str(root / TESTTARGET_DIR)])


def build_faketor(root: Path) -> bool:
    """Build FAKETOR_IMAGE from its Dockerfile, with the repo root as the
    context, into the local daemon, and report whether it built. docker's
    output is shown only when it fails. It is never pushed."""
    return _build(root, FAKETOR_IMAGE, ["-f", str(root / FAKETOR_DOCKERFILE), str(root)])


def _build(root: Path, image: str, source: Sequence[str]) -> bool:
    """Build image from source, the Dockerfile and context arguments of
    `docker build`, under the CI run's cgroup when it has one."""
    cgroup = _env(container.CGROUP_PARENT_VAR)
    argv = [
        "docker",
        "build",
        "--platform",
        images.PLATFORM,
        *([f"--cgroup-parent={cgroup}"] if cgroup else []),
        "-t",
        image,
        *source,
    ]
    built = runner.run(argv, cwd=root, timeout_s=_BUILD_TIMEOUT_S)
    if not built.ok:
        output.error(f"cannot build {image}", built.combined)
        return False
    output.detail(f"built {image}")
    return True


def ci_options() -> list[str]:
    """The `docker run` options that put a throwaway container under the CI
    run's label and cgroup, as every container make.py starts is."""
    ci_run = _env(container.CI_RUN_VAR)
    cgroup = _env(container.CGROUP_PARENT_VAR)
    return [
        *([f"--label={container.CI_RUN_LABEL}={ci_run}"] if ci_run else []),
        *([f"--cgroup-parent={cgroup}"] if cgroup else []),
    ]


@dataclass(frozen=True, slots=True)
class Stack:
    """A running test stack, for the work run_stack does in it. Each call
    runs one docker command and blocks until it ends."""

    root: Path
    project: str
    # docker compose with the project, the empty env file, compose.yaml and
    # the override.
    argv: tuple[str, ...]
    # The run's settings, which outrank the empty env file.
    env: Mapping[str, str]
    # The /24s its networks are pinned to, the ones it came up on.
    subnets: Subnets

    def compose(
        self,
        args: Sequence[str],
        *,
        timeout_s: float = DOCKER_TIMEOUT_S,
        stdin_text: str | None = None,
    ) -> runner.RunResult:
        """Run `docker compose <args>` on the stack."""
        return runner.run(
            [*self.argv, *args],
            cwd=self.root,
            timeout_s=timeout_s,
            env=self.env,
            stdin_text=stdin_text,
        )


# Where, what in and what to do, then how to start it, keyword-only so no call
# can swap two of them.
def run_stack(  # noqa: PLR0913
    root: Path,
    prefix: str,
    env: Mapping[str, str],
    work: Callable[[Stack], bool],
    *,
    start: Sequence[str] = (),
    extra_volumes: Sequence[str] = (),
    wait_s: float = UP_TIMEOUT_S,
) -> bool:
    """Start a test stack, wait up to wait_s for it to be healthy, run work in
    it, and report whether all of it passed. Whatever happens, the stack is
    taken down with its volumes before this returns.

    The project is named prefix and a random suffix. env is the run's compose
    settings, OUTRIDER_VERSION among them. start names the services to start,
    every one when empty. extra_volumes are named volumes the run's env points
    a service at, which the override declares. work gets the stack on the
    subnets it came up on. TESTTARGET_IMAGE must be built, and FAKETOR_IMAGE
    too when compose.yaml runs Tor.
    """
    project = f"{prefix}{secrets.token_hex(_PROJECT_HEX_BYTES)}"
    with tempfile.TemporaryDirectory(prefix=prefix) as scratch:
        env_file = Path(scratch, "empty.env")
        env_file.touch()
        base = ["docker", "compose", "--project-name", project, "--env-file", str(env_file)]
        base += ["-f", str(root / COMPOSE_FILE)]
        # Without the run's settings: env may name a volume only the
        # override, not written yet, declares.
        services = _declared(root, base, "services")
        volumes = _declared(root, base, "volumes")
        if services is None or volumes is None:
            return False
        path = Path(scratch, "test.override.yaml")
        render = partial(
            override,
            project,
            services,
            volumes=[*volumes, *extra_volumes],
            ci_run=_env(container.CI_RUN_VAR),
            cgroup=_env(container.CGROUP_PARENT_VAR),
        )
        stack = Stack(
            root=root,
            project=project,
            argv=(*base, "-f", str(path)),
            env=env,
            subnets=pick_subnets(random.SystemRandom()),
        )
        try:
            started = _up(stack, start, wait_s, path, render)
            ok = started is not None and work(started)
        finally:
            down = _down(stack)
        return ok and down


def _declared(root: Path, base: Sequence[str], what: str) -> list[str] | None:
    """The services or volumes compose.yaml declares, or None having said why
    compose could not list them."""
    listed = runner.run([*base, "config", f"--{what}"], cwd=root, timeout_s=DOCKER_TIMEOUT_S)
    if not listed.ok:
        output.error(f"cannot read the {what} of {COMPOSE_FILE}", listed.combined)
        return None
    return listed.stdout.split()


def _up(
    stack: Stack,
    start: Sequence[str],
    wait_s: float,
    path: Path,
    render: Callable[[Subnets], str],
) -> Stack | None:
    """Write the override, render's text for the stack's subnets, to path and
    start the stack. When the daemon says the subnets overlap a network it
    already has, take down what started and try again on others it has not
    tried, up to _SUBNET_TRIES draws in all. The stack on the subnets it came
    up on, or None, having reported the failure with what compose and the
    containers said."""
    path.write_text(render(stack.subnets), encoding="utf-8")
    output.detail(f"project {stack.project} on {stack.subnets}")
    up = _up_once(stack, start, wait_s)
    tried = {stack.subnets}
    rng = random.SystemRandom()
    while (
        not up.ok and _POOL_OVERLAP in up.combined and len(tried) < _SUBNET_TRIES and _down(stack)
    ):
        retry = pick_subnets(rng)
        while retry in tried:
            retry = pick_subnets(rng)
        tried.add(retry)
        output.detail(
            f"{stack.project}: {stack.subnets} overlap a network the daemon has, "
            f"retrying on {retry}"
        )
        stack = replace(stack, subnets=retry)
        path.write_text(render(retry), encoding="utf-8")
        up = _up_once(stack, start, wait_s)
    if not up.ok:
        logs = stack.compose(["logs", "--no-color"])
        output.error(
            f"the stack {stack.project} did not come up healthy",
            f"{up.combined}\n{logs.combined}",
        )
        return None
    return stack


def _up_once(stack: Stack, start: Sequence[str], wait_s: float) -> runner.RunResult:
    wait = str(max(1, round(wait_s)))
    argv = ["up", "--detach", "--wait", "--wait-timeout", wait, "--pull", "never", *start]
    return stack.compose(argv, timeout_s=wait_s + DOCKER_TIMEOUT_S)


def _down(stack: Stack) -> bool:
    """Take the stack down with its volumes, and say whether it went."""
    down = stack.compose(
        ["down", "--volumes", "--remove-orphans", "--timeout", str(_STOP_TIMEOUT_S)]
    )
    if down.ok:
        output.detail(f"removed {stack.project}")
    else:
        output.error(f"cannot take {stack.project} down, remove it by hand", down.combined)
    return down.ok


@dataclass(frozen=True, slots=True)
class Request:
    """One line of the test target's request log. time is when nginx logged
    it, in seconds since the epoch. session is the value of its
    SESSION_COOKIE, empty when it carried none or nginx never read it. status
    is nginx's answer, 400 for a request it rejected at its request line or a
    header, before it read the Cookie."""

    time: float
    method: str
    uri: str
    session: str
    status: int

    def path(self) -> str:
        """uri's path as nginx routes it: without its query, percent-decoded,
        with repeated slashes merged and dot segments resolved, and keeping a
        trailing slash. So //contact/send, /contact/./send and /%63ontact/send
        all give /contact/send. Empty when uri is."""
        raw = unquote(self.uri.partition("?")[0])
        if not raw:
            return raw
        merged = re.sub("/+", "/", raw)
        resolved = posixpath.normpath(merged)
        return f"{resolved}/" if merged.endswith("/") and resolved != "/" else resolved


def parse_requests(text: str) -> list[Request]:
    """The requests a request log's text holds, in the order nginx logged
    them.

    Raises:
        ValueError: a line is not a JSON object with a number time, a
            method, uri and session in text, and a whole number status. The
            message names the line.
    """
    return [_request(number, line) for number, line in enumerate(text.splitlines(), start=1)]


def _request(number: int, line: str) -> Request:
    """Line number of a request log, as parse_requests reads it."""
    try:
        doc: object = json.loads(line)
    except json.JSONDecodeError as exc:
        msg = f"{REQUEST_LOG} line {number} is not JSON: {line!r}"
        raise ValueError(msg) from exc
    match doc:
        case {
            "time": int() | float() as at,
            "method": str() as method,
            "uri": str() as uri,
            "session": str() as session,
            "status": int() as status,
        } if not isinstance(at, bool) and not isinstance(status, bool):
            return Request(time=float(at), method=method, uri=uri, session=session, status=status)
        case _:
            msg = f"{REQUEST_LOG} line {number} is not a request: {line}"
            raise ValueError(msg)


def submissions(requests: Sequence[Request]) -> list[Request]:
    """The requests that submitted one of the test target's FORMS: a POST to
    its action, or its action requested with its field in the query."""
    return [
        request
        for request in requests
        if (field := FORMS.get(request.path())) is not None
        and (
            request.method == "POST"
            or field in parse_qs(request.uri.partition("?")[2], keep_blank_values=True)
        )
    ]


def read_requests(stack: Stack) -> list[Request] | None:
    """The requests the stack's test target logged since its request log was
    last cleared, or None having said why they cannot be read."""
    read = stack.compose(["exec", "-T", TESTTARGET, "cat", REQUEST_LOG])
    unread = f"cannot read the request log of {TESTTARGET} in {stack.project}"
    if not read.ok:
        output.error(unread, read.combined)
        return None
    try:
        requests = parse_requests(read.stdout)
    except ValueError as exc:
        output.error(unread, str(exc))
        return None
    return requests


def clear_requests(stack: Stack) -> bool:
    """Empty the stack's test target's request log, and say whether it was
    emptied, having said why when not. nginx appends to the file it holds
    open, so its next line starts the emptied log."""
    cleared = stack.compose(["exec", "-T", TESTTARGET, "sh", "-c", f": > {REQUEST_LOG}"])
    if not cleared.ok:
        output.error(
            f"cannot clear the request log of {TESTTARGET} in {stack.project}", cleared.combined
        )
    return cleared.ok


def _env(name: str) -> str:
    return os.environ.get(name, "").strip()
