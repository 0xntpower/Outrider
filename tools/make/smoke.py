"""make.py smoke: start the whole set from compose.yaml with the images just
built, with the test target beside it, prove it healthy at the version they
were built as, and run two Safe scans of the test target through it, one
direct and then one through Tor, which the test stack's fake Tor plays.

Each scan goes through the API, as the owner's would, and must complete with
every scanner's run completed, at least one finding from each scanner
deploy/scanners/scanners.toml bundles, no coverage warning, no blocked
warning, and no destination its egress refused or could not reach but the
third-party host the test target's home page loads a stylesheet from, which
the server must list as another site's. That passes only when the whole
scanning path works: the server's worker and job volumes, each scanner's
runner and tool, and each egress with the scan's scope. It also keeps the
coverage and blocked warnings meaningful: a scanner that always probes outside
the scope, or a site that blocks nothing read as blocked, would put a warning
on every real scan. The test target's request log must hold no submission of
the contact form or the account page's delete form, since a Safe scan posts
no form. Its GET /search form is left out on purpose, since ZAP's spider
submits GET forms at Safe. The API client is busybox wget in a throwaway
container of NGINX_IMAGE on the stack's default network, the one network the
server is on.

The Tor scan must also show that nothing of it left outside Tor, from the fake
Tor's record of each SOCKS request and the logs since the scan started (the
leak audit's test T7): every SOCKS request named the test target by name and
carried the scan's one nonce as its user, the probe's password and an address
on the scan network for each scanner were among the passwords, every request
the test target served came from the fake's address, by an access line of its
own, and none carried a session, the direct egress decided nothing, and the
scan lists the fake's exit. The direct scan must have run on the direct route
and list no exit.

It runs as a test stack (teststack), which keeps it apart from a live install
on the same daemon, and keeps its data in a named volume of its own instead of
./data.

Imported on the host through cli.py, so it stays on the standard library and
Python 3.11.
"""

from __future__ import annotations

import ipaddress
import json
import re
import time
from collections import Counter
from dataclasses import dataclass
from datetime import UTC, datetime
from functools import partial
from typing import TYPE_CHECKING, TypeGuard

from . import faketor, output, runner, scanners, teststack, toolversions

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence
    from pathlib import Path

PROJECT_PREFIX = "outrider-smoke-"
# OUTRIDER_DATA names this volume, which the override declares. A source with
# no slash is a named volume to compose, so ./data is never touched.
DATA_VOLUME = "smoke-data"
# How long `make.py smoke` waits for every service to report healthy.
TIMEOUT_S = teststack.UP_TIMEOUT_S

# The site smoke scans: the test target, by the name the stack gives it.
_SITE_NAME = teststack.TESTTARGET
_SITE_URL = f"https://{teststack.TESTTARGET}/"
# The two routes a scan takes, as the API names them.
_DIRECT = "direct"
_TOR = "tor"
# The SOCKS password the Tor egress's probe of a start URL sends on its first
# attempt (egress.probePasswords). A scanner's traffic carries the scanner's
# address instead. Tor reads it only to tell circuits apart, so it is a fixed
# label and no secret.
_PROBE_PASSWORD = "probe"  # noqa: S105
# The address type of a SOCKS5 CONNECT that names its host (RFC 1928).
_BY_NAME = 3
# A line of the test target's access log on stdout, in nginx's combined
# format, which leads with the client's address (_access_client checks it is
# one), and the client a line of its error log names when it is about a
# connection, as a TLS handshake that failed before any request is.
_ACCESS_LINE = re.compile(r"(\S+) - \S+ \[")
_ERROR_CLIENT = re.compile(r", client: ([^,\s]+)")
# How often the scan is read while it runs, and for how long. The test stack
# runs every job at teststack.TEST_REQUESTS_PER_SECOND, and the scan took
# 1 min 38 s when measured, testssl.sh's run the longest. At the 20 a second a
# real site gets (scan/limits.go) it took 13 minutes, so 25 still covers a
# stack where the test rate did not apply.
_POLL_S = 10.0
_SCAN_LIMIT_S = 25 * 60.0
# The statuses of a scan that has not ended. Every other one has.
_ACTIVE = frozenset({"queued", "running"})
_COMPLETED = "completed"
# The log lines shown of the server and of each scanner when the scan fails.
_LOG_TAIL = 50
# How long the API client waits for the server to send anything, in seconds.
# busybox wget's own wait is 900 s, past the run's kill at
# teststack.DOCKER_TIMEOUT_S, and its container would hold the stack's network.
_API_READ_TIMEOUT_S = 60


@dataclass(frozen=True, slots=True)
class ScanRun:
    """One scanner's run in a scan, as the API answers it. phase and error are
    empty where the server leaves them out."""

    scanner: str
    state: str
    phase: str
    error: str


@dataclass(frozen=True, slots=True)
class Refusal:
    """One destination egress refused or could not reach during a scan, as the
    API answers it."""

    host: str
    port: int
    reason: str


@dataclass(frozen=True, slots=True)
class Exit:
    """One Tor exit a scan's circuits used, as the API answers it. nickname
    and address are empty where Tor named none."""

    fingerprint: str
    nickname: str
    address: str


# The one exit every circuit of the fake Tor leaves through.
FAKE_EXIT = Exit(
    fingerprint=faketor.EXIT_FINGERPRINT,
    nickname=faketor.EXIT_NICKNAME,
    address=faketor.EXIT_ADDRESS,
)


@dataclass(frozen=True, slots=True)
class Scan:
    """A scan as GET /api/v1/scans/{id} answers it, as far as smoke reads it.
    route is direct or tor. refusals are the destinations that cut the scan's
    coverage, and set coverage_warning: a start URL's host and port egress
    refused or could not reach, or a start URL that redirects out of the
    scan's scope. other_hosts are the site's hosts and ports no start URL
    names that egress refused, and third_party the hosts of other sites it
    refused, which the server lists apart and which set no warning.
    blocked_warning says the scan reads as blocked. exits are the Tor exits
    its circuits used, none for a direct scan. error is empty where the server
    leaves it out."""

    id: int
    status: str
    error: str
    route: str
    runs: tuple[ScanRun, ...]
    refusals: tuple[Refusal, ...]
    other_hosts: tuple[Refusal, ...]
    third_party: tuple[Refusal, ...]
    coverage_warning: bool
    blocked_warning: bool
    exits: tuple[Exit, ...]

    @property
    def ended(self) -> bool:
        """Whether the scan has ended, in whatever status."""
        return self.status not in _ACTIVE


def parse_health(body: str) -> str:
    """The version a /healthz body reports.

    Raises:
        ValueError: body is not a JSON object with status "ok" and a
            non-empty version string. The message quotes it.
    """
    try:
        doc: object = json.loads(body)
    except json.JSONDecodeError as exc:
        msg = f"/healthz answered no JSON: {body.strip()!r}"
        raise ValueError(msg) from exc
    match doc:
        case {"status": "ok", "version": str() as version} if version:
            return version
        case {"status": "ok"}:
            msg = f"/healthz reports no version: {body.strip()}"
        case _:
            msg = f"/healthz does not report status ok: {body.strip()}"
    raise ValueError(msg)


def parse_id(body: str, what: str) -> int:
    """The id of what the API created, which what names in the message.

    Raises:
        ValueError: body is not a JSON object with a positive integer id.
    """
    value = _decode(body, what).get("id")
    if not _is_id(value):
        msg = f"{what} has no id: {body.strip()}"
        raise ValueError(msg)
    return value


def parse_scan(body: str) -> Scan:
    """The scan as GET /api/v1/scans/{id} answered it, its view. Only error,
    and a run's phase and error, may be left out, as the server leaves them
    out when they are empty. The view always holds its route, its refusals,
    the site's other hosts, its third-party hosts, its coverage and blocked
    warnings and its exits, so smoke never reads a missing one as none.

    Raises:
        ValueError: body is not a scan with an id, a status, a route and a
            list of runs, each with a scanner and a state, and with text where
            it has an error or a phase, or it has no refusals, other hosts or
            third-party hosts that are a list of refusals, each with a host, a
            port and a reason, no coverage or blocked warning that is a
            boolean, or no list of exits, each with a fingerprint, a nickname
            and an address.
            The message quotes the scan, the run, the refusal or the exit.
    """
    doc = _decode(body, "the scan")
    scan_id, status, runs = doc.get("id"), doc.get("status"), doc.get("runs")
    error, route, exits = doc.get("error", ""), doc.get("route"), doc.get("exits")
    refusals, third_party = doc.get("refusals"), doc.get("third_party")
    other_hosts = doc.get("other_hosts")
    if not _is_id(scan_id) or not _is_text(status) or not isinstance(error, str):
        msg = f"the scan has no id and status: {body.strip()}"
        raise ValueError(msg)
    if not _is_text(route):
        msg = f"the scan has no route in text: {body.strip()}"
        raise ValueError(msg)
    if not _is_list(runs):
        msg = f"the scan has no list of runs: {body.strip()}"
        raise ValueError(msg)
    if not _is_list(refusals) or not _is_list(other_hosts) or not _is_list(third_party):
        msg = (
            "the scan has no list of refusals, of the site's other hosts and of "
            f"third-party hosts: {body.strip()}"
        )
        raise ValueError(msg)
    if not _is_list(exits):
        msg = f"the scan has no list of exits: {body.strip()}"
        raise ValueError(msg)
    return Scan(
        id=scan_id,
        status=status,
        error=error,
        route=route,
        runs=tuple(_run(item) for item in runs),
        refusals=tuple(_refusal(item) for item in refusals),
        other_hosts=tuple(_refusal(item) for item in other_hosts),
        third_party=tuple(_refusal(item) for item in third_party),
        coverage_warning=_flag(doc, "coverage_warning", "coverage warning", body),
        blocked_warning=_flag(doc, "blocked_warning", "blocked warning", body),
        exits=tuple(_exit(item) for item in exits),
    )


def _flag(doc: Mapping[str, object], key: str, what: str, body: str) -> bool:
    """The boolean at key of doc, the scan in body, which what names in the
    message."""
    value = doc.get(key)
    if not isinstance(value, bool):
        msg = f"the scan has no {what} that is a boolean: {body.strip()}"
        # A body that is not a scan is a ValueError, the one error every caller
        # of parse_scan catches, whichever field is wrong.
        raise ValueError(msg)  # noqa: TRY004
    return value


def _run(item: object) -> ScanRun:
    """One run of the scan's runs, as parse_scan reads it."""
    fields = item if _is_object(item) else {}
    scanner, state = fields.get("scanner"), fields.get("state")
    phase, error = fields.get("phase", ""), fields.get("error", "")
    if not (
        _is_text(scanner) and _is_text(state) and isinstance(phase, str) and isinstance(error, str)
    ):
        msg = f"the scan has a run without a scanner and a state in text: {json.dumps(item)}"
        raise ValueError(msg)
    return ScanRun(scanner=scanner, state=state, phase=phase, error=error)


def _refusal(item: object) -> Refusal:
    """One refusal of the scan's refusals, other hosts or third-party hosts,
    as parse_scan reads it."""
    fields = item if _is_object(item) else {}
    host, port, reason = fields.get("host"), fields.get("port"), fields.get("reason")
    if not (_is_text(host) and _is_id(port) and _is_text(reason)):
        msg = f"the scan has a refusal without a host, a port and a reason: {json.dumps(item)}"
        raise ValueError(msg)
    return Refusal(host=host, port=port, reason=reason)


def _exit(item: object) -> Exit:
    """One exit of the scan's exits, as parse_scan reads it."""
    fields = item if _is_object(item) else {}
    fingerprint, nickname = fields.get("fingerprint"), fields.get("nickname")
    address = fields.get("address")
    if not (_is_text(fingerprint) and isinstance(nickname, str) and isinstance(address, str)):
        msg = f"the scan has an exit without a fingerprint, a nickname and an address: {item}"
        raise ValueError(msg)
    return Exit(fingerprint=fingerprint, nickname=nickname, address=address)


def count_findings(body: str) -> dict[str, int]:
    """How many findings of each scanner the findings view
    (GET /api/v1/scans/{id}/findings) holds. A scanner without findings is
    not in it.

    Raises:
        ValueError: body is not an object whose findings are a list of
            findings, each naming its scanner.
    """
    findings = _decode(body, "the findings view").get("findings")
    if not _is_list(findings):
        msg = "the findings view has no list of findings"
        raise ValueError(msg)
    counts: Counter[str] = Counter()
    for item in findings:
        scanner = item.get("scanner") if _is_object(item) else None
        if not _is_text(scanner):
            msg = f"the findings hold one without a scanner: {json.dumps(item)}"
            raise ValueError(msg)
        counts[scanner] += 1
    return dict(counts)


def scan_problems(
    scan: Scan,
    counts: Mapping[str, int],
    expected: Sequence[str],
    submitted: Sequence[teststack.Request],
) -> list[str]:
    """How an ended scan falls short: a status other than completed, each run
    other than completed, each with its error, each scanner of expected that
    counts gives no finding, a coverage warning, a blocked warning, each
    destination that cut the scan's coverage, each host and port of the site
    no start URL names and each host of another site egress refused, and each
    of submitted, the submissions of the test target's forms, since the scan
    is Safe. The test target is in scope, so a refusal is a scanner probing
    outside the scope, which would reach past what a real scan's start URLs
    name. The one exception is the third-party host the
    target's home page loads a stylesheet from, which every browser asks for,
    and which the server must list as another site's. The test target blocks
    nothing, so a blocked warning means the block detection reads a plain site
    as blocked. Empty when it passed."""
    problems: list[str] = []
    if scan.status != _COMPLETED:
        problems.append(f"the scan ended {scan.status}{_because(scan.error)}")
    problems.extend(
        f"{run.scanner} ended {run.state}{_because(run.error)}"
        for run in scan.runs
        if run.state != _COMPLETED
    )
    problems.extend(f"no finding from {name}" for name in expected if not counts.get(name))
    if scan.coverage_warning:
        problems.append("the scan warns that its coverage was cut short")
    if scan.blocked_warning:
        problems.append("the scan warns that it was blocked")
    problems.extend(
        f"coverage cut short: {r.host} port {r.port}, {r.reason}" for r in scan.refusals
    )
    problems.extend(
        f"refused a host of the site no start URL names: {r.host} port {r.port}, {r.reason}"
        for r in scan.other_hosts
    )
    problems.extend(
        f"refused another site's host: {r.host} port {r.port}"
        for r in scan.third_party
        if r.host != teststack.THIRD_PARTY_HOST
    )
    problems.extend(f"the Safe scan submitted a form: {r.method} {r.uri}" for r in submitted)
    return problems


def direct_scan_problems(
    scan: Scan,
    counts: Mapping[str, int],
    expected: Sequence[str],
    submitted: Sequence[teststack.Request],
) -> list[str]:
    """How an ended direct scan falls short: what scan_problems finds, a
    route other than direct, and any Tor exit it lists, since a direct scan
    that went through Tor would pass every other check. Empty when it
    passed."""
    problems = scan_problems(scan, counts, expected, submitted)
    if scan.route != _DIRECT:
        problems.append(f"the scan ran on route {scan.route}, not {_DIRECT}")
    if scan.exits:
        names = ", ".join(e.nickname or e.fingerprint for e in scan.exits)
        problems.append(f"the direct scan lists Tor exits: {names}")
    return problems


@dataclass(frozen=True, slots=True)
class TorEvidence:
    """What the stack recorded of a Tor scan, from just before it started.
    socks are the SOCKS requests the fake Tor printed, target_clients the
    client address of each line of the test target's log that names one,
    target_served the count of those lines that are access lines, one for each
    request it served, and direct_decisions the count of decision lines
    outrider-egress logged.
    fake_address is the fake's address on tor-out, and scanner_network the
    scan network's subnet, where every scanner's address is. requests are the
    test target's request log, emptied as the scan started."""

    socks: tuple[faketor.SocksRequest, ...]
    target_clients: tuple[str, ...]
    target_served: int
    direct_decisions: int
    fake_address: str
    scanner_network: str
    requests: tuple[teststack.Request, ...]


def tor_scan_problems(
    scan: Scan, counts: Mapping[str, int], expected: Sequence[str], evidence: TorEvidence
) -> list[str]:
    """How an ended Tor scan falls short: what scan_problems finds, with
    evidence's requests as the test target's, a route other than tor, and
    each sign in evidence that some of the scan left outside Tor or could be
    tied to anything but the scan. Each SOCKS request that named an address,
    as one whose name was resolved before Tor would, or a host other than
    the test target. A request without a user, or users other than one, the
    scan's nonce. No request with the probe's password, or fewer distinct
    addresses on the scan network as passwords than expected names scanners,
    either of which means the Tor egress's credentials no longer give the
    probe and each scanner circuits of their own. Each address but the fake's
    the test target served from, no request served at all, which means its log
    was not read, or fewer access lines than the requests its request log
    holds, so error lines alone cannot vouch for every request. A decision of
    the direct egress, which holds no scan and should have seen none of this
    one's traffic. A request to the test target that carried a session. A
    view that does not list the fake's exit. Empty when it passed."""
    problems = scan_problems(scan, counts, expected, teststack.submissions(evidence.requests))
    if scan.route != _TOR:
        problems.append(f"the scan ran on route {scan.route}, not {_TOR}")
    problems.extend(_socks_problems(evidence.socks, evidence.scanner_network, len(expected)))
    problems.extend(_target_problems(evidence))
    if evidence.direct_decisions:
        problems.append(
            f"{teststack.EGRESS} made decisions during the Tor scan: {evidence.direct_decisions}"
        )
    if FAKE_EXIT not in scan.exits:
        problems.append(f"the scan does not list the fake Tor's exit, {FAKE_EXIT.nickname}")
    return problems


def _socks_problems(
    socks: Sequence[faketor.SocksRequest], scanner_network: str, scanners: int
) -> list[str]:
    """How socks, a Tor scan's SOCKS requests, stray from CONNECTs by name to
    the test target with the scan's one user, the probe's password and an
    address on scanner_network for each of the scanners, as tor_scan_problems
    lists them."""
    if not socks:
        return ["the fake Tor got no SOCKS request"]
    problems = [problem for problem in dict.fromkeys(map(_stray, socks)) if problem]
    users = {request.user for request in socks}
    if "" in users:
        problems.append("a SOCKS request to the fake Tor carried no user")
    if len(users - {""}) > 1:
        problems.append(f"the scan's SOCKS requests carried {len(users - {''})} users, not one")
    passwords = {request.password for request in socks}
    if _PROBE_PASSWORD not in passwords:
        problems.append(f"the fake Tor never saw the probe's password, {_PROBE_PASSWORD}")
    addresses = [password for password in passwords if _on_network(password, scanner_network)]
    if len(addresses) < scanners:
        problems.append(
            f"the fake Tor saw {len(addresses)} addresses on {scanner_network} as passwords, "
            f"fewer than the {scanners} scanners"
        )
    return problems


def _stray(request: faketor.SocksRequest) -> str:
    """How request strays from a CONNECT that names the test target, empty
    when it does not."""
    where = f"{request.host} port {request.port}"
    if request.atyp != _BY_NAME:
        return f"the fake Tor got a request by address type {request.atyp}, not by name: {where}"
    if request.host != teststack.TESTTARGET:
        return f"the fake Tor got a request for a host not in the scan: {where}"
    return ""


def _target_problems(evidence: TorEvidence) -> list[str]:
    """Each address but the fake's the test target served the Tor scan from,
    that it served none, that its log holds fewer access lines than its
    request log holds requests, and the requests that carried a session, as
    tor_scan_problems lists them."""
    fake = evidence.fake_address
    if evidence.target_clients:
        others = Counter(client for client in evidence.target_clients if client != fake)
        problems = [
            f"{count} of the test target's requests came from {client}, not the fake Tor at {fake}"
            for client, count in others.items()
        ]
    else:
        problems = ["the test target logged no request during the Tor scan"]
    if evidence.target_served < len(evidence.requests):
        problems.append(
            "the test target's log holds fewer access lines than its request log holds "
            f"requests: {evidence.target_served} against {len(evidence.requests)}"
        )
    sessions = [request for request in evidence.requests if request.session]
    if sessions:
        first = sessions[0]
        problems.append(
            f"requests to the test target carried a session: {len(sessions)}, "
            f"the first {first.method} {first.uri}"
        )
    return problems


def target_clients(text: str) -> list[str]:
    """The client address of each line of text, the test target's container
    log, that names one, in order. Its access log is in nginx's combined
    format, which leads with the client's address and escapes what a request
    sent. Its error log escapes nothing, so a newline a request's path
    decoded to splits one of its lines in two, and the client it names, when
    it is about a connection, may be on either part. Every other line is
    skipped, and tor_scan_problems fails a log that names no client at all."""
    clients: list[str] = []
    for line in text.splitlines():
        if access := _access_client(line):
            clients.append(access)
        elif named := _ERROR_CLIENT.search(line):
            clients.append(named.group(1))
    return clients


def count_served(text: str) -> int:
    """How many lines of text, the test target's container log, are lines of
    its access log, which nginx writes one of for each request it served."""
    return sum(1 for line in text.splitlines() if _access_client(line))


def _access_client(line: str) -> str:
    """The client a line of the test target's access log leads with, or empty
    when line is none: a line that does not lead with an IP address is no
    access line, whatever follows, as the second part of an error line a
    newline split can look like one."""
    access = _ACCESS_LINE.match(line)
    if access is None:
        return ""
    try:
        ipaddress.ip_address(access.group(1))
    except ValueError:
        return ""
    return access.group(1)


def count_decisions(text: str) -> int:
    """How many lines of text, the direct egress's container log, record a
    decision on a connection, allowed or refused.

    Raises:
        ValueError: a line is not a JSON object, as each line egress logs
            is. The message quotes it.
    """
    what = f"a line of {teststack.EGRESS}'s log"
    lines = [_decode(line, what) for line in text.splitlines() if line]
    return sum("decision" in line for line in lines)


def api_argv(project: str, helper: str, path: str, body: str | None = None) -> list[str]:
    """The `docker run` that sends one request to the server of project's
    stack and prints the answer's body: a POST of body, a JSON document, or a
    GET when body is None. Its client is busybox wget in a throwaway container
    of helper on the stack's default network, the one network the server is
    on, run as Outrider's own containers run, never as root. It fails on an
    answer that is not a success, and on a server that sends nothing for
    _API_READ_TIMEOUT_S. The Host it sends is the one the override lets the
    server answer, and it sends no Sec-Fetch-Site, which the server's guard
    admits."""
    post = (
        [] if body is None else ["--header", "Content-Type: application/json", "--post-data", body]
    )
    return [
        "docker",
        "run",
        "--rm",
        "--network",
        f"{project}_default",
        "--user",
        teststack.CONTAINER_USER,
        *teststack.ci_options(),
        "--entrypoint",
        "wget",
        helper,
        "-q",
        "-T",
        str(_API_READ_TIMEOUT_S),
        "-O",
        "-",
        *post,
        f"http://{teststack.SERVER_ADDRESS}{path}",
    ]


def run_smoke(root: Path, version: str, timeout_s: float) -> bool:
    """Build the test target and the fake Tor, which the test stack runs in
    place of Tor, bring compose.yaml's set up from the local images tagged
    version, wait up to timeout_s for every service to be
    healthy, check that /healthz reports version, then run a Safe scan of the
    test target directly and then one through the fake Tor, each to its end,
    and check them. Reports whether all of it passed. Whatever happens, the
    stack is taken down with its volumes before this returns."""
    helper = toolversions.load_tool_versions(root).get("NGINX_IMAGE")
    if not helper:
        output.error(f"{toolversions.MANIFEST} has no NGINX_IMAGE to call the API from")
        return False
    try:
        expected = [pin.name for pin in scanners.load(root)]
    except (OSError, ValueError) as exc:
        output.error(f"cannot read {scanners.MANIFEST}", str(exc))
        return False
    if not teststack.build_testtarget(root) or not teststack.build_faketor(root):
        return False
    return teststack.run_stack(
        root,
        PROJECT_PREFIX,
        {"OUTRIDER_VERSION": version, "OUTRIDER_DATA": DATA_VOLUME},
        partial(_check, version=version, helper=helper, expected=expected),
        extra_volumes=(DATA_VOLUME,),
        wait_s=timeout_s,
    )


def _check(stack: teststack.Stack, *, version: str, helper: str, expected: Sequence[str]) -> bool:
    """Check the version the server reports, add the test target as a site,
    then run and check its direct scan and, once that passed, its Tor scan."""
    if not _check_version(stack, version=version):
        return False
    site_id = _create_site(stack, helper)
    if site_id is None:
        return False
    check = partial(_check_scan, stack, helper=helper, site_id=site_id, expected=expected)
    return check(route=_DIRECT) and check(route=_TOR)


def _check_version(stack: teststack.Stack, *, version: str) -> bool:
    """Check the version the server reports. A failure is reported with what
    the server said."""
    server = teststack.SERVER
    probe = stack.compose(["exec", "-T", server, "/outrider", "healthcheck"])
    if not probe.ok:
        output.error(f"{server}'s healthcheck failed", probe.combined)
        return False
    try:
        reported = parse_health(probe.stdout)
    except ValueError as exc:
        output.error(f"{server}'s /healthz cannot be read", str(exc))
        return False
    if reported != version:
        output.error(f"{server} reports version {reported}, expected {version}")
        return False
    output.detail(f"healthy at {reported}")
    return True


def _check_scan(
    stack: teststack.Stack, *, helper: str, site_id: int, route: str, expected: Sequence[str]
) -> bool:
    """Scan the test target, site site_id, at Safe on route, and check the
    scan as _judge does. Before a Tor scan starts, the time is noted, from
    which the stack's logs are read, and the test target's request log is
    emptied, so both hold the Tor scan's requests alone. A failure is
    reported with the scan as the API last answered it, which holds no
    session, and the end of the logs _show_logs shows."""
    since = _now() if route == _TOR else None
    if since is not None and not teststack.clear_requests(stack):
        return False
    scan_id = start_scan(stack, helper, site_id, route)
    polled = None if scan_id is None else _wait(stack, helper, scan_id)
    if polled is None:
        _show_logs(stack, expected, route)
        return False
    scan, body = polled
    problems = _judge(stack, helper, scan, expected, since)
    if problems:
        output.error(f"scan {scan.id} fails the smoke test", "\n".join(problems))
        output.error("the scan as the API answered it", json.dumps(json.loads(body), indent=2))
        _show_logs(stack, expected, route)
    return not problems


def _create_site(stack: teststack.Stack, helper: str) -> int | None:
    """Add the test target as a site. Its id, or None having said why it
    could not be added."""
    site = json.dumps({"name": _SITE_NAME, "urls": [_SITE_URL]})
    created = _request(stack, helper, "/api/v1/sites", site)
    if created is None:
        return None
    try:
        return parse_id(created, "the site")
    except ValueError as exc:
        output.error("cannot read the site the API created", str(exc))
        return None


def start_scan(stack: teststack.Stack, helper: str, site_id: int, route: str) -> int | None:
    """Start a Safe scan of site site_id on route, direct or tor, through
    the stack's API. The start names the route only when it is tor, since one
    that names none is direct. The scan's id, or None having said why it
    could not start."""
    body = {"level": "safe"} if route == _DIRECT else {"level": "safe", "route": route}
    started = _request(stack, helper, f"/api/v1/sites/{site_id}/scans", json.dumps(body))
    if started is None:
        return None
    # The start answers the scan alone, which is no view, so only its id is
    # read. Every read after it is a view, which parse_scan checks whole.
    try:
        scan_id = parse_id(started, "the scan")
    except ValueError as exc:
        output.error("cannot read the scan the API started", str(exc))
        return None
    output.detail(f"scan {scan_id} of {_SITE_URL} started at Safe, route {route}")
    return scan_id


def _wait(stack: teststack.Stack, helper: str, scan_id: int) -> tuple[Scan, str] | None:
    """Read the scan every _POLL_S until it ends, for up to _SCAN_LIMIT_S,
    saying each change in its runs' states with the time since the first
    read. The scan as last read, with the body it was read from, which has
    not ended when the time ran out. None, having said why, when it cannot be
    read."""
    first = time.monotonic()
    shown = ""
    while True:
        body = _request(stack, helper, f"/api/v1/scans/{scan_id}")
        if body is None:
            return None
        try:
            scan = parse_scan(body)
        except ValueError as exc:
            output.error(f"cannot read scan {scan_id}", str(exc))
            return None
        elapsed = time.monotonic() - first
        states = f"{scan.status}: " + ", ".join(f"{run.scanner} {run.state}" for run in scan.runs)
        if states != shown:
            output.detail(f"{output.format_duration(elapsed)} {states}")
            shown = states
        if scan.ended or elapsed >= _SCAN_LIMIT_S:
            return scan, body
        time.sleep(_POLL_S)


def _judge(
    stack: teststack.Stack, helper: str, scan: Scan, expected: Sequence[str], since: str | None
) -> list[str]:
    """How scan, as _wait last read it, falls short, empty when it passed.
    Once it has ended, its findings and the test target's request log are
    read, and each scanner's count shown. since is None for a direct scan,
    which direct_scan_problems judges. For a Tor scan it is when the scan
    started, and tor_scan_problems judges it with what the stack logged
    since."""
    if not scan.ended:
        return [f"the scan did not end within {_SCAN_LIMIT_S / 60:g} minutes"]
    counts = _read_findings(stack, helper, scan.id)
    if counts is None:
        return ["its findings could not be read"]
    requests = teststack.read_requests(stack)
    if requests is None:
        return ["the test target's request log could not be read"]
    submitted = teststack.submissions(requests)
    output.detail("findings: " + ", ".join(f"{name} {counts.get(name, 0)}" for name in expected))
    # Any but the third-party host, listed as another site's, is a problem,
    # which names each.
    output.detail(
        f"refused or unreachable destinations: {len(scan.refusals)} cutting coverage, "
        f"{len(scan.other_hosts)} of the site's other hosts, {len(scan.third_party)} of other sites"
    )
    output.detail(f"requests to the test target: {len(requests)}, submissions {len(submitted)}")
    if since is None:
        return direct_scan_problems(scan, counts, expected, submitted)
    evidence = _tor_evidence(stack, since, requests)
    if evidence is None:
        return ["the stack's logs of the Tor scan could not be read"]
    _show_evidence(scan, evidence)
    return tor_scan_problems(scan, counts, expected, evidence)


def _read_findings(stack: teststack.Stack, helper: str, scan_id: int) -> dict[str, int] | None:
    """How many findings of each scanner scan scan_id has, as count_findings
    counts them, or None having said why they could not be read."""
    found = _request(stack, helper, f"/api/v1/scans/{scan_id}/findings")
    if found is None:
        return None
    try:
        return count_findings(found)
    except ValueError as exc:
        output.error(f"cannot read the findings of scan {scan_id}", str(exc))
        return None


def _tor_evidence(
    stack: teststack.Stack, since: str, requests: Sequence[teststack.Request]
) -> TorEvidence | None:
    """What the fake Tor, the test target and the direct egress logged
    since, with requests, the test target's request log, or None having said
    why a log could not be read."""
    texts: list[str] = []
    for service in (teststack.TOR, teststack.TESTTARGET, teststack.EGRESS):
        # compose prints a container's stdout and stderr both on its own
        # stdout, and its own warnings on stderr.
        read = stack.compose(["logs", "--no-color", "--no-log-prefix", "--since", since, service])
        if not read.ok:
            output.error(f"cannot read the log of {service}", read.combined)
            return None
        texts.append(read.stdout)
    fake, target, egress = texts
    try:
        socks, clients, served, decisions = (
            faketor.read_log(fake),
            target_clients(target),
            count_served(target),
            count_decisions(egress),
        )
    except ValueError as exc:
        output.error("cannot read the stack's logs of the Tor scan", str(exc))
        return None
    return TorEvidence(
        socks=tuple(socks),
        target_clients=tuple(clients),
        target_served=served,
        direct_decisions=decisions,
        fake_address=teststack.tor_out_address(stack.subnets),
        scanner_network=stack.subnets.scan,
        requests=tuple(requests),
    )


def _show_evidence(scan: Scan, evidence: TorEvidence) -> None:
    """Say what the stack recorded of the Tor scan, which tor_scan_problems
    then judges."""
    users = {request.user for request in evidence.socks}
    passwords = {request.password for request in evidence.socks}
    from_fake = evidence.target_clients.count(evidence.fake_address)
    output.detail(
        f"SOCKS requests to the fake Tor: {len(evidence.socks)}, "
        f"users {len(users)}, passwords {len(passwords)}"
    )
    output.detail(
        f"clients in the test target's log: {len(evidence.target_clients)}, "
        f"from the fake Tor at {evidence.fake_address} {from_fake}, "
        f"in access lines {evidence.target_served}"
    )
    output.detail(f"decisions of {teststack.EGRESS}: {evidence.direct_decisions}")
    output.detail(
        "exits: " + (", ".join(e.nickname or e.fingerprint for e in scan.exits) or "none")
    )


def _now() -> str:
    """The time now, in UTC, as compose's --since takes it. make.py runs
    smoke in the build container, on the Docker daemon's own clock, which
    stamps every log line."""
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _request(stack: teststack.Stack, helper: str, path: str, body: str | None = None) -> str | None:
    """Send one request to the stack's server, as api_argv does. The answer's
    body, or None having said why the request failed."""
    sent = runner.run(
        api_argv(stack.project, helper, path, body),
        cwd=stack.root,
        timeout_s=teststack.DOCKER_TIMEOUT_S,
    )
    if not sent.ok:
        method = "GET" if body is None else "POST"
        output.error(f"{method} {path} failed", sent.combined)
        return None
    return sent.stdout


def _show_logs(stack: teststack.Stack, expected: Sequence[str], route: str) -> None:
    """Show the last lines of the server's log and of each scanner's, and on
    the Tor route of the Tor egress's and the fake Tor's."""
    services = [teststack.SERVER, *(f"outrider-{name}" for name in expected)]
    if route == _TOR:
        services += [teststack.EGRESS_TOR, teststack.TOR]
    logs = stack.compose(["logs", "--no-color", "--tail", str(_LOG_TAIL), *services])
    output.error(f"the last {_LOG_TAIL} log lines of {', '.join(services)}", logs.combined)


def _because(error: str) -> str:
    """error as the end of a problem, nothing when it is empty."""
    return f": {error}" if error else ""


def _decode(body: str, what: str) -> dict[str, object]:
    """body as a JSON object, which what names in the message.

    Raises:
        ValueError: body is not JSON, or not an object.
    """
    try:
        doc: object = json.loads(body)
    except json.JSONDecodeError as exc:
        msg = f"{what} is not JSON: {body.strip()!r}"
        raise ValueError(msg) from exc
    if not _is_object(doc):
        msg = f"{what} is not a JSON object: {body.strip()}"
        raise ValueError(msg)
    return doc


def _is_id(value: object) -> TypeGuard[int]:
    """A decoded JSON number that is a row id: an integer above 0. JSON's true
    decodes to a bool, which Python counts as an int, so it is ruled out."""
    return isinstance(value, int) and not isinstance(value, bool) and value > 0


def _is_text(value: object) -> TypeGuard[str]:
    """A decoded JSON string that is not empty."""
    return isinstance(value, str) and bool(value)


def _is_object(value: object) -> TypeGuard[dict[str, object]]:
    """A decoded JSON object. Its keys are always strings."""
    return isinstance(value, dict)


def _is_list(value: object) -> TypeGuard[list[object]]:
    """A decoded JSON array."""
    return isinstance(value, list)


def _on_network(text: str, network: str) -> bool:
    """Whether text is an IP address on network, a subnet."""
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        return False
    return address in ipaddress.ip_network(network)
