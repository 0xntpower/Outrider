"""make.py smoke: start the whole set from compose.yaml with the images just
built, with the test target beside it, prove it healthy at the version they
were built as, and run a Safe scan of the test target through it.

The scan goes through the API, as the owner's would, and must complete with
every scanner's run completed, at least one finding from each scanner
deploy/scanners/scanners.toml bundles, no coverage warning, and no destination
egress refused or could not reach but the third-party host the test target's
home page loads a stylesheet from, which the server must list as another
site's. That passes only when the whole scanning path works: the server's
worker and job volumes, each scanner's runner and tool, and egress with the
scan's scope. It also keeps the coverage warning meaningful: a scanner that
always probes outside the scope would put the warning on every real scan. The
test target's request log must hold no submission of its forms, since a Safe
scan never submits one. The API client is busybox wget in a throwaway
container of NGINX_IMAGE on the stack's default network, the one network the
server is on.

It runs as a test stack (teststack), which keeps it apart from a live install
on the same daemon, and keeps its data in a named volume of its own instead of
./data.

Imported on the host through cli.py, so it stays on the standard library and
Python 3.11.
"""

from __future__ import annotations

import json
import time
from collections import Counter
from dataclasses import dataclass
from functools import partial
from typing import TYPE_CHECKING, TypeGuard

from . import output, runner, scanners, teststack, toolversions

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
class Scan:
    """A scan as GET /api/v1/scans/{id} answers it, as far as smoke reads it.
    refusals are the destinations that cut the scan's coverage, and set
    coverage_warning. third_party are the hosts of other sites egress
    refused, which the server lists apart and which set no warning, though a
    start URL that redirects to one of them cuts coverage all the same. error
    is empty where the server leaves it out."""

    id: int
    status: str
    error: str
    runs: tuple[ScanRun, ...]
    refusals: tuple[Refusal, ...]
    third_party: tuple[Refusal, ...]
    coverage_warning: bool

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
    out when they are empty. The view always holds its refusals, its
    third-party hosts and its coverage warning, so smoke never reads a
    missing one as none.

    Raises:
        ValueError: body is not a scan with an id, a status and a list of
            runs, each with a scanner and a state, and with text where it has
            an error or a phase, or it has no refusals or third-party hosts
            that are a list of refusals, each with a host, a port and a
            reason, or no coverage warning that is a boolean. The message
            quotes the scan, the run or the refusal.
    """
    doc = _decode(body, "the scan")
    scan_id, status, runs = doc.get("id"), doc.get("status"), doc.get("runs")
    error, warning = doc.get("error", ""), doc.get("coverage_warning")
    refusals, third_party = doc.get("refusals"), doc.get("third_party")
    if not _is_id(scan_id) or not _is_text(status) or not isinstance(error, str):
        msg = f"the scan has no id and status: {body.strip()}"
        raise ValueError(msg)
    if not _is_list(runs):
        msg = f"the scan has no list of runs: {body.strip()}"
        raise ValueError(msg)
    if not _is_list(refusals) or not _is_list(third_party):
        msg = f"the scan has no list of refusals and of third-party hosts: {body.strip()}"
        raise ValueError(msg)
    if not isinstance(warning, bool):
        msg = f"the scan has no coverage warning that is a boolean: {body.strip()}"
        # A body that is not a scan is a ValueError, the one error every caller
        # of parse_scan catches, whichever field is wrong.
        raise ValueError(msg)  # noqa: TRY004
    return Scan(
        id=scan_id,
        status=status,
        error=error,
        runs=tuple(_run(item) for item in runs),
        refusals=tuple(_refusal(item) for item in refusals),
        third_party=tuple(_refusal(item) for item in third_party),
        coverage_warning=warning,
    )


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
    """One refusal of the scan's refusals or third-party hosts, as
    parse_scan reads it."""
    fields = item if _is_object(item) else {}
    host, port, reason = fields.get("host"), fields.get("port"), fields.get("reason")
    if not (_is_text(host) and _is_id(port) and _is_text(reason)):
        msg = f"the scan has a refusal without a host, a port and a reason: {json.dumps(item)}"
        raise ValueError(msg)
    return Refusal(host=host, port=port, reason=reason)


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
    counts gives no finding, a coverage warning, each destination that cut
    the scan's coverage, each host of another site egress refused, and each
    of submitted, the submissions of the test target's forms, since the scan
    is Safe. The test target is in scope, so a refusal is a scanner probing
    outside the scope, which would cut every real scan's coverage short. The
    one exception is the third-party host the target's home page loads a
    stylesheet from, which every browser asks for, and which the server must
    list as another site's. Empty when it passed."""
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
    problems.extend(
        f"coverage cut short: {r.host} port {r.port}, {r.reason}" for r in scan.refusals
    )
    problems.extend(
        f"refused another site's host: {r.host} port {r.port}"
        for r in scan.third_party
        if r.host != teststack.THIRD_PARTY_HOST
    )
    problems.extend(f"the Safe scan submitted a form: {r.method} {r.uri}" for r in submitted)
    return problems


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
    test target to its end and check it. Reports whether all of it passed.
    Whatever happens, the stack is taken down with its volumes before this
    returns."""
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
    """Check the version the server reports, then run and check the scan."""
    return _check_version(stack, version=version) and _check_scan(
        stack, helper=helper, expected=expected
    )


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


def _check_scan(stack: teststack.Stack, *, helper: str, expected: Sequence[str]) -> bool:
    """Scan the test target at Safe, and check the scan completed with every
    run completed and findings from each scanner of expected. A failure is
    reported with the scan as the API last answered it, which holds no
    session, and the end of the server's and each scanner's log."""
    scan_id = _start_scan(stack, helper)
    polled = None if scan_id is None else _wait(stack, helper, scan_id)
    if polled is None:
        _show_logs(stack, expected)
        return False
    scan, body = polled
    problems = _judge(stack, helper, scan, expected)
    if problems:
        output.error(f"scan {scan.id} fails the smoke test", "\n".join(problems))
        output.error("the scan as the API answered it", json.dumps(json.loads(body), indent=2))
        _show_logs(stack, expected)
    return not problems


def _start_scan(stack: teststack.Stack, helper: str) -> int | None:
    """Create the test target's site and start a Safe scan of it. The scan's
    id, or None having said why it could not start."""
    site = json.dumps({"name": _SITE_NAME, "urls": [_SITE_URL]})
    created = _request(stack, helper, "/api/v1/sites", site)
    if created is None:
        return None
    try:
        site_id = parse_id(created, "the site")
    except ValueError as exc:
        output.error("cannot read the site the API created", str(exc))
        return None
    level = json.dumps({"level": "safe"})
    started = _request(stack, helper, f"/api/v1/sites/{site_id}/scans", level)
    if started is None:
        return None
    # The start answers the scan alone, which is no view, so only its id is
    # read. Every read after it is a view, which parse_scan checks whole.
    try:
        scan_id = parse_id(started, "the scan")
    except ValueError as exc:
        output.error("cannot read the scan the API started", str(exc))
        return None
    output.detail(f"scan {scan_id} of {_SITE_URL} started at Safe")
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


def _judge(stack: teststack.Stack, helper: str, scan: Scan, expected: Sequence[str]) -> list[str]:
    """How scan, as _wait last read it, falls short, empty when it passed.
    Once it has ended, its findings and the test target's request log are
    read, and each scanner's count shown."""
    if not scan.ended:
        return [f"the scan did not end within {_SCAN_LIMIT_S / 60:g} minutes"]
    found = _request(stack, helper, f"/api/v1/scans/{scan.id}/findings")
    if found is None:
        return ["its findings could not be fetched"]
    try:
        counts = count_findings(found)
    except ValueError as exc:
        return [f"its findings cannot be read: {exc}"]
    requests = teststack.read_requests(stack)
    if requests is None:
        return ["the test target's request log could not be read"]
    submitted = teststack.submissions(requests)
    output.detail("findings: " + ", ".join(f"{name} {counts.get(name, 0)}" for name in expected))
    # Any but the third-party host, listed as another site's, is a problem,
    # which names each.
    output.detail(
        f"refused or unreachable destinations: {len(scan.refusals)} cutting coverage, "
        f"{len(scan.third_party)} of other sites"
    )
    output.detail(f"requests to the test target: {len(requests)}, submissions {len(submitted)}")
    return scan_problems(scan, counts, expected, submitted)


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


def _show_logs(stack: teststack.Stack, expected: Sequence[str]) -> None:
    """Show the last lines of the server's log and of each scanner's."""
    services = [teststack.SERVER, *(f"outrider-{name}" for name in expected)]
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
