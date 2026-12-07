"""make.py scanners test: prove each bundled scanner works end to end, through
egress, against the vulnerable test target.

For each scanner, every scanner at once, it starts a test stack (teststack) of
egress, the test target and the scanner, and plays the server's part: it
writes the scan's scope into the scope volume, submits one Safe job and then
one Attack job through the runner, each with a session of its own, waits for
each to end, and checks it against deploy/scanners/<name>/expect.toml, which
reads

    takes_session = false   # optional, default true

    [observed]              # optional
    certificates = true     # optional, default false
    answers = true          # optional, default false

    [safe]
    rules = ["<rule id>", ...]
    paths = ["/api/js-only"]  # optional
    rate = 5                  # optional, default 500
    rate_check = true         # optional, default false
    rate_burst = 1.5          # optional, default 1

    [attack]
    rules = ["<rule id>", ...]
    fingerprint = true        # optional, default false

A job passes when it completed and found every rule its level lists. Finding
more passes too: the test target's weaknesses are fixed, but a scanner may
grow new checks. The test target's request log must also show that the job
asked for each of paths, posted no form at Safe, sent the session on every
request nginx did not reject with 400 and requested no logout path when the
scanner takes one, and with rate_check, never sent more than rate + 1
requests in one second, or with rate_burst, ceil(rate * rate_burst) when
that is more. With fingerprint, a level where the scanner runs a browser, its
browsers sent at least one fingerprint from the target's /fingerprint.html,
and every one reports a time zone of UTC, en-US as its first language and no
ICE candidate. [observed] names what its final status must carry besides the
findings: with certificates, at least one certificate the site served, and
with answers, answers with a total above zero. And egress must have
refused no host but the test target and the third-party host its home page
loads a stylesheet from.

A job runs at the test stack's rate, as smoke's jobs do, unless its level
sets rate. Holding a local test target to the rate a real site gets tests
nothing but the limiter, and rate_check proves the limiter at any rate it
binds at.

Imported on the host through cli.py, so it stays on the standard library and
Python 3.11.
"""

from __future__ import annotations

import json
import math
import re
import secrets
import threading
import time
import tomllib
import traceback
from concurrent.futures import ThreadPoolExecutor, wait
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from functools import partial
from typing import TYPE_CHECKING, TypeGuard
from urllib.parse import parse_qs, unquote

from . import output, runner, scanners, teststack, toolversions

if TYPE_CHECKING:
    from collections.abc import Collection, Mapping, Sequence
    from concurrent.futures import Future
    from pathlib import Path

EXPECT_FILE = "expect.toml"
PROJECT_PREFIX = "outrider-contract-"
TARGET_URL = f"https://{teststack.TESTTARGET}/"
PROXY = f"http://{teststack.EGRESS}:3128"
SCOPE_VOLUME = "scope"
EGRESS_LOG_VOLUME = "egress-log"
# The rate of a level that sets none.
DEFAULT_RATE = teststack.TEST_REQUESTS_PER_SECOND

_RUNNER = "/outrider-runner"
# The concurrency every real job gets (scan/limits.go).
_CONCURRENCY = 4
# A job's session is contract-<16 random hex>.
_SESSION_BYTES = 8
# What egress may refuse in a job: the test target, which the scope of a scan
# with a session admits on 443 alone, and the third-party host whose
# stylesheet every browser that loads the home page asks for.
_REFUSABLE = frozenset({teststack.TESTTARGET, teststack.THIRD_PARTY_HOST})
# How many of the requests without the session a problem lists.
_SHOWN_URIS = 5
# A path and query that ends a session, which a job that sends the session may
# never request: job.LogoutPath (scanner/job/job.go), the same text, which a
# test holds equal.
LOGOUT_PATH = re.compile(
    r"(?i)^(?:[a-z][a-z0-9+.-]*://[^/?#]*)?(?:/[^/?#]*)*"
    r"(?:/[^/?#]*(?:log[-_]?out|logoff|sign[-_]?out|signoff)[^/?#]*(?:[/?#].*)?"
    r"|\?(?:[^#]*&)?[^=&#]*=(?:log[-_]?out|logoff|sign[-_]?out|signoff)(?:[&#].*)?)$"
)
# Where the test target's /fingerprint.html sends what its browser shows a
# page about the host: one timeZone, the languages and the iceCandidates in
# order, and a check that repeats the three as a JSON array.
FINGERPRINT_PATH = "/fingerprint"
# The time zones a hardened browser reports whatever the host's: UTC, as
# Chromium reports the TZ its image sets, and Atlantic/Reykjavik, the zone of
# UTC without daylight time that Firefox's resistFingerprinting reports.
_UTC_ZONES = frozenset({"UTC", "Atlantic/Reykjavik"})
_FIRST_LANGUAGE = "en-US"
# What nginx answers a request it rejects at its request line or a header,
# before it reads the Cookie, so the request log shows no session on it
# whatever the scanner sent. The session check leaves these out.
_REJECTED = 400
_POLL_S = 5.0
# How long past a job's deadline its result may take: the runner gives the
# tool 30 s to stop, then up to 2 minutes to hand over its findings.
_SETTLE_S = 180.0
# A scanner's healthcheck runs its tool, which for a JVM takes a while.
_UP_TIMEOUT_S = 300.0
# What `outrider-runner status` says before the runner has written one.
_NO_STATUS = "holds no status.json"


@dataclass(frozen=True, slots=True)
class Level:
    """One job a contract test runs. name is the level as job.json and
    expect.toml spell it. The job may run for budget_s."""

    name: str
    scan_id: int
    allow_oob: bool
    budget_s: float


LEVELS = (
    Level(name="safe", scan_id=1, allow_oob=False, budget_s=20 * 60.0),
    Level(name="attack", scan_id=2, allow_oob=True, budget_s=40 * 60.0),
)

# The keys expect.toml may hold, at its top level, in [observed] and in a
# level's table. Any other is refused, since a misspelt one would turn its
# check off unseen.
_FILE_KEYS = frozenset({"takes_session", "observed", *(level.name for level in LEVELS)})
_OBSERVED_KEYS = frozenset({"certificates", "answers"})
_LEVEL_KEYS = frozenset({"rules", "paths", "rate", "rate_check", "rate_burst", "fingerprint"})


@dataclass(frozen=True, slots=True)
class LevelExpectation:
    """What a scanner's job at one level must do, as one level's table of
    expect.toml gives it. rules are the rule ids its findings must carry,
    paths those the test target must have been asked for during the job, and
    rate the job's requests a second. With rate_check, the job may send at
    most rate + 1 requests in any one second, or ceil(rate * rate_burst)
    when that is more, for a scanner whose limiter lets short bursts past
    its rate. rate_burst is 1 or more, and 1 allows no burst. With
    fingerprint, the job's browsers must send fingerprints that show nothing
    of the host (fingerprint_problems)."""

    rules: tuple[str, ...]
    paths: tuple[str, ...] = ()
    rate: int = DEFAULT_RATE
    rate_check: bool = False
    rate_burst: float = 1.0
    fingerprint: bool = False


@dataclass(frozen=True, slots=True)
class Fingerprint:
    """What a browser running the test target's /fingerprint.html showed the
    page: its time zone, its languages in order, and the ICE candidates a
    peer connection gathered."""

    time_zone: str
    languages: tuple[str, ...]
    ice_candidates: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class Observed:
    """What each job's final status must carry besides the findings, as
    expect.toml's [observed] table gives it: with certificates, at least one
    certificate the site served, and with answers, answers with a total
    above zero."""

    certificates: bool = False
    answers: bool = False


@dataclass(frozen=True, slots=True)
class Expectations:
    """A scanner's expect.toml. takes_session says whether every request its
    jobs send carries the session, levels holds each level's table by level
    name, and observed what each job's final status must carry."""

    takes_session: bool
    levels: dict[str, LevelExpectation]
    observed: Observed = Observed()


@dataclass(frozen=True, slots=True)
class JobStatus:
    """What `outrider-runner status` prints, as far as the test reads it:
    certificates is how many certificates its observations hold, and
    answers the total of their answers, each 0 when they hold none."""

    job_id: str
    state: str
    phase: str
    error: str
    certificates: int = 0
    answers: int = 0


def run_contract(root: Path, version: str, names: Sequence[str]) -> bool:
    """Build the test target, then run the contract tests of each scanner in
    names against the local images tagged version, all at once, each in a
    test stack of its own. Once all have ended, says how each did, and
    reports whether every one met its expectations at both levels. A failing
    scanner does not stop the others, so one run shows every failure.

    Raises:
        KeyboardInterrupt: the run was interrupted. Every scanner has
            stopped its job and taken its stack down first.
    """
    helper = toolversions.load_tool_versions(root).get("NGINX_IMAGE")
    if not helper:
        output.error(
            f"{toolversions.MANIFEST} has no NGINX_IMAGE to write the scope and read "
            "the refusal log with"
        )
        return False
    if not teststack.build_testtarget(root):
        return False
    # Each stack has its own test target, whose request log holds its own
    # scanner's requests alone, so no scanner's checks see another's. The
    # scanners spend most of their time waiting on their tools, so all of them
    # take little longer than the slowest, testssl.
    stop = threading.Event()
    with ThreadPoolExecutor(max_workers=max(1, len(names))) as pool:
        try:
            runs = [pool.submit(_run_scanner, root, version, helper, stop, name) for name in names]
            wait(runs)
        except KeyboardInterrupt:
            # An interrupt reaches this thread alone, the docker commands of
            # each scanner running in sessions of their own (runner.run).
            # Each scanner stops at its next poll and takes its stack down,
            # and leaving the pool waits for that.
            stop.set()
            raise
    return _verdicts(names, runs)


def _verdicts(names: Sequence[str], runs: Sequence[Future[bool]]) -> bool:
    """Say how each scanner of names did in its run, with the traceback of
    each one that raised, and report whether every one passed."""
    ok = True
    for name, run in zip(names, runs, strict=True):
        raised = run.exception()
        if raised is not None:
            output.error(
                f"{name}'s contract tests raised {type(raised).__name__}",
                "".join(traceback.format_exception(raised)),
            )
        passed = raised is None and run.result()
        output.detail(f"{name}: {'passed' if passed else 'failed'}")
        ok = passed and ok
    return ok


def _run_scanner(root: Path, version: str, helper: str, stop: threading.Event, name: str) -> bool:
    """Run name's contract tests in a test stack of its own, whose project
    name carries the scanner's, as each line about it does, until they end or
    stop is set."""
    try:
        expected = load_expectations(root, name)
    except (OSError, ValueError) as exc:
        output.error(f"cannot read the expectations of {name}", str(exc))
        return False
    return teststack.run_stack(
        root,
        f"{PROJECT_PREFIX}{name}-",
        {"OUTRIDER_VERSION": version},
        partial(_run_levels, name=name, expected=expected, helper=helper, stop=stop),
        start=(teststack.EGRESS, teststack.TESTTARGET, f"outrider-{name}"),
        wait_s=_UP_TIMEOUT_S,
    )


def load_expectations(root: Path, name: str) -> Expectations:
    """What name's expect.toml expects of its jobs.

    Raises:
        OSError: the file cannot be read.
        ValueError: it is not TOML, it holds a key it may not, a level has
            no rules list of strings, or a field has the wrong type or value.
            The message names the file and the key.
    """
    rel = f"{scanners.DIR}/{name}/{EXPECT_FILE}"
    try:
        doc: dict[str, object] = tomllib.loads((root / rel).read_text(encoding="utf-8"))
    except tomllib.TOMLDecodeError as exc:
        msg = f"{rel} is not valid TOML: {exc}"
        raise ValueError(msg) from exc
    _refuse_unknown_keys(rel, "the top level", doc, _FILE_KEYS)
    takes_session = _flag(rel, "takes_session", doc.get("takes_session", True))
    levels = {
        level.name: _level_expectation(rel, level.name, doc.get(level.name)) for level in LEVELS
    }
    observed = _observed(rel, doc.get("observed", {}))
    return Expectations(takes_session=takes_session, levels=levels, observed=observed)


def _observed(rel: str, table: object) -> Observed:
    """The [observed] table of the expect.toml at rel, as load_expectations
    reads it."""
    if not _is_object(table):
        msg = f"{rel}: observed must be a table"
        raise ValueError(msg)
    where = "[observed]"
    _refuse_unknown_keys(rel, where, table, _OBSERVED_KEYS)
    return Observed(
        certificates=_flag(rel, f"{where} certificates", table.get("certificates", False)),
        answers=_flag(rel, f"{where} answers", table.get("answers", False)),
    )


def _level_expectation(rel: str, name: str, table: object) -> LevelExpectation:
    """Level name's table of the expect.toml at rel, as load_expectations
    reads it."""
    fields = table if _is_object(table) else {}
    _refuse_unknown_keys(rel, f"[{name}]", fields, _LEVEL_KEYS)
    rules, paths = fields.get("rules"), fields.get("paths", [])
    rate = fields.get("rate", DEFAULT_RATE)
    if not _is_texts(rules):
        msg = f"{rel} needs [{name}] with rules, a list of rule ids"
        raise ValueError(msg)
    if not _is_texts(paths):
        msg = f"{rel}: [{name}] paths must be a list of paths"
        raise ValueError(msg)
    if not isinstance(rate, int) or isinstance(rate, bool) or rate < 1:
        msg = f"{rel}: [{name}] rate must be a whole number of requests a second, 1 or more"
        raise ValueError(msg)
    burst = fields.get("rate_burst", 1.0)
    if (
        not isinstance(burst, int | float)
        or isinstance(burst, bool)
        or not math.isfinite(burst)
        or burst < 1
    ):
        msg = f"{rel}: [{name}] rate_burst must be a number, 1 or more"
        raise ValueError(msg)
    return LevelExpectation(
        rules=tuple(rules),
        paths=tuple(paths),
        rate=rate,
        rate_check=_flag(rel, f"[{name}] rate_check", fields.get("rate_check", False)),
        rate_burst=float(burst),
        fingerprint=_flag(rel, f"[{name}] fingerprint", fields.get("fingerprint", False)),
    )


def _refuse_unknown_keys(
    rel: str, where: str, table: Mapping[str, object], known: frozenset[str]
) -> None:
    """Refuse every key of table, where in the expect.toml at rel, that
    known does not hold.

    Raises:
        ValueError: table holds such a key. The message names the file and
            each such key.
    """
    unknown = sorted(set(table) - known)
    if unknown:
        msg = f"{rel}: {where} may hold only {', '.join(sorted(known))}, not {', '.join(unknown)}"
        raise ValueError(msg)


def _flag(rel: str, field: str, value: object) -> bool:
    """value, field of the expect.toml at rel, as true or false.

    Raises:
        ValueError: value is neither. A wrong type is a bad value of the
            file, which load_expectations reports as every other.
    """
    if isinstance(value, bool):
        return value
    msg = f"{rel}: {field} must be true or false"
    raise ValueError(msg)


def parse_status(doc: str) -> JobStatus:
    """The status `outrider-runner status` printed.

    Raises:
        ValueError: doc is not a status object with a job id and a state.
    """
    try:
        data: object = json.loads(doc)
    except json.JSONDecodeError as exc:
        msg = f"the status is not JSON: {doc.strip()!r}"
        raise ValueError(msg) from exc
    fields = data if _is_object(data) else {}
    job_id, state, phase, error = (fields.get(key) for key in ("job_id", "state", "phase", "error"))
    if not isinstance(job_id, str) or not job_id or not isinstance(state, str) or not state:
        msg = f"the status has no job_id and state: {doc.strip()}"
        raise ValueError(msg)
    observed = fields.get("observed")
    seen = observed if _is_object(observed) else {}
    certificates, answers = seen.get("certificates"), seen.get("answers")
    total = answers.get("total") if _is_object(answers) else None
    return JobStatus(
        job_id=job_id,
        state=state,
        phase=phase if isinstance(phase, str) else "",
        error=error if isinstance(error, str) else "",
        certificates=len(certificates) if _is_list(certificates) else 0,
        answers=total if isinstance(total, int) and not isinstance(total, bool) else 0,
    )


def parse_rules(doc: str) -> frozenset[str]:
    """The rule ids of the findings `outrider-runner findings` printed. A job
    that found nothing prints null.

    Raises:
        ValueError: doc is not a list of findings, each with a rule id.
    """
    try:
        data: object = json.loads(doc)
    except json.JSONDecodeError as exc:
        msg = f"the findings are not JSON: {doc.strip()!r}"
        raise ValueError(msg) from exc
    if data is None:
        return frozenset()
    if not _is_list(data):
        msg = f"the findings are not a list: {doc.strip()}"
        raise ValueError(msg)
    rules: set[str] = set()
    for item in data:
        rule = item.get("rule_id") if _is_object(item) else None
        if not isinstance(rule, str) or not rule:
            msg = f"the findings hold one without a rule_id: {json.dumps(item)}"
            raise ValueError(msg)
        rules.add(rule)
    return frozenset(rules)


def compare(expected: Sequence[str], status: JobStatus, rules: Collection[str]) -> list[str]:
    """How one job falls short: a state other than completed, with its error,
    and each expected rule id no finding carries. Empty when it passed."""
    problems: list[str] = []
    if status.state != "completed":
        error = f": {status.error}" if status.error else ""
        problems.append(f"the job ended {status.state}{error}")
    problems.extend(f"no finding of rule {rule}" for rule in expected if rule not in rules)
    return problems


def observation_problems(expected: Observed, status: JobStatus) -> list[str]:
    """How one job's final status falls short of what expected names: no
    certificate the site served, or no answers counted. Empty when it
    passed."""
    problems: list[str] = []
    if expected.certificates and status.certificates < 1:
        problems.append("the job's final status holds no certificate the site served")
    if expected.answers and status.answers < 1:
        problems.append("the job's final status counts no answers")
    return problems


def job_document(name: str, level: Level, now: datetime, *, rate: int, session: str) -> str:
    """job.json for name's job at level, as the server would write it for a
    scan with a session: a Cookie header that sets the test target's session
    cookie to session, rate requests a second, and its deadline
    level.budget_s after now."""
    deadline = now + timedelta(seconds=level.budget_s)
    cookie = f"{teststack.SESSION_COOKIE}={session}"
    return json.dumps(
        {
            "id": job_id(name, level),
            "scan_id": level.scan_id,
            "scanner": name,
            "level": level.name,
            "urls": [TARGET_URL],
            "headers": [{"name": "Cookie", "value": cookie}],
            "proxy": PROXY,
            "deadline": deadline.isoformat(timespec="seconds"),
            "rate": {"requests_per_second": rate, "concurrency": _CONCURRENCY},
        }
    )


def job_id(name: str, level: Level) -> str:
    """The id of name's job at level, "<scan id>-<scanner>" as the contract
    spells it."""
    return f"{level.scan_id}-{name}"


def scope_document(level: Level) -> str:
    """scope.json for level's scan, as the server writes it for a scan with a
    session: the test target, on 443 alone and over HTTPS only."""
    return json.dumps(
        {
            "scan_id": level.scan_id,
            "hosts": [teststack.TESTTARGET],
            "ports": [443],
            "allow_oob": level.allow_oob,
            "https_only": True,
        }
    )


def request_problems(
    level: Level,
    expect: LevelExpectation,
    *,
    takes_session: bool,
    requests: Sequence[teststack.Request],
    session: str,
) -> list[str]:
    """How requests, those the test target logged during one job at level,
    fall short of expect: each of its paths no request asked for, each
    submission of a form at Safe, the requests nginx served that lacked
    session and each request to a logout path when takes_session, with its
    rate_check, more than its rate + 1 in one second, or than
    ceil(rate * rate_burst) when that is more, and with its fingerprint, what
    fingerprint_problems finds. A window of one second can catch the first
    request of the limiter's next second, hence the one. Empty when they
    pass."""
    asked = {request.path() for request in requests}
    problems = [
        f"the target was never asked for {path}" for path in expect.paths if path not in asked
    ]
    # Safe posts no form, and Attack may. FORMS leaves the test target's GET
    # /search form out on purpose, since ZAP's spider submits GET forms at Safe.
    if level.name == "safe":
        problems.extend(
            f"the Safe job submitted a form: {request.method} {request.uri}"
            for request in teststack.submissions(requests)
        )
    if takes_session:
        problems.extend(_sessionless(requests, session))
        # Many sites end the session on any request to its logout path.
        problems.extend(
            f"the job requested a logout path, which would end its session: "
            f"{request.method} {request.uri}"
            for request in requests
            if _logs_out(request)
        )
    if expect.rate_check:
        busiest = _busiest_second(requests)
        if busiest > _allowance(expect):
            burst = math.ceil(expect.rate * expect.rate_burst)
            allowance = f" and its burst allowance of {burst}" if burst > expect.rate + 1 else ""
            problems.append(
                f"{busiest} requests reached the target in one second, "
                f"past the job's rate of {expect.rate} a second{allowance}"
            )
    if expect.fingerprint:
        problems.extend(fingerprint_problems(requests))
    return problems


def fingerprints(requests: Sequence[teststack.Request]) -> list[Fingerprint]:
    """The fingerprints among requests: each request for FINGERPRINT_PATH
    whose query holds one timeZone and one check, and whose check is the JSON
    array the page writes of its timeZone, languages and iceCandidates. A
    spider that asks for the path bare sends no check, and an active scan or
    a fuzzer that replays the page's request with one value changed sends a
    check that no longer repeats the values, so neither is a fingerprint."""
    found: list[Fingerprint] = []
    for request in requests:
        if request.path() != FINGERPRINT_PATH:
            continue
        query = parse_qs(request.uri.partition("?")[2], keep_blank_values=True)
        zones, checks = query.get("timeZone", []), query.get("check", [])
        languages, candidates = query.get("languages", []), query.get("iceCandidates", [])
        if len(zones) != 1 or len(checks) != 1:
            continue
        try:
            check: object = json.loads(checks[0])
        except json.JSONDecodeError:
            continue
        if check == [zones[0], languages, candidates]:
            found.append(Fingerprint(zones[0], tuple(languages), tuple(candidates)))
    return found


def fingerprint_problems(requests: Sequence[teststack.Request]) -> list[str]:
    """How the fingerprints among requests show the host: none sent at all,
    or one that reports a time zone other than UTC, a first language other
    than en-US, or an ICE candidate, which holds an address of the container
    or the host. Each problem is named once, however many pages showed it.
    Empty when they pass."""
    found = fingerprints(requests)
    if not found:
        return [f"no browser sent the fingerprint /fingerprint.html takes to {FINGERPRINT_PATH}"]
    problems: list[str] = []
    for fingerprint in found:
        if fingerprint.time_zone not in _UTC_ZONES:
            problems.append(f"a browser showed the time zone {fingerprint.time_zone}, not UTC")
        first = fingerprint.languages[0] if fingerprint.languages else "no language"
        if first != _FIRST_LANGUAGE:
            problems.append(
                f"a browser showed {first} as its first language, not {_FIRST_LANGUAGE}"
            )
        problems.extend(
            f"a browser showed the ICE candidate {candidate}"
            for candidate in fingerprint.ice_candidates
        )
    return list(dict.fromkeys(problems))


def request_summary(
    level: Level,
    expect: LevelExpectation,
    requests: Sequence[teststack.Request],
    refused: Collection[str],
) -> str:
    """The line that sums up level's job: how many requests the test target
    logged, how many of them nginx answered 400, the hosts egress refused,
    with expect's fingerprint, how many fingerprints its browsers sent, and
    with its rate_check, the busiest second against its allowance.
    The session check leaves the 400s out, and nginx also answers 400 to
    some requests after it has read their headers, so their count is shown
    on every run, where a jump from the scanner's usual number shows. A
    busiest second far under the job's rate means the limiter never bound,
    so the rate check proved nothing about it."""
    rejected = sum(1 for request in requests if request.status == _REJECTED)
    summary = (
        f"{level.name}: {len(requests)} requests, "
        f"{rejected} answered 400 and left out of the session check, "
        f"egress refused {', '.join(sorted(refused)) or 'nothing'}"
    )
    if expect.fingerprint:
        summary = f"{summary}, {len(fingerprints(requests))} browser fingerprints"
    if not expect.rate_check:
        return summary
    busiest = _busiest_second(requests)
    return f"{summary}, the busiest second held {busiest} of the {_allowance(expect)} allowed"


def _allowance(expect: LevelExpectation) -> int:
    """The most requests expect's rate check lets one second hold, as
    request_problems gives it."""
    return max(expect.rate + 1, math.ceil(expect.rate * expect.rate_burst))


def _sessionless(requests: Sequence[teststack.Request], session: str) -> list[str]:
    """One problem naming how many of requests lacked session, and the first
    few of their URIs, or none when every one carried it. A request nginx
    rejected before it read the Cookie is left out."""
    served = [request for request in requests if request.status != _REJECTED]
    missing = [request.uri for request in served if request.session != session]
    if not missing:
        return []
    shown = ", ".join(missing[:_SHOWN_URIS])
    count = f"{len(missing)} of {len(served)} requests"
    return [f"the session was missing from {count}, among them {shown}"]


def _logs_out(request: teststack.Request) -> bool:
    """Whether request's path and query, percent-decoded as nginx routes
    them, are a logout path's."""
    query = request.uri.partition("?")[2]
    target = f"{request.path()}?{unquote(query)}" if query else request.path()
    return LOGOUT_PATH.match(target) is not None


def _busiest_second(requests: Sequence[teststack.Request]) -> int:
    """The most requests logged within one second of each other."""
    times = sorted(request.time for request in requests)
    busiest = first = 0
    for last, at in enumerate(times):
        while at - times[first] >= 1:
            first += 1
        busiest = max(busiest, last - first + 1)
    return busiest


def parse_refused_hosts(text: str) -> set[str]:
    """The hosts of the refusals in a refusal log, the JSON lines egress
    appends to /log/<scan id>.jsonl.

    Raises:
        ValueError: a line is not a JSON object with a host. The message
            names the line.
    """
    hosts: set[str] = set()
    for number, line in enumerate(text.splitlines(), start=1):
        try:
            doc: object = json.loads(line)
        except json.JSONDecodeError as exc:
            msg = f"refusal log line {number} is not JSON: {line!r}"
            raise ValueError(msg) from exc
        host = doc.get("host") if _is_object(doc) else None
        if not isinstance(host, str) or not host:
            msg = f"refusal log line {number} has no host: {line}"
            raise ValueError(msg)
        hosts.add(host)
    return hosts


def refusal_problems(hosts: Collection[str]) -> list[str]:
    """A problem for each of hosts, those egress refused during a job, other
    than the test target and the third-party host. Any other is a request
    outside the scope, a browser's own background traffic among them. Empty
    when there is none."""
    return [
        f"egress refused {host}, neither the test target nor {teststack.THIRD_PARTY_HOST}"
        for host in sorted(hosts)
        if host not in _REFUSABLE
    ]


def _run_levels(
    stack: teststack.Stack,
    *,
    name: str,
    expected: Expectations,
    helper: str,
    stop: threading.Event,
) -> bool:
    """Run name's job at each level in turn, and report whether both passed.
    The Attack job runs even when the Safe one failed, so one run shows both,
    but no level starts once stop is set."""
    ok = True
    for level in LEVELS:
        if stop.is_set():
            output.detail(f"{name} {level.name}: skipped, the run was interrupted")
            return False
        ok = _run_level(stack, name, level, expected, helper, stop=stop) and ok
    return ok


# The stack, the scanner and its level, what to check, and when to stop,
# which is keyword-only so no call can pass it for another.
def _run_level(  # noqa: PLR0913
    stack: teststack.Stack,
    name: str,
    level: Level,
    expected: Expectations,
    helper: str,
    *,
    stop: threading.Event,
) -> bool:
    """Clear the test target's request log, write level's scope, and run
    name's job at level to its end with a session of its own. Then check its
    findings, what its final status observed, the requests the test target
    logged and the hosts egress refused against expected, and report every
    problem together."""
    service = f"outrider-{name}"
    expect = expected.levels[level.name]
    session = f"contract-{secrets.token_hex(_SESSION_BYTES)}"
    if not teststack.clear_requests(stack) or not _write_scope(stack, level, helper):
        return False
    job = job_document(name, level, datetime.now(tz=UTC), rate=expect.rate, session=session)
    submitted = stack.compose(["exec", "-T", service, _RUNNER, "submit"], stdin_text=job)
    if not submitted.ok:
        output.error(f"cannot submit the {level.name} job to {service}", submitted.combined)
        return False
    status = _wait(stack, service, job_id(name, level), level.budget_s + _SETTLE_S, stop)
    if status is None:
        return False
    rules = _read_rules(stack, service)
    requests = teststack.read_requests(stack)
    refused = _refused_hosts(stack, level, helper)
    if rules is None or requests is None or refused is None:
        return False
    found = ", ".join(sorted(rules)) or "none"
    output.detail(f"{name} {level.name}: {status.state}, rules {found}")
    output.detail(f"{name} {request_summary(level, expect, requests, refused)}")
    problems = [
        *compare(expect.rules, status, rules),
        *observation_problems(expected.observed, status),
        *request_problems(
            level,
            expect,
            takes_session=expected.takes_session,
            requests=requests,
            session=session,
        ),
        *refusal_problems(refused),
    ]
    if problems:
        output.error(f"{name} fails its {level.name} contract", "\n".join(problems))
    return not problems


def _read_rules(stack: teststack.Stack, service: str) -> frozenset[str] | None:
    """The rule ids of the findings of service's last job, or None having
    said why they cannot be read."""
    found = stack.compose(["exec", "-T", service, _RUNNER, "findings"])
    if not found.ok:
        output.error(f"cannot read the findings of {service}", found.combined)
        return None
    try:
        rules = parse_rules(found.stdout)
    except ValueError as exc:
        output.error(f"cannot read the findings of {service}", str(exc))
        return None
    return rules


def _write_scope(stack: teststack.Stack, level: Level, helper: str) -> bool:
    """Write level's scope.json into the stack's scope volume as the server
    would, so the file belongs to the user the server's would. A rename puts
    it in place, so egress never reads half of it."""
    wrote = _in_volume(
        stack,
        helper,
        f"{SCOPE_VOLUME}:/scope",
        "cat > /scope/.scope.json.tmp && mv /scope/.scope.json.tmp /scope/scope.json",
        stdin_text=scope_document(level),
    )
    if not wrote.ok:
        output.error(f"cannot write the {level.name} scope of {stack.project}", wrote.combined)
    return wrote.ok


def _refused_hosts(stack: teststack.Stack, level: Level, helper: str) -> set[str] | None:
    """The hosts egress refused during level's job, from the scan's refusal
    log in the stack's egress-log volume, or None having said why they cannot
    be read. A scan egress refused nothing has no log, and find prints nothing
    for it."""
    read = _in_volume(
        stack,
        helper,
        f"{EGRESS_LOG_VOLUME}:/log:ro",
        f"find /log -name {level.scan_id}.jsonl -exec cat {{}} +",
    )
    if not read.ok:
        output.error(f"cannot read the {level.name} refusal log of {stack.project}", read.combined)
        return None
    try:
        hosts = parse_refused_hosts(read.stdout)
    except ValueError as exc:
        output.error(f"cannot read the {level.name} refusal log of {stack.project}", str(exc))
        return None
    return hosts


def _in_volume(
    stack: teststack.Stack,
    helper: str,
    mount: str,
    script: str,
    *,
    stdin_text: str | None = None,
) -> runner.RunResult:
    """Run script with sh, given stdin_text, in a throwaway container of
    helper with no network, running as the user Outrider's containers run as,
    with mount, "<volume>:<path>" and its options, naming one of the stack's
    volumes."""
    argv = [
        "docker",
        "run",
        "--rm",
        "--interactive",
        "--network",
        "none",
        "--user",
        teststack.CONTAINER_USER,
        *teststack.ci_options(),
        "--volume",
        f"{stack.project}_{mount}",
        "--entrypoint",
        "sh",
        helper,
        "-c",
        script,
    ]
    return runner.run(
        argv, cwd=stack.root, timeout_s=teststack.DOCKER_TIMEOUT_S, stdin_text=stdin_text
    )


def _wait(
    stack: teststack.Stack, service: str, job_id: str, limit_s: float, stop: threading.Event
) -> JobStatus | None:
    """Poll service's status every few seconds until job_id has ended, for up
    to limit_s, saying each new phase. None, having said why, when it does not
    end in time, its status cannot be read, or stop is set. A status of an
    earlier job, or none yet, means the runner has not picked the job up."""
    give_up = time.monotonic() + limit_s
    phase = ""
    while True:
        shown = stack.compose(["exec", "-T", service, _RUNNER, "status"])
        if shown.ok:
            try:
                status = parse_status(shown.stdout)
            except ValueError as exc:
                output.error(f"cannot read the status of {service}", str(exc))
                return None
            if status.job_id == job_id:
                if status.state != "running":
                    return status
                if status.phase and status.phase != phase:
                    phase = status.phase
                    output.detail(f"{service}: {phase}")
        elif _NO_STATUS not in shown.stderr:
            output.error(f"cannot read the status of {service}", shown.combined)
            return None
        if time.monotonic() >= give_up:
            output.error(f"job {job_id} did not end within {limit_s / 60:g} minutes")
            return None
        if stop.wait(_POLL_S):
            output.error(f"{service} stopped waiting for job {job_id}: the run was interrupted")
            return None


def _is_object(value: object) -> TypeGuard[dict[str, object]]:
    """A decoded JSON object or TOML table. Its keys are always strings."""
    return isinstance(value, dict)


def _is_list(value: object) -> TypeGuard[list[object]]:
    """A decoded JSON or TOML array."""
    return isinstance(value, list)


def _is_texts(value: object) -> TypeGuard[list[str]]:
    """A decoded TOML array of strings."""
    return _is_list(value) and all(isinstance(item, str) for item in value)
