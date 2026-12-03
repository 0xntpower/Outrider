"""make.py scanners test: prove each bundled scanner works end to end, through
egress, against the vulnerable test target.

For each scanner it starts a test stack (teststack) of egress, the test target
and the scanner, and plays the server's part: it writes the scan's scope into
the scope volume, submits one Safe job and then one Attack job through the
runner, waits for each to end, and checks the rule ids of its findings against
deploy/scanners/<name>/expect.toml, which reads

    [safe]
    rules = ["<rule id>", ...]

    [attack]
    rules = ["<rule id>", ...]

A job passes when it completed and found every rule its level lists. Finding
more passes too: the test target's weaknesses are fixed, but a scanner may
grow new checks.

Imported on the host through cli.py, so it stays on the standard library and
Python 3.11.
"""

from __future__ import annotations

import json
import time
import tomllib
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from functools import partial
from typing import TYPE_CHECKING, TypeGuard

from . import output, runner, scanners, teststack, toolversions

if TYPE_CHECKING:
    from collections.abc import Collection, Mapping, Sequence
    from pathlib import Path

EXPECT_FILE = "expect.toml"
PROJECT_PREFIX = "outrider-contract-"
TARGET_URL = f"https://{teststack.TESTTARGET}/"
PROXY = f"http://{teststack.EGRESS}:3128"
# The uid and gid every Outrider container runs as, so the scope file belongs
# to the user the server's will.
CONTAINER_USER = "65532:65532"
SCOPE_VOLUME = "scope"

_RUNNER = "/outrider-runner"
# The test target is small. These keep a scanner from hammering it while still
# finishing well inside the budgets.
_RATE = {"requests_per_second": 20, "concurrency": 4}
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


@dataclass(frozen=True, slots=True)
class JobStatus:
    """What `outrider-runner status` prints, as far as the test reads it."""

    job_id: str
    state: str
    phase: str
    error: str


def run_contract(root: Path, version: str, names: Sequence[str]) -> bool:
    """Build the test target, then run the contract tests of each scanner in
    names against the local images tagged version. Reports whether every one
    met its expectations at both levels. A failing scanner does not stop the
    next, so one run shows every failure."""
    helper = toolversions.load_tool_versions(root).get("NGINX_IMAGE")
    if not helper:
        output.error(f"{toolversions.MANIFEST} has no NGINX_IMAGE to write the scope with")
        return False
    if not teststack.build_testtarget(root):
        return False
    ok = True
    for name in names:
        output.detail(f"scanner {name}")
        try:
            expected = load_expectations(root, name)
        except (OSError, ValueError) as exc:
            output.error(f"cannot read the expectations of {name}", str(exc))
            ok = False
            continue
        passed = teststack.run_stack(
            root,
            PROJECT_PREFIX,
            {"OUTRIDER_VERSION": version},
            partial(_run_levels, name=name, expected=expected, helper=helper),
            start=(teststack.EGRESS, teststack.TESTTARGET, f"outrider-{name}"),
            wait_s=_UP_TIMEOUT_S,
        )
        ok = passed and ok
    return ok


def load_expectations(root: Path, name: str) -> dict[str, tuple[str, ...]]:
    """The rule ids name's expect.toml lists, by level name.

    Raises:
        OSError: the file cannot be read.
        ValueError: it is not TOML, or a level has no rules list of strings.
    """
    rel = f"{scanners.DIR}/{name}/{EXPECT_FILE}"
    try:
        doc: dict[str, object] = tomllib.loads((root / rel).read_text(encoding="utf-8"))
    except tomllib.TOMLDecodeError as exc:
        msg = f"{rel} is not valid TOML: {exc}"
        raise ValueError(msg) from exc
    expected: dict[str, tuple[str, ...]] = {}
    for level in LEVELS:
        table = doc.get(level.name)
        rules = table.get("rules") if _is_object(table) else None
        if not _is_list(rules) or not all(isinstance(rule, str) for rule in rules):
            msg = f"{rel} needs [{level.name}] with rules, a list of rule ids"
            raise ValueError(msg)
        expected[level.name] = tuple(rule for rule in rules if isinstance(rule, str))
    return expected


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
    return JobStatus(
        job_id=job_id,
        state=state,
        phase=phase if isinstance(phase, str) else "",
        error=error if isinstance(error, str) else "",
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


def job_document(name: str, level: Level, now: datetime) -> str:
    """job.json for name's job at level, as the server would write it, with
    its deadline level.budget_s after now."""
    deadline = now + timedelta(seconds=level.budget_s)
    return json.dumps(
        {
            "id": job_id(name, level),
            "scan_id": level.scan_id,
            "scanner": name,
            "level": level.name,
            "urls": [TARGET_URL],
            "proxy": PROXY,
            "deadline": deadline.isoformat(timespec="seconds"),
            "rate": _RATE,
        }
    )


def job_id(name: str, level: Level) -> str:
    """The id of name's job at level, "<scan id>-<scanner>" as the contract
    spells it."""
    return f"{level.scan_id}-{name}"


def scope_document(level: Level) -> str:
    """scope.json for level's scan: the test target, on 80 and 443."""
    return json.dumps(
        {
            "scan_id": level.scan_id,
            "hosts": [teststack.TESTTARGET],
            "ports": [80, 443],
            "allow_oob": level.allow_oob,
            "https_only": False,
        }
    )


def _run_levels(
    stack: teststack.Stack, *, name: str, expected: Mapping[str, Sequence[str]], helper: str
) -> bool:
    """Run name's job at each level in turn, and report whether both passed.
    The Attack job runs even when the Safe one failed, so one run shows both."""
    ok = True
    for level in LEVELS:
        ok = _run_level(stack, name, level, expected[level.name], helper) and ok
    return ok


def _run_level(
    stack: teststack.Stack, name: str, level: Level, expected: Sequence[str], helper: str
) -> bool:
    """Write level's scope, run name's job at level to its end, and check its
    findings against expected."""
    service = f"outrider-{name}"
    if not _write_scope(stack, level, helper):
        return False
    job = job_document(name, level, datetime.now(tz=UTC))
    submitted = stack.compose(["exec", "-T", service, _RUNNER, "submit"], stdin_text=job)
    if not submitted.ok:
        output.error(f"cannot submit the {level.name} job to {service}", submitted.combined)
        return False
    status = _wait(stack, service, job_id(name, level), level.budget_s + _SETTLE_S)
    if status is None:
        return False
    found = stack.compose(["exec", "-T", service, _RUNNER, "findings"])
    if not found.ok:
        output.error(f"cannot read the findings of {service}", found.combined)
        return False
    try:
        rules = parse_rules(found.stdout)
    except ValueError as exc:
        output.error(f"cannot read the findings of {service}", str(exc))
        return False
    output.detail(f"{level.name}: {status.state}, rules {', '.join(sorted(rules)) or 'none'}")
    problems = compare(expected, status, rules)
    if problems:
        output.error(f"{name} fails its {level.name} contract", "\n".join(problems))
    return not problems


def _write_scope(stack: teststack.Stack, level: Level, helper: str) -> bool:
    """Write level's scope.json into the stack's scope volume as the server
    would, from a throwaway container of helper running as the user Outrider's
    containers run as. A rename puts it in place, so egress never reads half
    of it."""
    argv = [
        "docker",
        "run",
        "--rm",
        "--interactive",
        "--network",
        "none",
        "--user",
        CONTAINER_USER,
        *teststack.ci_options(),
        "--volume",
        f"{stack.project}_{SCOPE_VOLUME}:/scope",
        "--entrypoint",
        "sh",
        helper,
        "-c",
        "cat > /scope/.scope.json.tmp && mv /scope/.scope.json.tmp /scope/scope.json",
    ]
    wrote = runner.run(
        argv,
        cwd=stack.root,
        timeout_s=teststack.DOCKER_TIMEOUT_S,
        stdin_text=scope_document(level),
    )
    if not wrote.ok:
        output.error(f"cannot write the {level.name} scope", wrote.combined)
    return wrote.ok


def _wait(stack: teststack.Stack, service: str, job_id: str, limit_s: float) -> JobStatus | None:
    """Poll service's status every few seconds until job_id has ended, for up
    to limit_s, saying each new phase. None, having said why, when it does not
    end in time or its status cannot be read. A status of an earlier job, or
    none yet, means the runner has not picked the job up."""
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
                    output.detail(phase)
        elif _NO_STATUS not in shown.stderr:
            output.error(f"cannot read the status of {service}", shown.combined)
            return None
        if time.monotonic() >= give_up:
            output.error(f"job {job_id} did not end within {limit_s / 60:g} minutes")
            return None
        time.sleep(_POLL_S)


def _is_object(value: object) -> TypeGuard[dict[str, object]]:
    """A decoded JSON object or TOML table. Its keys are always strings."""
    return isinstance(value, dict)


def _is_list(value: object) -> TypeGuard[list[object]]:
    """A decoded JSON or TOML array."""
    return isinstance(value, list)
