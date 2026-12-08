import dataclasses
import json
from pathlib import Path

import pytest

from tools.make import container, faketor, runner, smoke, teststack
from tools.make.tests.overridedoc import entry

SUBNETS = teststack.Subnets(
    default="10.236.10.0/24",
    scan="10.236.11.0/24",
    outbound="10.236.12.0/24",
    tor_link="10.236.13.0/24",
    tor_out="10.236.14.0/24",
)
LABEL = '    labels:\n      outrider-ci-run: "42-1"\n'
SCANNERS = ("nuclei", "testssl", "zap")
# The fields every scan view holds, empty.
EMPTY_VIEW = (
    ', "refusals": [], "other_hosts": [], "third_party": [], "coverage_warning": false,'
    ' "route": "direct", "blocked_warning": false, "exits": []'
)
# GET /api/v1/scans/{id} on a running scan, as the server answers it.
RUNNING = {
    "id": 7,
    "site_id": 1,
    "level": "safe",
    "route": "direct",
    "has_session": False,
    "urls": ["https://testtarget/"],
    "hosts": ["testtarget"],
    "status": "running",
    "blocked_warning": False,
    "blocked_reason": "",
    "queued_at": "2026-12-03T10:00:00Z",
    "started_at": "2026-12-03T10:00:01Z",
    "runs": [
        {"scanner": "nuclei", "state": "running", "phase": "templates 40%", "version": "3.4.0"},
        {"scanner": "testssl", "state": "completed", "version": "3.2.1"},
        {"scanner": "zap", "state": "pending"},
    ],
    "refusals": [],
    "other_hosts": [],
    "third_party": [],
    "coverage_warning": False,
    "certificate_changed": False,
    "exits": [],
}


def smoke_doc(services: list[str], *, ci_run: str = "", cgroup: str = "") -> str:
    """The override a smoke run writes: the test stack's, with smoke's data
    volume declared after the one compose.yaml declares."""
    return teststack.override(
        "outrider-smoke-ab12",
        services,
        SUBNETS,
        volumes=["scope", smoke.DATA_VOLUME],
        ci_run=ci_run,
        cgroup=cgroup,
    )


def test_smoke_override_renames_every_service_and_drops_ports() -> None:
    doc = smoke_doc(["outrider"])
    assert "container_name: outrider-outrider-smoke-ab12" in doc
    assert "ports: !reset []" in doc
    assert "container_name: outrider\n" not in doc


def test_smoke_override_never_restarts_a_service() -> None:
    # A hard-killed smoke run must not come back with the daemon, as the
    # restart policy compose.yaml gives a real install would make it. The test
    # target is one of the run's services too.
    services = ["outrider", "outrider-zap"]
    doc = smoke_doc(services)
    assert doc.count('\n    restart: "no"\n') == len(services) + 1


def test_smoke_override_carries_the_ci_run_and_cgroup_when_set() -> None:
    # The run's label goes on every container, every network and every volume,
    # the data volume included, so a cancelled run's cleanup finds each of
    # them. The cgroup goes on every container.
    doc = smoke_doc(["outrider"], ci_run="42-1", cgroup="/ci")
    services = ("outrider", teststack.TESTTARGET)
    networks = ("default", "scan", "outbound", "tor-link", "tor-out")
    volumes = ("scope", smoke.DATA_VOLUME)
    for name in (*services, *networks, *volumes):
        assert LABEL in entry(doc, name), name
    for name in services:
        assert '    cgroup_parent: "/ci"\n' in entry(doc, name), name
    assert doc.endswith(f"\n  {smoke.DATA_VOLUME}:\n{LABEL}")


def test_smoke_override_leaves_the_ci_run_and_cgroup_out_when_unset() -> None:
    doc = smoke_doc(["outrider"])
    assert "outrider-ci-run" not in doc
    assert "cgroup_parent" not in doc
    assert doc.endswith(f"\nvolumes:\n  scope: {{}}\n  {smoke.DATA_VOLUME}: {{}}\n")


def test_smoke_override_runs_testtarget_and_allows_its_subnet() -> None:
    # Smoke's scan goes from the scanners through egress to the test target,
    # and its API client reaches the server by the name the server answers.
    doc = smoke_doc(["outrider", "outrider-egress"])
    target = entry(doc, teststack.TESTTARGET)
    assert f"    image: {teststack.TESTTARGET_IMAGE}\n" in target
    assert "      outbound:\n        aliases:\n          - testtarget\n" in target
    egress = entry(doc, teststack.EGRESS)
    assert f'      OUTRIDER_EGRESS_TEST_ALLOW_CIDR: "{SUBNETS.outbound}"\n' in egress
    server = entry(doc, teststack.SERVER)
    assert f'      OUTRIDER_HOSTS: "{teststack.SERVER_ADDRESS}"\n' in server
    # The scan of the local target runs at the test rate, not the gentle one.
    assert '      OUTRIDER_TEST_REQUESTS_PER_SECOND: "500"\n' in server


def test_parse_health_reads_version() -> None:
    assert smoke.parse_health('{"status":"ok","version":"0.1.0"}') == "0.1.0"


def test_parse_health_rejects_bad_status() -> None:
    with pytest.raises(ValueError, match="status"):
        smoke.parse_health('{"status":"starting","version":"0.1.0"}')


@pytest.mark.parametrize(
    "body",
    ["", "healthcheck: connection refused", "[]", '{"status":"ok"}', '{"status":"ok","version":7}'],
)
def test_parse_health_rejects_a_body_without_a_version(body: str) -> None:
    with pytest.raises(ValueError, match=r"^/healthz "):
        smoke.parse_health(body)


def test_api_client_posts_json_to_the_server_on_the_default_network(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv(container.CI_RUN_VAR, "42-1")
    monkeypatch.setenv(container.CGROUP_PARENT_VAR, "/ci")
    body = '{"level": "safe"}'
    argv = smoke.api_argv("outrider-smoke-ab12", "nginx:test", "/api/v1/sites/1/scans", body)
    assert argv[argv.index("--network") + 1] == "outrider-smoke-ab12_default"
    assert "--label=outrider-ci-run=42-1" in argv
    assert "--cgroup-parent=/ci" in argv
    # The server takes a write only with a JSON Content-Type.
    assert argv[argv.index("--header") + 1] == "Content-Type: application/json"
    assert argv[argv.index("--post-data") + 1] == body
    assert argv[-1] == f"http://{teststack.SERVER_ADDRESS}/api/v1/sites/1/scans"


def test_api_client_runs_unprivileged_and_gives_up_on_a_silent_server() -> None:
    argv = smoke.api_argv("outrider-smoke-ab12", "nginx:test", "/api/v1/scans/7")
    # As Outrider's own containers run, never as root.
    assert argv[argv.index("--user") + 1] == "65532:65532"
    # busybox wget waits 900 s for a reply of its own, past the run's kill, and
    # the container would hold the stack's network.
    assert argv[argv.index("-T") + 1] == "60"


def test_api_client_gets_without_a_body(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(container.CI_RUN_VAR, raising=False)
    monkeypatch.delenv(container.CGROUP_PARENT_VAR, raising=False)
    argv = smoke.api_argv("outrider-smoke-ab12", "nginx:test", "/api/v1/scans/7")
    assert "--post-data" not in argv
    assert not [arg for arg in argv if arg.startswith(("--label", "--cgroup-parent"))]
    assert argv[-1] == f"http://{teststack.SERVER_ADDRESS}/api/v1/scans/7"


def test_scan_status_parsing() -> None:
    scan = smoke.parse_scan(json.dumps(RUNNING))
    assert scan.id == RUNNING["id"]
    assert scan.status == "running"
    assert scan.error == ""
    assert scan.refusals == ()
    assert scan.other_hosts == ()
    assert scan.third_party == ()
    assert not scan.coverage_warning
    assert not scan.ended
    assert scan.runs == (
        smoke.ScanRun(scanner="nuclei", state="running", phase="templates 40%", error=""),
        smoke.ScanRun(scanner="testssl", state="completed", phase="", error=""),
        smoke.ScanRun(scanner="zap", state="pending", phase="", error=""),
    )
    assert not smoke.parse_scan(json.dumps({**RUNNING, "status": "queued"})).ended
    for status in ("completed", "failed", "cancelled"):
        assert smoke.parse_scan(json.dumps({**RUNNING, "status": status})).ended, status

    failed = smoke.parse_scan(
        json.dumps(
            {
                **RUNNING,
                "status": "failed",
                "error": "the scope cannot be written",
                "runs": [{"scanner": "zap", "state": "failed", "error": "zap exited with 3"}],
            }
        )
    )
    assert failed.ended
    assert failed.error == "the scope cannot be written"
    assert failed.runs == (
        smoke.ScanRun(scanner="zap", state="failed", phase="", error="zap exited with 3"),
    )


@pytest.mark.parametrize(
    "doc",
    [
        "",
        "[]",
        '{"status": "running", "runs": []}',
        '{"id": true, "status": "running", "runs": []}',
        '{"id": 7, "runs": []}',
        '{"id": 7, "status": "running"' + EMPTY_VIEW + "}",
        '{"id": 7, "status": "running", "runs": [{"state": "running"}]' + EMPTY_VIEW + "}",
        '{"id": 7, "status": "running", "runs": [{"scanner": "zap", "state": 1}]'
        + EMPTY_VIEW
        + "}",
        '{"id": 7, "status": "running", "runs": [{"scanner": "zap", "state": "x", "phase": 2}]'
        + EMPTY_VIEW
        + "}",
    ],
)
def test_parse_scan_rejects_a_document_that_is_not_a_scan(doc: str) -> None:
    with pytest.raises(ValueError, match="scan"):
        smoke.parse_scan(doc)


def test_parse_scan_reads_the_refusals() -> None:
    refusals = [
        {"host": "testtarget", "port": 80, "reason": "unreachable"},
        {"host": "www.testtarget", "port": 443, "reason": "host out of scope"},
    ]
    other_hosts = [{"host": "testtarget", "port": 8443, "reason": "port not allowed"}]
    third_party = [{"host": "cdn.example", "port": 443, "reason": "host out of scope"}]
    doc = {
        **RUNNING,
        "refusals": refusals,
        "other_hosts": other_hosts,
        "third_party": third_party,
        "coverage_warning": True,
    }
    scan = smoke.parse_scan(json.dumps(doc))
    assert scan.refusals == (
        smoke.Refusal(host="testtarget", port=80, reason="unreachable"),
        smoke.Refusal(host="www.testtarget", port=443, reason="host out of scope"),
    )
    assert scan.other_hosts == (
        smoke.Refusal(host="testtarget", port=8443, reason="port not allowed"),
    )
    assert scan.third_party == (
        smoke.Refusal(host="cdn.example", port=443, reason="host out of scope"),
    )
    assert scan.coverage_warning


# Every view holds its refusals, the site's other hosts, its third-party
# hosts, its coverage warning, its route, its blocked warning and its exits, so
# one without any of them fails smoke rather than reading as a scan that
# refused nothing, warns of nothing, or went through no exit.
@pytest.mark.parametrize(
    "field",
    [
        "refusals",
        "other_hosts",
        "third_party",
        "coverage_warning",
        "route",
        "blocked_warning",
        "exits",
    ],
)
def test_parse_scan_rejects_a_view_without_its_refusals_or_warning(field: str) -> None:
    doc = {key: value for key, value in RUNNING.items() if key != field}
    with pytest.raises(ValueError, match="the scan has no"):
        smoke.parse_scan(json.dumps(doc))


@pytest.mark.parametrize(
    "refusals",
    [
        "{}",
        '[{"host": "cdn.example", "port": 443}]',
        '[{"host": "cdn.example", "port": "443", "reason": "host out of scope"}]',
        '[{"host": "", "port": 443, "reason": "host out of scope"}]',
    ],
)
def test_parse_scan_rejects_refusals_it_cannot_read(refusals: str) -> None:
    doc = json.dumps(RUNNING).replace('"refusals": []', f'"refusals": {refusals}')
    with pytest.raises(ValueError, match="refus"):
        smoke.parse_scan(doc)
    doc = json.dumps(RUNNING).replace('"third_party": []', f'"third_party": {refusals}')
    with pytest.raises(ValueError, match="refus"):
        smoke.parse_scan(doc)
    doc = json.dumps(RUNNING).replace('"other_hosts": []', f'"other_hosts": {refusals}')
    with pytest.raises(ValueError, match="refus"):
        smoke.parse_scan(doc)


@pytest.mark.parametrize("warning", ["null", "1", '"false"'])
def test_parse_scan_rejects_a_coverage_warning_that_is_not_a_boolean(warning: str) -> None:
    doc = json.dumps(RUNNING).replace('"coverage_warning": false', f'"coverage_warning": {warning}')
    with pytest.raises(ValueError, match="coverage warning"):
        smoke.parse_scan(doc)


def test_scan_problems_name_each_refusal() -> None:
    refusals: list[dict[str, object]] = [
        {"host": "testtarget", "port": 8443, "reason": "port not allowed"},
        {"host": "www.testtarget", "port": 443, "reason": "host out of scope"},
    ]
    counts: dict[str, int] = dict.fromkeys(SCANNERS, 1)
    assert smoke.scan_problems(completed_scan(refusals), counts, SCANNERS, []) == [
        "the scan warns that its coverage was cut short",
        "coverage cut short: testtarget port 8443, port not allowed",
        "coverage cut short: www.testtarget port 443, host out of scope",
    ]


def test_scan_problems_name_each_other_host_of_the_site() -> None:
    # A refusal of the test target on a port no start URL names sets no
    # coverage warning, but it is a scanner probing outside the scope all the
    # same, which smoke must show before a release.
    other_hosts: list[dict[str, object]] = [
        {"host": "testtarget", "port": 8443, "reason": "port not allowed"},
    ]
    counts: dict[str, int] = dict.fromkeys(SCANNERS, 1)
    assert smoke.scan_problems(
        completed_scan([], other_hosts=other_hosts), counts, SCANNERS, []
    ) == ["refused a host of the site no start URL names: testtarget port 8443, port not allowed"]


def test_parse_id_reads_the_id_of_what_the_api_created() -> None:
    site = {"id": 3, "name": "testtarget", "urls": ["https://testtarget/"]}
    assert smoke.parse_id(json.dumps(site), "the site") == site["id"]


@pytest.mark.parametrize("doc", ["", "[]", "{}", '{"id": "3"}', '{"id": 0}', '{"id": true}'])
def test_parse_id_rejects_a_document_without_an_id(doc: str) -> None:
    with pytest.raises(ValueError, match="the site"):
        smoke.parse_id(doc, "the site")


def test_scan_must_have_findings_from_every_scanner() -> None:
    runs = [{"scanner": name, "state": "completed"} for name in SCANNERS]
    scan = smoke.parse_scan(json.dumps({**RUNNING, "status": "completed", "runs": runs}))
    view = {
        "has_baseline": False,
        "findings": [
            {"id": 1, "scanner": "nuclei", "rule_id": "git-config", "dismissed": False},
            {"id": 2, "scanner": "zap", "rule_id": "10021", "dismissed": False},
            {"id": 3, "scanner": "nuclei", "rule_id": "nginx-version", "dismissed": False},
        ],
        "fixed": [],
        "dismissed_count": 0,
    }
    counts = smoke.count_findings(json.dumps(view))
    assert counts == {"nuclei": 2, "zap": 1}
    assert smoke.scan_problems(scan, counts, SCANNERS, []) == ["no finding from testssl"]
    assert smoke.scan_problems(scan, {**counts, "testssl": 6}, SCANNERS, []) == []


def test_scan_problems_name_a_scan_or_run_that_did_not_complete() -> None:
    doc = {
        **RUNNING,
        "status": "failed",
        "error": "the scope cannot be written",
        "runs": [
            {"scanner": "nuclei", "state": "completed"},
            {"scanner": "testssl", "state": "timed_out", "error": "stopped at its deadline"},
            {"scanner": "zap", "state": "cancelled"},
        ],
    }
    counts: dict[str, int] = dict.fromkeys(SCANNERS, 1)
    assert smoke.scan_problems(smoke.parse_scan(json.dumps(doc)), counts, SCANNERS, []) == [
        "the scan ended failed: the scope cannot be written",
        "testssl ended timed_out: stopped at its deadline",
        "zap ended cancelled",
    ]


@pytest.mark.parametrize(
    "doc",
    ["", "[]", "{}", '{"findings": null}', '{"findings": [1]}', '{"findings": [{"rule_id": "x"}]}'],
)
def test_count_findings_rejects_a_document_that_is_not_findings(doc: str) -> None:
    with pytest.raises(ValueError, match="findings"):
        smoke.count_findings(doc)


def completed_scan(
    refusals: list[dict[str, object]],
    third_party: list[dict[str, object]] | None = None,
    other_hosts: list[dict[str, object]] | None = None,
) -> smoke.Scan:
    """A completed scan as the server answers it, with refusals, which set
    its coverage warning, third_party, the other sites' hosts, and
    other_hosts, the site's hosts and ports no start URL names."""
    runs = [{"scanner": name, "state": "completed"} for name in SCANNERS]
    doc = {
        **RUNNING,
        "status": "completed",
        "runs": runs,
        "refusals": refusals,
        "other_hosts": other_hosts or [],
        "third_party": third_party or [],
        "coverage_warning": bool(refusals),
    }
    return smoke.parse_scan(json.dumps(doc))


def test_scan_problems_name_a_form_submission() -> None:
    # Smoke scans at Safe, which posts no form.
    counts: dict[str, int] = dict.fromkeys(SCANNERS, 1)
    posted = teststack.Request(time=1.5, method="POST", uri="/contact/send", session="", status=200)
    [problem] = smoke.scan_problems(completed_scan([]), counts, SCANNERS, [posted])
    assert "POST /contact/send" in problem


def test_scan_problems_allow_the_third_party_host_alone() -> None:
    # The test target's home page loads a stylesheet from a host outside the
    # scope, which egress refuses whenever a browser loads the page. The
    # server lists it apart from the refusals that cut coverage.
    counts: dict[str, int] = dict.fromkeys(SCANNERS, 1)
    stylesheet: dict[str, object] = {
        "host": "static.third-party.invalid",
        "port": 443,
        "reason": "host out of scope",
    }
    assert smoke.scan_problems(completed_scan([], [stylesheet]), counts, SCANNERS, []) == []
    portal: dict[str, object] = {
        "host": "detectportal.firefox.com",
        "port": 443,
        "reason": "host out of scope",
    }
    assert smoke.scan_problems(completed_scan([], [stylesheet, portal]), counts, SCANNERS, []) == [
        "refused another site's host: detectportal.firefox.com port 443"
    ]
    # Listed as cutting coverage, the stylesheet's host is a problem: the
    # server should have counted it as another site's.
    assert smoke.scan_problems(completed_scan([stylesheet]), counts, SCANNERS, []) == [
        "the scan warns that its coverage was cut short",
        "coverage cut short: static.third-party.invalid port 443, host out of scope",
    ]


def test_scan_problems_name_a_blocked_warning() -> None:
    # The test target blocks nothing, so a scan of it that warns of a block,
    # on either route, means the block detection misjudges a plain site.
    counts: dict[str, int] = dict.fromkeys(SCANNERS, 1)
    doc = {**RUNNING, "status": "completed", "blocked_warning": True, "blocked_reason": "walls"}
    doc["runs"] = [{"scanner": name, "state": "completed"} for name in SCANNERS]
    assert smoke.scan_problems(smoke.parse_scan(json.dumps(doc)), counts, SCANNERS, []) == [
        "the scan warns that it was blocked"
    ]


# The fake Tor's exit, as the scan view lists it.
FAKE_EXIT = {"fingerprint": "A" * 40, "nickname": "fakeexit", "address": "192.0.2.1"}


def test_direct_scan_problems_name_a_route_or_exits_of_tor() -> None:
    # A direct scan that went through Tor would pass every other check of
    # the direct branch, its route and exits alone tell.
    counts: dict[str, int] = dict.fromkeys(SCANNERS, 1)
    runs = [{"scanner": name, "state": "completed"} for name in SCANNERS]
    doc = {**RUNNING, "status": "completed", "runs": runs}
    assert smoke.direct_scan_problems(smoke.parse_scan(json.dumps(doc)), counts, SCANNERS, []) == []
    tor = smoke.parse_scan(json.dumps({**doc, "route": "tor"}))
    assert smoke.direct_scan_problems(tor, counts, SCANNERS, []) == [
        "the scan ran on route tor, not direct"
    ]
    exits = smoke.parse_scan(json.dumps({**doc, "exits": [FAKE_EXIT]}))
    assert smoke.direct_scan_problems(exits, counts, SCANNERS, []) == [
        "the direct scan lists Tor exits: fakeexit"
    ]
    # What scan_problems finds counts too.
    assert smoke.direct_scan_problems(smoke.parse_scan(json.dumps(doc)), {}, SCANNERS, []) == [
        f"no finding from {name}" for name in SCANNERS
    ]


def test_parse_scan_reads_the_route_and_exits() -> None:
    doc = {**RUNNING, "route": "tor", "blocked_warning": True, "exits": [FAKE_EXIT]}
    scan = smoke.parse_scan(json.dumps(doc))
    assert scan.route == "tor"
    assert scan.blocked_warning
    assert scan.exits == (
        smoke.Exit(fingerprint="A" * 40, nickname="fakeexit", address="192.0.2.1"),
    )
    direct = smoke.parse_scan(json.dumps(RUNNING))
    assert direct.route == "direct"
    assert not direct.blocked_warning
    assert direct.exits == ()


@pytest.mark.parametrize(
    "fields",
    [
        {"route": ""},
        {"route": 2},
        {"blocked_warning": "false"},
        {"exits": {}},
        {"exits": [{"nickname": "fakeexit", "address": "192.0.2.1"}]},
        {"exits": [{"fingerprint": "A" * 40, "nickname": None, "address": "192.0.2.1"}]},
    ],
)
def test_parse_scan_rejects_a_route_or_exits_it_cannot_read(fields: dict[str, object]) -> None:
    with pytest.raises(ValueError, match="the scan has"):
        smoke.parse_scan(json.dumps({**RUNNING, **fields}))


SCAN_ID = 8


def test_smoke_starts_the_tor_scan_with_route_tor(monkeypatch: pytest.MonkeyPatch) -> None:
    sent: list[list[str]] = []

    def answer(cmd: list[str], **_kwargs: object) -> runner.RunResult:
        sent.append(list(cmd))
        return runner.RunResult(ok=True, stdout=json.dumps({"id": SCAN_ID, "status": "queued"}))

    monkeypatch.setattr(runner, "run", answer)
    stack = teststack.Stack(
        root=Path(), project="outrider-smoke-ab12", argv=(), env={}, subnets=SUBNETS
    )
    assert smoke.start_scan(stack, "nginx:test", 3, "tor") == SCAN_ID
    # The direct scan names no route, which the server reads as direct.
    assert smoke.start_scan(stack, "nginx:test", 3, "direct") == SCAN_ID
    tor, direct = sent
    assert json.loads(tor[tor.index("--post-data") + 1]) == {"level": "safe", "route": "tor"}
    assert json.loads(direct[direct.index("--post-data") + 1]) == {"level": "safe"}
    assert tor[-1] == f"http://{teststack.SERVER_ADDRESS}/api/v1/sites/3/scans"


NONCE = "0f" * 16
# The Tor egress's SOCKS password for a probe, a fixed label and no secret.
PROBE_PASSWORD = "probe"  # noqa: S105
FAKE_ADDRESS = "10.236.14.2"
SCANNER_ADDRESS = "10.236.11.5"
# One address on the scan network for each of SCANNERS, each its own
# circuit's password.
SCANNER_ADDRESSES = (SCANNER_ADDRESS, "10.236.11.6", "10.236.11.7")
# The Tor egress on tor-link, the fake's one client, and on no scan network.
TOR_EGRESS_ADDRESS = "10.236.13.3"
COUNTS: dict[str, int] = dict.fromkeys(SCANNERS, 1)


def socks_request(
    *,
    atyp: int = 3,
    host: str = "testtarget",
    user: str = NONCE,
    password: str = SCANNER_ADDRESS,
) -> faketor.SocksRequest:
    """A CONNECT as the fake Tor records it, from the Tor egress."""
    return faketor.SocksRequest(
        atyp=atyp, host=host, port=443, user=user, password=password, client=TOR_EGRESS_ADDRESS
    )


def scanner_requests(*, user: str = NONCE) -> tuple[faketor.SocksRequest, ...]:
    """A CONNECT from each scanner with user, each with its own address as
    its password."""
    return tuple(socks_request(user=user, password=address) for address in SCANNER_ADDRESSES)


# What a clean Tor scan leaves: the probe's request and each scanner's, all by
# name and with the scan's nonce, every request to the test target from the
# fake, each in an access line, no decision of the direct egress, and no
# session or submission.
CLEAN = smoke.TorEvidence(
    socks=(socks_request(password=PROBE_PASSWORD), *scanner_requests()),
    target_clients=(FAKE_ADDRESS, FAKE_ADDRESS),
    target_served=2,
    direct_decisions=0,
    fake_address=FAKE_ADDRESS,
    scanner_network=SUBNETS.scan,
    requests=(teststack.Request(time=1.0, method="GET", uri="/", session="", status=200),),
)


def tor_scan(**fields: object) -> smoke.Scan:
    """A completed Tor scan as the server answers it, through the fake's
    exit, with fields changed."""
    runs = [{"scanner": name, "state": "completed"} for name in SCANNERS]
    doc = {**RUNNING, "status": "completed", "route": "tor", "runs": runs, "exits": [FAKE_EXIT]}
    return smoke.parse_scan(json.dumps({**doc, **fields}))


def with_socks(*requests: faketor.SocksRequest) -> smoke.TorEvidence:
    return dataclasses.replace(CLEAN, socks=requests)


@pytest.mark.parametrize(
    ("scan_fields", "evidence", "problem"),
    [
        pytest.param(
            {},
            with_socks(*CLEAN.socks, socks_request(atyp=1, host="10.236.14.10")),
            "the fake Tor got a request by address type 1, not by name: 10.236.14.10 port 443",
            id="address-type-1",
        ),
        pytest.param(
            {},
            with_socks(*CLEAN.socks, socks_request(host="static.third-party.invalid")),
            "the fake Tor got a request for a host not in the scan: "
            "static.third-party.invalid port 443",
            id="another-host",
        ),
        pytest.param(
            {},
            with_socks(*CLEAN.socks, socks_request(user="f0" * 16)),
            "the scan's SOCKS requests carried 2 users, not one",
            id="second-user",
        ),
        pytest.param(
            {},
            with_socks(socks_request(user="", password=PROBE_PASSWORD), *scanner_requests(user="")),
            "a SOCKS request to the fake Tor carried no user",
            id="no-user",
        ),
        pytest.param(
            {},
            with_socks(*scanner_requests()),
            "the fake Tor never saw the probe's password, probe",
            id="no-probe-password",
        ),
        pytest.param(
            {},
            with_socks(
                socks_request(password=PROBE_PASSWORD), socks_request(password=TOR_EGRESS_ADDRESS)
            ),
            "the fake Tor saw 0 addresses on 10.236.11.0/24 as passwords, "
            "fewer than the 3 scanners",
            id="no-scanner-address",
        ),
        pytest.param(
            {},
            # Two scanners' requests with one address, as when every scanner
            # shares one circuit.
            with_socks(socks_request(password=PROBE_PASSWORD), socks_request(), socks_request()),
            "the fake Tor saw 1 addresses on 10.236.11.0/24 as passwords, "
            "fewer than the 3 scanners",
            id="one-scanner-address",
        ),
        pytest.param(
            {},
            with_socks(),
            "the fake Tor got no SOCKS request",
            id="no-socks",
        ),
        pytest.param(
            {},
            dataclasses.replace(CLEAN, target_clients=(*CLEAN.target_clients, "10.236.12.3")),
            "1 of the test target's requests came from 10.236.12.3, not the fake Tor at "
            "10.236.14.2",
            id="target-line-from-another-address",
        ),
        pytest.param(
            {},
            dataclasses.replace(CLEAN, target_clients=()),
            "the test target logged no request during the Tor scan",
            id="no-target-line",
        ),
        pytest.param(
            {},
            # Error lines alone name the fake, and no access line says who
            # sent the request the request log holds.
            dataclasses.replace(CLEAN, target_served=0),
            "the test target's log holds fewer access lines than its request log holds "
            "requests: 0 against 1",
            id="error-lines-alone",
        ),
        pytest.param(
            {},
            dataclasses.replace(CLEAN, direct_decisions=1),
            "outrider-egress made decisions during the Tor scan: 1",
            id="direct-egress-decision",
        ),
        pytest.param(
            {"exits": []},
            CLEAN,
            "the scan does not list the fake Tor's exit, fakeexit",
            id="no-exit",
        ),
        pytest.param(
            {"blocked_warning": True},
            CLEAN,
            "the scan warns that it was blocked",
            id="blocked-warning",
        ),
        pytest.param(
            {"route": "direct"},
            CLEAN,
            "the scan ran on route direct, not tor",
            id="direct-route",
        ),
        pytest.param(
            {},
            dataclasses.replace(
                CLEAN,
                requests=(
                    *CLEAN.requests,
                    teststack.Request(time=2.0, method="GET", uri="/a", session="s", status=200),
                ),
            ),
            "requests to the test target carried a session: 1, the first GET /a",
            id="session",
        ),
        pytest.param(
            {},
            dataclasses.replace(
                CLEAN,
                requests=(
                    teststack.Request(
                        time=2.0, method="POST", uri="/contact/send", session="", status=200
                    ),
                ),
            ),
            "the Safe scan submitted a form: POST /contact/send",
            id="submission",
        ),
    ],
)
def test_tor_scan_problems_name_each_leak(
    scan_fields: dict[str, object], evidence: smoke.TorEvidence, problem: str
) -> None:
    assert smoke.tor_scan_problems(tor_scan(**scan_fields), COUNTS, SCANNERS, evidence) == [problem]


def test_tor_scan_problems_pass_clean_evidence() -> None:
    assert smoke.tor_scan_problems(tor_scan(), COUNTS, SCANNERS, CLEAN) == []
    # What scan_problems finds counts too.
    assert smoke.tor_scan_problems(tor_scan(), {}, SCANNERS, CLEAN) == [
        f"no finding from {name}" for name in SCANNERS
    ]


def test_target_clients_reads_the_access_log_and_the_error_log_clients() -> None:
    # A TLS handshake that fails before any request reaches only the error
    # log, which names its client too.
    text = (
        '10.236.14.2 - - [07/Dec/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 512 "-" "Mozilla/5.0"\n'
        "2026/12/07 10:00:01 [notice] 1#1: signal process started\n"
        '10.236.12.3 - - [07/Dec/2026:10:00:02 +0000] "GET /?q=1 HTTP/1.1" 200 40 "-" "nuclei"\n'
        "2026/12/07 10:00:03 [crit] 30#30: *7 SSL_do_handshake() failed while SSL handshaking,"
        " client: 10.236.12.4, server: 0.0.0.0:443\n"
    )
    assert smoke.target_clients(text) == ["10.236.14.2", "10.236.12.3", "10.236.12.4"]


def test_count_served_counts_access_lines_alone() -> None:
    # A line whose first token is no IP address is no access line, whatever
    # follows it, as the second part of an error line a newline split can
    # look like one.
    text = (
        '10.236.14.2 - - [07/Dec/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 512 "-" "Mozilla/5.0"\n'
        '2026/12/07 10:00:01 [error] 30#30: *9 open() "/srv/site/a\n'
        'b - - [07/Dec/2026:10:00:01 +0000] " failed (2: No such file or directory),'
        " client: 10.236.14.2, server: testtarget\n"
    )
    assert smoke.count_served(text) == 1
    assert smoke.target_clients(text) == ["10.236.14.2", "10.236.14.2"]
    assert smoke.count_served("") == 0


def test_target_clients_reads_an_error_line_a_newline_split() -> None:
    # nginx's error log escapes nothing, so a %0a in a path splits the line,
    # as nuclei's request for /index.php/%0a did in smoke's Tor scan.
    text = (
        '2026/12/07 11:48:30 [error] 30#30: *9 open() "/srv/site/index.php/\n'
        '" failed (2: No such file or directory), client: 10.236.239.2, server: testtarget,'
        ' request: "GET /index.php/%0a HTTP/1.1", host: "testtarget"\n'
        "faketor: nothing a test target prints\n"
    )
    assert smoke.target_clients(text) == ["10.236.239.2"]


def test_count_decisions_counts_each_decision_line() -> None:
    decisions = [
        {"level": "INFO", "msg": "connection allowed", "decision": "allowed"},
        {"level": "INFO", "msg": "connection refused", "decision": "refused"},
    ]
    probe = {"level": "INFO", "msg": "probing start URLs", "scan_id": 2}
    text = "".join(json.dumps(line) + "\n" for line in [*decisions, probe])
    assert smoke.count_decisions(text) == len(decisions)
    assert smoke.count_decisions("") == 0


@pytest.mark.parametrize("line", ["connection allowed testtarget:443", "[]"])
def test_count_decisions_rejects_a_line_that_is_not_a_json_object(line: str) -> None:
    with pytest.raises(ValueError, match="outrider-egress's log is not"):
        smoke.count_decisions(line)
