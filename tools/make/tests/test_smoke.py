import itertools
import json

import pytest

from tools.make import container, smoke, teststack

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
EMPTY_VIEW = ', "refusals": [], "third_party": [], "coverage_warning": false'
# GET /api/v1/scans/{id} on a running scan, as the server answers it.
RUNNING = {
    "id": 7,
    "site_id": 1,
    "level": "safe",
    "has_session": False,
    "urls": ["https://testtarget/"],
    "hosts": ["testtarget"],
    "status": "running",
    "queued_at": "2026-12-03T10:00:00Z",
    "started_at": "2026-12-03T10:00:01Z",
    "runs": [
        {"scanner": "nuclei", "state": "running", "phase": "templates 40%", "version": "3.4.0"},
        {"scanner": "testssl", "state": "completed", "version": "3.2.1"},
        {"scanner": "zap", "state": "pending"},
    ],
    "refusals": [],
    "third_party": [],
    "coverage_warning": False,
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


def entry(doc: str, name: str) -> str:
    """The lines of the override's entry name, a service, network or volume,
    each ending in a newline."""
    lines = doc.split(f"\n  {name}:\n", 1)[1].splitlines(keepends=True)
    return "".join(itertools.takewhile(lambda line: line.startswith("    "), lines))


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
    third_party = [{"host": "cdn.example", "port": 443, "reason": "host out of scope"}]
    doc = {**RUNNING, "refusals": refusals, "third_party": third_party, "coverage_warning": True}
    scan = smoke.parse_scan(json.dumps(doc))
    assert scan.refusals == (
        smoke.Refusal(host="testtarget", port=80, reason="unreachable"),
        smoke.Refusal(host="www.testtarget", port=443, reason="host out of scope"),
    )
    assert scan.third_party == (
        smoke.Refusal(host="cdn.example", port=443, reason="host out of scope"),
    )
    assert scan.coverage_warning


# Every view holds its refusals, its third-party hosts and its coverage
# warning, so one without any of them fails smoke rather than reading as a
# scan that refused nothing and warns of nothing.
@pytest.mark.parametrize("field", ["refusals", "third_party", "coverage_warning"])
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
    refusals: list[dict[str, object]], third_party: list[dict[str, object]] | None = None
) -> smoke.Scan:
    """A completed scan as the server answers it, with refusals, which set
    its coverage warning, and third_party, the other sites' hosts."""
    runs = [{"scanner": name, "state": "completed"} for name in SCANNERS]
    doc = {
        **RUNNING,
        "status": "completed",
        "runs": runs,
        "refusals": refusals,
        "third_party": third_party or [],
        "coverage_warning": bool(refusals),
    }
    return smoke.parse_scan(json.dumps(doc))


def test_scan_problems_name_a_form_submission() -> None:
    # Smoke scans at Safe, which never submits a form.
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
